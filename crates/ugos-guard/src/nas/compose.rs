//! Compose actions: disposable development projects, made only from
//! approved templates, through the UGOS Docker app's own project API.
//!
//! The guard never takes Compose YAML, images, mounts or flags from a
//! request. A create names a template from [`ComposeConfig::templates`] and
//! the host ports it wants; the guard checks the principal's quota, renders
//! the Compose file itself from the typed template ([`render`]) and hands it
//! to UGOS's `CreateProject`. Start, stop, restart, status and remove go to
//! the matching UGOS project calls. An update names another approved template
//! revision and goes to `UpdateProject` (see `update`). Nothing here talks to
//! the Docker socket or the Docker engine directly. Logs are read by the
//! container id in the ownership record, within fixed limits ([`logs`]).
//!
//! Before every call that changes or reads a project, the guard reads the
//! project list again and checks that the project is still the one it made
//! (same name, same folder, only the template's services and images). A
//! create, start or update also needs every image to be on the NAS
//! and to report the id the operator approved; nothing is ever pulled. A
//! mismatch at verification time produces [`RefusalCode::Conflict`]. UGOS
//! dispatches by name. The operator must exclude other writers throughout
//! the operation because UGOS offers no conditional project mutation here.

pub mod logs;
pub mod render;
pub mod spec;
mod start;
mod update;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ugos_client::UgosClient;
use ugos_client::api::docker::DockerApi;
use ugos_client::ops::dockerstream::LogStream;
use ugos_client::types::docker::ComposeProject;

use crate::action::{Action, ComposeCreate, ComposeLogs};
use crate::backend::{Context, Done};
use crate::id::{CanonicalId, ResourceKind};
use crate::ownership::{Managed, Ownership};
use crate::principal::PrincipalId;
use crate::refusal::{Refusal, RefusalCode};

use self::render::Names;
use self::spec::{
    DEFAULT_MAX_SERVICES, MAX_SERVICES, MIN_HOST_PORT, PrincipalQuota, ProjectTemplate, Usage,
};

/// Longest Compose project name the guard makes.
pub const MAX_PROJECT_NAME_LEN: usize = 63;

/// The default prefix for project names.
pub const DEFAULT_PREFIX: &str = "guard-";

/// Operator configuration for compose actions.
///
/// Loading it checks it: a template that names an unpinned or unlisted
/// image, a forbidden setting, a host path or overlapping port ranges fails
/// to deserialize, so a bad configuration stops the guard at start rather
/// than at the first request. [`ComposeConfig::validate`] runs the same
/// checks for a configuration built in code, and every action runs it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawComposeConfig")]
pub struct ComposeConfig {
    /// Whether these actions are offered at all. Off unless set.
    pub enabled: bool,
    /// Put in front of every resource id to make the UGOS project name, so
    /// guard-made projects sort together in the web UI. It is a naming aid,
    /// not proof of anything. Lowercase letters, digits, `-` and `_`.
    pub project_prefix: String,
    /// The NAS folder project folders are made under. Absent means the
    /// Docker app's own shared folder, as UGOS reports it.
    pub project_root: Option<String>,
    /// Most services one template may hold, 1 to [`MAX_SERVICES`]. Quotas
    /// still count every service's CPU, memory, volumes and ports.
    pub max_services: usize,
    /// The images templates may use, each pinned by digest.
    pub images: BTreeSet<String>,
    /// The image id UGOS must report for a container of an allowlisted
    /// image, as `sha256:<64 hex>`. The pinned digest names a manifest while
    /// UGOS reports an id, so the guard cannot derive one from the other.
    /// Create and start need an entry for every image of the template,
    /// an update for every image of both revisions.
    pub image_ids: BTreeMap<String, String>,
    /// The approved templates, by id.
    pub templates: BTreeMap<CanonicalId, ProjectTemplate>,
    /// What each principal may hold. A principal not named here may create
    /// nothing.
    pub quotas: BTreeMap<PrincipalId, PrincipalQuota>,
}

impl Default for ComposeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            project_prefix: DEFAULT_PREFIX.to_owned(),
            project_root: None,
            max_services: DEFAULT_MAX_SERVICES,
            images: BTreeSet::new(),
            image_ids: BTreeMap::new(),
            templates: BTreeMap::new(),
            quotas: BTreeMap::new(),
        }
    }
}

fn default_prefix() -> String {
    DEFAULT_PREFIX.to_owned()
}

const fn default_max_services() -> usize {
    DEFAULT_MAX_SERVICES
}

/// [`ComposeConfig`] as written in the file, before it is checked.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawComposeConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_prefix")]
    project_prefix: String,
    #[serde(default)]
    project_root: Option<String>,
    #[serde(default = "default_max_services")]
    max_services: usize,
    #[serde(default)]
    images: BTreeSet<String>,
    #[serde(default)]
    image_ids: BTreeMap<String, String>,
    #[serde(default)]
    templates: BTreeMap<CanonicalId, ProjectTemplate>,
    #[serde(default)]
    quotas: BTreeMap<PrincipalId, PrincipalQuota>,
}

impl TryFrom<RawComposeConfig> for ComposeConfig {
    type Error = Refusal;

    fn try_from(raw: RawComposeConfig) -> Result<Self, Refusal> {
        let config = Self {
            enabled: raw.enabled,
            project_prefix: raw.project_prefix,
            project_root: raw.project_root,
            max_services: raw.max_services,
            images: raw.images,
            image_ids: raw.image_ids,
            templates: raw.templates,
            quotas: raw.quotas,
        };
        config.validate()?;
        Ok(config)
    }
}

fn forbid(why: impl Into<String>) -> Refusal {
    Refusal::new(RefusalCode::ForbiddenParameter, why)
}

fn conflict(why: impl Into<String>) -> Refusal {
    Refusal::new(RefusalCode::Conflict, why)
}

fn backend(what: &str, _error: &str) -> Refusal {
    Refusal::new(RefusalCode::BackendError, format!("UGOS could not {what}"))
}

/// Check an absolute NAS folder: plain components only, never `/` alone.
///
/// # Errors
///
/// Refuses with [`RefusalCode::ForbiddenParameter`] when the path breaks a
/// rule.
pub fn check_host_folder(path: &str) -> Result<(), Refusal> {
    let Some(rest) = path.strip_prefix('/') else {
        return Err(forbid(format!("project root {path:?} is not absolute")));
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Err(forbid("the project root cannot be `/`"));
    }
    for part in rest.split('/') {
        let ok = !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return Err(forbid(format!(
                "project root {path:?} has a malformed component"
            )));
        }
    }
    Ok(())
}

impl ComposeConfig {
    /// Check the whole configuration.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::ForbiddenParameter`] for the first rule
    /// broken: a malformed prefix or project root, a service limit of zero or
    /// above [`MAX_SERVICES`], an image without a digest, a template that breaks [`ProjectTemplate::validate`], a port
    /// range below [`MIN_HOST_PORT`] or backwards, or two principals whose
    /// port ranges overlap.
    pub fn validate(&self) -> Result<(), Refusal> {
        let prefix = &self.project_prefix;
        if !prefix.is_empty() && !spec::is_simple_name(prefix) {
            return Err(forbid(format!("project prefix {prefix:?} is malformed")));
        }
        if let Some(root) = &self.project_root {
            check_host_folder(root)?;
        }
        if !(1..=MAX_SERVICES).contains(&self.max_services) {
            return Err(forbid(format!("max_services must be 1 to {MAX_SERVICES}")));
        }
        for image in &self.images {
            spec::check_image(image)?;
        }
        for (image, id) in &self.image_ids {
            if !self.images.contains(image) {
                return Err(forbid(format!(
                    "image id given for {image:?}, which is not on the allowlist"
                )));
            }
            let hex = id.strip_prefix("sha256:").unwrap_or_default();
            if hex.len() != 64
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(forbid(format!("the image id of {image:?} is malformed")));
            }
        }
        for (id, template) in &self.templates {
            template
                .validate(&self.images, self.max_services)
                .map_err(|r| forbid(format!("template {id}: {}", r.message)))?;
        }
        let quotas: Vec<_> = self.quotas.iter().collect();
        for (i, (who, quota)) in quotas.iter().enumerate() {
            let range = quota.ports;
            if range.first < MIN_HOST_PORT || range.first > range.last {
                return Err(forbid(format!(
                    "the port range of {who} must start at {MIN_HOST_PORT} or above and not run backwards"
                )));
            }
            for (other, other_quota) in &quotas[i + 1..] {
                if range.overlaps(other_quota.ports) {
                    return Err(forbid(format!(
                        "the port ranges of {who} and {other} overlap"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// The UGOS project name for resource `id`: the prefix, then the id.
///
/// Compose project names are lowercase, so an id with capitals or `.` is
/// refused rather than folded, which would let two ids share one project.
///
/// # Errors
///
/// Refuses with [`RefusalCode::InvalidRequest`] for such an id or a name
/// longer than [`MAX_PROJECT_NAME_LEN`].
pub fn project_name(config: &ComposeConfig, id: &CanonicalId) -> Result<String, Refusal> {
    let ok = id
        .as_str()
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    if !ok {
        return Err(Refusal::new(
            RefusalCode::InvalidRequest,
            "a compose project id may only hold lowercase letters, digits, `-` and `_`",
        ));
    }
    let name = format!("{}{}", config.project_prefix, id);
    if name.len() > MAX_PROJECT_NAME_LEN {
        return Err(Refusal::new(
            RefusalCode::InvalidRequest,
            "the compose project name would be too long",
        ));
    }
    Ok(name)
}

/// The Docker network of a project: one per project, named after it and its
/// owner, so no two workers (and no two projects) ever share a network.
#[must_use]
pub fn network_name(project: &str, owner: &PrincipalId) -> String {
    let suffix = hex::encode(Sha256::digest(format!("{project}\0{owner}")));
    format!("{project}_{}_net", &suffix[..32])
}

/// The Docker volume for template volume `volume` of the project created by
/// `request`.
///
/// The request id goes in as a hash, so a project made again under
/// the same id (by anyone) gets new, empty volumes and never sees what a
/// removed project left behind.
#[must_use]
pub fn volume_name(project: &str, volume: &str, request: &CanonicalId) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ugos-guard compose volume\0");
    hash.update(request.as_str().as_bytes());
    let nonce = hex::encode(hash.finalize());
    format!("{project}_{volume}_{}", &nonce[..12])
}

/// Every name an instance of `template` uses.
#[must_use]
pub fn names(
    project: &str,
    owner: &PrincipalId,
    template_id: &CanonicalId,
    template: &ProjectTemplate,
    request: &CanonicalId,
) -> Names {
    Names {
        project: project.to_owned(),
        owner: owner.to_string(),
        template: template_id.to_string(),
        origin: template_id.to_string(),
        network: network_name(project, owner),
        volumes: template
            .volumes
            .keys()
            .map(|v| (v.clone(), volume_name(project, v, request)))
            .collect(),
    }
}

/// Check that a create by `owner` from `template` stays within its quota,
/// counting every compose project the record says it already owns, except
/// the one an update is `replacing`.
///
/// # Errors
///
/// Refuses with [`RefusalCode::QuotaExceeded`] when the principal has no
/// quota, when one of its projects was made from a template that is no
/// longer approved (so its use cannot be counted), or when a limit would be
/// passed.
pub fn check_quota(
    config: &ComposeConfig,
    owner: &PrincipalId,
    template: &ProjectTemplate,
    ownership: &Ownership,
    replacing: Option<&CanonicalId>,
) -> Result<(), Refusal> {
    let over = |why: String| Refusal::new(RefusalCode::QuotaExceeded, why);
    let Some(quota) = config.quotas.get(owner) else {
        return Err(over("this principal has no compose quota".into()));
    };
    let mut used = Usage::default();
    for managed in ownership
        .owned_by(owner)
        .filter(|m| m.resource.kind == ResourceKind::ComposeProject)
        .filter(|m| Some(&m.resource.id) != replacing)
    {
        if ownership.pending_update(&managed.resource).is_some() {
            return Err(over(
                "a pending project needs operator reconciliation".into(),
            ));
        }
        let Some(tpl) = managed
            .template
            .as_ref()
            .and_then(|t| config.templates.get(t))
        else {
            return Err(over(format!(
                "project {} was made from a template that is no longer approved, so its use cannot be counted",
                managed.resource.id
            )));
        };
        let binding = Binding::read(managed)
            .map_err(|_| over("a pending project needs operator reconciliation".into()))?;
        if binding.template_hash != template_hash(tpl)? {
            return Err(over(
                "a project template changed; reconcile usage first".into(),
            ));
        }
        used = used.plus(Usage::of(tpl));
    }
    used.plus(Usage::of(template))
        .exceeds(quota)
        .map_or(Ok(()), |what| {
            Err(over(format!(
                "this project would pass the principal's {what} quota"
            )))
        })
}

// Opaque local evidence. A project name alone is reusable and cannot
// authenticate a replacement. Never return this evidence to a requester.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    path: String,
    created: String,
    template_hash: String,
    containers: BTreeMap<String, String>,
    ports: BTreeMap<String, u16>,
    volumes: Vec<String>,
    /// The template the project was created from, once an update left it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<CanonicalId>,
    /// Whether the guard's last Compose file for it turned pulling off for
    /// every service. False for a project from before the guard did that.
    #[serde(default)]
    never_pulls: bool,
    /// Whether that file also caps every service's log. A project is never
    /// taken to be capped on any other evidence.
    #[serde(default)]
    logs_capped: bool,
}

fn template_hash(template: &ProjectTemplate) -> Result<String, Refusal> {
    let bytes = serde_json::to_vec(template).map_err(|_| conflict("invalid project template"))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

impl Binding {
    fn read(managed: &Managed) -> Result<Self, Refusal> {
        managed
            .backend_id
            .as_deref()
            .and_then(|text| serde_json::from_str(text).ok())
            .ok_or_else(|| conflict("project ownership is unresolved; reconcile before acting"))
    }
}

/// Evidence for the operator, written with the removal intent before dispatch.
pub(crate) fn cleanup_volumes(managed: &Managed) -> Vec<String> {
    Binding::read(managed).map_or_else(|_| Vec::new(), |b| b.volumes)
}

fn container_ids(project: &ComposeProject) -> BTreeMap<String, String> {
    project
        .container_list
        .iter()
        .flatten()
        .map(|c| (c.container_name.clone(), c.container_id.clone()))
        .collect()
}

/// What a project must look like to be the one the guard made.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The project name.
    pub name: &'a str,
    /// Its folder on the NAS.
    pub path: &'a str,
    /// The approved template. Its absence blocks the action.
    pub template: Option<&'a ProjectTemplate>,
}

fn image_matches(template_image: &str, listed: &str) -> bool {
    let repo = spec::image_repository(template_image);
    !listed.is_empty()
        && (repo == listed || repo.strip_prefix("docker.io/library/") == Some(listed))
}

/// Check that `project`, as UGOS lists it, is still the one described by
/// `expected`.
///
/// That means the same name, the same folder, its Compose file present, and every
/// container one of the template's services running the template's image.
///
/// # Errors
///
/// Refuses with [`RefusalCode::Conflict`] on any difference.
pub fn verify_identity(project: &ComposeProject, expected: &Expected<'_>) -> Result<(), Refusal> {
    if project.name != expected.name {
        return Err(conflict("the project on the NAS has a different name"));
    }
    if project.path.trim_end_matches('/') != expected.path.trim_end_matches('/') {
        return Err(conflict(
            "the project on the NAS lives in a different folder; it was moved or replaced",
        ));
    }
    if project.config_file_missing {
        return Err(conflict("the project's Compose file is missing on the NAS"));
    }
    let Some(template) = expected.template else {
        return Err(conflict("the project template is no longer approved"));
    };
    let containers = project.container_list.as_deref().unwrap_or_default();
    if project.create_time.trim().is_empty()
        || containers.len() != template.services.len()
        || usize::try_from(project.container_sum).ok() != Some(containers.len())
    {
        return Err(conflict("the project listing is incomplete"));
    }
    let mut seen = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let prefix = format!("{}-", expected.name);
    for container in containers {
        if container.container_id.trim().is_empty() || !ids.insert(&container.container_id) {
            return Err(conflict("missing or duplicate project container id"));
        }
        let service = container
            .container_name
            .strip_prefix(&prefix)
            .and_then(|rest| rest.rsplit_once('-'))
            .filter(|(svc, n)| *n == "1" && seen.insert(*svc))
            .and_then(|(svc, _)| template.services.get(svc));
        let Some(service) = service else {
            return Err(conflict(format!(
                "container {:?} is not a service of the project's template",
                container.container_name
            )));
        };
        if !image_matches(&service.image, &container.image_name) {
            return Err(conflict(format!(
                "container {:?} runs an image the template does not name",
                container.container_name
            )));
        }
    }
    Ok(())
}

/// The few UGOS Docker project calls the guard uses.
///
/// [`UgosClient`] implements it through `ugos-client`'s Docker API. It is a
/// trait so the decisions in this module can be tested without a NAS.
/// Errors are plain text: they only ever end up in a refusal message.
pub trait ProjectApi {
    /// Every compose project.
    fn list(&self) -> impl Future<Output = Result<Vec<ComposeProject>, String>> + Send;
    /// Whether UGOS would accept `name` for a new project.
    fn name_available(&self, name: &str) -> impl Future<Output = Result<bool, String>> + Send;
    /// The Docker app's shared folder.
    fn shared_folder(&self) -> impl Future<Output = Result<String, String>> + Send;
    /// Create a project from rendered Compose content without starting it.
    fn create(
        &self,
        name: &str,
        path: &str,
        content: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Start a project.
    fn start(&self, name: &str) -> impl Future<Output = Result<(), String>> + Send;
    /// Stop a project.
    fn stop(&self, name: &str) -> impl Future<Output = Result<(), String>> + Send;
    /// Recreate a running project from new rendered Compose content.
    fn update(&self, name: &str, content: &str) -> impl Future<Output = Result<(), String>> + Send;
    /// The image id of every container on the NAS, by container id.
    fn container_images(
        &self,
    ) -> impl Future<Output = Result<BTreeMap<String, String>, String>> + Send;
    /// The ids of the images already on the NAS.
    fn local_images(&self) -> impl Future<Output = Result<BTreeSet<String>, String>> + Send;
    /// Wait before looking at a changing project again.
    fn pause(&self) -> impl Future<Output = ()> + Send;
    /// Take a project down, keeping its images (they may be shared).
    fn remove(&self, name: &str) -> impl Future<Output = Result<(), String>> + Send;
    /// An open container log.
    type Log: logs::LogSource + Send;
    /// Open the log of the container with this full id.
    fn open_log(
        &self,
        container_id: &str,
    ) -> impl Future<Output = Result<Self::Log, String>> + Send;
}

impl ProjectApi for UgosClient {
    async fn list(&self) -> Result<Vec<ComposeProject>, String> {
        self.complete_project_list()
            .await
            .map_err(|e| e.to_string())
    }

    async fn name_available(&self, name: &str) -> Result<bool, String> {
        self.project_check_name(name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn shared_folder(&self) -> Result<String, String> {
        self.project_shared_folder()
            .await
            .map_err(|e| e.to_string())
    }

    async fn create(&self, name: &str, path: &str, content: &str) -> Result<(), String> {
        self.clone()
            .without_reauthentication()
            .project_create(name, path, content, false)
            .await
            .map_err(|e| e.to_string())
    }

    async fn start(&self, name: &str) -> Result<(), String> {
        self.clone()
            .without_reauthentication()
            .project_start(name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn stop(&self, name: &str) -> Result<(), String> {
        self.clone()
            .without_reauthentication()
            .project_stop(name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn update(&self, name: &str, content: &str) -> Result<(), String> {
        self.clone()
            .without_reauthentication()
            .project_update(name, content, false)
            .await
            .map_err(|e| e.to_string())
    }

    async fn container_images(&self) -> Result<BTreeMap<String, String>, String> {
        let list = self
            .complete_container_list()
            .await
            .map_err(|e| e.to_string())?;
        Ok(list
            .into_iter()
            .map(|c| (c.container_id, c.image_id))
            .collect())
    }

    async fn local_images(&self) -> Result<BTreeSet<String>, String> {
        // Only used to find an id, so a list cut short refuses, never allows.
        let page = self
            .docker_image_list(1, 1000)
            .await
            .map_err(|e| e.to_string())?;
        Ok(page
            .result
            .into_iter()
            .flatten()
            .map(|i| i.image_id)
            .collect())
    }

    async fn pause(&self) {
        tokio::time::sleep(update::SETTLE_INTERVAL).await;
    }

    async fn remove(&self, name: &str) -> Result<(), String> {
        self.clone()
            .without_reauthentication()
            .project_remove(name, false)
            .await
            .map_err(|e| e.to_string())
    }

    type Log = LogStream;

    async fn open_log(&self, container_id: &str) -> Result<LogStream, String> {
        LogStream::container_limited(self, container_id, logs::MAX_MESSAGE_BYTES)
            .await
            .map_err(|e| e.to_string())
    }
}

fn ensure_enabled(config: &ComposeConfig) -> Result<(), Refusal> {
    if config.enabled {
        config.validate()
    } else {
        Err(Refusal::new(
            RefusalCode::BackendError,
            "compose actions are turned off in the guard configuration",
        ))
    }
}

async fn find<A: ProjectApi + Sync>(
    api: &A,
    name: &str,
) -> Result<Option<ComposeProject>, Refusal> {
    let list = api
        .list()
        .await
        .map_err(|e| backend("list compose projects", &e))?;
    let mut matches = list.into_iter().filter(|p| p.name == name);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(conflict("multiple projects share a name"));
    }
    Ok(first)
}

async fn project_root<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
) -> Result<String, Refusal> {
    let root = match &config.project_root {
        Some(root) => root.clone(),
        None => api
            .shared_folder()
            .await
            .map_err(|e| backend("report the Docker shared folder", &e))?,
    };
    check_host_folder(&root)?;
    Ok(root.trim_end_matches('/').to_owned())
}

/// [`exists`] against any [`ProjectApi`].
///
/// # Errors
///
/// Refuses when compose actions are off, the id cannot name a project, or
/// UGOS cannot be asked.
pub async fn exists_with<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    id: &CanonicalId,
) -> Result<bool, Refusal> {
    ensure_enabled(config)?;
    let name = project_name(config, id)?;
    if find(api, &name).await?.is_some() {
        return Ok(true);
    }
    // UGOS also refuses a name whose folder is taken; report that as
    // existing too, so a create is refused before it is attempted.
    let available = api
        .name_available(&name)
        .await
        .map_err(|e| backend("check the project name", &e))?;
    Ok(!available)
}

/// Whether a project with the name for `id` exists on the NAS, managed or
/// not.
///
/// # Errors
///
/// Refuses when compose actions are off, the id cannot name a project, or
/// UGOS cannot be asked.
pub async fn exists(
    client: &UgosClient,
    config: &ComposeConfig,
    id: &CanonicalId,
) -> Result<bool, Refusal> {
    exists_with(client, config, id).await
}

struct Plan<'a> {
    template: &'a ProjectTemplate,
    name: String,
    path: String,
    names: Names,
    ports: BTreeMap<String, u16>,
    /// The image id each container must report, by container name.
    images: BTreeMap<String, String>,
}

async fn prepare<'a, A: ProjectApi + Sync>(
    api: &A,
    config: &'a ComposeConfig,
    ctx: Context<'_>,
    params: &ComposeCreate,
) -> Result<Plan<'a>, Refusal> {
    let owner = &ctx.principal.id;
    let Some(template) = config.templates.get(&params.template) else {
        return Err(forbid(format!(
            "template {} is not an approved compose template",
            params.template
        )));
    };
    let Some(quota) = config.quotas.get(owner) else {
        return Err(Refusal::new(
            RefusalCode::QuotaExceeded,
            "this principal has no compose quota",
        ));
    };
    let requested: BTreeMap<String, u16> = params
        .ports
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    let ports = spec::assign_ports(template, quota.ports, &requested)?;
    check_quota(config, owner, template, ctx.ownership, None)?;
    for existing in ctx
        .ownership
        .managed
        .values()
        .filter(|m| !ports.is_empty() && m.resource.kind == ResourceKind::ComposeProject)
    {
        // Current ranges cannot prove which ports a pending create used.
        // A published port requires evidence from every prior reservation.
        let binding = Binding::read(existing)?;
        if ports
            .values()
            .any(|port| binding.ports.values().any(|bound| bound == port))
        {
            return Err(conflict("a host port is already reserved"));
        }
    }

    let name = project_name(config, &ctx.request.resource.id)?;
    // The executor asked a moment ago; ask again right before creating.
    if find(api, &name).await?.is_some() {
        return Err(conflict("a project with that name appeared on the NAS"));
    }
    let images = update::approved_images(config, &name, template)?;
    update::require_local(api, &images).await?;
    let root = project_root(api, config).await?;
    let path = format!("{root}/{name}");
    let names = names(
        &name,
        owner,
        &params.template,
        template,
        &ctx.request.request_id,
    );
    Ok(Plan {
        template,
        name,
        path,
        names,
        ports,
        images,
    })
}

async fn create<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    ctx: Context<'_>,
    params: &ComposeCreate,
) -> Result<Done, Refusal> {
    let Plan {
        template,
        name,
        path,
        names,
        ports,
        images,
    } = prepare(api, config, ctx, params).await.map_err(|mut r| {
        r.create_not_sent = true;
        r
    })?;
    let content = render::render(template, &names, &ports);
    let expected = Expected {
        name: &name,
        path: &path,
        template: Some(template),
    };

    ctx.check_headroom().await?;
    api.create(&name, &path, &content).await.map_err(|_| {
        Refusal::new(
            RefusalCode::BackendError,
            "creation is uncertain; reconcile before retrying",
        )
    })?;
    let Some(project) = find(api, &name).await? else {
        return Err(Refusal::new(
            RefusalCode::BackendError,
            "UGOS reported the project created but does not list it",
        ));
    };
    verify_identity(&project, &expected).map_err(|r| {
        conflict(format!(
            "the new project does not look like the one created ({}); an operator must check it",
            r.message
        ))
    })?;
    if project.run_container_sum != 0 || project.status == 1 {
        return Err(conflict(
            "the project may already be running; operator reconciliation required",
        ));
    }
    // Nothing runs yet, so a wrong image is caught before it ever does.
    update::verify_images(api, &project, &images)
        .await
        .map_err(|r| {
            conflict(format!(
                "the new project's images are not proven ({}); an operator must check it",
                r.message
            ))
        })?;
    let evidence = Binding {
        name: name.clone(),
        path: path.clone(),
        created: project.create_time.clone(),
        template_hash: template_hash(template)?,
        containers: container_ids(&project),
        ports: ports.clone(),
        volumes: names.volumes.values().cloned().collect(),
        origin: None,
        never_pulls: true,
        logs_capped: true,
    };
    Ok(Done {
        result: json!({
            "project": name,
            "path": path,
            "template": params.template,
            "network": names.network,
            "volumes": names.volumes.values().collect::<Vec<_>>(),
            "ports": ports,
            "image_ids": images,
            "started": false,
        }),
        backend_id: Some(
            serde_json::to_string(&evidence)
                .map_err(|_| conflict("cannot record project identity"))?,
        ),
    })
}

fn status_of(project: &ComposeProject) -> Value {
    let containers: Vec<Value> = project
        .container_list
        .iter()
        .flatten()
        .map(|c| json!({"name": c.container_name, "image": c.image_name, "version": c.version}))
        .collect();
    json!({
        "project": project.name,
        "status": project.status,
        "containers": project.container_sum,
        "running": project.run_container_sum,
        "container_list": containers,
    })
}

/// An owned project, just checked against the record and the NAS.
struct Current<'a> {
    name: String,
    path: String,
    template: &'a ProjectTemplate,
    binding: Binding,
    project: ComposeProject,
}

async fn current<'a, A: ProjectApi + Sync>(
    api: &A,
    config: &'a ComposeConfig,
    ctx: Context<'_>,
    managed: &Managed,
) -> Result<Current<'a>, Refusal> {
    let name = project_name(config, &ctx.request.resource.id)?;
    let binding = Binding::read(managed)?;
    if binding.name != name {
        return Err(conflict(
            "the ownership record names a different UGOS project for this id",
        ));
    }
    let template = managed
        .template
        .as_ref()
        .and_then(|t| config.templates.get(t))
        .ok_or_else(|| conflict("the original template is required"))?;
    let volumes: Vec<_> = template
        .volumes
        .keys()
        .map(|v| volume_name(&name, v, &managed.created_by_request))
        .collect();
    if binding.volumes != volumes || binding.template_hash != template_hash(template)? {
        return Err(conflict("the approved project template changed"));
    }
    let root = project_root(api, config).await?;
    let path = format!("{root}/{name}");
    let expected = Expected {
        name: &name,
        path: &path,
        template: Some(template),
    };
    let Some(project) = find(api, &name).await? else {
        return Err(conflict(
            "the project is no longer on the NAS; the ownership record needs reconciling",
        ));
    };
    verify_identity(&project, &expected)?;
    if binding.path != path
        || binding.created != project.create_time
        || binding.containers != container_ids(&project)
    {
        return Err(conflict("the project or its containers were replaced"));
    }
    Ok(Current {
        name,
        path,
        template,
        binding,
        project,
    })
}

async fn operate<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    ctx: Context<'_>,
    managed: &Managed,
) -> Result<Done, Refusal> {
    let now = current(api, config, ctx, managed).await.map_err(|mut r| {
        r.create_not_sent = true;
        r
    })?;
    if matches!(ctx.request.op, Action::ComposeStart) {
        return start::start(api, config, ctx, &now).await;
    }
    if matches!(ctx.request.op, Action::ComposeRestart) {
        return Err(start::no_restart());
    }
    let Current {
        name,
        template,
        binding,
        project,
        ..
    } = now;

    let done = |what: &str| Done::result(json!({"project": name, "done": what}));
    match &ctx.request.op {
        Action::ComposeStatus => Ok(Done::result(status_of(&project))),
        Action::ComposeLogs(params) => read_logs(api, &name, template, &binding, params).await,
        Action::ComposeStop => {
            api.stop(&name)
                .await
                .map_err(|e| backend("stop the project", &e))?;
            Ok(done("stopped"))
        }
        Action::ComposeRemove => remove(api, &name, template, managed).await,
        _ => Err(Refusal::new(
            RefusalCode::InvalidRequest,
            "not a compose action",
        )),
    }
}

/// Lines from the end of the captured part of one service's log, from the
/// container the ownership record binds to it. Called only once [`operate`]
/// has found that record and the NAS's listing to agree.
async fn read_logs<A: ProjectApi + Sync>(
    api: &A,
    name: &str,
    template: &ProjectTemplate,
    binding: &Binding,
    params: &ComposeLogs,
) -> Result<Done, Refusal> {
    let lines = params.line_limit()?;
    let service = params.service.as_str();
    if !template.services.contains_key(service) {
        return Err(Refusal::new(
            RefusalCode::InvalidRequest,
            "the project's template has no such service",
        ));
    }
    // Docker also resolves names and shortened ids; only a full id can mean
    // no other container, now or after a replacement.
    let container = binding
        .containers
        .get(&format!("{name}-{service}-1"))
        .filter(|id| {
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| conflict("the service has no container the guard can be certain of"))?;
    // Refuses before the log is opened.
    let secrets = logs::secrets(template)?;
    let log = logs::read(api.open_log(container), lines, &secrets, &logs::LIMITS)
        .await
        .map_err(|()| backend("read the service's log", ""))?;
    Ok(Done::result(json!({
        "project": name,
        "service": service,
        "lines": log.lines.len(),
        "bytes": log.bytes,
        "truncated": log.truncated,
        "complete": log.complete,
        "stopped": log.stopped,
        "log": log.lines,
    })))
}

async fn remove<A: ProjectApi + Sync>(
    api: &A,
    name: &str,
    template: &ProjectTemplate,
    managed: &Managed,
) -> Result<Done, Refusal> {
    api.remove(name)
        .await
        .map_err(|e| backend("take the project down", &e))?;
    if find(api, name).await?.is_some() {
        return Err(conflict(
            "the project is still listed; reconcile before retrying",
        ));
    }
    // UGOS's project API has no call that deletes Docker volumes, so the
    // guard names exactly what is left for an operator to delete.
    let volumes: Vec<String> = template
        .volumes
        .keys()
        .map(|v| volume_name(name, v, &managed.created_by_request))
        .collect();
    Ok(Done::result(json!({
        "project": name,
        "done": "removed",
        "still_listed": false,
        "volumes_left": volumes,
    })))
}

/// [`execute`] against any [`ProjectApi`].
///
/// # Errors
///
/// See [`execute`].
pub async fn execute_with<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    ctx: Context<'_>,
) -> Result<Done, Refusal> {
    ensure_enabled(config)?;
    if ctx.request.resource.kind != ResourceKind::ComposeProject {
        return Err(Refusal::new(
            RefusalCode::InvalidRequest,
            "not a compose project",
        ));
    }
    if let Action::ComposeCreate(params) = &ctx.request.op {
        return create(api, config, ctx, params).await;
    }
    let Some(managed) = ctx.managed else {
        return Err(Refusal::new(
            RefusalCode::Unmanaged,
            "the project is not managed by this guard",
        ));
    };
    if let Action::ComposeUpdate(params) = &ctx.request.op {
        return update::update(api, config, ctx, managed, params).await;
    }
    operate(api, config, ctx, managed).await
}

/// Perform an allowed compose action.
///
/// # Errors
///
/// Refuses when compose actions are off ([`RefusalCode::BackendError`]); for
/// a create, with [`RefusalCode::ForbiddenParameter`] for an unapproved
/// template or port, [`RefusalCode::QuotaExceeded`] past a quota and
/// [`RefusalCode::Conflict`] if the name was taken meanwhile; for any other
/// action, with [`RefusalCode::Conflict`] when the project vanished or no
/// longer matches what the guard made; and with
/// [`RefusalCode::BackendError`] when UGOS fails.
pub async fn execute(
    client: &UgosClient,
    config: &ComposeConfig,
    ctx: Context<'_>,
) -> Result<Done, Refusal> {
    execute_with(client, config, ctx).await
}
