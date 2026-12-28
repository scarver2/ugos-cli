//! The typed shape of an approved Compose project template, and the checks
//! that keep it inside the sandbox.
//!
//! A template is not Compose YAML. It is a closed list of the few settings a
//! disposable development project needs: an image pinned by digest, a
//! command, environment, guard-owned named volumes, published ports and
//! resource limits. Every struct rejects unknown fields, so a template that
//! says `privileged`, `cap_add`, `devices`, `network_mode`, `pid`, `ipc`,
//! `security_opt`, `sysctls`, `external` or a bind mount fails to load
//! rather than being ignored. The checks here catch what the types alone
//! cannot: paths, the Docker socket, unpinned images and impossible limits.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::refusal::{Refusal, RefusalCode};

/// Most services one template may hold unless the operator raises it.
pub const DEFAULT_MAX_SERVICES: usize = 16;
/// The highest service limit an operator may set.
pub const MAX_SERVICES: usize = 64;
/// Longest command argument, environment value or mount target accepted.
pub const MAX_VALUE_LEN: usize = 4096;
/// Most CPU a single service may be given, in thousandths of a core.
pub const MAX_SERVICE_CPU_MILLIS: u32 = 64_000;
/// Least memory Docker accepts for a container, in MiB.
pub const MIN_SERVICE_MEMORY_MIB: u32 = 6;
/// Most memory a single service may be given, in MiB.
pub const MAX_SERVICE_MEMORY_MIB: u32 = 1_048_576;
/// Most processes a single service may run.
pub const MAX_PIDS: u32 = 32_768;
/// The lowest host port the guard will ever publish. Ports below it are
/// privileged on the host and usually belong to the NAS's own services.
pub const MIN_HOST_PORT: u16 = 1024;

const fn yes() -> bool {
    true
}

const fn default_pids() -> u32 {
    256
}

/// An approved project template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectTemplate {
    /// What the template is for, for people.
    #[serde(default)]
    pub description: String,
    /// The services, by name.
    pub services: BTreeMap<String, ServiceSpec>,
    /// Named volumes the guard creates for each instance, by name. They are
    /// never shared with another project or taken from the host.
    #[serde(default)]
    pub volumes: BTreeMap<String, VolumeSpec>,
    /// Whether the project's network is cut off from everything outside it,
    /// including the internet. On unless the template turns it off; a
    /// template that publishes ports must turn it off, because Docker does
    /// not publish ports from an internal network.
    #[serde(default = "yes")]
    pub internal_network: bool,
}

/// One service of a template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    /// The image, exactly as listed in the configuration's allowlist and
    /// pinned by digest (`repo[:tag]@sha256:<64 hex>`).
    pub image: String,
    /// The command, as separate arguments. Empty keeps the image's own.
    #[serde(default)]
    pub command: Vec<String>,
    /// Environment variables.
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    /// Where the template's named volumes are mounted in this service.
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    /// Container ports to publish on the host.
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// CPU limit, in thousandths of a core.
    pub cpu_millis: u32,
    /// Memory limit, in MiB.
    pub memory_mib: u32,
    /// Process limit.
    #[serde(default = "default_pids")]
    pub pids_limit: u32,
}

/// A named volume mounted into a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    /// The template volume, by name. Never a host path.
    pub volume: String,
    /// The absolute path inside the container.
    pub target: String,
    /// Mount read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// A container port the template publishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortSpec {
    /// The name a create request uses to pick the host port for it.
    pub name: String,
    /// The port inside the container.
    pub container: u16,
    /// The protocol.
    #[serde(default)]
    pub protocol: Protocol,
}

/// A port protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TCP.
    #[default]
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    /// The Compose spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A named volume of a template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeSpec {
    /// The size the volume is budgeted at, in MiB, for the storage quota.
    ///
    /// Docker's local volume driver does not enforce a size, so this is an
    /// accounting figure: the quota stops a worker from creating more
    /// budgeted storage than it was given, not a volume from growing.
    pub size_mib: u64,
}

/// A range of host ports, inclusive at both ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    /// The first port.
    pub first: u16,
    /// The last port.
    pub last: u16,
}

impl PortRange {
    /// Whether `port` lies in the range.
    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }

    /// Whether the two ranges share a port.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }
}

/// What one principal may hold across all its Compose projects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalQuota {
    /// Most projects at once.
    pub max_projects: u32,
    /// Most CPU across all services, in thousandths of a core.
    pub max_cpu_millis: u64,
    /// Most memory across all services, in MiB.
    pub max_memory_mib: u64,
    /// Most named volumes.
    pub max_volumes: u32,
    /// Most budgeted volume storage, in MiB.
    pub max_storage_mib: u64,
    /// Most published host ports.
    pub max_ports: u32,
    /// The host ports this principal may publish on. Ranges of different
    /// principals never overlap.
    pub ports: PortRange,
}

/// What a template asks for, summed over its services.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Projects.
    pub projects: u64,
    /// CPU, in thousandths of a core.
    pub cpu_millis: u64,
    /// Memory, in MiB.
    pub memory_mib: u64,
    /// Named volumes.
    pub volumes: u64,
    /// Budgeted storage, in MiB.
    pub storage_mib: u64,
    /// Published host ports.
    pub ports: u64,
}

impl Usage {
    /// What one instance of `template` uses.
    #[must_use]
    pub fn of(template: &ProjectTemplate) -> Self {
        let services = template.services.values();
        Self {
            projects: 1,
            cpu_millis: services.clone().map(|s| u64::from(s.cpu_millis)).sum(),
            memory_mib: services.clone().map(|s| u64::from(s.memory_mib)).sum(),
            volumes: template.volumes.len() as u64,
            storage_mib: template
                .volumes
                .values()
                .map(|v| v.size_mib)
                .fold(0, u64::saturating_add),
            ports: services.map(|s| s.ports.len() as u64).sum(),
        }
    }

    /// The two added, saturating.
    #[must_use]
    pub const fn plus(self, other: Self) -> Self {
        Self {
            projects: self.projects.saturating_add(other.projects),
            cpu_millis: self.cpu_millis.saturating_add(other.cpu_millis),
            memory_mib: self.memory_mib.saturating_add(other.memory_mib),
            volumes: self.volumes.saturating_add(other.volumes),
            storage_mib: self.storage_mib.saturating_add(other.storage_mib),
            ports: self.ports.saturating_add(other.ports),
        }
    }

    /// The first limit of `quota` this usage exceeds, if any.
    #[must_use]
    pub fn exceeds(self, quota: &PrincipalQuota) -> Option<&'static str> {
        [
            (self.projects > u64::from(quota.max_projects), "projects"),
            (self.cpu_millis > quota.max_cpu_millis, "CPU"),
            (self.memory_mib > quota.max_memory_mib, "memory"),
            (self.volumes > u64::from(quota.max_volumes), "volumes"),
            (self.storage_mib > quota.max_storage_mib, "storage"),
            (self.ports > u64::from(quota.max_ports), "published ports"),
        ]
        .into_iter()
        .find_map(|(over, what)| over.then_some(what))
    }
}

fn forbid(why: impl Into<String>) -> Refusal {
    Refusal::new(RefusalCode::ForbiddenParameter, why)
}

/// Whether `name` is a short lowercase name: a letter or digit, then
/// letters, digits, `-` or `_`, at most 32 bytes. Service, volume and port
/// names all follow it, so they are safe in every Docker object name.
#[must_use]
pub fn is_simple_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Whether `text` mentions the Docker socket in any spelling the guard can
/// think of. Case is ignored, so `Docker.Sock` counts too.
#[must_use]
pub fn mentions_docker_socket(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("docker.sock") || lower.contains("docker_host") || lower.contains("dockerd")
}

/// Check an image reference: `repo[:tag]@sha256:<64 lowercase hex>`, with
/// a repository of lowercase letters, digits, `.`, `_`, `-`, `/` and an
/// optional registry port.
///
/// # Errors
///
/// Refuses with [`RefusalCode::ForbiddenParameter`] for anything else, in
/// particular an image without a digest.
pub fn check_image(image: &str) -> Result<(), Refusal> {
    let Some((name, digest)) = image.split_once("@sha256:") else {
        return Err(forbid(format!(
            "image {image:?} is not pinned by a sha256 digest"
        )));
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(forbid(format!("image {image:?} has a malformed digest")));
    }
    let ok_name = !name.is_empty()
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && !name.contains("..")
        && !name.contains("//")
        && name.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'/' | b':')
        });
    if !ok_name {
        return Err(forbid(format!("image {image:?} has a malformed name")));
    }
    Ok(())
}

/// The repository part of a pinned image, without registry-local tag and
/// digest: `registry:5000/team/app:1.2@sha256:…` gives `registry:5000/team/app`.
#[must_use]
pub fn image_repository(image: &str) -> &str {
    let name = image.split_once('@').map_or(image, |(n, _)| n);
    // A `:` after the last `/` is a tag; one before it is a registry port.
    let last_slash = name.rfind('/').map_or(0, |i| i + 1);
    name[last_slash..]
        .find(':')
        .map_or(name, |colon| &name[..last_slash + colon])
}

fn check_value(what: &str, value: &str) -> Result<(), Refusal> {
    if value.len() > MAX_VALUE_LEN {
        return Err(forbid(format!("{what} is too long")));
    }
    if value.chars().any(char::is_control) {
        return Err(forbid(format!("{what} holds a control character")));
    }
    if mentions_docker_socket(value) {
        return Err(forbid(format!("{what} refers to the Docker socket")));
    }
    Ok(())
}

fn check_env_key(key: &str) -> Result<(), Refusal> {
    let bytes = key.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !ok {
        return Err(forbid(format!("environment name {key:?} is malformed")));
    }
    if mentions_docker_socket(key) {
        return Err(forbid("an environment name refers to the Docker socket"));
    }
    Ok(())
}

/// Check a path inside a container: absolute, plain components only, and
/// not over the kernel's own file systems or the Docker socket.
///
/// # Errors
///
/// Refuses with [`RefusalCode::ForbiddenParameter`] when the path breaks a
/// rule.
pub fn check_container_path(path: &str) -> Result<(), Refusal> {
    check_value("a mount target", path)?;
    let Some(rest) = path.strip_prefix('/') else {
        return Err(forbid(format!("mount target {path:?} is not absolute")));
    };
    if rest.is_empty() {
        return Err(forbid("a volume cannot be mounted over `/`"));
    }
    for part in rest.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(forbid(format!(
                "mount target {path:?} has an empty, `.` or `..` component"
            )));
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(forbid(format!(
                "mount target {path:?} has a malformed component"
            )));
        }
    }
    let first = rest.split('/').next().unwrap_or_default();
    if matches!(first, "proc" | "sys" | "dev") {
        return Err(forbid(format!("mount target {path:?} is over /{first}")));
    }
    Ok(())
}

fn check_service(
    name: &str,
    service: &ServiceSpec,
    template: &ProjectTemplate,
    images: &BTreeSet<String>,
    port_names: &mut BTreeSet<String>,
) -> Result<(), Refusal> {
    if !is_simple_name(name) {
        return Err(forbid(format!("service name {name:?} is malformed")));
    }
    check_image(&service.image)?;
    if !images.contains(&service.image) {
        return Err(forbid(format!(
            "image {:?} of service {name} is not on the allowlist",
            service.image
        )));
    }
    for arg in &service.command {
        check_value("a command argument", arg)?;
    }
    for (key, value) in &service.environment {
        check_env_key(key)?;
        check_value("an environment value", value)?;
    }
    let mut targets = BTreeSet::new();
    for mount in &service.mounts {
        if !template.volumes.contains_key(&mount.volume) {
            return Err(forbid(format!(
                "service {name} mounts {:?}, which is not a volume of the template",
                mount.volume
            )));
        }
        check_container_path(&mount.target)?;
        if !targets.insert(mount.target.as_str()) {
            return Err(forbid(format!(
                "service {name} mounts two volumes at {:?}",
                mount.target
            )));
        }
    }
    for port in &service.ports {
        if !is_simple_name(&port.name) {
            return Err(forbid(format!("port name {:?} is malformed", port.name)));
        }
        if port.container == 0 {
            return Err(forbid("container port 0 cannot be published"));
        }
        if !port_names.insert(port.name.clone()) {
            return Err(forbid(format!("port name {:?} is used twice", port.name)));
        }
    }
    if service.cpu_millis == 0 || service.cpu_millis > MAX_SERVICE_CPU_MILLIS {
        return Err(forbid(format!(
            "service {name} has an impossible CPU limit"
        )));
    }
    if !(MIN_SERVICE_MEMORY_MIB..=MAX_SERVICE_MEMORY_MIB).contains(&service.memory_mib) {
        return Err(forbid(format!(
            "service {name} has an impossible memory limit"
        )));
    }
    if service.pids_limit == 0 || service.pids_limit > MAX_PIDS {
        return Err(forbid(format!(
            "service {name} has an impossible process limit"
        )));
    }
    Ok(())
}

impl ProjectTemplate {
    /// Check the template against the image allowlist and service limit.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::ForbiddenParameter`] for the first rule
    /// the template breaks.
    pub fn validate(&self, images: &BTreeSet<String>, max_services: usize) -> Result<(), Refusal> {
        if self.services.is_empty() {
            return Err(forbid("a template needs at least one service"));
        }
        if self.services.len() > max_services {
            return Err(forbid(format!(
                "it has {} services and the limit is {max_services}",
                self.services.len()
            )));
        }
        for name in self.volumes.keys() {
            if !is_simple_name(name) {
                return Err(forbid(format!("volume name {name:?} is malformed")));
            }
        }
        let mut port_names = BTreeSet::new();
        for (name, service) in &self.services {
            check_service(name, service, self, images, &mut port_names)?;
        }
        if !port_names.is_empty() && self.internal_network {
            return Err(forbid(
                "a template that publishes ports needs `internal_network: false`",
            ));
        }
        Ok(())
    }

    /// Every published port, by name.
    pub fn ports(&self) -> impl Iterator<Item = &PortSpec> {
        self.services.values().flat_map(|s| s.ports.iter())
    }
}

/// Check the host ports a create request asked for against the template
/// and the principal's range.
///
/// # Errors
///
/// Refuses with [`RefusalCode::InvalidRequest`] when a published port is
/// left out, an unknown one is named, or a host port is asked for twice,
/// and with [`RefusalCode::ForbiddenParameter`] for a host port below
/// [`MIN_HOST_PORT`] or outside the principal's range.
pub fn assign_ports(
    template: &ProjectTemplate,
    range: PortRange,
    requested: &BTreeMap<String, u16>,
) -> Result<BTreeMap<String, u16>, Refusal> {
    let invalid = |why: String| Refusal::new(RefusalCode::InvalidRequest, why);
    let wanted: BTreeSet<&str> = template.ports().map(|p| p.name.as_str()).collect();
    for name in requested.keys() {
        if !wanted.contains(name.as_str()) {
            return Err(invalid(format!(
                "the template publishes no port named {name:?}"
            )));
        }
    }
    let mut used = BTreeSet::new();
    let mut out = BTreeMap::new();
    for name in wanted {
        let Some(&port) = requested.get(name) else {
            return Err(invalid(format!("no host port was given for {name:?}")));
        };
        if port < MIN_HOST_PORT {
            return Err(forbid(format!("host port {port} is below {MIN_HOST_PORT}")));
        }
        if !range.contains(port) {
            return Err(forbid(format!(
                "host port {port} is outside this principal's range {}-{}",
                range.first, range.last
            )));
        }
        if !used.insert(port) {
            return Err(invalid(format!("host port {port} was asked for twice")));
        }
        let _ = out.insert(name.to_owned(), port);
    }
    Ok(out)
}
