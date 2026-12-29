//! `compose.update`: move a running project to another approved revision.
//!
//! A revision is a template under its own id. The two may differ in image,
//! command, environment, limits and container port numbers, and in nothing
//! that decides which data or network a container gets ([`check_revision`]).
//! UGOS recreates the containers in place through `UpdateProject`; the
//! guard then looks until it can prove how that ended:
//!
//! - **running**: every container is new, reports the approved image id and
//!   keeps running. The new identity goes on record.
//! - **not running**: the same proof, except that the containers do not run.
//!   The update certainly happened and certainly failed, so the previous
//!   revision is sent once, and must pass the same checks. It is not sent
//!   when its images are gone, or when the image ids could not tell it from
//!   the failed revision ([`told_apart`]); the update then stays pending.
//! - **anything else** is ambiguous. Nothing more is sent, and the update
//!   stays pending in the ownership record for an operator.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::json;
use ugos_client::types::docker::ComposeProject;

use super::spec::{self, ProjectTemplate};
use super::{
    Binding, ComposeConfig, Current, Expected, ProjectApi, check_quota, conflict, container_ids,
    current, find, forbid, names, render, template_hash, verify_identity,
};
use crate::action::ComposeUpdate;
use crate::backend::{Context, Done};
use crate::id::CanonicalId;
use crate::ownership::Managed;
use crate::refusal::{Refusal, RefusalCode};

/// Time between two looks at a project that is changing.
pub(super) const SETTLE_INTERVAL: Duration = Duration::from_secs(2);
/// Most looks after one dispatch.
pub(super) const SETTLE_READS: u32 = 10;
/// Identical looks in a row that prove a project keeps running.
const RUNNING_READS: u32 = 2;
/// Identical looks in a row that prove a project does not start.
const STOPPED_READS: u32 = 5;

/// One revision, ready to send and to recognise afterwards.
struct Revision<'a> {
    template: &'a ProjectTemplate,
    content: String,
    /// The image id each container must report, by container name.
    images: BTreeMap<String, String>,
}

struct Plan<'a> {
    current: Current<'a>,
    from: &'a CanonicalId,
    origin: CanonicalId,
    old: Revision<'a>,
    new: Revision<'a>,
}

pub(super) enum Settled {
    Running(ComposeProject),
    Stopped(ComposeProject),
    Unknown,
}

pub(super) fn uncertain(what: &str) -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        format!("{what} is uncertain; reconcile before acting on the project"),
    )
}

/// Refuse a revision that would change which services exist or what they
/// are attached to. UGOS documents neither how it treats the containers of a
/// dropped service nor what it does with a changed volume or network.
fn check_revision(from: &ProjectTemplate, to: &ProjectTemplate) -> Result<(), Refusal> {
    let differs = if from.services.keys().ne(to.services.keys()) {
        "services"
    } else if from.volumes != to.volumes {
        "volumes"
    } else if from
        .services
        .iter()
        .any(|(name, s)| to.services.get(name).is_none_or(|t| t.mounts != s.mounts))
    {
        "mounts"
    } else if from.internal_network != to.internal_network {
        "network"
    } else {
        return Ok(());
    };
    Err(forbid(format!(
        "the revision has other {differs} than the project; an update cannot change them"
    )))
}

/// The approved image id per container name, or a refusal when the operator
/// gave none, since the running image could then not be verified.
pub(super) fn approved_images(
    config: &ComposeConfig,
    project: &str,
    template: &ProjectTemplate,
) -> Result<BTreeMap<String, String>, Refusal> {
    template
        .services
        .iter()
        .map(|(service, spec)| {
            let id = config.image_ids.get(&spec.image).ok_or_else(|| {
                forbid(format!(
                    "no image id is approved for service {service}, so its running image could not be verified"
                ))
            })?;
            Ok((format!("{project}-{service}-1"), id.clone()))
        })
        .collect()
}

/// Check that every container of `project` reports its approved image id.
pub(super) async fn verify_images<A: ProjectApi + Sync>(
    api: &A,
    project: &ComposeProject,
    approved: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    let running = api
        .container_images()
        .await
        .map_err(|e| super::backend("list container images", &e))?;
    for (name, id) in container_ids(project) {
        if approved.get(&name).is_none() || approved.get(&name) != running.get(&id) {
            return Err(conflict(format!(
                "container {name:?} does not report the approved image id"
            )));
        }
    }
    Ok(())
}

/// Check that every one of these approved images is on the NAS already. A pull
/// would outlast the client's request timeout and leave the call uncertain.
pub(super) async fn require_local<A: ProjectApi + Sync>(
    api: &A,
    approved: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    let local = api
        .local_images()
        .await
        .map_err(|e| super::backend("list images", &e))?;
    match approved.iter().find(|(_, id)| !local.contains(*id)) {
        None => Ok(()),
        Some((name, _)) => Err(conflict(format!(
            "the approved image for container {name:?} is not on the NAS; an operator must load it first"
        ))),
    }
}

/// Whether the image ids alone show which of two revisions of `project` runs:
/// every service that differs must differ in its image id too.
///
/// Once a rollback is sent, two calls are out. If UGOS acted on the first one
/// again, its new containers would look just like those of the rollback, so
/// no rollback is sent unless this holds.
fn told_apart(project: &str, a: &Revision<'_>, b: &Revision<'_>) -> bool {
    a.template.services.iter().all(|(service, spec)| {
        let container = format!("{project}-{service}-1");
        b.template.services.get(service) == Some(spec)
            || a.images.get(&container) != b.images.get(&container)
    })
}

const fn is_running(project: &ComposeProject) -> bool {
    project.status == 1 && project.run_container_sum == project.container_sum
}

/// Everything that can refuse the update before UGOS is asked to change.
async fn prepare<'a, A: ProjectApi + Sync>(
    api: &A,
    config: &'a ComposeConfig,
    ctx: Context<'_>,
    managed: &'a Managed,
    params: &'a ComposeUpdate,
) -> Result<Plan<'a>, Refusal> {
    let Some(target) = config.templates.get(&params.template) else {
        return Err(forbid(format!(
            "template {} is not an approved compose template",
            params.template
        )));
    };
    let from = managed
        .template
        .as_ref()
        .filter(|from| **from != params.template)
        .ok_or_else(|| {
            Refusal::new(
                RefusalCode::InvalidRequest,
                "the project already runs that revision",
            )
        })?;
    let current = current(api, config, ctx, managed).await?;
    check_revision(current.template, target)?;

    // The project's owner, not whoever asks: a grant lets the administrator
    // act here, and that must not move the project to another quota.
    let owner = &managed.owner;
    let Some(quota) = config.quotas.get(owner) else {
        return Err(Refusal::new(
            RefusalCode::QuotaExceeded,
            "this principal has no compose quota",
        ));
    };
    let ports = spec::assign_ports(target, quota.ports, &current.binding.ports)?;
    check_quota(
        config,
        owner,
        target,
        ctx.ownership,
        Some(&managed.resource.id),
    )?;

    let origin = current
        .binding
        .origin
        .clone()
        .unwrap_or_else(|| from.clone());
    let revision = |id: &CanonicalId, template: &'a ProjectTemplate| {
        let mut names = names(
            &current.name,
            owner,
            id,
            template,
            &managed.created_by_request,
        );
        names.origin = origin.to_string();
        Ok::<_, Refusal>(Revision {
            template,
            content: render::render(template, &names, &ports),
            images: approved_images(config, &current.name, template)?,
        })
    };
    let old = revision(from, current.template)?;
    let new = revision(&params.template, target)?;

    // `UpdateProject` always starts the project, and only a revision that is
    // seen running and verified now is a state worth rolling back to. This
    // also shows, before anything changes, that UGOS reports image ids.
    if !is_running(&current.project) {
        return Err(conflict(
            "every service of the project must be running before an update",
        ));
    }
    verify_images(api, &current.project, &old.images).await?;
    // The old images too: without them there is no way back.
    require_local(api, &new.images).await?;
    require_local(api, &old.images).await?;
    Ok(Plan {
        current,
        from,
        origin,
        old,
        new,
    })
}

/// Look at the project until its state is proven or the looks run out.
///
/// `seen` holds the ids of containers from before the dispatch. One that is
/// still there means UGOS has not finished, or has done nothing.
async fn settle<A: ProjectApi + Sync>(
    api: &A,
    before: &Current<'_>,
    revision: &Revision<'_>,
    seen: &BTreeSet<String>,
) -> Settled {
    let replaced = |project: &ComposeProject| {
        if container_ids(project).values().any(|id| seen.contains(id)) {
            Err(conflict("the project is not yet updated"))
        } else {
            Ok(())
        }
    };
    settle_when(api, before, revision.template, &revision.images, replaced).await
}

/// Look at the project until its state is proven or the looks run out. Only a
/// look at the project from `before`, running nothing but the images in
/// `approved`, whose containers pass `check`, counts.
pub(super) async fn settle_when<A: ProjectApi + Sync>(
    api: &A,
    before: &Current<'_>,
    template: &ProjectTemplate,
    approved: &BTreeMap<String, String>,
    check: impl Fn(&ComposeProject) -> Result<(), Refusal> + Sync,
) -> Settled {
    let expected = Expected {
        name: &before.name,
        path: &before.path,
        template: Some(template),
    };
    let look = async || -> Result<ComposeProject, Refusal> {
        let project = find(api, &before.name)
            .await?
            .ok_or_else(|| conflict("the project is not listed"))?;
        verify_identity(&project, &expected)?;
        if project.create_time != before.binding.created {
            return Err(conflict("the project was replaced"));
        }
        check(&project)?;
        verify_images(api, &project, approved).await?;
        Ok(project)
    };
    let mut last = None;
    let mut steady = 0;
    for _ in 0..SETTLE_READS {
        api.pause().await;
        let Ok(project) = look().await else {
            last = None;
            continue;
        };
        let state = Some((
            container_ids(&project),
            project.run_container_sum,
            project.status,
        ));
        steady = if state == last { steady + 1 } else { 1 };
        last = state;
        if is_running(&project) {
            if steady >= RUNNING_READS {
                return Settled::Running(project);
            }
        } else if steady >= STOPPED_READS {
            return Settled::Stopped(project);
        }
    }
    Settled::Unknown
}

/// The identity to record for `project`, now running `template`.
fn evidence(
    before: &Current<'_>,
    origin: &CanonicalId,
    template: &ProjectTemplate,
    project: &ComposeProject,
) -> Result<String, Refusal> {
    serde_json::to_string(&Binding {
        name: before.name.clone(),
        path: before.path.clone(),
        created: project.create_time.clone(),
        template_hash: template_hash(template)?,
        containers: container_ids(project),
        ports: before.binding.ports.clone(),
        volumes: before.binding.volumes.clone(),
        origin: Some(origin.clone()),
    })
    .map_err(|_| conflict("cannot record project identity"))
}

/// Update `managed` to the revision `params` names.
pub(super) async fn update<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    ctx: Context<'_>,
    managed: &Managed,
    params: &ComposeUpdate,
) -> Result<Done, Refusal> {
    let Plan {
        current: before,
        from,
        origin,
        old,
        new,
    } = prepare(api, config, ctx, managed, params)
        .await
        .map_err(|mut r| {
            r.create_not_sent = true;
            r
        })?;
    let name = &before.name;
    let mut seen: BTreeSet<String> = before.binding.containers.values().cloned().collect();

    api.update(name, &new.content)
        .await
        .map_err(|_| uncertain("the update"))?;
    let failed = match settle(api, &before, &new, &seen).await {
        Settled::Running(project) => {
            return Ok(Done {
                result: json!({
                    "project": name,
                    "done": "updated",
                    "template": params.template,
                    "previous_template": from,
                    "ports": before.binding.ports,
                    "volumes": before.binding.volumes,
                    "running": project.run_container_sum,
                    "image_ids": new.images,
                }),
                backend_id: Some(evidence(&before, &origin, new.template, &project)?),
            });
        }
        Settled::Stopped(project) => project,
        Settled::Unknown => return Err(uncertain("the update")),
    };

    if !told_apart(name, &old, &new) {
        return Err(Refusal::new(
            RefusalCode::BackendError,
            "the new revision did not stay running and no rollback was sent, because image ids cannot tell the two revisions apart; reconcile before acting on the project",
        ));
    }
    seen.extend(container_ids(&failed).into_values());
    require_local(api, &old.images).await.map_err(|_| {
        Refusal::new(
            RefusalCode::BackendError,
            "the new revision did not stay running and no rollback was sent, because the previous images are not confirmed on the NAS; reconcile before acting on the project",
        )
    })?;
    api.update(name, &old.content)
        .await
        .map_err(|_| uncertain("the rollback of a failed update"))?;
    let Settled::Running(project) = settle(api, &before, &old, &seen).await else {
        return Err(uncertain("the rollback of a failed update"));
    };
    let mut refusal = Refusal::new(
        RefusalCode::BackendError,
        format!("the new revision did not stay running; the project is back on {from}"),
    );
    refusal.rolled_back = Some(evidence(&before, &origin, old.template, &project)?);
    Err(refusal)
}
