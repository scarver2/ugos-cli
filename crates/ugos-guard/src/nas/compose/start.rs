//! `compose.start`: run the approved images, provably, or nothing.
//!
//! Before the call, every container of the project must be stopped and report
//! the image id the operator approved, and those images must be on the NAS.
//! The guard must also have written the project's Compose file itself with
//! pulling turned off. After the call, the guard must see all of the very same
//! containers, with the very same images, running at once.
//!
//! That change from stopped to running is the evidence that UGOS acted. A look
//! that finds the project as it was before the call shows nothing, so it never
//! counts. Without the change, or after an error or no answer, the project
//! stays pending in the ownership record, like after an ambiguous update.
//!
//! A restart has no such evidence: the project runs before and after, and UGOS
//! reports no start times. `compose.restart` is therefore refused; a stop
//! and then a start are two calls that each show a change instead.

use serde_json::json;
use ugos_client::types::docker::ComposeProject;

use super::update::{
    SETTLE_READS, approved_images, is_running, look, require_local, uncertain, verify_images,
};
use super::{ComposeConfig, Current, ProjectApi, conflict, container_ids, forbid};
use crate::backend::{Context, Done};
use crate::refusal::Refusal;

/// Looks in a row at all containers running that prove a start.
const RUNNING_READS: u32 = 2;
/// Identical looks in a row, once all containers ran, that prove some finished.
const FINISHED_READS: u32 = 5;

/// The refusal of every restart. Nothing is sent.
pub(super) fn no_restart() -> Refusal {
    forbid(
        "a restart cannot be told apart from a project that just kept running; stop the project, then start it",
    )
}

/// Everything that can refuse the start before UGOS is asked for it. Returns
/// the image id each container must report, by container name.
async fn prepare<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    before: &Current<'_>,
) -> Result<std::collections::BTreeMap<String, String>, Refusal> {
    if !before.binding.never_pulls {
        return Err(conflict(
            "the project's Compose file may still allow pulling an image; remove the project and create it again",
        ));
    }
    if !before.binding.logs_capped {
        return Err(conflict(
            "the project's Compose file may not cap its logs; update the project, or remove it and create it again",
        ));
    }
    if before.project.status == 1 || before.project.run_container_sum != 0 {
        return Err(conflict(
            "every service of the project must be stopped before a start",
        ));
    }
    let images = approved_images(config, &before.name, before.template)?;
    verify_images(api, &before.project, &images).await?;
    require_local(api, &images).await?;
    Ok(images)
}

/// Start the project `before` describes.
pub(super) async fn start<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    ctx: Context<'_>,
    before: &Current<'_>,
) -> Result<Done, Refusal> {
    let images = prepare(api, config, before).await.map_err(|mut r| {
        r.create_not_sent = true;
        r
    })?;
    let name = &before.name;
    let done = |project: &ComposeProject| {
        Done::result(json!({
            "project": name,
            "done": "started",
            "running": project.run_container_sum,
            "containers": project.container_sum,
            "image_ids": images,
        }))
    };
    let same = |project: &ComposeProject| {
        if container_ids(project) == before.binding.containers {
            Ok(())
        } else {
            Err(conflict("the containers were replaced"))
        }
    };

    ctx.check_headroom().await?;
    api.start(name).await.map_err(|_| uncertain("the start"))?;
    let (mut running, mut finished, mut ran) = (0, 0, false);
    let mut last = None;
    for _ in 0..SETTLE_READS {
        api.pause().await;
        let Ok(project) = look(api, before, before.template, &images, same).await else {
            (running, finished, ran) = (0, 0, false);
            last = None;
            continue;
        };
        // Counts that still change show a project that has not settled.
        let state = Some((project.status, project.run_container_sum));
        if state != last {
            finished = 0;
        }
        last = state;
        if is_running(&project) {
            (running, finished, ran) = (running + 1, 0, true);
        } else {
            running = 0;
            finished += u32::from(ran);
        }
        if running >= RUNNING_READS || finished >= FINISHED_READS {
            return Ok(done(&project));
        }
    }
    Err(uncertain("the start"))
}
