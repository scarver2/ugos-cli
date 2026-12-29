//! `compose.start` and `compose.restart`: run the approved images or nothing.
//!
//! Before the call, every container of the project must report the image id
//! the operator approved, and those images must be on the NAS, so that there
//! is nothing to pull. After it, the guard looks until it has seen the very
//! same containers with the very same images settle. Whether they then run is
//! part of the answer, not of the proof: a job may finish and exit.
//!
//! Anything else is ambiguous: an error or no answer, a replaced container, a
//! missing or wrong image id. The project then stays pending in the ownership
//! record, like after an ambiguous update.

use serde_json::json;

use super::update::{Settled, approved_images, require_local, settle_when, uncertain};
use super::{ComposeConfig, Current, ProjectApi, conflict, update};
use crate::backend::Done;
use crate::refusal::Refusal;

/// Which of the two calls to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Run {
    Start,
    Restart,
}

/// Start or restart the project `before` describes.
pub(super) async fn run<A: ProjectApi + Sync>(
    api: &A,
    config: &ComposeConfig,
    before: &Current<'_>,
    how: Run,
) -> Result<Done, Refusal> {
    let not_sent = |mut r: Refusal| {
        r.create_not_sent = true;
        r
    };
    let name = &before.name;
    let images = approved_images(config, name, before.template).map_err(not_sent)?;
    update::verify_images(api, &before.project, &images)
        .await
        .map_err(not_sent)?;
    require_local(api, &images).await.map_err(not_sent)?;

    let (sent, what, done) = match how {
        Run::Start => (api.start(name).await, "the start", "started"),
        Run::Restart => (api.restart(name).await, "the restart", "restarted"),
    };
    sent.map_err(|_| uncertain(what))?;
    let same = |project: &_| {
        if super::container_ids(project) == before.binding.containers {
            Ok(())
        } else {
            Err(conflict("the containers were replaced"))
        }
    };
    match settle_when(api, before, before.template, &images, same).await {
        Settled::Running(project) | Settled::Stopped(project) => Ok(Done::result(json!({
            "project": name,
            "done": done,
            "running": project.run_container_sum,
            "containers": project.container_sum,
            "image_ids": images,
        }))),
        Settled::Unknown => Err(uncertain(what)),
    }
}
