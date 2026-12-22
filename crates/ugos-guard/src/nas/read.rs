//! Host-wide reads: the diagnostics report and the capacity snapshot.
//!
//! Both come from the same `ugos-client` code the unguarded `doctor` and
//! `system capacity` use, so a guarded read means exactly what an unguarded
//! one does. They only read; neither sends a request that changes anything.

use serde_json::Value;
use ugos_client::UgosClient;
use ugos_client::ops::{doctor, telemetry};
use ugos_client::types::telemetry::DEFAULT_STALE_AFTER;

use crate::refusal::{Refusal, RefusalCode};

fn to_value(value: &impl serde::Serialize) -> Result<Value, Refusal> {
    serde_json::to_value(value).map_err(|_| {
        Refusal::new(
            RefusalCode::BackendError,
            "the report could not be serialised",
        )
    })
}

fn now() -> i64 {
    i64::try_from(crate::executor::system_now()).unwrap_or(i64::MAX)
}

/// The read-only diagnostics report.
///
/// A check that could not run is part of the report, not an error, so this
/// fails only when the report cannot be turned into JSON.
///
/// # Errors
///
/// Refuses with [`RefusalCode::BackendError`] when serialisation fails.
pub async fn diagnostics(client: &UgosClient) -> Result<Value, Refusal> {
    to_value(&doctor::report(client, now()).await)
}

/// The capacity snapshot, with the default staleness threshold.
///
/// A source that could not be read is marked in the snapshot, not an error.
///
/// # Errors
///
/// Refuses with [`RefusalCode::BackendError`] when serialisation fails.
pub async fn telemetry(client: &UgosClient) -> Result<Value, Refusal> {
    to_value(&telemetry::snapshot(client, DEFAULT_STALE_AFTER).await)
}
