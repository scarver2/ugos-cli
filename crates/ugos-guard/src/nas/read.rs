//! Host-wide reads: diagnostics and telemetry. Placeholder until those land:
//! every read is refused.

use serde_json::Value;
use ugos_client::UgosClient;

use crate::refusal::{Refusal, RefusalCode};

/// The read-only diagnostics report.
///
/// # Errors
///
/// Always refuses in this placeholder.
#[allow(clippy::unused_async)]
pub async fn diagnostics(_client: &UgosClient) -> Result<Value, Refusal> {
    Err(Refusal::new(
        RefusalCode::BackendError,
        "diagnostics are not available in this build",
    ))
}

/// The telemetry snapshot.
///
/// # Errors
///
/// Always refuses in this placeholder.
#[allow(clippy::unused_async)]
pub async fn telemetry(_client: &UgosClient) -> Result<Value, Refusal> {
    Err(Refusal::new(
        RefusalCode::BackendError,
        "telemetry is not available in this build",
    ))
}
