//! Vm actions. Placeholder until the vm lifecycle lands: every
//! action is refused.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ugos_client::UgosClient;

use crate::backend::Context;
use crate::id::CanonicalId;
use crate::refusal::{Refusal, RefusalCode};

/// Operator configuration for vm actions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmConfig {
    /// Whether these actions are offered at all. Off unless set.
    #[serde(default)]
    pub enabled: bool,
}

fn unavailable() -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        "vm actions are not available in this build",
    )
}

/// Whether `id` exists on the NAS.
///
/// # Errors
///
/// Always refuses in this placeholder.
#[allow(clippy::unused_async)]
pub async fn exists(
    _client: &UgosClient,
    _config: &VmConfig,
    _id: &CanonicalId,
) -> Result<bool, Refusal> {
    Err(unavailable())
}

/// Perform an allowed vm action.
///
/// # Errors
///
/// Always refuses in this placeholder.
#[allow(clippy::unused_async)]
pub async fn execute(
    _client: &UgosClient,
    _config: &VmConfig,
    _ctx: Context<'_>,
) -> Result<Value, Refusal> {
    Err(unavailable())
}
