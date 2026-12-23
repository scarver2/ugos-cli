//! VM actions: a bounded lifecycle for disposable guests made from approved
//! templates.
//!
//! A request names a canonical id and, for a create, a template id. Nothing
//! else about the guest comes from the caller: size, image, network, disk
//! and firmware are the template's, and the spec is built here from scratch
//! (see [`spec`]). The VM is then known by the internal name UGOS gave it,
//! which the ownership record keeps; every later action re-reads the NAS and
//! confirms that VM is still the one the guard made (see [`identity`])
//! before touching it.
//!
//! `docs/guard-vm.md` describes the model and what still needs live
//! evidence.

mod config;
pub mod identity;
mod ops;
pub mod quota;
pub mod spec;

#[cfg(test)]
mod tests;

pub use config::{
    BootType, DEFAULT_MAX_SNAPSHOTS, DEFAULT_NAME_PREFIX, DiskBus, GuestArch, MAX_NAME_PREFIX_LEN,
    NicModel, SystemType, TemplateSource, VmConfig, VmQuota, VmTemplate,
};
pub use ops::{Hypervisor, run};

use ugos_client::UgosClient;

use crate::backend::{Context, Done};
use crate::id::CanonicalId;
use crate::refusal::Refusal;

/// Whether a VM with canonical id `id` exists on the NAS, managed or not:
/// one displayed under the guard's name for `id`, or one whose internal name
/// is `id`.
///
/// # Errors
///
/// Refuses when VM actions are off, the configuration is invalid, or the NAS
/// cannot be read.
pub async fn exists(
    client: &UgosClient,
    config: &VmConfig,
    id: &CanonicalId,
) -> Result<bool, Refusal> {
    ops::exists(client, config, id).await
}

/// Perform an allowed VM action.
///
/// # Errors
///
/// Refuses when VM actions are off, when the template is not approved, a
/// quota or the host's memory would be exceeded, the VM is not the one the
/// record names, a snapshot is not this VM's, or the NAS fails.
pub async fn execute(
    client: &UgosClient,
    config: &VmConfig,
    ctx: Context<'_>,
) -> Result<Done, Refusal> {
    run(client, config, ctx).await
}
