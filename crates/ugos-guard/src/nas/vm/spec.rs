//! Turn an approved template into the body `CreateVirtualMachine` takes.
//!
//! The spec is built from nothing: every field is set here from the template
//! or a fixed safe value. It never starts from a spec the caller, a file or
//! another VM supplied, so nothing can ride along unnoticed.

use ugos_client::types::kvm::{
    ImageInfo, VmDetail, VmDevice, VmDisk, VmImage, VmNetwork, VmOtherConfig, VmResource,
};

use super::config::VmTemplate;
use crate::refusal::{Refusal, RefusalCode};

/// KiB per MiB, as UGOS sizes memory and disks in KiB.
const KIB_PER_MIB: i64 = 1024;
/// KiB per GiB.
const KIB_PER_GIB: i64 = 1024 * 1024;

fn too_big() -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        "a template size does not fit the UGOS request",
    )
}

/// Memory of `template` in KiB, the unit of `VmDetail.memory`.
///
/// # Errors
///
/// Refuses when the size overflows.
pub fn memory_kib(template: &VmTemplate) -> Result<i64, Refusal> {
    i64::try_from(template.memory_mib)
        .ok()
        .and_then(|m| m.checked_mul(KIB_PER_MIB))
        .ok_or_else(too_big)
}

/// Check that an image from the NAS's listing may be attached: fully
/// uploaded and an ISO. The path itself is UGOS's, not anyone's input.
///
/// # Errors
///
/// Refuses with [`RefusalCode::Conflict`] when the image is not ready.
pub fn check_image(image: &ImageInfo) -> Result<(), Refusal> {
    if image.state != "completed" || image.image_type != "iso" || image.path.is_empty() {
        return Err(Refusal::new(
            RefusalCode::Conflict,
            format!(
                "image {} is not a completed ISO on the NAS",
                image.image_name
            ),
        ));
    }
    Ok(())
}

/// The create body for a VM named `display_name` from `template`, with the
/// registered `image` attached.
///
/// # Errors
///
/// Refuses when a size does not fit the request.
pub fn build(
    template: &VmTemplate,
    display_name: &str,
    image: &ImageInfo,
) -> Result<VmDetail, Refusal> {
    let disk_kib = i64::try_from(template.disk_gib)
        .ok()
        .and_then(|g| g.checked_mul(KIB_PER_GIB))
        .ok_or_else(too_big)?;
    Ok(VmDetail {
        // UGOS assigns the internal name itself and ignores this.
        virtual_machine_name: String::new(),
        virtual_machine_display_name: display_name.to_owned(),
        system_type: template.system_type.as_ugos().to_owned(),
        system_version: String::new(),
        core: VmResource {
            value: i64::from(template.vcpus),
        },
        memory: VmResource {
            value: memory_kib(template)?,
        },
        images: vec![VmImage {
            path: image.path.clone(),
            dev: "hda".to_owned(),
            order: 2,
        }],
        // One new disk; without dev and path UGOS creates it on the volume.
        dists: vec![VmDisk {
            bus: template.disk_bus.as_ugos().to_owned(),
            size: disk_kib,
            dev: String::new(),
            path: String::new(),
            order: 1,
        }],
        networks: vec![VmNetwork {
            name: template.network.to_string(),
            // UGOS generates one.
            mac_address: String::new(),
            nic_type: template.nic.as_ugos().to_owned(),
        }],
        device: VmDevice {
            usb_controller: 0,
            usb_devices: vec![],
            graphics_card: "virtio".to_owned(),
            boot_type: template.boot.as_ugos().to_owned(),
        },
        other_config: VmOtherConfig {
            auto_matic_start_up: false,
            keyboard_language: template.keyboard.clone(),
            share_directory: vec![],
        },
        storage_name: template.storage.to_string(),
        // Resolved from storage_name by the client.
        storage_uuid: String::new(),
    })
}

/// Refuse a spec that holds anything a guard-made VM must never have.
///
/// [`build`] cannot produce one; this is the second lock, checked on the
/// exact body before it is sent, so a later change to `build` that widens it
/// fails closed rather than reaching the NAS.
///
/// # Errors
///
/// Refuses with [`RefusalCode::ForbiddenParameter`] naming what was found.
pub fn check_confined(spec: &VmDetail) -> Result<(), Refusal> {
    let forbid = |what: &str| {
        Err(Refusal::new(
            RefusalCode::ForbiddenParameter,
            format!("a guard-made VM may not have {what}"),
        ))
    };
    if !spec.device.usb_devices.is_empty() || spec.device.usb_controller != 0 {
        return forbid("USB devices");
    }
    if !spec.other_config.share_directory.is_empty() {
        return forbid("shared host directories");
    }
    if spec.other_config.auto_matic_start_up {
        return forbid("autostart");
    }
    if spec.dists.len() != 1 || spec.dists.iter().any(|d| !d.path.is_empty()) {
        return forbid("an existing or extra disk");
    }
    if spec.images.len() > 1 {
        return forbid("more than one image");
    }
    if spec.networks.len() != 1 || spec.networks.iter().any(|n| !n.mac_address.is_empty()) {
        return forbid("more than one network or a chosen MAC address");
    }
    // PCI passthrough and CPU modes are not fields of the spec the client
    // sends, so they cannot be set; check the serialised body anyway.
    let Ok(body) = serde_json::to_value(spec) else {
        return forbid("an unserializable specification");
    };
    if forbidden_key(&body) {
        return forbid("passthrough or a CPU mode");
    }
    Ok(())
}

fn forbidden_key(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map.iter().any(|(key, v)| {
            matches!(
                key.as_str(),
                "pciPassthrough" | "hostPassthrough" | "host-passthrough" | "cpuMode"
            ) || forbidden_key(v)
        }),
        serde_json::Value::Array(items) => items.iter().any(forbidden_key),
        _ => false,
    }
}
