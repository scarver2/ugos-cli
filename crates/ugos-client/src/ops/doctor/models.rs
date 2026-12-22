//! What is known about particular models and firmware builds, and where it
//! comes from.
//!
//! The project's own validation is the "Tested Devices" table of the README.
//! Third-party notes are kept apart and are shown only for the model they
//! were written about: a slot layout or a BIOS key of one model says nothing
//! about another.

use crate::types::doctor::{Evidence, Reference};

/// A model and the builds this project ran its commands against.
pub struct Validated {
    /// Model as UGOS names it.
    pub model: &'static str,
    /// Firmware builds, exact.
    pub builds: &'static [&'static str],
}

/// Model and builds from the README's "Tested Devices" at the pinned
/// revision.
pub const VALIDATED: [Validated; 1] = [Validated {
    model: "DXP480T Plus",
    builds: &["1.14.1.0107", "1.18.1.0098", "1.20.0.0142", "1.21.1.0016"],
}];

/// A model someone reported working and this project did not verify.
pub struct Reported {
    /// Model as UGOS names it.
    pub model: &'static str,
    /// The start of the builds reported.
    pub build_prefix: &'static str,
}

/// From the same table, marked "reported working, not verified here".
pub const REPORTED: [Reported; 1] = [Reported {
    model: "DXP4800 Plus",
    build_prefix: "1.14.",
}];

/// A note about one model from a third party.
pub struct ModelNote {
    /// Model as UGOS names it.
    pub model: &'static str,
    /// What the note says, paraphrased.
    pub summary: &'static str,
    /// The section of the runbook that has it.
    pub runbook: &'static str,
}

/// Third-party notes, each tied to the one model it describes.
pub const NOTES: [ModelNote; 1] = [ModelNote {
    model: "DXP6800 Pro",
    summary: "a community write-up for this model describes its NVMe and PCIe slot \
              bandwidths, firmware-menu keys and an image backup of the system drive; \
              dated and not validated by this project",
    runbook: "docs/diagnostics.md#dxp6800-pro",
}];

/// The revision of this project the tables above were taken from.
pub const PROJECT_REVISION: &str = "023e0b2";

/// The sources the checks rest on.
pub fn references() -> Vec<Reference> {
    vec![
        Reference {
            name: "ugos-cli README, Tested Devices".into(),
            url: format!("{}#tested-devices", env!("CARGO_PKG_REPOSITORY")),
            revision: PROJECT_REVISION.into(),
            evidence: Evidence::SourceDerived,
        },
        Reference {
            name: "ln-12/UGOS_scripts (SSH key permissions, Tailscale DNS)".into(),
            url: "https://github.com/ln-12/UGOS_scripts".into(),
            revision: "16c3536caa653ec95ad6e8f7e9c8538de4c790e7".into(),
            evidence: Evidence::CommunityClaim,
        },
        Reference {
            name: "TheLinuxGuy/ugreen-nas (DXP6800 Pro hardware and recovery notes)".into(),
            url: "https://github.com/TheLinuxGuy/ugreen-nas".into(),
            revision: "e5fd0e5a8d9ef1217f8933d56df7bd0844b2d623".into(),
            evidence: Evidence::CommunityClaim,
        },
    ]
}

/// The note for a model, if there is one. Matching is exact apart from case
/// and surrounding space, so a near name gets no note meant for another.
pub fn note_for(model: &str) -> Option<&'static ModelNote> {
    let model = model.trim();
    NOTES.iter().find(|n| n.model.eq_ignore_ascii_case(model))
}

/// What the firmware tables say about a model and build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareKnown {
    /// This exact model and build were validated by the project.
    Validated,
    /// The model was validated, on other builds.
    ModelOnly,
    /// A third party reported the model working on a matching build.
    Reported,
    /// Not in either table.
    Unlisted,
}

/// Look a model and build up.
pub fn firmware_known(model: &str, build: &str) -> FirmwareKnown {
    let (model, build) = (model.trim(), build.trim());
    if let Some(v) = VALIDATED
        .iter()
        .find(|v| v.model.eq_ignore_ascii_case(model))
    {
        return if v.builds.contains(&build) {
            FirmwareKnown::Validated
        } else {
            FirmwareKnown::ModelOnly
        };
    }
    if REPORTED
        .iter()
        .any(|r| r.model.eq_ignore_ascii_case(model) && build.starts_with(r.build_prefix))
    {
        return FirmwareKnown::Reported;
    }
    FirmwareKnown::Unlisted
}

/// The instruction set a CPU model name implies, or `unknown`.
pub fn architecture(cpu: &str) -> &'static str {
    let cpu = cpu.to_ascii_lowercase();
    let x86 = [
        "intel", "amd", "celeron", "pentium", "xeon", "ryzen", "core(tm)",
    ];
    let arm = ["arm", "cortex", "rockchip", "rk35", "neoverse", "aarch64"];
    if x86.iter().any(|w| cpu.contains(w)) {
        "x86_64"
    } else if arm.iter().any(|w| cpu.contains(w)) {
        "aarch64"
    } else {
        "unknown"
    }
}
