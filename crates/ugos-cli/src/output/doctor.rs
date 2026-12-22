//! Rows for the diagnostic report.
//!
//! The words in the table are the words in the JSON (`pass`, `unavailable`,
//! `source_derived`, ...), taken from the same `as_str`, so the CLI, its JSON
//! and the MCP tool cannot drift apart in meaning.

use std::io::Write;

use anyhow::Result;
use serde::Serialize;
use tabled::{Table, Tabled};
use ugos_client::types::doctor::{Capability, Finding, Report, VmInventory};

use super::{FieldRow, field, format_unix};

/// One check.
#[derive(Serialize)]
pub struct FindingRow {
    pub check: String,
    pub status: String,
    pub evidence: String,
    pub detail: String,
}

table_row! {
  FindingRow {
    check => "Check",
    status => "Status",
    evidence => "Evidence",
    detail => "Detail",
  }
}

impl From<&Finding> for FindingRow {
    fn from(f: &Finding) -> Self {
        Self {
            check: f.id.clone(),
            status: f.status.as_str().into(),
            evidence: f.evidence.as_str().into(),
            detail: f.detail.clone(),
        }
    }
}

/// What a check lacked and what to do about it.
#[derive(Serialize)]
pub struct AdviceRow {
    pub check: String,
    pub missing: String,
    pub next: String,
}

table_row! {
  AdviceRow {
    check => "Check",
    missing => "Missing",
    next => "Next step (advice only)",
  }
}

/// One capability.
#[derive(Serialize)]
pub struct CapabilityRow {
    pub name: String,
    pub support: String,
    pub evidence: String,
    pub basis: String,
}

table_row! {
  CapabilityRow {
    name => "Capability",
    support => "Support",
    evidence => "Evidence",
    basis => "Basis",
  }
}

impl From<&Capability> for CapabilityRow {
    fn from(c: &Capability) -> Self {
        Self {
            name: c.name.clone(),
            support: c.support.as_str().into(),
            evidence: c.evidence.as_str().into(),
            basis: c.basis.clone(),
        }
    }
}

/// One disk of a VM, or a VM without disks read.
#[derive(Serialize)]
pub struct VmDiskRow {
    pub vm: String,
    pub status: String,
    pub boot: String,
    pub disk: String,
    pub format: String,
    pub volume: String,
}

table_row! {
  VmDiskRow {
    vm => "VM",
    status => "Status",
    boot => "Boot",
    disk => "Disk",
    format => "Format hint",
    volume => "Volume hint",
  }
}

fn vm_rows(vm: &VmInventory) -> Vec<VmDiskRow> {
    let row = |disk: String, format: String, volume: String| VmDiskRow {
        vm: vm.name.clone(),
        status: vm.status.clone(),
        boot: vm.boot.clone(),
        disk,
        format,
        volume,
    };
    if vm.disks.is_empty() {
        return vec![row("-".into(), "-".into(), "-".into())];
    }
    vm.disks
        .iter()
        .map(|d| {
            row(
                format!("{} {} {} MiB", d.dev, d.bus, d.size_kib / 1024),
                d.format.clone(),
                match d.volume.as_deref() {
                    None => "(unknown)".into(),
                    Some("") => "(none)".into(),
                    Some(name) => name.to_owned(),
                },
            )
        })
        .collect()
}

/// The machine and the run, as field rows.
pub fn inventory_rows(r: &Report) -> Vec<FieldRow> {
    let i = &r.inventory;
    let s = &r.summary;
    let or = |v: &str| {
        if v.is_empty() {
            "unknown".to_owned()
        } else {
            v.to_owned()
        }
    };
    vec![
        field("Model", or(&i.model)),
        field(
            "Firmware",
            format!("{}{}", or(&i.firmware), if i.beta { " (beta)" } else { "" }),
        ),
        field("CPU", or(&i.cpu)),
        field("Architecture", i.architecture.clone()),
        field("Client", i.client_version.clone()),
        field("Observed (UTC)", format_unix(r.observed_at)),
        field(
            "Summary",
            format!(
                "{} pass, {} warn, {} fail, {} unavailable, {} unknown, {} not applicable",
                s.pass, s.warn, s.fail, s.unavailable, s.unknown, s.not_applicable
            ),
        ),
    ]
}

/// Print the report as tables.
///
/// # Errors
///
/// Returns an error if writing fails.
pub fn print(w: &mut impl Write, r: &Report) -> Result<()> {
    writeln!(w, "{}", Table::new(inventory_rows(r)))?;
    let findings: Vec<FindingRow> = r.findings.iter().map(Into::into).collect();
    writeln!(w, "\n{}", Table::new(findings))?;
    let advice: Vec<AdviceRow> = r
        .findings
        .iter()
        .filter(|f| f.missing.is_some() || f.next_step.is_some())
        .map(|f| AdviceRow {
            check: f.id.clone(),
            missing: f.missing.clone().unwrap_or_default(),
            next: f.next_step.clone().unwrap_or_default(),
        })
        .collect();
    if !advice.is_empty() {
        writeln!(w, "\n{}", Table::new(advice))?;
    }
    let caps: Vec<CapabilityRow> = r.capabilities.iter().map(Into::into).collect();
    writeln!(w, "\n{}", Table::new(caps))?;
    let vms: Vec<VmDiskRow> = r.vms.iter().flat_map(vm_rows).collect();
    if !vms.is_empty() {
        writeln!(w, "\n{}", Table::new(vms))?;
    }
    writeln!(
        w,
        "\nRead only: nothing was changed. Next steps are advice for a person to weigh."
    )?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use ugos_client::ops::doctor::{Miss, Observations, evaluate};
    use ugos_client::types::doctor::{Report, Status};

    use super::print;
    use crate::output::print_json;

    /// A report from a NAS that refused every read. Made up, offline.
    fn denied() -> Report {
        let obs = Observations {
            machine: Err(Miss::Denied),
            kvm_host: Err(Miss::AppMissing),
            kvm_overview: Err(Miss::AppMissing),
            kvm_storage: Err(Miss::AppMissing),
            vms: Vec::new(),
            docker_engine: Err(Miss::AppMissing),
            terminal: Err(Miss::Denied),
            ifaces: Err(Miss::Denied),
            net_settings: Err(Miss::Denied),
            services: Err(Miss::Denied),
        };
        evaluate(&obs, 1_800_000_000)
    }

    #[test]
    fn the_table_uses_the_json_words() {
        let r = denied();
        let mut out = Vec::new();
        print(&mut out, &r).unwrap();
        let table = String::from_utf8(out).unwrap();
        for f in &r.findings {
            assert!(table.contains(&f.id), "{}", f.id);
        }
        assert!(table.contains(Status::Unavailable.as_str()));
        assert!(table.contains("Read only"));
        // A refusal is not shown as a failure.
        assert_eq!(r.summary.fail, 0);
        assert!(!table.contains("| fail "));
    }

    #[test]
    fn the_json_is_the_report_as_it_is() {
        let r = denied();
        let mut out = Vec::new();
        print_json(&mut out, &r).unwrap();
        let back: Report = serde_json::from_slice(&out).unwrap();
        assert_eq!(back, r);
        assert_eq!(
            String::from_utf8(out).unwrap().trim_end(),
            serde_json::to_string_pretty(&r).unwrap()
        );
    }
}
