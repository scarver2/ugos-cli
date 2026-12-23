//! `system capacity`: the capacity snapshot, with provenance and freshness.
//!
//! The JSON is [`telemetry::to_json`], the same function `ugos-mcp` answers
//! with, so the two cannot mean different things.

use std::io::Write;

use anyhow::Result;
use ugos_client::UgosClient;
use ugos_client::ops::telemetry;
use ugos_client::types::telemetry::CapacitySnapshot;

use crate::cli::OutputFormat;
use crate::output;
use crate::output::telemetry as rows;

/// Read the snapshot and print it.
pub async fn capacity(
    client: &UgosClient,
    stale_after: u64,
    fmt: OutputFormat,
    w: &mut impl Write,
) -> Result<()> {
    let snapshot = telemetry::snapshot(client, stale_after).await;
    render(&snapshot, fmt, w)
}

/// Print a snapshot. A source that could not be read is not a failure of the
/// command: the snapshot says so, which is the point of it.
fn render(snapshot: &CapacitySnapshot, fmt: OutputFormat, w: &mut impl Write) -> Result<()> {
    match fmt {
        OutputFormat::Table => {
            output::print_list(w, &rows::measurement_rows(snapshot), fmt)?;
            writeln!(w)?;
            output::print_list(w, &rows::provider_rows(&snapshot.providers), fmt)?;
        }
        OutputFormat::Json => writeln!(w, "{}", telemetry::to_json(snapshot))?,
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;
    use ugos_client::error::UgosError;
    use ugos_client::ops::telemetry::{Reading, Readings, build, to_json};

    use super::render;
    use crate::cli::OutputFormat;

    fn readings() -> Readings {
        let ok = |v| Reading {
            observed_at: 1_800_000_000,
            answer: Ok(v),
        };
        Readings {
            task_manager: ok(json!({
                "cpu": [{"used_percent": 7.5, "time": 1_799_999_990}],
                "mem": [{"used_percent": 50.0, "time": 1_799_999_990}],
            })),
            kvm: ok(json!({
                "hostStats": {"hostTotalMem": 8_589_934_592_i64, "totalUsedMem": 4_294_967_296_i64,
                              "vmUsedMem": 0},
                "vmList": [{"virName": "00000000-0000-4000-8000-0000000000aa",
                            "virDisplayName": "idle", "status": "shutoff",
                            "guestTotalMemory": 1_048_576}],
            })),
            pools: ok(json!({"result": [{"name": "pool1", "total": 100, "used": 40, "free": 60}]})),
            volumes: ok(json!({"result": null})),
            containers: Reading {
                observed_at: 1_800_000_000,
                answer: Err(UgosError::AppNotFound("com.ugreen.docker".into())),
            },
            container_stats: Reading {
                observed_at: 1_800_000_000,
                answer: Err(UgosError::AppNotFound("com.ugreen.docker".into())),
            },
        }
    }

    #[test]
    fn json_is_exactly_what_the_mcp_server_answers() {
        let snapshot = build(&readings(), 120);
        let mut out = Vec::new();
        render(&snapshot, OutputFormat::Json, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), to_json(&snapshot) + "\n");
    }

    #[test]
    fn the_table_shows_unknown_as_a_dash_and_names_the_sources() {
        let snapshot = build(&readings(), 120);
        let mut out = Vec::new();
        render(&snapshot, OutputFormat::Table, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("vm idle (00000000)"));
        assert!(text.contains("guest_memory_assigned"));
        assert!(text.contains("1.0 GiB"));
        assert!(text.contains("docker/container/ContainerListV2"));
        assert!(text.contains("unsupported"));
        let host = text.lines().find(|line| line.contains("cpu_used")).unwrap();
        assert!(host.contains("taskmgr/stat/overview") && host.contains("whole_host"));
        let vm = text
            .lines()
            .find(|line| line.contains("guest_cpu"))
            .unwrap();
        assert!(vm.contains("kvm/manager/ShowOverview") && vm.contains("unverified"));
        // A stopped VM's use is a dash, never 0.
        let line = text
            .lines()
            .find(|l| l.contains("idle") && l.contains("guest_memory_used"))
            .unwrap();
        assert!(line.contains(" - "), "{line}");
        assert!(!line.contains(" 0 B"), "{line}");
    }
}
