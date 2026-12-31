//! Offline tests of the CLI output contract.

use std::io;

use anyhow::Result;
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use ugos_client::types::{download::DownloadTask, snapshot::Snapshot};

use super::{
    DownloadRow, FsSnapshotRow, OutputFormat, Tabled, field, print_json, print_list, print_success,
    process_rows, system_stat_rows,
};

#[test]
fn empty_json_list_is_an_array() -> Result<()> {
    let mut out = Vec::new();
    print_list::<FsSnapshotRow>(&mut out, &[], OutputFormat::Json)?;
    assert_eq!(out, b"[]\n");
    Ok(())
}

#[test]
fn snapshot_json_preserves_order_numeric_ids_and_missing_fields() -> Result<()> {
    let snapshots: Vec<Snapshot> = serde_json::from_value(json!([
        {"id": 42, "name": "日報", "desc": "line\nbreak", "is_locked": true,
         "create_timestamp": 951_782_459, "abs_path": "/internal"},
        {"id": 7}
    ]))?;
    let rows: Vec<_> = snapshots.iter().map(FsSnapshotRow::from).collect();
    let mut out = Vec::new();
    print_list(&mut out, &rows, OutputFormat::Json)?;
    assert!(out.starts_with(b"[\n  {\n"));
    assert!(out.ends_with(b"]\n"));
    assert_eq!(
        serde_json::from_slice::<Value>(&out)?,
        json!([
            {"id": 42, "name": "日報", "desc": "line\nbreak", "locked": "yes",
             "created": "2000-02-29 00:00"},
            {"id": 7, "name": "", "desc": "", "locked": "no", "created": ""}
        ])
    );
    Ok(())
}

#[test]
fn success_text_keeps_literal_message_and_json_stays_on_one_line() -> Result<()> {
    let message = "Saved \"日報\" in folder\\a\nDone";
    let mut out = Vec::new();
    print_success(&mut out, message, OutputFormat::Table)?;
    assert_eq!(out, format!("{message}\n").as_bytes());

    out.clear();
    print_success(&mut out, message, OutputFormat::Json)?;
    assert!(out.ends_with(b"\n"));
    assert_eq!(std::str::from_utf8(&out)?.lines().count(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&out)?,
        json!({"status": "ok", "message": message})
    );
    Ok(())
}

#[test]
fn raw_json_is_pretty_printed_without_a_status_wrapper() -> Result<()> {
    let mut out = Vec::new();
    print_json(&mut out, &json!({"items": [null, false, 3]}))?;
    assert_eq!(
        out,
        b"{\n  \"items\": [\n    null,\n    false,\n    3\n  ]\n}\n"
    );
    Ok(())
}

#[test]
fn printers_report_short_writes() {
    // A one-byte slice accepts a prefix, then returns WriteZero.
    let rows = [field("Name", "alpha")];
    let mut buf = [0; 1];
    for result in [
        print_list(&mut buf.as_mut_slice(), &rows, OutputFormat::Table),
        print_list(&mut buf.as_mut_slice(), &rows, OutputFormat::Json),
        print_list(&mut buf.as_mut_slice(), &rows[..0], OutputFormat::Table),
        print_success(&mut buf.as_mut_slice(), "ok", OutputFormat::Table),
        print_success(&mut buf.as_mut_slice(), "ok", OutputFormat::Json),
        print_json(&mut buf.as_mut_slice(), &true),
    ] {
        assert_eq!(
            result
                .as_ref()
                .err()
                .and_then(|err| err.downcast_ref::<io::Error>())
                .map(io::Error::kind),
            Some(io::ErrorKind::WriteZero),
            "{result:?}"
        );
    }
}

struct TextOnlyRow {
    name: &'static str,
}

table_row! { TextOnlyRow { name => "Name" } }

impl Serialize for TextOnlyRow {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("cannot serialize row"))
    }
}

#[test]
fn serialization_errors_leave_no_partial_json_and_do_not_affect_tables() -> Result<()> {
    let rows = [TextOnlyRow { name: "alpha" }];
    let mut out = Vec::new();
    for result in [
        print_list(&mut out, &rows, OutputFormat::Json),
        print_json(&mut out, &rows),
    ] {
        let Err(err) = result else {
            anyhow::bail!("unexpected serialization success");
        };
        assert_eq!(
            err.downcast::<serde_json::Error>()?.to_string(),
            "cannot serialize row"
        );
    }
    assert_eq!(out, b"");
    print_list(&mut out, &rows, OutputFormat::Table)?;
    assert!(String::from_utf8(out)?.contains("| alpha |"));
    Ok(())
}

#[test]
fn sparse_stats_skip_absent_series_and_unnamed_gpus() -> Result<()> {
    let stats = serde_json::from_value(json!({
        "mem": [{"used_percent": 34.56}, {"used_percent": 99}],
        "cpu_fan": [{"speed": 800}, {"speed": 0}],
        "device_fan": [{"speed": 1100}],
        "gpu": [{}, {"gpu_name": "Display", "used_percent": 9, "temp": 42}]
    }))?;
    assert_eq!(
        serde_json::to_value(system_stat_rows(&stats))?,
        json!([
            {"field": "Memory", "value": "34.6%"},
            {"field": "CPU fan 1", "value": "800 rpm"},
            {"field": "CPU fan 2", "value": "0 rpm"},
            {"field": "Case fan 1", "value": "1100 rpm"},
            {"field": "GPU", "value": "Display — 9.0% at 42 °C"}
        ])
    );
    Ok(())
}

#[test]
fn disk_and_network_rates_are_distinct_from_volume_totals() -> Result<()> {
    let stats = serde_json::from_value(json!({
        "disk": [{"read_rate": 1024, "write_rate": 1_572_864}],
        "volume": [{"read_rate": 1_073_741_824, "write_rate": 536_870_912}],
        "net": [{"recv_rate": 1023, "send_rate": 1_048_576}]
    }))?;
    assert_eq!(
        serde_json::to_value(system_stat_rows(&stats))?,
        json!([
            {"field": "Disk", "value": "read 1 KiB/s, write 1.5 MiB/s"},
            {"field": "Volume total", "value": "1.0 GiB read, 0.5 GiB written"},
            {"field": "Network", "value": "in 1023 B/s, out 1.0 MiB/s"}
        ])
    );
    Ok(())
}

#[test]
fn processes_are_ranked_by_cpu_then_memory_before_limiting() -> Result<()> {
    let processes = serde_json::from_value(json!({"list": [
        {"pid": 1},
        {"pid": 2, "consume": {"cpu_used_percent": 2, "mem_used": 100}},
        {"pid": 3, "name": "worker", "consume": {"cpu_used_percent": 2, "mem_used": 536_870_912}},
        {"pid": 4, "name": "index", "status": "Running", "consume": {"cpu_used_percent": 3}}
    ]}))?;
    assert!(process_rows(&processes, 0).is_empty());
    assert_eq!(
        serde_json::to_value(process_rows(&processes, 2))?,
        json!([
            {"pid": "4", "name": "index", "status": "Running", "cpu": "3.0%", "memory": "0.0 GiB"},
            {"pid": "3", "name": "worker", "status": "", "cpu": "2.0%", "memory": "0.5 GiB"}
        ])
    );
    Ok(())
}

#[test]
fn download_progress_prefers_terminal_states_then_plan_then_byte_counts() {
    let mut task = DownloadTask {
        downloaded_size: 2,
        ..DownloadTask::default()
    };
    let waiting = DownloadRow::from(&task);
    assert_eq!(waiting.progress, "waiting");
    assert_eq!(waiting.size, "0 B");
    assert_eq!(waiting.speed, "");

    task.total_size = 3;
    task.download_speed = 1024;
    let running = DownloadRow::from(&task);
    assert_eq!(running.progress, "66%");
    assert_eq!(running.speed, "1 KiB/s");

    task.plan = 21.8;
    assert_eq!(DownloadRow::from(&task).progress, "22%");
    task.download_completed_time = 1;
    assert_eq!(DownloadRow::from(&task).progress, "done");
    task.error_code = 9;
    assert_eq!(DownloadRow::from(&task).progress, "failed (9)");
}
