//! `doctor`: the read-only diagnostic report.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use ugos_client::UgosClient;
use ugos_client::ops::doctor;

use crate::cli::OutputFormat;
use crate::output;
use crate::output::doctor as rows;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Read, judge and print. A check that fails or cannot run is part of the
/// report, not an error of the command.
pub async fn doctor(client: &UgosClient, fmt: OutputFormat, w: &mut impl Write) -> Result<()> {
    let report = doctor::report(client, now()).await;
    match fmt {
        OutputFormat::Json => output::print_json(w, &report),
        OutputFormat::Table => rows::print(w, &report),
    }
}
