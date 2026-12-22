//! The read-only diagnostic report: the logic behind `ugos_doctor`.
//!
//! The same report as `ugos-cli doctor -o json`, from the same code in
//! `ugos-client`, so a status means the same in both. A check that could not
//! run is `unavailable`, never `fail`.

use ugos_client::UgosClient;
use ugos_client::ops::doctor;
use ugos_client::types::doctor::Report;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// The report as the tool returns it: the JSON the CLI prints.
pub fn render(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}

pub async fn report(c: &UgosClient) -> String {
    render(&doctor::report(c, now()).await)
}
