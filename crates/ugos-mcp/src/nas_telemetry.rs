//! The capacity snapshot: the logic behind `ugos_system_capacity`.
//!
//! Answers with [`telemetry::to_json`], the same function `ugos-cli system
//! capacity -o json` prints, so a model and a script read the same thing.

use rmcp::schemars;
use ugos_client::UgosClient;
use ugos_client::ops::telemetry;
use ugos_client::types::telemetry::{CapacitySnapshot, DEFAULT_STALE_AFTER};

/// How old a sample may be.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CapacityParam {
    /// Seconds after which a time-stamped sample counts as stale. Default 120.
    #[serde(default)]
    pub stale_after: Option<u64>,
    /// Target NAS name or host. Required when multiple targets are configured.
    #[serde(default)]
    pub target: String,
}

pub async fn capacity(client: &UgosClient, p: &CapacityParam) -> String {
    let snapshot = telemetry::snapshot(client, p.stale_after.unwrap_or(DEFAULT_STALE_AFTER)).await;
    render(&snapshot)
}

fn render(snapshot: &CapacitySnapshot) -> String {
    telemetry::to_json(snapshot)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;
    use ugos_client::error::UgosError;
    use ugos_client::ops::telemetry::{Reading, Readings, build, to_json};

    use super::render;

    #[test]
    fn the_answer_is_the_json_the_cli_prints() {
        let ok = |v| Reading {
            observed_at: 1_800_000_000,
            answer: Ok(v),
        };
        let denied = || Reading {
            observed_at: 1_800_000_000,
            answer: Err(UgosError::Api {
                code: 1008,
                msg: String::new(),
            }),
        };
        let readings = Readings {
            task_manager: denied(),
            kvm: ok(json!({"hostStats": {}, "vmList": []})),
            pools: ok(json!({"result": []})),
            volumes: ok(json!({"result": []})),
            containers: ok(json!({"result": [{"containerId": "c0ffee01", "status": "running"}]})),
            container_stats: denied(),
        };
        let snapshot = build(&readings, 120);
        let answer = render(&snapshot);
        assert_eq!(answer, to_json(&snapshot));
        let parsed: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(parsed["host"]["cpu_used"]["availability"], "denied");
        assert_eq!(
            parsed["containers"][0]["cpu"]["value"],
            serde_json::Value::Null
        );
    }
}
