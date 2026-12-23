//! Rows for `system capacity`: one per figure, then one per source.

use serde::Serialize;
use tabled::Tabled;
use ugos_client::types::telemetry::{CapacitySnapshot, Measurement, ProviderHealth, Unit};

use super::format_bytes;

/// The name a value has in the JSON, so table and JSON say the same thing.
fn label<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// One figure.
#[derive(Serialize)]
pub struct MeasurementRow {
    resource: String,
    metric: String,
    provider: String,
    cpu_basis: String,
    value: String,
    kind: String,
    availability: String,
    age: String,
    note: String,
}

table_row! {
    MeasurementRow {
        resource => "Resource",
        metric => "Metric",
        provider => "Source",
        cpu_basis => "CPU basis",
        value => "Value",
        kind => "Kind",
        availability => "State",
        age => "Age",
        note => "Note",
    }
}

/// One source.
#[derive(Serialize)]
pub struct ProviderRow {
    provider: String,
    availability: String,
    records: String,
    note: String,
}

table_row! {
    ProviderRow {
        provider => "Source",
        availability => "State",
        records => "Records",
        note => "Note",
    }
}

fn value(m: &Measurement) -> String {
    let Some(n) = &m.value else {
        return "-".into();
    };
    match m.unit {
        Unit::Bytes => n.as_i64().map_or_else(|| n.to_string(), format_bytes),
        Unit::Percent => n
            .as_f64()
            .map_or_else(|| n.to_string(), |v| format!("{v:.1}%")),
    }
}

fn row(resource: &str, metric: &str, m: &Measurement) -> MeasurementRow {
    MeasurementRow {
        resource: resource.into(),
        metric: metric.into(),
        provider: m.provider.path().to_owned(),
        cpu_basis: m.cpu_basis.as_ref().map_or_else(|| "-".into(), label),
        value: value(m),
        kind: label(&m.kind),
        availability: label(&m.availability),
        age: m
            .age_seconds
            .map_or_else(|| "-".into(), |age| format!("{age} s")),
        note: m.note.clone().unwrap_or_default(),
    }
}

/// A resource by name and the start of its id, which is the key.
fn named(kind: &str, name: &str, id: &str) -> String {
    let short: String = id.chars().take(8).collect();
    if name.is_empty() {
        format!("{kind} {short}")
    } else {
        format!("{kind} {name} ({short})")
    }
}

/// Every figure of the snapshot, host first.
pub fn measurement_rows(s: &CapacitySnapshot) -> Vec<MeasurementRow> {
    let h = &s.host;
    let mut rows = vec![
        row("host", "cpu_used", &h.cpu_used),
        row("host", "memory_used_percent", &h.memory_used_percent),
        row("host", "memory_total", &h.memory_total),
        row("host", "memory_used", &h.memory_used),
        row("host", "memory_used_by_vms", &h.memory_used_by_vms),
        row("host", "memory_available", &h.memory_available),
    ];
    for p in &s.pools {
        let r = format!("pool {}", p.id);
        rows.push(row(&r, "total", &p.total));
        rows.push(row(&r, "free", &p.free));
        rows.push(row(&r, "used_percent", &p.used_percent));
    }
    for v in &s.volumes {
        let r = format!("volume {}", v.id);
        rows.push(row(&r, "total", &v.total));
        rows.push(row(&r, "available", &v.available));
        let mut free = row(&r, "free_percent", &v.free_percent);
        if v.low_space == Some(true) {
            free.note = "below the alert threshold".into();
        }
        rows.push(free);
        rows.push(row(&r, "alert_percent", &v.alert_percent));
    }
    for vm in &s.vms {
        let r = named("vm", &vm.display_name, &vm.id);
        rows.push(row(&r, "guest_cpu", &vm.guest_cpu));
        rows.push(row(&r, "host_cpu", &vm.host_cpu));
        rows.push(row(&r, "guest_memory_used", &vm.guest_memory_used));
        rows.push(row(&r, "guest_memory_assigned", &vm.guest_memory_assigned));
        rows.push(row(&r, "host_memory_used", &vm.host_memory_used));
    }
    for c in &s.containers {
        let r = named("container", &c.display_name, &c.id);
        rows.push(row(&r, "cpu", &c.cpu));
        rows.push(row(&r, "memory_used", &c.memory_used));
    }
    rows
}

/// Whether each source could be read.
pub fn provider_rows(providers: &[ProviderHealth]) -> Vec<ProviderRow> {
    providers
        .iter()
        .map(|p| ProviderRow {
            provider: p.provider.path().into(),
            availability: label(&p.availability),
            records: p.records.map_or_else(|| "-".into(), |n| n.to_string()),
            note: p.note.clone().unwrap_or_default(),
        })
        .collect()
}
