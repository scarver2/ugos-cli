//! The capacity snapshot: host memory, storage pressure, VMs and containers,
//! each figure with its source, age and kind, and one health entry per source.
//!
//! Read only, and made of reads the other commands already do. Nothing new is
//! installed, nothing listens, and libvirt and the Docker socket are not
//! touched: every figure comes through the authenticated UGOS API.
//!
//! Collection and interpretation are split. [`collect`] only fetches, so
//! [`build`] can be fed recorded answers, which is how the tests cover denied,
//! missing, stale and malformed answers without a NAS. The answers are read as
//! plain JSON rather than through the endpoint types, because those default a
//! missing field to zero and this must not.
//!
//! The figures and their meaning are in `docs/telemetry.md`.

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use serde_json::{Number, Value, json};

use crate::client::UgosClient;
use crate::error::{Result, UgosError};
use crate::types::telemetry::{
    Availability, CapacitySnapshot, ContainerTelemetry, CpuBasis, HostCapacity, Measurement,
    MeasurementKind, PoolCapacity, Provider, ProviderHealth, RunState, SCHEMA_VERSION, Unit,
    VmTelemetry, VolumeCapacity,
};

/// How many containers are asked for in one page.
const CONTAINER_PAGE: u32 = 1000;

/// One answer, and when it arrived.
#[derive(Debug)]
pub struct Reading {
    /// Unix seconds by the client's clock.
    pub observed_at: i64,
    /// The `data` of the answer, or why there is none.
    pub answer: Result<Value>,
}

/// The answers [`build`] interprets, one per [`Provider`].
#[derive(Debug)]
pub struct Readings {
    /// `taskmgr/stat/overview`.
    pub task_manager: Reading,
    /// `kvm/manager/ShowOverview`.
    pub kvm: Reading,
    /// `storage/pool/list`.
    pub pools: Reading,
    /// `storage/volume/list`.
    pub volumes: Reading,
    /// `docker/container/ContainerListV2`.
    pub containers: Reading,
    /// `docker/container/ShowContainerDetailListV2`.
    pub container_stats: Reading,
}

/// Read every provider, one after the other.
///
/// Never fails as a whole: a provider that cannot be read is recorded as such,
/// and the others are still read.
pub async fn collect(client: &UgosClient) -> Readings {
    collect_with(client, super::ReportBudget::default()).await
}

async fn collect_with(client: &UgosClient, budget: super::ReportBudget) -> Readings {
    let page = json!({"pageNum": 1, "pageSize": CONTAINER_PAGE});
    Readings {
        task_manager: read(budget, client.get(Provider::TaskManager.path())).await,
        kvm: read(budget, client.get(Provider::KvmOverview.path())).await,
        pools: read(budget, client.get(Provider::StoragePools.path())).await,
        volumes: read(budget, client.get(Provider::StorageVolumes.path())).await,
        containers: read(
            budget,
            client.post(Provider::DockerContainers.path(), &page),
        )
        .await,
        container_stats: read(
            budget,
            client.post(Provider::DockerContainerStats.path(), &page),
        )
        .await,
    }
}

/// Read every provider and interpret the answers.
pub async fn snapshot(client: &UgosClient, stale_after: u64) -> CapacitySnapshot {
    build(&collect(client).await, stale_after)
}

/// Gather a partial snapshot within the guard's shared report deadline.
pub async fn guarded_snapshot(client: &UgosClient, stale_after: u64) -> CapacitySnapshot {
    build(
        &collect_with(client, super::ReportBudget::guarded()).await,
        stale_after,
    )
}

/// The snapshot as the JSON both `ugos-cli` and `ugos-mcp` print, so the two
/// cannot drift apart.
#[must_use]
pub fn to_json(snapshot: &CapacitySnapshot) -> String {
    serde_json::to_string_pretty(snapshot).unwrap_or_default()
}

async fn read(budget: super::ReportBudget, answer: impl Future<Output = Result<Value>>) -> Reading {
    let answer = budget.read(answer).await;
    Reading {
        observed_at: unix_now(),
        answer,
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// What a failed request means for the figures it would have carried.
///
/// The note never carries the error text itself: transport errors name the
/// host, and a decoding error can quote part of the answer.
#[must_use]
pub fn classify(error: &UgosError) -> (Availability, String) {
    match error {
        UgosError::AppNotFound(_) => (Availability::Unsupported, "app not installed".into()),
        UgosError::Api { code: 1008, .. } => (
            Availability::Denied,
            "this account may not read it (UGOS code 1008)".into(),
        ),
        UgosError::AuthFailed | UgosError::LoginExpired | UgosError::OtpRequired => {
            (Availability::Denied, "the session was refused".into())
        }
        UgosError::AppServiceError(_) => {
            (Availability::Unavailable, "app service not running".into())
        }
        UgosError::Json(_) => (Availability::Error, "malformed response".into()),
        UgosError::Http { .. } | UgosError::Socket(_) => {
            (Availability::Error, "request failed in transport".into())
        }
        UgosError::Api { code, .. } => (Availability::Error, format!("UGOS code {code}")),
        _ => (Availability::Error, "request failed".into()),
    }
}

// ── Building blocks ─────────────────────────────────────────────────

/// Unit, kind and source of a figure, so a failure can be described without one.
#[derive(Clone, Copy)]
struct Spec {
    unit: Unit,
    kind: MeasurementKind,
    provider: Provider,
    cpu_basis: Option<CpuBasis>,
}

impl Spec {
    const fn new(unit: Unit, kind: MeasurementKind, provider: Provider) -> Self {
        Self {
            unit,
            kind,
            provider,
            cpu_basis: None,
        }
    }

    const fn cpu(provider: Provider, basis: CpuBasis) -> Self {
        Self {
            unit: Unit::Percent,
            kind: MeasurementKind::Actual,
            provider,
            cpu_basis: Some(basis),
        }
    }

    const fn known(self, value: Number) -> Measurement {
        let mut m = Measurement::known(value, self.unit, self.kind, self.provider);
        m.cpu_basis = self.cpu_basis;
        m
    }

    fn unknown(self, availability: Availability, note: impl Into<String>) -> Measurement {
        let mut m = Measurement::unknown(self.unit, self.kind, self.provider, availability, note);
        m.cpu_basis = self.cpu_basis;
        m
    }

    /// The number under `key`, or why there is none.
    fn read(self, object: &Value, key: &str) -> Measurement {
        match object.get(key) {
            None | Some(Value::Null) => self.unknown(
                Availability::Unsupported,
                format!("UGOS did not report `{key}`"),
            ),
            Some(Value::Number(n)) => {
                let valid = match self.unit {
                    Unit::Bytes => n.as_i64().is_some_and(|v| v >= 0),
                    Unit::Percent => n.as_f64().is_some_and(|v| {
                        v >= 0.0 && (v <= 100.0 || self.cpu_basis == Some(CpuBasis::Unverified))
                    }),
                };
                if valid {
                    self.known(n.clone())
                } else {
                    self.unknown(Availability::Error, format!("invalid value for `{key}`"))
                }
            }
            Some(_) => self.unknown(Availability::Error, format!("`{key}` is not a number")),
        }
    }
}

/// Why a provider gave nothing usable.
type Failure = (Availability, String);

fn malformed(what: &str) -> Failure {
    (Availability::Error, format!("malformed response: {what}"))
}

/// The answer, or why there is none.
fn body(reading: &Reading) -> std::result::Result<&Value, Failure> {
    reading.answer.as_ref().map_err(classify)
}

/// The list under `key`. `null` is an empty list, as UGOS sends it.
fn list<'a>(object: &'a Value, key: &str) -> std::result::Result<&'a [Value], Failure> {
    match object.get(key) {
        Some(Value::Array(items)) => Ok(items),
        Some(Value::Null) => Ok(&[]),
        None => Err(malformed(&format!("no `{key}`"))),
        Some(_) => Err(malformed(&format!("`{key}` is not a list"))),
    }
}

/// A figure that cannot be zero or negative, such as installed memory.
fn positive(m: Measurement, why: &str) -> Measurement {
    match m.value.as_ref().and_then(Number::as_f64) {
        Some(v) if v <= 0.0 => {
            let mut out = m;
            out.value = None;
            out.availability = Availability::Unavailable;
            out.note = Some(format!("UGOS reported {v}, {why}; treated as not measured"));
            out
        }
        _ => m,
    }
}

/// KiB to bytes.
fn kib(m: Measurement) -> Measurement {
    let Some(n) = m.value.as_ref() else {
        return m;
    };
    let bytes = n
        .as_i64()
        .and_then(|v| v.checked_mul(1024))
        .map(Number::from);
    let mut out = m;
    if bytes.is_none() {
        out.availability = Availability::Error;
        out.note = Some("value out of range".into());
    }
    out.value = bytes;
    out
}

/// Attach the sample time and mark the figure stale when it is too old.
fn stamp(m: Measurement, sample: &Value, observed_at: i64, stale_after: u64) -> Measurement {
    if m.value.is_none() {
        return m;
    }
    let mut out = m;
    match sample
        .get("time")
        .and_then(Value::as_i64)
        .filter(|t| *t > 0)
    {
        Some(time) => {
            let age = observed_at.saturating_sub(time);
            out.sampled_at = Some(time);
            out.age_seconds = Some(age);
            if age.unsigned_abs() > stale_after {
                out.availability = Availability::Stale;
                out.note = Some(if age < 0 {
                    format!(
                        "sample is {} s in the future; the clocks disagree",
                        age.unsigned_abs()
                    )
                } else {
                    format!("sample is {age} s old")
                });
            }
        }
        None if sample.get("time").is_some_and(|v| !v.is_null()) => {
            out.availability = Availability::Error;
            out.value = None;
            out.note = Some("invalid sample time".into());
        }
        None => out.note = Some("UGOS gave no sample time".into()),
    }
    out
}

fn ratio_percent(part: &Measurement, whole: &Measurement, spec: Spec) -> Measurement {
    let values = part
        .current()
        .and_then(Number::as_f64)
        .zip(whole.current().and_then(Number::as_f64));
    match values {
        Some((p, w)) if w > 0.0 => {
            let percent = (p / w * 1000.0).round() / 10.0;
            Number::from_f64(percent).map_or_else(
                || spec.unknown(Availability::Error, "not a finite number"),
                |n| spec.known(n),
            )
        }
        _ => {
            let availability = worst(&[part, whole]);
            spec.unknown(availability, "needs two current figures")
        }
    }
}

/// The availability that explains why a derived figure is missing.
fn worst(inputs: &[&Measurement]) -> Availability {
    inputs
        .iter()
        .map(|m| m.availability)
        .find(|a| *a != Availability::Ok)
        .unwrap_or(Availability::Unavailable)
}

fn text<'a>(object: &'a Value, key: &str) -> &'a str {
    object.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn health(
    provider: Provider,
    reading: &Reading,
    outcome: std::result::Result<Option<usize>, Failure>,
) -> ProviderHealth {
    let (availability, records, note) = match outcome {
        Ok(records) => (Availability::Ok, records, None),
        Err((availability, note)) => (availability, None, Some(note)),
    };
    ProviderHealth {
        provider,
        availability,
        observed_at: reading.observed_at,
        records,
        note,
    }
}

// ── Interpretation ──────────────────────────────────────────────────

/// Interpret recorded answers. Pure: the same readings give the same snapshot.
#[must_use]
pub fn build(readings: &Readings, stale_after: u64) -> CapacitySnapshot {
    let mut providers = Vec::with_capacity(Provider::ALL.len());

    let (cpu_used, memory_used_percent, tm_health) =
        task_manager(&readings.task_manager, stale_after);
    providers.push(tm_health);

    let (host_memory, vms, kvm_health) = kvm(&readings.kvm);
    providers.push(kvm_health);
    let [memory_total, memory_used, memory_used_by_vms] = host_memory;
    let memory_available = available(&memory_total, &memory_used);

    let (pools, pools_health) = pools(&readings.pools);
    providers.push(pools_health);
    let (volumes, volumes_health) = volumes(&readings.volumes);
    providers.push(volumes_health);

    let (containers, list_health, stats_health) =
        containers(&readings.containers, &readings.container_stats);
    providers.push(list_health);
    providers.push(stats_health);

    let collected_at = providers.iter().map(|p| p.observed_at).max().unwrap_or(0);

    CapacitySnapshot {
        schema_version: SCHEMA_VERSION,
        collected_at,
        stale_after_seconds: stale_after,
        host: HostCapacity {
            cpu_used,
            memory_used_percent,
            memory_total,
            memory_used,
            memory_used_by_vms,
            memory_available,
        },
        pools,
        volumes,
        vms,
        containers,
        providers,
    }
}

/// The first sample of a series, or why there is none.
fn first_sample<'a>(object: &'a Value, key: &str) -> std::result::Result<&'a Value, Failure> {
    match object.get(key) {
        Some(Value::Array(items)) => items
            .first()
            .ok_or_else(|| (Availability::Unavailable, format!("no `{key}` sample"))),
        None | Some(Value::Null) => Err((
            Availability::Unsupported,
            format!("UGOS did not report `{key}`"),
        )),
        Some(_) => Err(malformed(&format!("`{key}` is not a list"))),
    }
}

fn task_manager(reading: &Reading, stale_after: u64) -> (Measurement, Measurement, ProviderHealth) {
    let provider = Provider::TaskManager;
    let cpu = Spec::cpu(provider, CpuBasis::WholeHost);
    let mem = Spec::new(Unit::Percent, MeasurementKind::Actual, provider);

    let object = match body(reading) {
        Ok(object) if object.is_object() => object,
        Ok(_) => {
            let failure = malformed("not an object");
            return failed_task_manager(reading, cpu, mem, failure);
        }
        Err(failure) => return failed_task_manager(reading, cpu, mem, failure),
    };

    let sampled = |spec: Spec, key: &str| match first_sample(object, key) {
        Ok(sample) => stamp(
            spec.read(sample, "used_percent"),
            sample,
            reading.observed_at,
            stale_after,
        ),
        Err((availability, note)) => spec.unknown(availability, note),
    };
    let cpu_used = sampled(cpu, "cpu");
    let memory_used_percent = sampled(mem, "mem");

    let mut entry = health(provider, reading, Ok(None));
    let figures = [&cpu_used, &memory_used_percent];
    for state in [
        Availability::Error,
        Availability::Stale,
        Availability::Unavailable,
        Availability::Unsupported,
    ] {
        if let Some(sample) = figures.iter().find(|m| m.availability == state) {
            entry.availability = state;
            entry.note.clone_from(&sample.note);
            break;
        }
    }
    (cpu_used, memory_used_percent, entry)
}

fn failed_task_manager(
    reading: &Reading,
    cpu: Spec,
    mem: Spec,
    (availability, note): Failure,
) -> (Measurement, Measurement, ProviderHealth) {
    (
        cpu.unknown(availability, note.clone()),
        mem.unknown(availability, note.clone()),
        health(Provider::TaskManager, reading, Err((availability, note))),
    )
}

fn available(total: &Measurement, used: &Measurement) -> Measurement {
    let spec = Spec::new(Unit::Bytes, MeasurementKind::Derived, Provider::KvmOverview);
    let values = total
        .current()
        .and_then(Number::as_i64)
        .zip(used.current().and_then(Number::as_i64));
    match values {
        Some((t, u)) if u <= t => {
            let mut m = spec.known(Number::from(t - u));
            m.note = Some(
                "memory_total minus memory_used; whether UGOS counts the page cache as used \
                 is not verified"
                    .into(),
            );
            m
        }
        Some(_) => spec.unknown(Availability::Error, "memory_used exceeds memory_total"),
        None => spec.unknown(
            worst(&[total, used]),
            "needs current memory_total and memory_used",
        ),
    }
}

type HostMemory = [Measurement; 3];

fn kvm(reading: &Reading) -> (HostMemory, Vec<VmTelemetry>, ProviderHealth) {
    let provider = Provider::KvmOverview;
    let bytes = Spec::new(Unit::Bytes, MeasurementKind::Actual, provider);
    let fail = |(availability, note): Failure| {
        let memory = [0, 1, 2].map(|_| bytes.unknown(availability, note.clone()));
        (
            memory,
            Vec::new(),
            health(provider, reading, Err((availability, note))),
        )
    };

    let object = match body(reading) {
        Ok(object) if object.is_object() => object,
        Ok(_) => return fail(malformed("not an object")),
        Err(failure) => return fail(failure),
    };
    let memory = match object.get("hostStats") {
        Some(stats) if stats.is_object() => [
            positive(
                bytes.read(stats, "hostTotalMem"),
                "which no host has installed",
            ),
            positive(
                bytes.read(stats, "totalUsedMem"),
                "which a running host cannot use",
            ),
            bytes.read(stats, "vmUsedMem"),
        ],
        Some(_) => {
            [0, 1, 2].map(|_| bytes.unknown(Availability::Error, "`hostStats` is not an object"))
        }
        None => [0, 1, 2]
            .map(|_| bytes.unknown(Availability::Unsupported, "UGOS did not report `hostStats`")),
    };

    let entries = match list(object, "vmList") {
        Ok(entries) => entries,
        Err(failure) => {
            let memory = if memory
                .iter()
                .all(|m| m.availability == Availability::Unsupported)
            {
                [0, 1, 2].map(|_| bytes.unknown(failure.0, failure.1.clone()))
            } else {
                memory
            };
            return (memory, Vec::new(), health(provider, reading, Err(failure)));
        }
    };

    let vms: Vec<VmTelemetry> = identified(entries, "virName")
        .into_iter()
        .filter_map(vm)
        .collect();
    let mut entry = identity_health(provider, reading, entries.len(), vms.len());
    if memory.iter().any(|m| m.availability == Availability::Error) {
        entry.availability = Availability::Error;
        entry.note = Some("malformed host memory reading".into());
    }
    (memory, vms, entry)
}

fn run_state(status: &str, stopped: &[&str]) -> RunState {
    match status {
        "" => RunState::Unknown,
        "running" => RunState::Running,
        s if stopped.contains(&s) => RunState::Stopped,
        other => RunState::Other(other.to_owned()),
    }
}

fn vm(entry: &Value) -> Option<VmTelemetry> {
    let provider = Provider::KvmOverview;
    let id = text(entry, "virName");
    if id.is_empty() {
        return None;
    }
    let state = run_state(text(entry, "status"), &["shutoff"]);

    let cpu = Spec::cpu(provider, CpuBasis::Unverified);
    let actual = Spec::new(Unit::Bytes, MeasurementKind::Actual, provider);
    let assigned_spec = Spec::new(Unit::Bytes, MeasurementKind::Assigned, provider);

    let assigned = positive(
        kib(assigned_spec.read(entry, "guestTotalMemory")),
        "which no guest can be given",
    );

    let (guest_cpu, host_cpu, guest_memory_used, host_memory_used) = if state == RunState::Running {
        (
            cpu.read(entry, "guestCpuPercent"),
            cpu.read(entry, "hostCpuPercent"),
            guest_memory(kib(actual.read(entry, "guestUsedMemory")), &assigned),
            positive(
                kib(actual.read(entry, "hostUsedMemory")),
                "which a running guest cannot hold",
            ),
        )
    } else {
        let note = format!("VM is {}; there is no use to measure", state.as_str());
        (
            cpu.unknown(Availability::Unavailable, note.clone()),
            cpu.unknown(Availability::Unavailable, note.clone()),
            actual.unknown(Availability::Unavailable, note.clone()),
            actual.unknown(Availability::Unavailable, note),
        )
    };

    Some(VmTelemetry {
        id: id.to_owned(),
        display_name: text(entry, "virDisplayName").to_owned(),
        state,
        guest_cpu,
        host_cpu,
        guest_memory_used,
        guest_memory_assigned: assigned,
        host_memory_used,
    })
}

/// Guest memory use, which UGOS sometimes reports as the assignment itself.
fn guest_memory(used: Measurement, assigned: &Measurement) -> Measurement {
    let mut used = positive(used, "which a running guest cannot use");
    if used.current().is_some() && used.current() == assigned.current() {
        used.kind = MeasurementKind::Assigned;
        used.note = Some(
            "equals the assigned memory: likely the assignment, not use measured in the guest"
                .into(),
        );
    }
    used
}

// Missing and repeated identities cannot establish unique workload rows.
fn identified<'a>(entries: &'a [Value], key: &str) -> Vec<&'a Value> {
    let mut counts = HashMap::new();
    for entry in entries {
        *counts.entry(text(entry, key)).or_insert(0_usize) += 1;
    }
    entries
        .iter()
        .filter(|entry| {
            let id = text(entry, key);
            !id.trim().is_empty() && counts.get(id) == Some(&1)
        })
        .collect()
}

fn identity_health(
    provider: Provider,
    reading: &Reading,
    total: usize,
    kept: usize,
) -> ProviderHealth {
    let mut result = health(provider, reading, Ok(Some(kept)));
    if kept < total {
        result.availability = Availability::Error;
        result.note = Some(format!(
            "{} entries without an id or with duplicate ids left out",
            total - kept
        ));
    }
    result
}

fn bounded_bytes(spec: Spec, entry: &Value, key: &str, total: &Measurement) -> Measurement {
    let value = spec.read(entry, key);
    if let Some((part, capacity)) = value
        .current()
        .and_then(Number::as_i64)
        .zip(total.current().and_then(Number::as_i64))
        && part > capacity
    {
        return spec.unknown(Availability::Error, format!("`{key}` exceeds capacity"));
    }
    value
}

fn pools(reading: &Reading) -> (Vec<PoolCapacity>, ProviderHealth) {
    let provider = Provider::StoragePools;
    let entries = match body(reading).and_then(|object| list(object, "result")) {
        Ok(entries) => entries,
        Err(failure) => return (Vec::new(), health(provider, reading, Err(failure))),
    };
    let bytes = Spec::new(Unit::Bytes, MeasurementKind::Actual, provider);
    let percent = Spec::new(Unit::Percent, MeasurementKind::Derived, provider);
    let pools: Vec<PoolCapacity> = identified(entries, "name")
        .into_iter()
        .map(|entry| {
            let total = positive(bytes.read(entry, "total"), "so the pool has no capacity");
            let used = bounded_bytes(bytes, entry, "used", &total);
            let free = bounded_bytes(bytes, entry, "free", &total);
            let used_percent = ratio_percent(&used, &total, percent);
            PoolCapacity {
                id: text(entry, "name").to_owned(),
                status_code: entry.get("status").and_then(Value::as_i64),
                total,
                used,
                free,
                used_percent,
            }
        })
        .collect();
    let entry = identity_health(provider, reading, entries.len(), pools.len());
    (pools, entry)
}

fn volumes(reading: &Reading) -> (Vec<VolumeCapacity>, ProviderHealth) {
    let provider = Provider::StorageVolumes;
    let entries = match body(reading).and_then(|object| list(object, "result")) {
        Ok(entries) => entries,
        Err(failure) => return (Vec::new(), health(provider, reading, Err(failure))),
    };
    let bytes = Spec::new(Unit::Bytes, MeasurementKind::Actual, provider);
    let percent = Spec::new(Unit::Percent, MeasurementKind::Derived, provider);
    let setting = Spec::new(Unit::Percent, MeasurementKind::Configured, provider);
    let volumes: Vec<VolumeCapacity> = identified(entries, "name")
        .into_iter()
        .map(|entry| {
            let total = positive(bytes.read(entry, "total"), "so the volume has no capacity");
            let available = bounded_bytes(bytes, entry, "available", &total);
            let free_percent = ratio_percent(&available, &total, percent);
            let alert_percent = setting.read(entry, "space_alert_percent");
            // Compare before rounding the percentage for display.
            let low_space = available
                .current()
                .and_then(Number::as_f64)
                .zip(total.current().and_then(Number::as_f64))
                .zip(alert_percent.current().and_then(Number::as_f64))
                .filter(|(_, alert)| *alert > 0.0)
                .map(|((free, capacity), alert)| free * 100.0 < alert * capacity);
            let pool = text(entry, "poolname");
            VolumeCapacity {
                id: text(entry, "name").to_owned(),
                pool: (!pool.is_empty()).then(|| pool.to_owned()),
                total,
                available,
                free_percent,
                alert_percent,
                low_space,
            }
        })
        .collect();
    let entry = identity_health(provider, reading, entries.len(), volumes.len());
    (volumes, entry)
}

fn containers(
    list_reading: &Reading,
    stats_reading: &Reading,
) -> (Vec<ContainerTelemetry>, ProviderHealth, ProviderHealth) {
    let stats_outcome = body(stats_reading).and_then(|object| list(object, "result"));
    let mut stats_health = health(
        Provider::DockerContainerStats,
        stats_reading,
        stats_outcome
            .as_ref()
            .map(|s| Some(s.len()))
            .map_err(Clone::clone),
    );

    let object = match body(list_reading) {
        Ok(object) => object,
        Err(failure) => {
            let entry = health(Provider::DockerContainers, list_reading, Err(failure));
            return (Vec::new(), entry, stats_health);
        }
    };
    let entries = match list(object, "result") {
        Ok(entries) => entries,
        Err(failure) => {
            let entry = health(Provider::DockerContainers, list_reading, Err(failure));
            return (Vec::new(), entry, stats_health);
        }
    };

    let mut by_id = HashMap::new();
    if let Ok(stats) = stats_outcome {
        for sample in stats {
            let id = text(sample, "containerId");
            if id.is_empty() || by_id.insert(id, sample).is_some() {
                let failure = malformed("missing or duplicate container statistics id");
                stats_health = health(Provider::DockerContainerStats, stats_reading, Err(failure));
                by_id.clear();
                break;
            }
        }
    }
    let malformed_stats = (stats_health.availability == Availability::Error)
        .then(|| malformed("unusable container statistics"));
    let failure = stats_outcome.as_ref().err().or(malformed_stats.as_ref());

    let containers: Vec<ContainerTelemetry> = identified(entries, "containerId")
        .into_iter()
        .map(|entry| container(entry, failure, &by_id))
        .collect();

    let mut entry = identity_health(
        Provider::DockerContainers,
        list_reading,
        entries.len(),
        containers.len(),
    );
    if entry.availability == Availability::Ok
        && let Some(total) = object.get("total").and_then(Value::as_u64)
        && usize::try_from(total).is_ok_and(|t| t > entries.len())
    {
        entry.availability = Availability::Unavailable;
        entry.note = Some(format!("only the first {} of {total}", entries.len()));
    }
    (containers, entry, stats_health)
}

fn container(
    entry: &Value,
    stats_failure: Option<&Failure>,
    by_id: &HashMap<&str, &Value>,
) -> ContainerTelemetry {
    let provider = Provider::DockerContainerStats;
    let cpu_spec = Spec::cpu(provider, CpuBasis::Unverified);
    let mem_spec = Spec::new(Unit::Bytes, MeasurementKind::Actual, provider);
    let id = text(entry, "containerId");
    let state = run_state(text(entry, "status"), &["exited", "created", "dead"]);

    let (cpu, memory_used) = if state != RunState::Running {
        let note = format!(
            "container is {}; there is no use to measure",
            state.as_str()
        );
        (
            cpu_spec.unknown(Availability::Unavailable, note.clone()),
            mem_spec.unknown(Availability::Unavailable, note),
        )
    } else if let Some((availability, note)) = stats_failure {
        (
            cpu_spec.unknown(*availability, note.clone()),
            mem_spec.unknown(*availability, note.clone()),
        )
    } else if let Some(stats) = by_id.get(id) {
        if stats.get("status").is_some() && text(stats, "status") != "running" {
            let note = "container state changed during collection";
            return ContainerTelemetry {
                id: id.into(),
                display_name: text(entry, "name").into(),
                state,
                cpu: cpu_spec.unknown(Availability::Unavailable, note),
                memory_used: mem_spec.unknown(Availability::Unavailable, note),
            };
        }
        (
            cpu_spec.read(stats, "cpuUsage"),
            positive(
                mem_spec.read(stats, "memUsage"),
                "which a running container cannot use",
            ),
        )
    } else {
        let note = "UGOS has no figures for it";
        (
            cpu_spec.unknown(Availability::Unavailable, note),
            mem_spec.unknown(Availability::Unavailable, note),
        )
    };

    ContainerTelemetry {
        id: id.to_owned(),
        display_name: text(entry, "name").to_owned(),
        state,
        cpu,
        memory_used,
    }
}
