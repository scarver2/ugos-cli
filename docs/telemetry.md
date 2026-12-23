# Capacity telemetry

`ugos-cli system capacity` and the MCP tool `ugos_system_capacity` answer one
question: does another VM or container still fit, and how sure can the answer
be? Every figure carries its unit, the UGOS endpoint it came from, how old it
is where UGOS says, what kind of figure it is, and whether it could be read.

This page records what already existed, what was missing, what the UGOS API
cannot give, and why no second collector was added.

## Revisions reviewed

| Source | Revision |
|--------|----------|
| ugos-cli | `023e0b2` (release 0.29.0) |
| RCooLeR/UgosBridge, `bridge/README.md` and `bridge/docs/data-collection.md` | `a5a32f6eec61c2a0d8621c3e52f58e26e42dc48f` |

The UgosBridge statements below are what its documentation says at that
revision, not measurements on any NAS.

## What existed, what was missing

Read from the source at `023e0b2`. "CLI" and "MCP" say where a figure could be
read before this change.

| Figure | Before | Gap | After |
|--------|--------|-----|-------|
| Host CPU in percent | CLI `system stat` (`taskmgr/stat/overview`), CLI `overview`, both `docker overview` | The sample time UGOS sends was never shown or checked; what 100 % means was not stated; no MCP tool read the task manager | `host.cpu_used`: whole-host basis, `sampled_at`, `age_seconds`, `stale` past a threshold |
| Host memory total and used | CLI `overview` (`kvm/manager/ShowOverview`), CLI `info`, MCP `ugos_host_info` (total only), both `docker overview` | No available figure; a missing field read as 0 | `host.memory_total`, `memory_used`, `memory_used_by_vms`, and `memory_available` derived from two current figures only |
| Host memory available in the kernel's sense (including reclaimable cache) | — | — | **Not available** through the UGOS API. Whether UGOS counts page cache as used is not verified, and the derived figure says so |
| Storage pressure | CLI and MCP `pool list`, `volume list` (raw bytes); CLI `storage df` (KVM space per VM) | No percentages, and the volume's own alert threshold was not compared | Per pool `used_percent`; per volume `free_percent`, `alert_percent` (configured) and `low_space` |
| VM CPU and memory | CLI `vm list` and `overview`, MCP `ugos_vm_list`, all raw | Memory in KiB; a stopped guest reads 0, the same as a failed reading; nothing said whether guest memory was measured or merely assigned | Per VM by UUID: bytes, `stopped` state with `unavailable` use, `assigned` memory kept apart from `actual` use, and use equal to the assignment labelled `assigned` |
| Will a VM of a given size fit | `CheckResource` helps diagnose a failed VM create or start | — | Unchanged |
| VM disk and network counters, CPU time, balloon detail | `vm list` carries upload and download rates only | — | **Not available** through the UGOS API |
| Container CPU and memory | CLI `docker ps`, MCP `ugos_docker_ps` (`ShowContainerDetailListV2`) | The CLI table shows `-` for a stopped container, but its JSON carries 0 | Per container by id: stopped, unmeasured and failed are distinct |
| Container limits, throttling, OOM, cgroup detail | — | — | **Not available** through the UGOS API |
| Collection health | — | A command failed as a whole, or a missing field became a default | `providers`: one entry per endpoint with `availability`, `observed_at`, record count and a reason |
| Processes, services, disk and network I/O, fans, temperatures | `system processes`, `system services`, `system stat`, `hw` | Out of scope | Unchanged |

Existing commands and their output are unchanged. Some CLI reads still have no
MCP tool (`overview`, `system stat`, `system processes`, `system services`,
`storage df`); `ugos_system_capacity` covers the capacity part of them.

## The contract

`schema_version` is 1. Adding a field keeps it; changing a field's meaning or
removing one raises it.

A **measurement** is:

| Field | Meaning |
|-------|---------|
| `value` | The number, or `null`. A value that is not known is never 0 |
| `unit` | `bytes` or `percent`. KiB from the KVM app are converted |
| `kind` | `actual` (measured use), `assigned` (given to a guest), `configured` (a setting), `derived` (computed from other figures of the snapshot) |
| `cpu_basis` | CPU only. `whole_host`: 100 is every host core busy. `unverified`: UGOS does not say, and it has not been checked on hardware |
| `provider` | The endpoint, such as `kvm/manager/ShowOverview` |
| `availability` | `ok`, `stale`, `unavailable`, `denied`, `unsupported` or `error` |
| `sampled_at`, `age_seconds` | When UGOS stamped the sample, and how long before the answer arrived. `null` where UGOS does not stamp |
| `note` | Why a value is missing, or what to keep in mind |

The availability states:

- `ok`: read, and fresh as far as can be told.
- `stale`: the sample is older than `stale_after_seconds` (default 120). The
  value is kept, but it is not current and nothing is derived from it. The age
  is the client's clock minus the NAS's, so skew counts; a sample further in
  the future than the threshold is stale too.
- `unavailable`: the source answered but has nothing to measure. A stopped VM
  or container, a running guest reporting 0 memory, a container UGOS has no
  figures for.
- `denied`: UGOS code 1008, or the session was refused.
- `unsupported`: the app is not installed (code 9404), or the firmware did not
  send the field.
- `error`: the request failed, or the answer was not the expected shape.

Rules the snapshot keeps:

- Unknown is `null`, never 0, in JSON and in the table (`-`).
- A stopped guest is `unavailable` with a note; its provider stays `ok`. A
  failed request makes the provider and every figure from it non-`ok`.
- Assigned memory is labelled `assigned` and is never part of a derived free
  figure. When UGOS reports guest use equal to the assignment, the figure is
  labelled `assigned`, because that is likely what it is.
- Derived figures are computed only from `ok` inputs.
- Resources are keyed by the id UGOS uses: the VM UUID, the container id, the
  pool and volume name. Display names are labels for people, not identity, and
  entries without an id are left out and counted.
- The schema carries no command lines, serial numbers, mount or device paths,
  addresses, tokens or credentials. Error notes never quote the error text,
  which can name the host.

Freshness is only known where UGOS stamps a sample, which today is the task
manager. The other figures are as of their provider's `observed_at`.

The same function produces the CLI's `-o json` and the MCP answer, and tests
in both crates check that.

## UgosBridge

UgosBridge is a separate exporter that runs as a container on the NAS and
publishes Prometheus metrics, two JSON endpoints and MQTT. Its documentation,
at the revision above, says:

- Container figures come straight from the Docker Engine API over the Docker
  socket. It warns that mounting the socket read only still grants API access
  equivalent to root on the host.
- Host figures come from the host's procfs and sysfs mounted into the
  container, filesystem figures from mounted volumes, VM figures from `virsh`
  against the libvirt socket. VM collection is best effort and is skipped
  without failing the rest.
- VM memory use is measured guest memory when libvirt has balloon statistics,
  and otherwise falls back to the assigned amount. Stopped VMs report a use of
  0, with assigned and maximum memory still given separately.
- Its HTTP endpoint is unauthenticated and meant for a trusted network.
- `/healthz` shows that the process is alive, not that collection worked; it
  points to its own up metric and collection timestamps for that.

## Decision

- **Adopt** the small native contract above. It answers the capacity question
  through the API the CLI and MCP server already authenticate against, with no
  new process, listener or mount.
- **Reuse** three ideas from UgosBridge's documentation: keep measured guest
  memory apart from assigned memory; collect per source so one failing source
  does not hide the others; judge health by what was collected and when, not
  by whether something answered.
- **Defer** consuming UgosBridge or adding any other backend. It needs the
  Docker socket (root-equivalent authority), host procfs, sysfs and the
  libvirt socket mounted into a container, and serves an unauthenticated
  endpoint whose liveness check says nothing about collection. What it adds
  over the UGOS API (kernel available memory, balloon detail, cgroup detail,
  per-VM I/O counters) is not needed for the current development and test
  capacity decisions. Revisit only for a demonstrated need, with an
  owner-approved pilot, access restrictions enforced outside the application,
  and measured overhead.

## Benefit and cost

Benefit: one read-only call says what fits and how much of the answer is
known. The MCP server gains host CPU, host memory and storage pressure, which
it could not read before, and a model can tell `unknown` from `0`.

Cost: one module in `ugos-client` with its tests, a CLI command and an MCP
tool. It reads six endpoints the client already wraps. Firmware that drops or
renames a field shows up as `unsupported` instead of a silent zero, which is
cheaper to notice. The `cpu_basis` of per-VM and per-container CPU, and
whether UGOS counts page cache as used memory, still need a check on hardware.

Overhead: each call makes six sequential HTTP requests. The CPU, memory and
I/O cost on the NAS has not been measured.

## Guarded reads

The guard keeps host and storage capacity visible to principals authorized
for the host snapshot. It limits workload rows to owned, unprotected VMs
and Compose containers identified by their recorded NAS IDs. A pending
reservation or a legacy project name cannot establish a match. The response
uses guard VM IDs and recorded container names and suppresses workload
record counts. Diagnostics applies the same VM scope before fetching disk
details. Direct CLI and MCP capacity reports retain the NAS identifiers.

A guarded report allows two seconds for sign-in and six seconds for
collection, with a one-second limit per read. Failed or timed-out reads
leave other results intact. The guard keeps the ownership lock throughout
collection. Slow providers may leave later checks unavailable. These limits
apply to NAS requests and exclude local state loading and output time.

An invalid timestamp, negative reading, fractional byte count or impossible
storage value cannot establish spare capacity. A missing VM list does not
invalidate independent host memory readings. The alert comparison uses
the full free-space ratio before rounding. Conflicting container states
between inventory and statistics leave usage unavailable.
