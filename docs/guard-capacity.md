# What the NAS can carry for everyone together

Quotas are per owner. Every owner can keep to its own while all of them together
run the NAS short. So before the guard creates, starts, updates, snapshots or
reverts anything, it also checks the total. It does this under the same lock as
the action itself, so two requests can never both take the last room.

**No limits configured means no growth.** Stopping, reading and removing need
neither limits nor readings.

## Settings

`capacity` is a section of the guard's configuration, beside `vm` and `compose`.
These numbers only show the format:

```json
"capacity": {
  "max_memory_mib": 8192,
  "max_cpu_millis": 6000,
  "memory_reserve_mib": 8192,
  "free_percent": 20,
  "compose_volume": "volume1",
  "volumes": {"volume1": 200000},
  "max_age_seconds": 120
}
```

| Setting | Meaning |
|---|---|
| `max_memory_mib`, `max_cpu_millis` | The most memory and CPU everything managed may be given together. One vCPU counts as 1000 |
| `memory_reserve_mib` | Memory that must stay available on the NAS |
| `free_percent` | The share of each volume that must stay free |
| `volumes` | The most storage everything managed may be given on each volume, in MiB. A volume not listed takes nothing |
| `compose_volume` | The volume the Docker app keeps named volumes on. The guard cannot look this up |
| `max_age_seconds` | The oldest reading accepted, 1 to 300. Default 120 |

## The two checks

**1. The budget.** Everything on record, of every owner, running or not, plus
the new request must fit the limits.

**2. The headroom.** The reserves must stay free even if everything on record
grows to all it was given:

- **Memory:** the lower of what the KVM app and the task manager report as
  available. A running VM's memory is not expected a second time, up to what the
  VM was given. Containers get no such credit, because their reported use may
  include cache that the NAS counts as available.
- **Storage:** all of it is still expected, since the guard does not know how
  much is already written. This counts written data twice and errs towards
  refusing.
- **CPU** has a budget but no live check. A busy CPU slows things down and does
  not break them.

A reading that is missing, malformed or too old refuses the request. So without
the KVM app, which reports the host's memory, nothing can grow.

A refusal comes before the guard writes an intent or sends anything, so nothing
has to be reconciled. It does not say how much others hold.

## What is recorded

The ownership record keeps what each resource was given, under `reservations`.
It is written before the NAS is asked for anything.

- **Unresolved requests keep their room** until an operator reconciles them.
- **An update needs room for both revisions** until the new one is proven. After
  that only the new one counts.
- **A VM is given its disk once for itself and once for every snapshot it may
  hold** (`max_snapshots_per_vm`), because a snapshot can come to be as large as
  the disk. Raise that setting only while no VM exists.
- **Editing a template changes nothing** for what was already made from it.
- **A resource without a reservation,** from a guard before this one, stops all
  growth until it is removed or reconciled.

## What it does not cover

- **Other work on the NAS.** It shows only as less memory and storage available.
  If it grows after a check, the reserves have to absorb it.
- **Images, container logs and files written outside a volume.** They are in no
  reservation. Docker does not enforce the size of a named volume either.
- **A VM's own overhead** beyond the memory it was given.

## Before live use

The offline tests use made-up readings. These need a real NAS:

- the memory and storage figures match what the NAS's own tools show, and the
  two memory sources agree;
- the memory UGOS reports a VM to hold on the host is really taken from what it
  reports as available. If not, the credit for running VMs is wrong;
- `compose_volume` is where named volumes really are;
- all readings arrive within the guard's time limits;
- the limits come from a measured baseline.
