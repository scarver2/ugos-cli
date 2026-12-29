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
  "vm_overhead_mib": 512,
  "service_storage_mib": 1024,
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
| `vm_overhead_mib` | Memory added to every VM's for what it takes on the NAS beyond its guest |
| `service_storage_mib` | Storage added for every Compose service, for its logs and the files it writes outside a volume. At least 32 |
| `credit_running_vms` | Whether memory a running VM is reported to hold is not expected again. Off unless set. Set it only after that figure was verified on this NAS |
| `volumes` | The most storage everything managed may be given on each volume, in MiB. A volume not listed takes nothing |
| `compose_volume` | The volume the Docker app keeps named volumes on. The guard cannot look this up |
| `max_age_seconds` | The oldest reading accepted, 1 to 300. Default 120 |

## The two checks

**1. The budget.** Everything on record, of every owner, running or not, plus
the new request must fit the limits, on every volume that anything is on.

**2. The headroom.** The reserves must stay free even if everything on record
grows to all it was given:

- **Memory:** the lower of what the KVM app and the task manager report as
  available. Memory that running VMs and containers already hold is expected a
  second time, which errs towards refusing. `credit_running_vms` changes that
  for VMs, up to what each was given.
- **Storage:** checked on every volume that anything is on, not only the one the
  request is for. The guard does not know how much is already written, so it
  expects all of it. This also errs towards refusing.
- **CPU** has a budget but no live check, so the budget does not promise that the
  CPU is free.

A reading that is missing, malformed, too old or from the future refuses the
request, and so does a figure that was not measured. Without the KVM app, which
reports the host's memory, nothing can grow.

**Both checks run twice:** before the guard records its intent, and again with
new readings right before the call is sent. A refusal at either point is known
to have sent nothing, so nothing has to be reconciled. It does not say how much
others hold.

## What is recorded

The ownership record keeps what each resource was given, under `reservations`.
It is written before the NAS is asked for anything.

- **Unresolved requests keep their room** until an operator reconciles them.
- **An update needs room for both revisions** until the new one is proven. After
  that only the new one counts.
- **A VM is given its disk once for itself and once for every snapshot it may
  hold** (`max_snapshots_per_vm`), because a snapshot can come to be as large as
  the disk. If that setting is raised later, VMs made before get no more
  snapshots or reverts until it is lowered again.
- **Volumes of a removed project keep their room,** under `left_behind`, because
  the guard never deletes them. An operator who has made sure that a volume is
  gone takes its entry out by hand.
- **Editing a template changes nothing** for what was already made from it.
- **A resource or an unresolved update without a reservation,** from a guard
  before this one, stops all growth until it is removed or reconciled.

## What it does not cover

- **Other work on the NAS.** It shows only as less memory and storage available.
  If it grows after a check, the reserves have to absorb it.
- **Images.** They are in no reservation.
- **Sizes that Docker does not enforce.** That is a named volume's size, and what
  a container writes outside its volumes. `service_storage_mib` sets room aside
  but does not stop a container from writing more. Only logs are capped, at
  three files of 10 MB for each container.

## Before live use

The offline tests use made-up readings. These need a real NAS:

- the memory and storage figures match what the NAS's own tools show, and the
  two memory sources agree;
- the memory UGOS reports a VM to hold on the host is really taken from what it
  reports as available. Until then `credit_running_vms` stays off;
- `vm_overhead_mib` and `service_storage_mib` cover what is really used, and
  something acceptable limits what a container writes outside its volumes;
- `compose_volume` is where named volumes really are;
- all readings arrive within the guard's time limits;
- the limits come from a measured baseline.
