# Diagnostics (`doctor`) and runbooks

`ugos-cli doctor` and the MCP tool `ugos_doctor` produce the same report: what
the NAS is, what is known to work on it, and a list of checks. It reads only.
It never writes, restarts a service, changes an account, installs anything,
repairs a permission or touches the network, and a next step in the report is
advice for a person to weigh, not something the tool will do.

```bash
ugos-cli doctor            # tables
ugos-cli -o json doctor    # the JSON the MCP tool returns
```

## What it reads

Only these GET requests, each of which an existing read command already sends.
`ops::doctor::READS` is the list, and a test against the fake NAS fails if the
report sends anything else, any other method, or a request body.

| Endpoint | Also read by |
|----------|--------------|
| `sysinfo/machine/common` | `system info`, `system about` |
| `kvm/manager/ShowNativeInfo` | `info` |
| `kvm/manager/ShowOverview` | `overview` |
| `kvm/storage/ShowLocalStorageList` | `storage list` |
| `kvm/manager/ShowLocalVirtualMachine` (at most 32 VMs) | `vm show` |
| `docker/view/GetEngineStatus` | `docker status` |
| `terminal/get` | `terminal show` |
| `network/iface/list` | `net list` |
| `network/general/get` | `net general` |
| `sysinfo/collect/getInfo` | `system ports` |

The report leaves out the serial number, the NAS name, the owner, addresses
and MAC addresses. VM disks appear as metadata only: device, bus, size, the
format implied by the file name, and the longest matching KVM mount prefix.
These hints cannot verify disk metadata or the backing chain. Missing disk
details or an unknown extension prevent a pass.
A disk's `volume` is null if storage could not be read and empty if no volume
matched. The report counts VMs beyond the 32-detail limit in `omitted_vms`.
An incomplete disk check cannot pass.

## Reading a finding

Every finding has a `status`, an `evidence` class, the time it was observed,
a one-line `detail`, and where relevant what was `missing` and a `next_step`.

| Status | Meaning |
|--------|---------|
| `pass` | The check ran and what it looks for is in order. |
| `warn` | The check ran and found something worth a look, not a fault. |
| `fail` | The check ran and found a fault. |
| `unavailable` | The check could not run: UGOS refused the read (code 1008, usually a standard account), the app is not installed (9404), or the UGOS API does not expose what the check needs. `missing` names the privilege or prerequisite. |
| `unknown` | The check ran, but what it saw does not settle the question. |
| `not_applicable` | The check does not apply to this NAS, e.g. SSH is off. |

`fail` and `unavailable` are kept apart on purpose. A refused read is a
reportable result, not a fault of the NAS and not a reason to try with more
access than the owner gave.

| Evidence | Meaning |
|----------|---------|
| `observed` | Read from this NAS in this run. |
| `source_derived` | Expected from this project's code, tests or validated devices, or from OpenSSH's documented behaviour. Not seen on this NAS. |
| `community_claim` | Reported by a third party and not validated by this project. |

Capabilities are `supported`, `unsupported` or `unknown`. Only a read of the
thing itself counts: a working machine-info call says nothing about the Docker
app, and no read shows that a change is allowed, so `kvm.change` and
`docker.change` stay `unknown` until someone tries them on something
disposable. `kvm.run_vm` is `supported` only when a VM is seen running.

## The checks

| Check | Evaluable through the API | Notes |
|-------|---------------------------|-------|
| `system.identity` | yes | Model and firmware build. |
| `firmware.validated` | yes, against the table below | `pass` only for a model and build this project ran against; otherwise `unknown`, never `fail`. |
| `firmware.channel` | yes | A beta build is a `warn`. |
| `model.notes` | yes | Notes are shown only for the model they were written about. |
| `kvm.app` | yes | `unavailable` without the Virtual Machine app. |
| `kvm.storage` | yes | A `warn` when no volume is added to KVM. |
| `kvm.capacity` | yes | A `warn` below 1 GiB of free host memory. |
| `kvm.vm_disks` | yes | A `warn` for a disk without a matching KVM mount prefix. The format comes from the file name, not the file header. |
| `docker.engine` | yes | `fail` when the engine is not `online` or its service errs. |
| `ssh.service` | yes | SSH on or off, port, local network only. |
| `ssh.key_permissions` | no | `not_applicable` with SSH off; otherwise `unavailable`. See below. |
| `ssh.access_policy` | no | Whether a forced-command policy applies lives in the sshd configuration, which the API does not expose. |
| `tailscale.dns` | partly | `not_applicable` when no Tailscale interface or service is visible; `unknown` when it is. See below. |
| `recovery.readiness` | no | Always `unavailable`: it rests on records the owner keeps. See the checklist. |

## Pinned references

The checks and the runbook entries below were written against these
revisions. Read them as leads, not as facts about a given NAS.

| Source | Revision | Evidence |
|--------|----------|----------|
| This project, README "Tested Devices" | `023e0b2` | `source_derived` |
| [ln-12/UGOS_scripts](https://github.com/ln-12/UGOS_scripts) (SSH key permissions, Tailscale DNS) | `16c3536caa653ec95ad6e8f7e9c8538de4c790e7` | `community_claim` |
| [TheLinuxGuy/ugreen-nas](https://github.com/TheLinuxGuy/ugreen-nas) (DXP6800 Pro hardware and recovery notes) | `e5fd0e5a8d9ef1217f8933d56df7bd0844b2d623` | `community_claim` |

## Models and firmware

Each entry keeps three things apart: what someone else reported, what follows
from source, and what this project validated. An entry for one model is never
applied to another.

### DXP480T Plus

- **Validated by this project:** UGOS 1.14.1.0107, 1.18.1.0098, 1.20.0.0142
  and 1.21.1.0016 (README at `023e0b2`; what was and was not run is listed
  there). `firmware.validated` passes for exactly these builds.
- **Source-derived:** UGOS moves fields between builds, so another build is
  `unknown` until it is run.
- **Community claims:** none recorded.

### DXP4800 Plus

- **Validated by this project:** nothing.
- **Community claims:** reported working on 1.14.x (README at `023e0b2`,
  "not verified here"); `firmware.validated` reports such a build as
  `unknown` with `community_claim`. The helper scripts in ln-12/UGOS_scripts
  were written on this model; they describe SSH key permissions being reset
  and a DNS conflict with Tailscale (both below).
- **Source-derived:** none beyond the general SSH rules below.

### DXP6800 Pro

- **Validated by this project:** nothing.
- **Community claims** (TheLinuxGuy/ugreen-nas, observations dated mid-2024):
  the NVMe slots and the PCIe slot run at different link widths, the internal
  drive that holds UGOS is the slowest; the system drive was copied to another
  drive with a third-party disk-imaging tool; the firmware setup and boot menu
  have keyboard shortcuts; under a third-party operating system, adding or
  removing an NVMe drive renamed the network interfaces.
- **Source-derived:** none.
- None of this is applied to another model, and none of it is a reason to
  open the case, enter the firmware setup or image a drive. Confirm on the
  unit in question first.

### Any other model

`firmware.validated` is `unknown` and `model.notes` is `not_applicable`. A
report with the model and build in an issue is welcome.

## SSH key permissions

**Claim:** after a reboot or a change in the UGOS web UI, the modes of the home
folder, `~/.ssh` or `authorized_keys` change and the key is refused
(ln-12/UGOS_scripts, `community_claim`). The community answer is a script and a
system service that put the modes back whenever they change. This project
does not install or recommend such a service.

**Source-derived:** OpenSSH with `StrictModes`, its default, refuses a key when
any of the three can be written by the group or others, or belongs to someone
other than the account or root.

**What `doctor` can do:** the UGOS API has no call for file modes, and this
client has no SSH access by design, so with SSH on the check is
`unavailable`. If a person collects the metadata themselves, only modes and
owners, `ugos_client::ops::doctor::ssh::key_permissions` judges it:

| Result | When |
|--------|------|
| `fail` | group- or other-writable, or owned by neither the account nor root |
| `warn` | `~/.ssh` or `authorized_keys` readable by others: accepted, but looser than `700`/`600` |
| `pass` | neither |
| `unavailable` | a path was not given |

Collect `stat -c '%a %U'` of the three paths and nothing else: never the key
files' content, never a listing of the home folder.

**Fix only a verified failure.** Get owner approval and record the current
owners and modes for rollback. For incorrect ownership, restore the intended
account or root as owner. Changing permissions alone cannot fix ownership.
For unsafe modes, set the home folder and `~/.ssh` to `700` and
`authorized_keys` to `600`. If the modes
drift again, report it with the UGOS build rather than adding a monitor.

## Tailscale and DNS

**Claim:** after starting Tailscale, the NAS could not resolve names, because
Tailscale replaced the resolver file UGOS uses; restarting Tailscale with its
DNS handling switched off helped (ln-12/UGOS_scripts, `community_claim`).

**What `doctor` can do:** it sees whether a Tailscale interface or service is
listed, and the DNS servers UGOS is set to. It cannot see the resolver file,
so with Tailscale present the result is `unknown`, and without it
`not_applicable`. A refused read of the interfaces, services or DNS settings
is `unavailable`.

**Verify before anything else:** on the NAS, try to resolve a public name and
a local one. If both work there is nothing to fix.

**Fix, only for a reproduced failure:** a change to how Tailscale handles DNS
is a network change. It needs the owner's approval, a moment when losing the
connection is acceptable, another way in, and the previous setting written
down so it can be put back. This project does not install Tailscale, rewrite
DNS or change the firewall.

## Recovery readiness checklist

`recovery.readiness` is always `unavailable`, because what it asks is not in
the UGOS API. Go through these with the owner. None of them starts an image,
a firmware change, a change in the firmware setup or a restore, and a backup
that exists is not proof that it restores.

- Is there a configuration backup (`backup save`) newer than the last change
  that matters, kept off the NAS?
- Is there a data backup off the NAS, and when was a restore from it last
  tested, to where, and by whom?
- Is there console access (screen and keyboard, or another out-of-band way) if
  the network configuration is lost?
- Is the firmware build recorded, and is it known whether a downgrade is
  possible for this model?
- For the system drive: is there an owner-kept image, and was it ever
  restored? If not, it is untested.
- Who may approve a restore, and what is the way back if it goes wrong?
