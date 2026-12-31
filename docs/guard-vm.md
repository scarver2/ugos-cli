# ugos-guard: VM lifecycle

`ugos-guard` can create, run, snapshot, revert and retire disposable KVM
guests on a UGOS NAS, for principals the policy allows, from templates the
operator approved, within quotas the operator set. This page describes how.
[`guard.md`](guard.md) describes the request, policy, ownership and audit
contract this sits behind.

> **Live use needs separate owner approval.** Everything here is proven only
> offline, against a scripted NAS. Turning on `vm.enabled` on a real NAS,
> creating the first guest, or changing a guest on real hardware is a
> separate decision for the NAS owner, made after the evidence listed under
> [What still needs live evidence](#what-still-needs-live-evidence) exists.
> Nothing in this repository grants it.

## Actions

| Action | Class | What happens |
|---|---|---|
| `vm.create` `{template}` | create | A new guest from an approved template. |
| `vm.start` | operate | Power on. A running guest is left alone. |
| `vm.stop` `{force}` | operate | Graceful shutdown, or with `force` pull the plug. A stopped guest is left alone. |
| `vm.snapshot` | operate | UGOS takes and names a snapshot. |
| `vm.revert` `{snapshot}` | destroy | Back to one of this guest's snapshots. |
| `vm.retire` | destroy | Force off if running, delete, and drop it from the ownership record. |

The resource is `{"kind": "vm", "id": "<canonical id>"}`. Which roles may use
which action is the policy's business (see `guard.md`); by default snapshot
and revert need `resource_manager`.

## Approved templates

A request for `vm.create` carries exactly one parameter, the template id.
`VmCreate` rejects unknown fields, so an image path, a memory size, a USB
device, a PCI address, a CPU mode, an extra disk or a storage volume in the
request fails to parse and nothing reaches the NAS.

Everything else comes from the operator's configuration:

```json
{
  "enabled": false,
  "name_prefix": "guard-",
  "host_arch": "x86_64",
  "max_snapshots_per_vm": 3,
  "revert_snapshot_first": true,
  "templates": {
    "linux-small": {
      "source": { "image": "example-linux-netinst" },
      "arch": "x86_64",
      "system_type": "linux",
      "boot": "uefi",
      "vcpus": 2,
      "memory_mib": 2048,
      "disk_gib": 20,
      "disk_bus": "virtio",
      "network": "vnet-bridge0",
      "nic": "virtio",
      "storage": "volume1",
      "keyboard": "en-us",
      "provenance": "Vendor netinst ISO, checksum checked by the owner on upload"
    }
  },
  "quotas": {
    "worker-1": { "max_vms": 2, "max_vcpus": 4, "max_memory_mib": 4096, "max_disk_gib": 40 }
  }
}
```

The guard builds the `CreateVirtualMachine` body from nothing, field by
field, from the template. It never starts from a spec a caller, a file or
another VM supplied. The body always has:

- one new system disk of `disk_gib` on `storage`, with no path, so UGOS
  creates it; never an existing disk file;
- the template's registered image attached as a CD-ROM, with the file path
  read from the NAS's own image list at create time; the image must be a
  fully uploaded ISO and exactly one image may carry the name;
- one network card on the template's network, which must exist and be
  valid on the NAS; the MAC address is left for UGOS to generate;
- no USB controller or devices, no shared host directories, no autostart.

A second check, `spec::check_confined`, inspects the exact body before it is
sent and refuses it if any of those were ever widened. The template schema
has no field for passthrough, shared directories, extra disks, CPU mode or
autostart, so trying to configure one makes the configuration fail to load.

`TemplateSource` has one form today, a registered image. **Cloning an
existing template VM is not offered**: `ugos-client` wraps no clone or import
call whose behaviour has been verified on hardware, and attaching a
template's own disk file would share it rather than copy it. Adding a clone
source needs that call first, verified live.

### Architecture

The UGOS hosts this was written for run KVM on x86_64. `host_arch` must be
`x86_64`, and a template must declare the same `arch`; an `aarch64` template
is refused when the configuration is checked. Arm guests are not assumed to
be available, emulated or acceptable. The declared architecture is the
approver's statement about the image, not something the guard measured.

### Provenance

Each template states in `provenance` where its image came from and who
approved it. The text is returned in every `vm.create` result, so the
outcome receipt's request can be matched to what was instantiated. The guard
does not verify checksums or signatures of images; that is part of the
owner's approval when the image is uploaded.

## Names and ownership

A guest's UGOS display name is `name_prefix` followed by its canonical id,
for example `guard-dev-vm-1`. That makes guard-made guests easy to recognise
in the web UI. It does **not** make them managed: anyone with the web UI can
name a VM `guard-anything`. A guest is managed only because the guard
created it and wrote it into its ownership record, together with the
internal name (UUID) UGOS assigned, kept as `backend_id`.

Every later action:

1. reads the VM listing again;
2. finds exactly one VM whose internal name is the recorded `backend_id`;
3. checks it still carries the display name the guard gave it;
4. rejects another VM displayed under that UUID
5. uses UUID-only client calls. The display name is descriptive metadata.
   The client never resolves it again to choose a guest.

If the guest was deleted, replaced by another with the same display name, or
renamed, the action is refused with `conflict` and nothing is touched. The
record is kept, so a person can look before it is cleaned up.

`vm.create` is refused with `already_exists` when a VM displayed under the
wanted name (compared ignoring ASCII case) or with the wanted id as its
internal name exists, managed or not, so an unmanaged VM can never be adopted
by creating over it.

## Limits

- **Quotas, per principal:** VMs at once, total vCPUs, total memory and
  total disk. The guard records each guest's allocation at creation. Shrinking a
  template cannot free quota for existing guests. A missing allocation blocks
  new creates until the operator reconciles the record. A principal with no quota entry can create nothing. A
  managed guest whose template has since been removed from the
  configuration blocks further creates for its owner until it is retired,
  even when its original allocation is known.
- **Everyone together:** the total of all owners, and what the NAS has left, are
  checked before every create, start, snapshot and revert. This comes before
  the guard looks at the VM, so even a start of a running one can be refused. See
  [guard-capacity.md](guard-capacity.md).
- **Host memory:** before creating, UGOS's `CheckResource` is asked whether
  the host can back the guest's memory. Anything but "fits" refuses with
  `quota_exceeded`; UGOS itself would create the guest and only fail to start
  it.
- **Snapshots:** at most `max_snapshots_per_vm` per guest, counting the one a
  revert takes first. Snapshots are not separately owned: a snapshot belongs
  to a guest when UGOS lists it for that guest and its name carries that
  guest's UUID (`<uuid>_<timestamp>`). A revert to any other snapshot name is
  refused with `foreign_resource`.
- **Revert takes a snapshot first** unless `revert_snapshot_first` is turned
  off, so a revert can itself be undone.

## Receipts

Every request leaves receipts in the guard's audit log: `refused`, or
`intent` followed by `outcome`. A successful `vm.create` result names the
canonical id, the UGOS internal name, the display name, the template and its
provenance, architecture, sizes, network, and the principal's usage after
the create. Other results name the guest, its internal name, the action and
what changed. A failure's refusal says what was undone, if anything.

## Rollback and cleanup

Each VM mutation is dispatched once. A session expiry requires explicit
reconciliation before a new request because UGOS may have acted. While a
retirement marker remains, the guard refuses other mutations for that VM.
Only a fresh, authorized retirement request may reconcile the recorded ID.

- **Create failure.** A read-only preflight failure can release the reservation.
  Once creation may have reached UGOS, the guard keeps the request, owner and
  template with no backend ID. This blocks retry and retirement across restarts.
  The guard never deletes by display name. Another client can claim that name
  while the guard holds its own lock. Reconcile against provider records before
  clearing a reservation. Require positive evidence of no creation or a
  separately authorized, verified deletion of the owned VM.
- **Retire:** the guest is force-stopped if it is not shut off, read back,
  and only deleted once UGOS lists it as shut off. After the delete the
  listing is read again; only when the guest is gone does the guard drop it
  from the record. A retire that cannot finish leaves the record in place, so
  it can be retried. A retry checks the recorded UUID against a fresh listing.
  If it is absent, the guard releases quota without touching a replacement.
- **Pending reservations.** Check `Ownership::pending_vm_creates` against the
  complete verified audit log. A missing intent points to an interruption
  before dispatch. A recorded intent means the NAS may have acted. Neither
  case authorizes automatic cleanup. If an outcome write fails, the client
  receives an error even when the NAS action succeeded. Verify state and
  repair any incomplete log tail before reopening the guard.
- **Unsettled snapshot or revert.** The VM is closed to every action, retirement
  included, until an operator has reconciled it. `ugos-guard verify-audit` lists
  it under `pending_vms` with `unsettled`. Without an intent nothing was sent.
  With one, a snapshot may still appear. The guard has no command that settles
  it, and this page gives no recovery procedure. One must be written and tested
  before live use.
- **Interrupted requests:** an `intent` without an `outcome` shows in
  `AuditLog::unfinished`, for a person to reconcile against the NAS.

## What still needs live evidence

These are assumptions the offline tests cannot settle:

- whether `CreateVirtualMachine` returns the guest UUID directly. A listing
  match alone cannot prove custody. If the response omits the ID, the guard
  leaves the reservation unresolved even when the guest appears in the UI.
  The guarded create sends the POST once, including on session expiry.
- that `CreateVirtualMachine` with an attached ISO and a disk without path
  creates a bootable guest from these bodies on current UGOS builds;
- whether `DeleteVirtualMachine` removes the guest's disk files and
  snapshots, or leaves them on the volume;
- whether `RevertSnapshot` requires the guest to be shut off;
- whether a forced shutdown is complete when the call returns, or the
  listing can briefly still say running (retire then refuses and can be
  retried);
- guest isolation: that a guest on the approved network cannot reach the
  NAS's management interface or other hosts it should not, and that the
  network is what its UGOS label says. This depends on the network design,
  not on the guard, and needs to be shown for each approved network.

Until that evidence exists and the owner has approved live use, keep
`enabled` off on real hardware.
