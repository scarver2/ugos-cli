# ugos-guard operation schema, version 1

This is the wire contract between a requester (the `ugos-cli guard` CLI
commands, the guarded MCP server, or anything else) and `ugos-guard`. One
request goes in on the guard's stdin, one response comes out on its stdout,
both as a single JSON document. [guard.md](guard.md) explains why the guard
exists and in which order it decides; this page is the reference for the
shapes.

The Rust types are the source of truth: `ugos_guard::Request`,
`ugos_guard::Action`, `ugos_guard::Response`, `ugos_guard::RefusalCode` and
`ugos_guard::audit::Receipt`. Both front ends build requests through
`ugos_guard::client`, so the same logical operation becomes the same request
from either.

## Compatibility policy

- Every request and response carries `schema`. This page describes `1`.
- The guard refuses a request whose `schema` it does not speak, with
  `invalid_request`. It never guesses.
- Within one version:
  - actions, refusal codes and optional request fields may be **added**;
  - nothing is renamed or removed, and no field changes meaning;
  - responses may gain fields, so a client ignores fields it does not know.
    Requests may not: every request object rejects unknown fields.
- A change an existing client could misread gets a new version number. A
  guard may then speak both for a transition; the response always names the
  version it answers in.
- A client checks that a response's `schema` and `request_id` match what it
  sent. The shared transport does this and rejects anything else.

## Request

```json
{
  "schema": 1,
  "request_id": "6f0c2d3e-0b8e-4d55-9d8a-3d2f5c1e7a10",
  "resource": { "kind": "vm", "id": "dev-vm-1" },
  "op": { "action": "vm.stop", "params": { "force": false } },
  "grant": "optional opaque token"
}
```

| Field | Type | Rules |
|---|---|---|
| `schema` | integer | Must be `1`. |
| `request_id` | id | Chosen by the client, used once. The front ends draw a random UUID v4. A repeat is refused as `replay`, also after a restart. |
| `resource.kind` | string | `host`, `vm`, `vm_snapshot`, `vm_template`, `compose_project` or `container`. Each action accepts exactly one kind, listed below. |
| `resource.id` | id | The resource. For host-wide actions the front ends send `host`. |
| `op.action` | string | One of the actions below. |
| `op.params` | object | Required for actions that have parameters, even if `{}`; absent for those that have none. |
| `grant` | string | Optional. A short-lived owner grant for an action the policy reserves for one. Opaque to the front ends, which only check that it is 1 to 4096 printable ASCII characters without spaces. |

There is no field naming the caller. Who is asking comes from the transport
that started the guard, never from the body; a `principal`, `owner`,
`privileged` or any other unknown field anywhere fails to parse.

### Ids

An id is ASCII letters, digits, `-`, `_` and `.`, starting with a letter or
digit, at most 128 bytes, never containing `..`. Paths, globs, spaces,
leading dashes and Unicode look-alikes are refused, not normalised. The front
ends apply the same check before sending, so a malformed id never leaves the
requester's machine.

### Actions

| Action | Kind | Params | Class |
|---|---|---|---|
| `inventory.list` | `host` | `{"kind": <kind>}` | read |
| `diagnostics.run` | `host` | none | read |
| `telemetry.snapshot` | `host` | none | read |
| `vm.create` | `vm` | `{"template": <id>}` | create |
| `vm.start` | `vm` | none | operate |
| `vm.stop` | `vm` | `{"force": <bool, default false>}` | operate |
| `vm.snapshot` | `vm` | none | operate |
| `vm.revert` | `vm` | `{"snapshot": <id>}` | destroy |
| `vm.retire` | `vm` | none | destroy |
| `compose.create` | `compose_project` | `{"template": <id>}` | create |
| `compose.update` | `compose_project` | `{"template": <id>}` | operate |
| `compose.start` | `compose_project` | none | operate |
| `compose.stop` | `compose_project` | none | operate |
| `compose.restart` | `compose_project` | none | operate; always refused, see [guard-compose.md](guard-compose.md#images) |
| `compose.status` | `compose_project` | none | read |
| `compose.logs` | `compose_project` | `{"service": <id>, "lines": <1 to 1000, default 200>}` | read |
| `compose.remove` | `compose_project` | none | destroy |

There is no passthrough action, no raw API path and no free-form flag list.
`inventory.list` is answered from the guard's ownership record alone: it lists
the caller's own managed resources of that kind (`id`, `template`,
`created_at`) and never consults the NAS, so an unmanaged resource cannot
appear in it. Pending VM and Compose reservations are excluded, and so are
projects with an unsettled update. The results of the other actions are described with the areas
that implement them.

### Front-end mapping

| Action | CLI | MCP tool |
|---|---|---|
| `inventory.list` | `ugos-cli guard inventory vm\|compose` | `ugos_guard_inventory_list` |
| `diagnostics.run` | `ugos-cli guard diagnostics` | `ugos_guard_diagnostics_run` |
| `telemetry.snapshot` | `ugos-cli guard telemetry` | `ugos_guard_telemetry_snapshot` |
| `vm.create` | `ugos-cli guard vm create <id> --template <t>` | `ugos_guard_vm_create` |
| `vm.start` | `ugos-cli guard vm start <id>` | `ugos_guard_vm_start` |
| `vm.stop` | `ugos-cli guard vm stop <id> [--force]` | `ugos_guard_vm_stop` |
| `vm.snapshot` | `ugos-cli guard vm snapshot <id>` | `ugos_guard_vm_snapshot` |
| `vm.revert` | `ugos-cli guard vm revert <id> --snapshot <s>` | `ugos_guard_vm_revert` |
| `vm.retire` | `ugos-cli guard vm retire <id>` | `ugos_guard_vm_retire` |
| `compose.*` | `ugos-cli guard compose <verb> <id>` (`create` and `update` take `--template`, `logs` takes `--service` and `--lines`) | `ugos_guard_compose_<verb>` |
| any | `ugos-cli guard request --json <file\|->` | none |

`--grant <token>` before the action, or `grant` in the tool arguments, adds a
grant. `ugos-cli guard request` sends a request file as written, after checking it
against this schema; its `request_id` is the file's.

The MCP server has one tool per action rather than one generic request tool:
each tool's input schema is exactly that action's typed parameters and is
closed to unknown fields (`additionalProperties: false`), so a model cannot
express a field the action does not have.

## Response

```json
{
  "schema": 1,
  "request_id": "6f0c2d3e-0b8e-4d55-9d8a-3d2f5c1e7a10",
  "status": "refused",
  "refusal": { "code": "foreign_resource", "message": "the resource belongs to another principal" },
  "receipt": "5d1c…"
}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | `1`. |
| `request_id` | string | The request's id, or `-` when the guard could not read the request far enough to know it. `-` only ever comes with `refused`. |
| `status` | string | `ok`, `refused` or `failed`. |
| `result` | any | With `ok`: what the action returned. |
| `refusal` | object | With `refused` or `failed`: `code` (below) and `message`, a sentence for a person that never holds secrets. |
| `receipt` | string or null | Hash of the refusal or outcome receipt. `null` means no such receipt was confirmed, even if an intent exists. Clients reject `ok` without a receipt. |

- **`refused`**: no NAS mutation was dispatched. A local reservation can survive an intent write failure.
- **`failed`**: allowed and attempted; the NAS or the guard's own recording
  failed. Something may have changed. If recording the outcome fails, reconcile the intent and NAS state before retrying.

A transport failure (the command does not start, does not answer within the
timeout, or answers with something that is not a response to this request) is
not a response at all: the decision is unknown. The CLI reports it as an
error, the MCP tools as `error: …`.

### Refusal codes

Codes are stable: a client may branch on them. They are added, never renamed.

| Code | Meaning |
|---|---|
| `invalid_request` | The request does not parse, names an unknown schema version, field or action, carries a malformed id or parameter, or is too large (64 KiB). |
| `unknown_principal` | The transport identity maps to no principal, or the guard was started without one. |
| `role_insufficient` | No role of the principal names the action. |
| `unmanaged` | The resource is not in the guard's ownership record. |
| `foreign_resource` | The resource belongs to another principal. |
| `protected_resource` | The resource is on the operator's protected list. |
| `already_exists` | A resource to be created exists already, managed or not. |
| `quota_exceeded` | The action would exceed a quota. |
| `forbidden_parameter` | A parameter asks for something the policy forbids outright. |
| `grant_required` | The action needs a short-lived owner grant that was missing or did not verify. |
| `replay` | The request id was used before. |
| `conflict` | The resource changed between check and action, or the guard is busy with another request (retry with a new request id). |
| `backend_error` | The NAS refused or failed, the area is disabled in the guard's configuration, or the guard itself is not usable. Nothing was decided against the caller. |

The front ends show the code verbatim: the CLI prints
`refused (<code>): <message>` in table output and the whole response with
`-o json`, and exits with status 3 for `refused`, 4 for `failed` and 1 for a
transport error. The MCP tools return the response JSON unchanged.

## Receipts

The guard appends one JSON line per decision to `audit.jsonl` in its state
directory:

```json
{"seq":3,"at":1766400000,"request_id":"6f0c…","principal":"worker-1","action":"vm.stop","resource":"vm:dev-vm-1","phase":"intent","ok":true,"prev":"a1b2…","hash":"c3d4…"}
```

| Field | Meaning |
|---|---|
| `seq` | Position in the chain, from 1. |
| `at` | Seconds since the Unix epoch. |
| `request_id`, `principal`, `action`, `resource` | What was decided, or `-` where it was not known yet. |
| `phase` | `refused` (one receipt, nothing attempted), `intent` (before the NAS is asked) or `outcome` (after). |
| `ok` | Whether the step succeeded; always false for `refused`. |
| `refusal` | The refusal, when there was one. |
| `log_read` | For `compose.logs` only: `service`, and in the outcome of a read `lines`, `bytes`, `truncated` and `complete`. Never the text. |
| `prev` | The previous receipt's `hash`, or 64 zeros for the first. |
| `hash` | SHA-256 over `seq`, the entry and `prev`. |

`ugos-guard verify-audit --config <path>` checks the chain and lists intents
without an outcome. It also lists unresolved reservations under
`pending_vms` and `pending_projects`, including the request ID and whether the verified chain
contains a matching intent. An unsettled Compose update is listed there too,
with the revisions under `update`, and so is a VM closed by an unsettled snapshot or
revert, with `unsettled`. `without_reservation` names whatever has no recorded
size; nothing may grow while there is any (see [guard-capacity.md](guard-capacity.md)).
`spends_without_intent` lists used grants that no receipt accounts for. Exit 3 means a list needs attention.
Exit 0 means all lists are empty and the chain is sound. Exit 1 indicates
a verification or output error. Follow [VM recovery](guard-vm.md) and
never adopt or delete a VM by display name. A guard whose chain does not verify refuses every request rather than
extend it.

## Transport

The front ends start the command in `UGOS_GUARD_COMMAND` (or the CLI's
`--guard-command`), for example `ssh guard-host`, split on whitespace and
run without a shell. The request goes to its stdin, the response is read from
its stdout, and `UGOS_GUARD_TIMEOUT` (seconds, default 60) bounds the whole
exchange. Nothing the caller typed is placed on that command line. Variables
holding NAS passwords or one-time codes are removed from its environment.

On the guard's side, the operator fixes the identity in the forced command:

```text
restrict,command="/usr/local/bin/ugos-guard --config /etc/ugos-guard/config.json --identity worker-1" ssh-ed25519 AAAA... worker-1
```

`SSH_ORIGINAL_COMMAND`, which holds what the client typed, is ignored.

## Initializing state

Before the first request, the owner runs `ugos-guard init-state --config <path>`
locally as the guard account on a Unix host. The parent directory must exist and the
configured state directory must be new. This command creates the private
directory, empty ledger and audit log without contacting the NAS. It refuses
any existing directory, including a partial setup. If state goes missing,
stop and recover the complete deployment from a trusted backup. Never use
initialization for recovery.

## Guard configuration

`--config` names one JSON file, owned by the guard's account. Unknown fields
are refused in every object below.

```json
{
  "nas": {
    "host": "nas.example",
    "port": 9443,
    "fingerprint": "<sha-256 of the NAS certificate, hex>",
    "account": {"username": "guard", "uid": 1007, "role": "users"},
    "credentials_file": "/var/lib/ugos-guard/credentials.json"
  },
  "state_dir": "/var/lib/ugos-guard/state",
  "identities": { "principals": {
    "worker-1": { "id": "worker-1", "roles": ["dev_operator"] }
  }},
  "policy": { "roles": { "dev_operator": ["inventory.list", "diagnostics.run", "telemetry.snapshot", "compose.status"] } },
  "protected": [{ "kind": "vm", "id": "production-db" }],
  "vm": { "enabled": false },
  "compose": { "enabled": false }
}
```

- `nas.fingerprint` is required: the guard pins the certificate and never
  trusts on first use.
- Set `nas.account` to the actual login, numeric UID and role (`users` or
  `admin`). Before any NAS action the guard checks `user/current/user` on
  the signed-in session. Missing status fields, a disabled or expired
  account, or an identity mismatch stop the request. Session expiry fails
  the operation without silently signing in again. Offline inventory and
  disabled areas still need no connection. Verify the response format and
  required privileges independently before live use.
- `nas.credentials_file` holds `{"username": …, "password": …}` and optionally
  `otp_secret`. The guard reads it only when a request needs the NAS and
  refuses it when group or others have any access to it. Credentials are
  never taken from the command line or the request.
- `policy` must be written out; the built-in matrix is shown by serializing
  `Policy::default()`.
- `protected` is the operator's list and replaces whatever the ownership
  record held.
- VM and Compose actions are off unless enabled. In a disabled area, whatever
  could grow (a create, start, update, snapshot or revert) returns `refused`
  before the intent. Any other authorized action on an existing resource returns
  `failed` after it. Both use `backend_error` without contacting the NAS.
- `capacity` holds the limits for everything managed together. The example
  leaves it out, so nothing could grow even with an area enabled. See
  [guard-capacity.md](guard-capacity.md).

## What this does not imply

This schema and the code that speaks it are offline building blocks. Nothing
here enables an MCP server persistently, opens a public or network endpoint
(the guard has no listener of any kind), or deploys anything to a NAS. Doing
any of that is a separate, deliberate step for the operator.
