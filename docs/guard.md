# ugos-guard: scoped operations with an enforced boundary

This page describes the contract that `ugos-guard` enforces. The parts on
roles, the executor process, the CLI and MCP front ends, Compose, telemetry
and owner grants are filled in by the changes that add them.

## Why a separate boundary

UGOS signs in an account and then trusts the session with everything that
account may do in the web UI. In practice that account is an administrator.
The CLI and the MCP server in this repository hold such a session, so
anything that can drive them can do anything the web UI can.

Hiding an MCP tool, leaving a CLI flag out or telling an assistant not to do
something narrows what is *offered*, not what is *possible*. Those are
conveniences. The boundary is the place that refuses, and it has to be a
place the requester cannot change.

## Where the decision is made

| | Today | With `ugos-guard` |
|---|---|---|
| Holds the NAS session | the CLI or MCP process the requester runs | the guard process, under its own account |
| Decides who is asking | nobody; whoever holds the session | the transport that reached the guard (for example the key an SSH forced command was started for), mapped by an operator-owned identity map |
| Decides who owns a resource | nobody | the guard's ownership record, which distinguishes pending reservations from confirmed resources |
| Decides what is allowed | the UGOS account's rights | a default-deny role matrix plus a protected list, both operator-owned |
| Records what happened | UGOS's own log, by account | a hash-chained receipt per decision, refused or allowed |

The requester never holds NAS credentials, the ownership record, the audit
log or the policy. It sends one JSON request and gets one JSON response.

## Request

```json
{
  "schema": 1,
  "request_id": "6f0c2d3e-0b8e-4d55-9d8a-3d2f5c1e7a10",
  "resource": { "kind": "vm", "id": "dev-vm-1" },
  "op": { "action": "vm.stop", "params": { "force": false } }
}
```

- `schema` must be `1`. Any other number is refused.
- `request_id` is chosen by the client and used once. A second request with
  the same id is refused as a replay, also after a restart, because the ids
  are read back from the receipt chain.
- `resource.id` is a canonical id: ASCII letters, digits, `-`, `_` and `.`,
  starting with a letter or digit, at most 128 bytes, never `..`. Paths,
  globs, spaces and Unicode look-alikes are refused, not normalised.
- `op` is one of a fixed list of actions. There is no passthrough action and
  no free-form flag field. Unknown fields anywhere are refused, so a
  `principal`, `owner` or `privileged` in the body fails to parse.

## Decision order

1. The transport identity must map to a principal. There is no default.
2. The request must parse and validate.
3. The request id must be new.
4. A protected resource is refused, whoever asks.
5. One of the principal's roles must name the action.
6. A read of the host as a whole needs nothing more.
7. A create needs an id the ownership record does not hold *and* the NAS
   does not have, so an unmanaged resource is never adopted by creating
   over it.
8. Anything else needs a managed resource owned by the principal. An
   administrator acting on another principal's resource needs a verified
   short-lived owner grant; nobody else may do so at all.

The first rule that refuses is reported with a stable code (`invalid_request`,
`unknown_principal`, `role_insufficient`, `unmanaged`, `foreign_resource`,
`protected_resource`, `already_exists`, `quota_exceeded`,
`forbidden_parameter`, `grant_required`, `replay`, `conflict`,
`backend_error`). Codes are added, never renamed.

## Receipts

Each decision is one JSON line in the audit log, chained by SHA-256 to the
line before. A refusal writes one receipt. An allowed action writes an
`intent` before the NAS is touched and an `outcome` after. An intent with no
outcome means the guard stopped in between; it is listed as unfinished so the
state can be reconciled before anything else runs.

The chain makes editing evident. It does not make it impossible: whoever can
rewrite the whole file can rewrite the whole chain. The log therefore belongs
to the guard's account alone, and the latest hash is worth copying somewhere
the guard cannot write.

## Not yet in place

Nothing here is deployed. The guard has no network listener. Running it
against a real NAS needs the operator to create its account, its identity map
and its policy, and that is a separate, deliberate step.
