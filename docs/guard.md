# ugos-guard: scoped operations with an enforced boundary

This page describes the contract that `ugos-guard` enforces, its trust
boundaries and the threats it answers. The rest lives on its own pages:

| Page | What it covers |
|---|---|
| [guard-schema.md](guard-schema.md) | The versioned request, response and refusal schema; the guard binary; the CLI and MCP front ends |
| [guard-vm.md](guard-vm.md) | Disposable VMs from approved templates |
| [guard-compose.md](guard-compose.md) | Disposable Compose projects from approved templates |
| [guard-capacity.md](guard-capacity.md) | What everyone together may use, and what must stay free |
| [guard-grants.md](guard-grants.md) | Short-lived owner grants and the owner's mint tool |
| [guard-ui.md](guard-ui.md) | An optional future dashboard, which is never a boundary |
| [diagnostics.md](diagnostics.md) | The read-only `doctor` report behind `diagnostics.run` |
| [telemetry.md](telemetry.md) | The capacity snapshot behind `telemetry.snapshot` |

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
4. The action must fit the kind of resource named (checked at validation
   and again by the policy).
5. A protected resource is refused, whoever asks.
6. One of the principal's roles must name the action.
7. A read of the host as a whole needs nothing more.
8. A create needs an id the ownership record does not hold *and* the NAS
   does not have, so an unmanaged resource is never adopted by creating
   over it.
9. Anything else needs a managed resource owned by the principal, whose
   record entry matches the resource exactly. An administrator acting on
   another principal's resource needs a verified short-lived owner grant;
   nobody else may do so at all.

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

## Trust boundaries

There are three parties, and the guard trusts each for one thing only.

| Party | Trusted for | Never trusted for |
|---|---|---|
| The operator (the NAS owner) | the identity map, the role matrix, the protected list, the guard's NAS account, the `authorized_keys` lines | nothing is checked against the operator; the operator's files are the policy |
| The transport (sshd running a forced command) | saying which operator-written key line connected | anything the client typed: `SSH_ORIGINAL_COMMAND`, arguments, environment |
| The requester (a worker, an agent, a CLI or MCP client) | nothing; it is the party the guard exists to bound | who it is, who owns what, what it may do |

The lines between them:

- **Requester → guard.** One JSON request in, one JSON response out, over
  the forced command's standard input and output. The requester holds no NAS
  credentials, no ownership record, no audit log and no policy. There is no
  network listener.
- **Guard → NAS.** The guard alone holds the UGOS session, under an account
  made for it. No agent holds an administrator or root credential, and no
  agent reaches the Docker socket; the guard does not expose one either.
- **Guard → its own state.** A directory of the guard's account that nothing
  else can write (see [State directory](#state-directory)).

### Where the caller's identity comes from

The operator gives each key its own line in the guard account's
`authorized_keys`:

```text
restrict,command="/usr/local/bin/ugos-guard --config /etc/ugos-guard/config.json --identity worker-1" ssh-ed25519 AAAA... worker-1
```

sshd runs exactly that command for that key, whatever the client asked to run,
so the `--identity` argument is the operator's statement of which key
connected. The guard takes the identity from its own command line and from
nowhere else. `SSH_ORIGINAL_COMMAND` holds what the client typed and is never
an identity; nor are `USER`, `LOGNAME` or any field of the request.

The identity is then looked up, exactly (no case folding, no trimming, no
prefix), in the operator's identity map:

```json
{
  "principals": {
    "worker-1": { "id": "worker-1", "roles": ["dev_operator"] },
    "owner-laptop": { "id": "owner", "roles": ["administrator"] }
  }
}
```

The map is refused at load, not patched up, when:

- an identity breaks the canonical id rules, or is a catch-all name such as
  `default`, `any`, `all`, `anonymous`, `root` (any case); `*` cannot be
  written at all;
- two identities differ only in case;
- one principal id appears under two identities;
- a principal holds no role, or has a reserved id;
- more than one principal holds `administrator`;
- the file has any field it does not know.

There is no default principal: an identity the map does not name is refused
as `unknown_principal`.

### What UGOS itself can enforce

The UGOS API was read for anything the guard could lean on instead of its
own record (`docs/api-users.md`, `docs/api-auth.md`, `docs/api-system.md`):

- **Accounts have one of two roles**, `admin` or `users`. Standard accounts
  are answered `1008` on calls that change accounts.
- **Rights are per shared folder** (`user/permission/{uid}`,
  `group/permission/{gid}`: none, read, write) and, for domain users, per
  app (`user/authorized/{uid}`, not wired).
- **There is no per-resource authorization.** Nothing in the API records
  who created a VM or a Compose project, and nothing lets one account act on
  some VMs and not others. A name, a description or a Compose label can be
  set by anyone with the web UI and proves nothing.

UGOS identifies the account behind a session. The guard library provides
`NasAccountExpectation::check` to compare a fresh `SessionAccount` with
the operator's expectation. The caller must supply the complete account
response. The library does not perform a startup check on its own.

| Check | Enforced today | Proposed |
|---|---|---|
| The session is the configured account | the library checker rejects missing status, disabled or expired accounts and mismatched login, pinned uid or role | the serving process must invoke it before NAS operations |
| Who the caller is | the guard, from the forced command's argument | unchanged; a signed per-request token is not needed while SSH carries the key |
| Who owns a resource | the guard's ownership record | unchanged unless UGOS gains per-resource ownership |
| Which shares the guard's account may reach | UGOS share permissions on the guard's account | the operator grants that account no share it does not need |
| Whether the guard's account may use the VM and Docker apps | UGOS (an `admin` account today) | a standard account, if UGOS lets one drive those apps; not yet verified |

A guard account that is `admin` can, through the UGOS web API, do anything
the web UI can. That is why the account's password lives with the guard
alone and why the guard's action list is closed.

## Role matrix

| Role | May |
|---|---|
| `observer` | `inventory.list`, `diagnostics.run`, `telemetry.snapshot`, `compose.status` |
| `dev_operator` | the observer's actions, plus `vm.create`, `vm.start`, `vm.stop`, `vm.retire`, `compose.create`, `compose.update`, `compose.start`, `compose.stop`, `compose.restart`, `compose.logs`, `compose.remove` |
| `resource_manager` | the dev operator's actions, plus `vm.snapshot`, `vm.revert` |
| `administrator` | the resource manager's actions; held by the owner alone |

`compose.logs` is a read, but application logs can hold secrets, so it comes
with the role that owns projects and not with `observer`. See
[guard-compose.md](guard-compose.md#logs).

Every action except the host-wide reads acts on resources the principal
owns. The administrator's actions on a resource it does not own need a
short-lived owner grant, and no role may touch a protected resource.

Each action applies to exactly one resource kind (`vm.*` to `vm`,
`compose.*` to `compose_project`, the reads to `host`), so granting an action
grants one operation on one kind. A request naming an action and a resource
of another kind is refused before the role matrix is consulted.

The operator may replace the built-in matrix with a file of the same shape:

```json
{ "roles": { "observer": ["inventory.list"], "dev_operator": ["inventory.list", "vm.create", "vm.start", "vm.stop", "vm.retire"] } }
```

The file is refused at load when it names an action the guard does not know
(a typo would otherwise silently grant nothing), uses a wildcard, lists an
action twice for one role, names an unknown role or field, or gives the
observer anything that changes state. A role the file leaves out may do
nothing.

## State directory

The ownership record (`ownership.json`), the audit log (`audit.jsonl`), the
lock file (`guard.lock`) and any nonce store live in one directory of the
guard's own account.

The owner initializes a fresh, private directory once with
`StateDir::initialize`. Normal requests require both the ledger and audit log.
If either is lost, stop and restore the matched state from a trusted backup.
Never reinitialize an existing deployment. An unexpected `ownership.json.tmp`
blocks a save. Preserve it for reconciliation before resuming.

- Unix ancestors must belong to root or the guard account. Shared writable
  ancestors require the sticky bit. The guard retains a directory handle and
  verifies its identity after lock acquisition.
- The path is made canonical once, at start-up. Files are addressed by a
  single plain name inside it; a separator or `..` is refused.
- The directory and its files must not be symbolic links, must belong to the
  account the guard runs as, and must not be writable by group or others.
  Files are checked again after the lock is taken. The guard refuses to run
  as root, where the ownership check would prove nothing.
- Files the guard writes are created readable by its account alone.
- An exclusive lock on `guard.lock` is held for the whole of one request, so
  two requests, from one process or two, never decide against the same
  record at once. A second request waits, or with `try_load` is refused.

Persistent guard state requires a Unix host. Opening it fails on other
platforms because the guard cannot verify ownership, file identity and
safe cleanup of an interrupted write there. Only the guard account should
have write access. This restriction applies to the guard host, leaving
remote CLI and MCP clients independent of its operating system.

## Threats considered

| Threat | Answer | Tested in |
|---|---|---|
| A request names a principal, an owner or a role | unknown fields are refused everywhere, including inside `resource` and `params` | `tests/negative.rs` |
| A second spelling of an id: case, look-alike, encoded, traversal | ids are checked once and never normalised; case variants are other resources | `tests/negative.rs` |
| An action aimed at another kind of resource | refused at validation and again in the policy | `tests/negative.rs` |
| A hand-edited record entry under the wrong key | refused as `conflict` | `tests/negative.rs` |
| A client-chosen identity (`SSH_ORIGINAL_COMMAND`, environment) | not an identity source; only the forced command's argument is | documented; the binary reads its own argument |
| A catch-all or duplicate identity in the map | refused at load | `tests/identity.rs` |
| A typo or wildcard in the role matrix | refused at load | `tests/policy_config.rs` |
| Observer creates, dev operator reverts, anyone acts on a foreign resource | `role_insufficient` / `foreign_resource` | `tests/negative.rs` |
| The administrator acts on a foreign resource without a grant | `grant_required` | `tests/negative.rs` |
| Any role, with or without a grant, touches a protected resource | `protected_resource`, first | `tests/negative.rs` |
| A worker reads another's logs, or names a container instead of a service | `foreign_resource` / `invalid_request` | `src/nas/compose/tests.rs` |
| A log floods the guard, never ends, or carries terminal codes | limits applied while reading; control characters replaced | `src/nas/compose/logs/tests.rs` |
| A request is replayed, also after a restart | `replay`, rebuilt from the receipt chain | `tests/state_dir.rs` |
| Two requests race the same record | the state lock serialises them; the second sees the first's create | `tests/state_dir.rs` |
| A state file swapped for a link, or made writable by others | refused | `tests/state_dir.rs` |
| The guard signed in as another account, or a disabled or expired one | refused by the helper when invoked | `tests/identity.rs` |
| A refusal leaves no trace | every refusal writes exactly one refused receipt | `tests/negative.rs` |
| Whoever controls the guard's account | out of scope: that account is the boundary. Copy the latest receipt hash somewhere it cannot write. | — |

## Before any live use

Everything above is proven offline, against a fake backend. Before the guard
runs against a real NAS:

- an **independent security review** of the guard, its configuration and its
  deployment is required, by someone who did not write it;
- the operator creates the guard's account, its identity map, its policy and
  its state directory, deliberately and separately;
- no agent is given root, an administrator password or the Docker socket,
  and the guard is not given a network listener.

## Not yet in place

Nothing here is deployed. The guard has no network listener. Running it
against a real NAS needs the operator to create its account, its identity map
and its policy, and that is a separate, deliberate step.
