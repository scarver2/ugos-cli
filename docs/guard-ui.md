# Optional guard dashboard: specification

This describes a dashboard that *may* be built on top of `ugos-guard` later.
It is optional and nonblocking: nothing in the guard, the CLI or the MCP
server depends on it, no milestone waits for it, and it can be left unbuilt
for good.

**The dashboard is not an authorization boundary.** It shows what the guard
decided and offers buttons that send the same requests the CLI sends. Hiding
a button, greying out an action or filtering a list changes what is
*offered*, never what is *allowed*. Every action it offers goes through the
guard exactly like `ugos-cli guard …`, and the guard refuses it or not on its own.

## Constraints

- **Read model, not a second policy.** It renders guard responses and
  receipts. It never decides whether something is allowed, and it never
  re-implements the role matrix to predict it; at most it labels an action
  with the refusal the guard returned last time.
- **No NAS credentials.** It talks to the guard only, through the same
  transport and the same identity a CLI user would have. It never holds a
  UGOS session.
- **No new listener on the guard.** The guard stays a one-request process.
  If the dashboard is a web page, its server is a separate process run by
  the viewer, on their own machine, reaching the guard through the transport.
- **Same schema.** Requests are built with `ugos_guard::client`; responses
  and receipts are read as [guard-schema.md](guard-schema.md) describes. An
  unknown response field is ignored, an unknown refusal code shown verbatim.
- **Fails closed and visibly.** A transport error shows "decision unknown",
  never a stale success.

## Views

### Scoped inventory

The viewer's own managed resources, from `inventory.list` for `vm` and
`compose_project`: id, template, created at. Only what the guard created for
this principal appears; the dashboard does not list the NAS. A resource that
disappears from the inventory is gone from the record, not hidden.

### Quotas

Per kind: how many managed resources the viewer holds and, once the guard
reports quotas, the limit and what is left. Until the guard reports them this
view shows the count only and says that limits are not reported. A near or
reached limit is shown before a create is offered, but the guard's
`quota_exceeded` is what counts.

### Grant status

For an administrator: whether a short-lived owner grant is currently held for
an action, what it covers (action, resource, expiry) as the guard reports it,
and when it expires. The dashboard never mints, stores or extends a grant; it
only forwards one the owner issued, as the CLI's `--grant` does. An expired
or refused grant shows the guard's `grant_required` message.

### Last action

Per resource: the last action, when, by which principal, and how it ended
(`ok`, `refused` with its code, `failed` with its code), with the receipt
hash so it can be matched against the log.

### Refusals

Recent refusals for the viewer, grouped by code, each with the guard's
message verbatim. A refusal is presented as final: the dashboard offers no
"try anyway", no alternative id and no fallback path.

### History

The viewer's receipts in order: time, action, resource, phase, outcome,
receipt hash. For an operator viewing locally, the same view over the whole
chain plus the result of `ugos-guard verify-audit`: whether the chain
verifies, where it breaks, and which intents are unfinished.

## Data sources

| View | Source today | Needs from the guard later |
|---|---|---|
| Scoped inventory | `inventory.list` | nothing |
| Quotas | count from `inventory.list` | quota limits in a response |
| Grant status | the grant the viewer holds; `grant_required` refusals | a grant introspection action |
| Last action, refusals, history | the viewer's own responses, kept locally | a read-only "my receipts" action |
| Chain status (operator) | `ugos-guard verify-audit`, run locally | nothing |

Anything in the right-hand column is an additive schema change made in the
guard first, under the compatibility policy, not something the dashboard
works around by reading the guard's files.

## Out of scope

- Any persistent MCP enablement, public endpoint or NAS deployment. Building
  or running a dashboard implies none of them; each needs separate approval.
- Editing the policy, the identity map or the protected list. Those are the
  operator's files on the guard host.
- Creating or approving owner grants.
