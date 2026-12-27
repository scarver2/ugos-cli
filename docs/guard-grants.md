# Short-lived owner grants

Most guard decisions need nothing but the caller's role and the guard's
ownership record. One kind does: an **administrator acting on a resource another
principal owns**, for example retiring a worker's VM that was left behind. The
role alone is not enough for that. The policy answers "needs a grant", and the
request goes ahead only with a grant the owner signed for exactly that request.

This document describes the design and the offline implementation. **Nothing in
it issues a grant, installs a key on a guard, or turns grants on anywhere.**
Until an operator puts a `GrantConfig` with an owner public key into a guard's
configuration, the guard uses `NoGrants`, which refuses every grant.

## Who does what

| Party | May | May not |
|---|---|---|
| Requester (a worker, an assistant, a person) | Prepare the request file, ask the owner for a grant, send the granted request, report the result | Mint, approve or extend a grant, including one for itself |
| Owner | Review the request on an owner-controlled machine, mint the grant, revoke grants and keys | Hand the signing key to anyone or anything else |
| Operator of the guard host | Install the owner's **public** key, the revocation list and the limits | Hold the private key |
| Guard | Verify, spend the nonce, act, write receipts | Sign anything: it has no private key and no signing code |

A requester that is also an administrator principal still cannot approve its own
request. Approval is a signature by a key only the owner holds, made on the
owner's machine after the owner typed a confirmation. Nothing the requester
controls can produce it, and the guard checks it independently.

## Flow

1. **Request.** The requester writes the request JSON it wants to send, without
   a `grant` field, and gives it to the owner with the principal it will send it
   as. It may explain why, but the file is what counts.
2. **Review and mint, on the owner's machine.**

   ```sh
   ugos-grant mint --request retire-vm-a.json --principal owner \
       --created-by-request create-vm-a-1 --ttl 10m --key ~/.config/ugos-grant/owner.key --out ~/grants/vm-a.grant
   ```

   Obtain `created_by_request` independently from the operator's trusted
   ownership record. Verify the owner and creation receipt for this instance.
   A replacement with the same logical name has a different creation ID.
   The CLI requires a new `--out` file outside Git and never prints a token.

   Review the principal, action, resource, creation ID, canonical request,
   lifetime and signing key. The approval digest covers the request digest
   and creation ID, canonical principal, lifetime in seconds and signing key
   ID. Previously reviewed v1 digests must be reviewed again. The signed
   grant format is unchanged. Confirm the first 12 characters at the prompt. For
   noninteractive use, pass the full reviewed approval digest to
   `--yes-i-reviewed`. The lifetime starts at confirmation.
3. **Present.** The requester puts the grant into the request's `grant` field
   and sends it to the guard over its normal transport.
4. **Verify.** The guard runs the usual chain (identity, parse, replay, policy).
   When the policy answers "needs a grant", `Ed25519Grants` checks, in order:
   the token shape; the statement version; that the key id names a trusted
   owner key; the Ed25519 signature; the revocation list; principal, action,
   resource and request digest against the request actually received; the time
   window, the maximum lifetime and the clock-skew allowance; and the nonce
   shape. It compares the signed creation ID to the locked record. Then it **writes the nonce to its nonce store before it reports
   success**.
5. **Act and record.** The intent and outcome receipts both carry the grant
   decision. A refused grant produces a refused receipt with the decision and
   the reason.

## Grant format

```text
ugrant1.<base64url(statement JSON)>.<base64url(Ed25519 signature)>
```

base64url is RFC 4648 section 5 without padding. The statement is:

```json
{"v":1,"key_id":"<32 hex>","principal":"owner","action":"vm.retire",
 "resource":"vm:vm-a","created_by_request":"create-vm-a-1","request_sha256":"<64 hex>",
 "not_before":1700000000,"expires":1700000600,"nonce":"<32 hex>"}
```

Unknown fields are refused. The signature covers the bytes
`"ugos-guard grant v1\n"` followed by the statement bytes exactly as encoded, so
the guard never has to reproduce the owner's serialisation, and a signature the
same key made for any other purpose cannot pass as a grant.

- `key_id` is the first 16 bytes of SHA-256 of the 32-byte public key, in hex.
  The guard computes it from the configured keys, so a configuration cannot
  pair the wrong id with a key.
- `nonce` is 128 bits from the operating system's random source.
- A token longer than 4096 bytes is refused before it is decoded.

### The request digest

`request_sha256` is SHA-256 over the canonical form of the request:

1. Parse the request with the guard's parser (`Request::from_json`, which
   refuses unknown fields and invalid ids).
2. Drop `grant`.
3. Serialise to JSON with object keys sorted by their UTF-8 bytes, no
   whitespace, integers only (a float is refused), and strings escaped as
   `serde_json` escapes them: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, other
   control characters as `\u00XX`, everything else literal UTF-8. This is
   RFC 8785 restricted to integers.

Key order and whitespace in the file the requester wrote do not change the
digest; any change to a value, including `request_id` and every parameter, does.
Because `request_id` is covered, a grant is good for one request id, and the
guard's own replay check refuses that id a second time in addition to the
nonce check.

## Guard configuration

Add this top-level property alongside `state_dir` in the guard configuration.

```json
{
  "grants": {
    "trusted_keys": [
      {"label": "owner-key", "public_key": "<base64url 32 bytes>"}
    ],
    "max_ttl_secs": 900,
    "clock_skew_secs": 30,
    "revocation_file": "/path/to/guard-config/grant-revocations.json"
  }
}
```

- `max_ttl_secs` defaults to 900 and may not exceed 3600. A grant whose
  `expires - not_before` is longer is refused even if its signature is good.
- `clock_skew_secs` defaults to 30 and may not exceed 300. It applies at both
  ends of the window.
- `revocation_file` is re-read for every grant. If it is configured and missing
  or damaged, every grant is refused. On the owner machine, concurrent
  `revoke` commands serialize updates using a sibling `.lock` file. Leave it
  in place. Stage each cumulative JSON snapshot separately. Publish it with
  `ugos-guard --config <config> install-revocations <snapshot>` under the
  guard state lock. The guard account needs a dedicated writable directory
  for the list. Keep it separate from the configuration and ownership files.
  The command rejects snapshots that omit previously installed revocations.
  An interrupted publication can leave the ledger ahead of the list. Repeat
  publication with the same or a newer cumulative snapshot. Direct replacement
  bypasses serialization and is unsupported.
- A `public_key` that starts with the private key file's prefix is refused with
  an instruction to remove it from the host. There is no field a private key
  could go in.
- The nonce store is a JSON file in the guard's state directory, passed to
  `Ed25519Grants::new`. It is re-read for every grant, so a fresh guard process
  sees what the previous one spent, written atomically (temporary file, sync,
  rename, directory sync), and pruned of entries whose grant has expired beyond
  the maximum permitted skew of 300 seconds, even if the configured skew is
  smaller. Missing or damaged state blocks serving when grants are enabled. The
  guard holds its state-directory lock for the whole request, so two processes
  never spend at once.

## Threat model

| Threat | Countered by |
|---|---|
| A worker or assistant approves its own request | Only the owner's private key signs; it never leaves the owner's machine; the guard has no signing path |
| A grant is stolen and replayed | Bound to one principal, one request digest and one nonce; the nonce is spent durably before the action; short lifetime |
| A grant is reused for a different or edited request | Action, resource and full request digest are checked against what arrived |
| A grant is presented by another principal | `principal` must equal the principal the transport established |
| Forged or edited statement | Ed25519 signature over the exact statement bytes with a domain-separation prefix |
| A long-lived grant | `max_ttl_secs`, capped at one hour |
| Guard crash between verify and act | Nonce written before success is reported; a restarted guard refuses it; verify-audit reports a spend without intent or an unfinished intent |
| An owner key is lost or a grant was issued by mistake | Revocation list by nonce or key id, read for every grant; fails closed when unreadable |
| Clock drift between owner machine and guard | Small, capped skew allowance |
| Key or token ends up in Git, argv, logs or prompts | See below |

Out of scope: a compromised owner machine (it holds the key), and a guard host
compromised as the guard's own account (it could skip verification altogether;
the receipts make that evident afterwards, not impossible).

## Receipts

Receipts are the existing hash-chained audit log (see [guard.md](guard.md)).
A receipt for a request that needed a grant gains a `grant` object:

```json
"grant": {"decision": "accepted", "token_sha256": "<64 hex>",
          "key_id": "<32 hex>", "nonce": "<32 hex>",
          "not_before": 1700000000, "expires": 1700000600}
```

A refused grant has `"decision": "refused"` and only `token_sha256`; the
receipt's `refusal` says why. `token_sha256` lets the owner match a receipt to
the grant they issued without the receipt holding the grant. Receipts for
requests that needed no grant are unchanged and hash exactly as before.

## Provisioning, recovery and rollback

On an initialized guard with no previous grants, stop request admission and
back up the state. Prepare the configuration and initial cumulative revocation
list. Run `ugos-guard --config <config> init-grants` once before serving.
This also applies to existing pre-grant state. The command keeps ownership
and receipts intact. It creates `provisioned-grant-nonces.json` (an empty
presence record) before the marker and ledger. It refuses an existing path
for any of the three before creating a file. Preserve all three.
If a first initialization is interrupted, keep admission stopped and restore
and verify the complete pre-initialization backup before retrying. If no
consistent backup exists, leave grants disabled, preserve the partial files
and audit chain, and escalate for operator recovery. The partial state is
unavailable for grant use, and the audit report cannot establish a complete
history from it.

For an existing grant installation, stop admission and back up the complete
state. Before resuming, even with grants disabled, run
`ugos-guard --config <config> migrate-grants` and then `verify-audit`.
Migration takes the state lock, verifies the chain and ownership state,
requires the existing marker and readable ledger, and records provisioning
without rewriting any spends. It is safe to repeat. On failure keep admission
stopped and recover from a consistent backup; never substitute `init-grants`.
Loss of both nonce files before that upgrade without a
use receipt, or loss of all independent evidence, cannot be distinguished
from a fresh installation. Never run initialization after state loss. If state
is lost or a prior experimental ledger has an incompatible schema, keep
grants disabled pending operator recovery from a consistent backup. Never
substitute an empty ledger. Old tokens without a creation ID are rejected.

Run `ugos-guard --config <config> verify-audit` with admission stopped.
Exit 3 indicates reconciliation work. Keep the report with the incident.

- `spends_without_intent` maps nonce to request ID. A durable spend can
  precede a failed intent append. No action was dispatched for that spend.
  Preserve the ledger and reconcile the request with the owner. The nonce
  remains unavailable. A verified matching intent clears the pending link
  on subsequent serving.
- An unfinished intent can mean that the action already took effect. A
  failed outcome write returns a failure with no receipt. Compare operator
  inventory, ownership and the verified intent before deciding whether
  anything remains to do. Never replay an uncertain action or edit the chain.
- To roll back grant capability, retain the grant-aware binary and remove
  the `grants` configuration section. Recheck the same audit head and
  receipt count before resuming. The guard now refuses grants and retains
  request-ID replay history. Preserve the ledger, marker and revocations.
  Audit verification checks the ledger, first-use marker and provisioning
  record together. Partial loss breaks verification. If all independent
  provisioning evidence is lost, the limitation above applies. The failed
  report retains verified chain and ownership evidence. It reports pending
  spends read-only only when the surviving ledger passes ownership and mode
  checks and parses successfully. Otherwise `spends_without_intent` is null.
  Earlier binaries cannot verify grant-bearing receipts, including refusals.
  A binary downgrade requires a backported grant-aware audit reader. Never
  truncate the chain or restore a stale copy to make a downgrade work.

## What is never exposed

- **The private key** exists only in the owner's key file, mode 0600, created
  fresh (never overwritten), outside any Git working tree. The tool refuses to
  read keys or grant files accessible to other users, symbolic links,
  nonregular files or paths inside a working tree (a `.git` directory or
  file in any parent). Keep them in a private directory.
- **Keys and grants are never command-line arguments.** The tool takes paths,
  so neither appears in `ps` or shell history. `--yes-i-reviewed` takes the
  approval digest, which is not a secret.
- **Grants are never written to receipts, the nonce store or responses**; only
  their SHA-256 is. Refusal messages never echo the token.
- **The guard configuration holds public keys only.**
- A grant is a bearer token for one request by one principal for minutes. It
  must reach the requester to be used, so treat it like a one-time code: pass it
  in the request, not in a chat, a prompt or a ticket. If it does leak, revoke
  its nonce.

## Owner-only operational steps

Each step is written to become one task assigned to the owner. None has been
done; none is implied by merging this code.

1. **Build the tool on the owner's machine.** From a checkout:
   `cargo build --release -p ugos-grant`, and copy the binary somewhere on the
   owner's `PATH`. It is not part of any release archive.
   *Done when:* `ugos-grant --version` runs on the owner's machine.
2. **Generate the signing key.** `ugos-grant keygen --out <path outside any
   repository>`, for example under `~/.config/ugos-grant/`. Back the file up the
   way the owner backs up other private keys.
   *Done when:* the key file exists with mode 0600 and the printed `key_id` and
   `public_key` are noted.
3. **Install the public key in the guard configuration.** Give the operator the
   printed `public_key` only (it is not secret) and the intended `max_ttl_secs`,
   `clock_skew_secs` and `revocation_file`. The operator creates the revocation
   file (`{}` is a valid initial list) and follows the provisioning steps above.
   *Done when:* the guard's configuration lists the key id from step 2 and no
   private key appears anywhere on the guard host.
4. **Dry run.** On a disposable test resource owned by a test principal, mint a
   grant for one administrator request, send it, and confirm the outcome receipt
   shows `"decision": "accepted"` with the expected nonce. Send the same grant
   with the identical request ID to test request replay. Separately test
   an edited ID against an extant disposable resource with an unused grant
   to check digest binding. The isolated verifier tests cover nonce replay
   across restart independently of the request-ID check.
   *Done when:* verify the refusal reasons and the receipt chain.
5. **Revocation drill.** Mint a second grant, then revoke it before use:
   `ugos-grant revoke --list grant-revocations.json --grant <grant file>`, have
   the operator run `install-revocations`, and send the request. Then revoke the test key
   by `--key-id` the same way and confirm any grant it signs is refused.
   *Done when:* both refusals appear in the receipts.
6. **Rotation.** To replace a key: generate a new one (step 2), install its
   public key alongside the old one (step 3), then revoke the old key id
   (step 5) and remove it from the configuration.
   *Done when:* only the new key id is trusted and the old one is on the
   revocation list.

Activation on any real NAS needs its own decision by the owner after these
steps. This change is offline implementation and review only.
