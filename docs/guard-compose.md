# ugos-guard: disposable Compose projects

This page describes how `ugos-guard` lets a worker run short-lived
development projects in the UGOS Docker app without handing it the Docker
app itself. The general contract (requests, decision order, receipts) is in
[guard.md](guard.md).

## Model

A worker asks for a project by naming an **approved template** and the host
ports it wants. It never sends Compose YAML, an image, a mount, a network or
a flag. The guard:

1. checks the request (`deny_unknown_fields` everywhere, canonical ids),
2. authorizes it (role, ownership, protected list, replay),
3. checks the worker's quota against everything the ownership record says it
   already holds,
4. renders the Compose file itself from the typed template,
5. hands it to the Docker app's own project API (`CreateProject`,
   `StartProject`, `StopProject`, `UpdateProject`,
   `GetProjectListV3`, `DownProject`, and `ShowContainerLogsFollow` for logs;
   see [api-docker.md](api-docker.md)),
6. records the project as owned by the worker, with private evidence of
   its identity, approved template and assigned host ports.

The guard never opens the Docker socket and never talks to the Docker engine
directly. Everything goes through the same UGOS endpoints the web UI uses.

| Action | Class | What happens |
|---|---|---|
| `compose.create` | create | Check the images, render from the template, `CreateProject` without starting, verify, record. See [Images](#images). |
| `compose.update` | operate | Verify identity, move the running project to another approved revision with `UpdateProject`, verify again. See [Updates](#updates). |
| `compose.start` | operate | Verify identity and images, `StartProject`, verify again. See [Images](#images). |
| `compose.stop` | operate | Verify identity, `StopProject`. |
| `compose.restart` | operate | Always refused. Stop the project, then start it. See [Images](#images). |
| `compose.status` | read | Verify identity, report the listed state. Owned projects only. |
| `compose.logs` | read | Verify identity, return the end of the captured part of one service's log, within fixed limits. See [Logs](#logs). |
| `compose.remove` | destroy | Verify identity, `DownProject` (images kept), forget the record. |

```json
{
  "schema": 1,
  "request_id": "0d3c7a52-6a0e-4b8c-9a55-0e7f1c2d9b10",
  "resource": { "kind": "compose_project", "id": "dev-web-1" },
  "op": {
    "action": "compose.create",
    "params": { "template": "web-cache", "ports": { "http": 20001 } }
  }
}
```

### Names

| Object | Name |
|---|---|
| Compose project | `<project_prefix><id>` (prefix `guard-` by default) |
| Network | `<project>_<32 hex from the project and owner>_net`, one per project |
| Volume | `<project>_<volume>_<12 hex of SHA-256 of the creating request id>` |

A project id may hold only lowercase letters, digits, `-` and `_`, because
Compose folds project names to lowercase and two ids must never share one
project. Names and labels (`io.ugos-guard.owner`, `.project`, `.template`)
help a person in the web UI; they prove nothing. Ownership is only the
guard's own record.

Volume names carry a hash of the request that created the project, so a
project made again under the same id, by the same worker or another one,
gets new, empty volumes and never mounts what an earlier project left.

## Configuration and allowlist

```json
{
  "enabled": true,
  "project_prefix": "guard-",
  "project_root": "/volume1/docker",
  "max_services": 16,
  "images": [
    "docker.io/library/nginx:1.27@sha256:<64 hex>",
    "docker.io/library/redis:7@sha256:<64 hex>"
  ],
  "templates": {
    "web-cache": {
      "description": "a web server and a cache",
      "internal_network": false,
      "volumes": { "data": { "size_mib": 512 } },
      "services": {
        "web": {
          "image": "docker.io/library/nginx:1.27@sha256:<64 hex>",
          "ports": [{ "name": "http", "container": 80 }],
          "cpu_millis": 500,
          "memory_mib": 256
        },
        "cache": {
          "image": "docker.io/library/redis:7@sha256:<64 hex>",
          "command": ["redis-server", "--save", "60", "1"],
          "mounts": [{ "volume": "data", "target": "/data" }],
          "cpu_millis": 250,
          "memory_mib": 128
        }
      }
    }
  },
  "quotas": {
    "worker-a": {
      "max_projects": 3, "max_cpu_millis": 4000, "max_memory_mib": 2048,
      "max_volumes": 4, "max_storage_mib": 4096, "max_ports": 4,
      "ports": { "first": 20000, "last": 20099 }
    }
  }
}
```

`image_ids`, beside `images`, gives the approved image id of each image. A
project cannot be created, started or updated without one for every
image it uses. See [Images](#images).

`enabled` is off unless set; while it is off every compose action is
refused. `project_root` may be left out, and the Docker app's shared folder
is used. `max_services` is the most services one template may hold: 16 unless
set, 64 at most. It bounds the size of a project, not what it may use: every
service still counts against the owner's CPU, memory, volume and port quotas.

A template service has exactly these settings: `image`, `command`,
`environment`, `mounts`, `ports`, `cpu_millis`, `memory_mib`, `pids_limit`
(default 256). Anything else fails to load. In particular these are refused,
and the tests cover each one:

- `privileged`, `cap_add`, `devices`, `security_opt`, `sysctls`, `user`,
  `userns_mode`;
- `network_mode`, `pid` or `ipc` (host or otherwise), service `networks`,
  template `networks`;
- bind mounts: a mount names a template volume, never a path; `type`,
  `source`, absolute paths and `..` are refused, and so is a mount target
  that is relative, `/`, under `/proc`, `/sys` or `/dev`, or holds `.`/`..`;
- the Docker socket in any spelling (`docker.sock` in any case, `DOCKER_HOST`,
  `dockerd`) in a command, an environment name or value, or a mount target;
- `external` or renamed volumes;
- images that are not pinned by `sha256` digest or not on `images`;
- impossible limits (zero CPU, less than 6 MiB, zero processes).

The whole configuration is checked when it is loaded, so a bad template
stops the guard at start instead of failing at the first request, and again
on every action.

### What the guard writes

The Compose file is rendered as JSON, which Compose reads as YAML. Every
string is quoted by `serde_json`, so no template value can add a key, and
every `$` is doubled so Compose interpolation cannot pull the NAS's own
environment into a container. Each service gets the template's settings plus
the guard's own: one project network, `cpus`, `mem_limit`, `pids_limit`,
`security_opt: ["no-new-privileges:true"]`, `restart: "no"`,
`pull_policy: "never"`, `logging` with a size limit and the labels. Nothing
else is ever written.

## Quotas

Each principal named under `quotas` has limits on projects, total CPU (in
thousandths of a core), total memory, named volumes, budgeted volume storage
and published ports, plus its own host-port range. A principal with no entry
creates nothing.

Usage is counted from the ownership record: every compose project the
principal owns, through the template it was made from. If a template was
withdrawn from the configuration, its projects can no longer be counted, so
the principal may create nothing new until an operator restores the template
or independently reconciles the projects. Editing the template in place
also blocks operations and further allocations for that owner. The ledger
retains a hash of the original template and reserves host ports even while
a project is stopped. A pending create blocks further allocations by that owner. Other workers
can still use portless templates. Port publishing requires a complete
record of earlier allocations. Current quota ranges cannot establish which
ports an unresolved request claimed before a configuration change.

Storage is a budget, not a hard cap: Docker's local volume driver does not
enforce a size. The quota stops a worker from creating more budgeted storage
than it was given; it does not stop a volume from growing.

## Ports

Every port a template publishes has a name. A create request gives a host
port for each one, and only for those. A host port must be at least 1024 and
inside the requesting principal's own range. Ranges must start at 1024 or
above and two principals' ranges may not overlap, which is checked at load,
so one worker can never ask for a port of another. A template that publishes
ports must set `internal_network: false`.

If a host port is already taken by something else on the NAS, Docker refuses
to start the project.

## Images

The guard cannot work out which image id UGOS will report from the pinned
digest: the digest names a manifest, and on a classic Docker store the id is
the digest of the image's configuration. The operator therefore approves the
id as well:

```json
"image_ids": {
  "docker.io/library/nginx:1.28@sha256:<manifest digest>": "sha256:<image id>"
}
```

Take the id from the image's own manifest (`config.digest`), not from what
happens to run on the NAS. Every key must be on `images`. A configuration
without `image_ids` still loads, and its projects can still be read, stopped
and removed.

**The guard never pulls.** An operator loads each image first.

| Action | Before the call | After it |
|---|---|---|
| `compose.create` | An id is approved for every image, and each of those images is on the NAS. | Every new container, not started yet, reports its approved id. |
| `compose.start` | The same; every container is stopped and reports its approved id; and the guard wrote the project's Compose file with pulling turned off and logs limited. | The very same containers, still reporting those ids, all running at once. |
| `compose.update` | See [Updates](#updates). | See there. |

Before each of these, the guard also checks that
[the NAS has room](guard-capacity.md), once before the intent and again right
before the call.

If a check before the call fails, nothing is sent and nothing stays pending.
The request is reported as `failed`.

A start is marked as pending in the ownership record before it is sent, and
only proof removes the mark:

- **What counts:** the guard saw every container stopped before the call, and
  sees all of them running after it, twice in a row. For a job, once is enough
  if the next five looks in a row then show the same status and running count. The answer says how many run.
- **What does not:** a look that finds the project as it was before the call. A
  job that is over before the guard's first look, two seconds after the call,
  is therefore never proven.
- **What else leaves the mark:** an error or no answer from UGOS, a replaced
  container, or an image id that is missing or wrong. This includes an ordinary
  failure such as a host port already in use, because an error does not show
  that UGOS has stopped acting on the call.

No action on a pending project is accepted until an operator has
[reconciled](#reconciling-a-pending-update) it. A create that is not proven
stays unresolved in the same way. A start can take 20 seconds longer than the
call itself.

**A restart is always refused,** and nothing is sent. The project runs before
and after it, and UGOS reports no start times, so nothing would show that it
happened. A stop and then a start each show a change instead. They are not yet
a proven replacement: a stop that acts late could end the project again after
the start. Do not use the pair routinely before the
[**One stop** gate](#what-is-proven-offline-and-what-is-not) is met.

**Projects from before the guard turned pulling off** cannot be started. Their
stored Compose file may still allow a pull, and the guard cannot read it. The
ownership record says which file each project has. Remove such a project and
create it again; a new project gets new, empty volumes. One that is running can
instead be updated to another revision, which replaces the file.

## Updates

`compose.update` moves a project its owner already runs to another approved
template. The request names that template and nothing else:

```json
{ "action": "compose.update", "params": { "template": "web-cache-r2" } }
```

### Revisions

A revision is a template under its own id, for example `web-cache` and
`web-cache-r2`. Both stay in the configuration while a project may move
between them. A revision in use is never edited: the ownership record holds
its hash, so editing it still blocks every action on its projects. The record
does not remember revisions no project uses any more, so an operator must not
reuse such an id for other content either.

Both revisions need an approved image id for every image; see
[Images](#images).

### What an update may change

The image, command, environment, limits, description and container port
numbers. The new revision must have the same service names, volumes (with the
same budget), mounts and `internal_network`. Anything else is refused with
`forbidden_parameter`, because the UGOS API does not say how it treats the
containers of a dropped service or a changed volume or network.

- **Host ports** stay exactly as they were. The new revision must publish the
  same port names, and the ports must still lie in the owner's range. An
  update never takes, frees or moves a host port, so it cannot collide with
  another project's. For other ports, create another project.
- **Volumes** keep their names, which come from the request that created the
  project. The volume and network definitions sent to UGOS are the same as
  at creation, labels included (they keep naming the first template), since
  Compose may offer to recreate a volume, losing its data, when its
  definition changes. What is written into a container outside a volume is lost.
- **Quota** is checked for the project's owner with the new revision in place
  of the old one.

### Sequence

1. Mark the update as pending in the ownership record, then write the intent
   receipt.
2. Refuse, sending nothing and clearing the mark again, unless: the project
   matches the record; both revisions are approved and compatible; the quota
   holds; an image id is approved for every image of both; every service is
   running; every running container reports the approved id of the *current*
   revision; and the images of *both* revisions are already on the NAS. The
   guard does not pull: a pull by `UpdateProject` could outlast the 30-second
   request timeout, and without the old images an operator has no way back.
   Such a refusal is reported as `failed`, like every refusal after the
   intent, but nothing has changed.
3. Send the new revision with `UpdateProject`, once, with
   `latestImages: false` and `pull_policy: never` for every service, so an
   image that is missing after all makes the update fail instead of being pulled.
4. Look at the project every 2 seconds, at most 10 times.

| What the guard sees | What it does |
|---|---|
| Right services, every container new, every image id approved, all running, twice in a row | Records the new revision and container ids. `ok`. |
| The same, but not all running, five times in a row without change | Sends nothing more and says how many services run. The update stays pending. `failed` with `backend_error`. |
| Anything else: an error or no answer from UGOS, an old container still there, an image id that is missing or wrong, another creation time, a project that is gone or keeps changing | Sends nothing more. The update stays pending. `failed` with `backend_error`. |

**There is no automatic rollback.** Nothing UGOS reports shows that the first
call can no longer act. With two calls out, the guard could not tell which one
produced the containers it sees. Going back is an operator's decision, after
[reconciling](#reconciling-a-pending-update) the failed update.

`UpdateProject` always starts the project and `restart` is always `no`, so a
template with a service that is meant to exit cannot be updated: step 2
refuses it. A project with a crashed service must be stopped and started first.

### What is proven about the running image

The guard compares the `imageId` that `ContainerListV2` reports for each
container id with the id the operator approved. That shows UGOS reports the
approved image for exactly the recorded containers. It does not show more:

- it rests on UGOS's report; the guard has no second source;
- it does not check that the approved id belongs to the pinned digest. A wrong
  pair is caught only when no such image, or another one, turns up;
- it is checked by `compose.create`, `compose.start` and `compose.update`. The other actions compare container ids and image names;
- "running" is UGOS's container count. The documented API exposes no health
  check result, so a service that runs but does not work counts as running.

The image id does not show which revision runs when both use the same image.
For an update, the guard then relies on new container ids: only one call
was sent, so whatever replaced the containers is taken to be that call. This
is an inference about UGOS, not proof of the command, environment or limits
in effect, and is a live gate below. Containers that look settled do not
show that the call has finished.

When the id is not reported at all, step 2 refuses and nothing changes.

### Reconciling a pending update

Until it is reconciled, a pending update refuses every action on the project,
`compose.status` included, with `conflict`, hides it from the inventory and
stops new allocations by its owner. `ugos-guard verify-audit` lists it
under `pending_projects` with `update.from` and `update.to`. A pending start is
listed there too, with the same template in both. The guard has no
command that settles it, and this page gives no recovery procedure. One must be
written and tested before live use.

**Without an intent** for the request id in the verified audit log, nothing was
sent, and the entry under `updating_projects` in `ownership.json` can be
removed. The guard syncs the intent to disk before its first call that
changes anything, and sends nothing when that fails. This needs the complete
original log: the hash chain does not show that the end was cut off or that an
older copy was put back. If that is in doubt, treat the update as sent.

**With an intent**, one call may have been sent. An operator may record a
revision, or clear the pending mark, only with both of these:

1. Independent evidence of the configuration that is actually in effect in the
   running containers: command, environment, limits and image, for every
   service.
2. Evidence that UGOS has finished or dropped the call, and that it cannot
   still run late.

Recording the new revision includes moving the entry's `reserved` value to the
project's entry under `reservations`. Otherwise the old size stays counted.

**Without both, the update stays pending.** None of the following is enough:

- image ids: two revisions may share them and differ in command, environment
  or limits;
- the recorded container ids still being there: a delayed update may still
  replace them;
- a project that has not changed for a while, its name, its labels, or the
  Compose file UGOS stores for it.

Change the record only while no request can reach the guard, and keep a copy
of the state directory first.

## Isolation between workers

- Each project has its own bridge network, named after the project and its
  owner. Projects never share a network, so containers of one worker cannot
  reach another worker's by container network. With `internal_network`
  (the default) a project cannot reach anything outside itself at all.
- Each project's volumes are its own and named per creation.
- Host ports come from disjoint per-principal ranges.
- Every action other than create needs a project the record says the caller
  owns. The tests check both directions: worker A cannot status, start,
  stop, restart, update, read the logs of, remove or create over worker B's project, and B cannot do
  any of it to A's, and the NAS is not touched by any of those attempts.

## Identity checks and races

The guard checks name availability before dispatch and checks the project
listing again just before creation. The guard requires a complete listing
with an explicit total. It refuses duplicate names and requires the expected
folder, a creation time and a complete set of uniquely identified service
containers. A missing image name or unexpected service fails verification.
The official Docker Hub library image may appear by its short name.

The guard records the creation time, path and container IDs and compares
them again before status, logs, start, stop, restart or removal. An old name-only
record needs operator reconciliation. Changes to these fields or the approved
template block actions. The project listing cannot prove the exact image digest or
the contents of the Compose file. UGOS accepts mutations by name and a
separate writer could replace the project after verification. Before live
use, isolate the managed namespace from other writers and qualify these
checks against the target NAS.

## Logs

`compose.logs` reads the log of one service within fixed limits and returns
the end of the part it captured, which may not be the end of the log:

```json
{ "action": "compose.logs", "params": { "service": "web", "lines": 100 } }
```

```json
{
  "project": "guard-dev-web-1", "service": "web",
  "lines": 2, "bytes": 24, "truncated": false, "complete": false,
  "stopped": "pause",
  "log": ["listening on 80", "ready"]
}
```

`service` is a service of the project's template. There is no parameter for
a container, a project name, a filter or following. The guard verifies the
project exactly as for `compose.status`, then reads the container its record
binds to that service, by full container id. A recreated container, or a
recorded id that is not a full 64-digit one, is refused with `conflict`.

### Limits

Neither UGOS log call takes a limit. `ShowContainerLogs` returns the whole
log in one body, so the guard does not use it. `ShowContainerLogsFollow`
sends the log from its beginning and then follows; the guard reads it until
one of these is reached and then drops the connection:

| Limit | Value | Where |
|---|---|---|
| Lines returned | 200, or `lines` from 1 to 1000; anything else is `invalid_request` | request validation, applied to the lines read |
| Bytes returned | 64 KiB, after cleaning | the guard, on the lines read |
| Bytes held | 512 KiB plus one message; older text is dropped | the guard, as pieces arrive |
| Bytes taken from the NAS | 4 MiB of log text, exceeded by at most one message | the guard, as pieces arrive |
| One message | 4 MiB | the WebSocket client, before it is buffered |
| Time, from opening the log to the last piece | 5 seconds | the guard, around every wait |
| A pause that ends the read | 0.7 seconds | the guard |

These bound what the guard takes, not what the NAS does: UGOS may still
read or send more until it notices the closed connection. The time limit does
not cover signing in or listing the projects. The state lock is held
meanwhile, so other requests wait for a log read as for any other action.

- `complete` is true only when UGOS closed the stream normally and nothing
  was dropped. Without it, newer lines may exist. A connection that just ends,
  or a log message without a text, counts as `broken`, not as the end.
- `truncated` reports known loss only: text was dropped, or the read was cut
  short. `truncated: false` does not mean that the log is complete.
- `stopped` says why reading ended. `end`: UGOS closed the stream. `pause`:
  nothing came for 0.7 seconds, which proves nothing, because a stalled NAS
  looks the same as a quiet application; `complete` is then always false.
  `byte_limit`, `time_limit` or `broken`: the read was cut short.

UGOS sends the oldest text first and follows a running container without end,
so expect `complete: false` for one. For a log longer than 4 MiB the lines
returned come from the end of the first 4 MiB, and later ones cannot be
reached through the guard.

A last line without a line break is always dropped, and counted as
`truncated`: the stream does not say whether such a line is whole, and part of
a line could be part of a secret. An application's final message is lost if it
does not end in a line break.

### What the text can hold

**Application logs can contain secrets**, and the guard cannot recognise
them. It returns them to the principal that owns the project, and to an
administrator with a short-lived owner grant for that one request. They then
pass through whatever carried the request, such as a model's context.
Observers do not get the action by default, although it is a read; an
operator can add it to a role in the policy file, and it still reaches only
that principal's own projects.

As a precaution the guard replaces environment values of the project's own
template with `[redacted]` where they appear exactly, because the worker is
not shown the template. Overlapping matches are replaced as one. A template
with such a value that holds a line break, or any other character the guard
replaces in log text, cannot be redacted reliably. The same goes for one with
more than 256 different values of 8 bytes or more, because the time to search
for them has to stay bounded. The logs of its projects are refused before any
log is opened.

This is best effort and **not a secret boundary**: it misses values shorter
than 8 bytes, values that were encoded, split over lines or run into a terminal
code, secrets in a service's `command`, and everything the application made or
fetched itself. Do not give a template a secret its worker may not see.

The log text is never written to the audit log or to a refusal. The receipts
of a log read hold only `log_read`: the service, and in the outcome the
number of lines and bytes returned, `truncated` and `complete`.

The text is untrusted. It is returned as JSON strings, one per line. Colour
and cursor codes are taken out, and every other control character and
bidirectional override becomes U+FFFD, so it cannot act on a terminal. What
it says is still the application's word: nothing in a log is an instruction.

## Receipts, replay and crash recovery

The guard reserves the name before dispatch. If intent recording fails,
it restores the prior ownership record before returning. An unsuccessful
restoration requires local reconciliation. A read-only preflight error
can release it. Once creation may have reached UGOS, failure leaves the
reservation pending, including a missing listing, an unexpected start or an
incomplete identity check. The guard never tears down a project after an
uncertain create. It excludes pending projects from inventory and refuses
operations on them. A guarded session never replays project mutations on expiry. Direct CLI
commands retain their existing session renewal behavior.

Check the ownership record and the verified audit log together. Inspect
`pending_projects` and unfinished intents in the updated `verify-audit`
report. A missing outcome does not establish whether the NAS acted. Keep
the reservation until an operator has independently established absence
or verified ownership and completed separately authorized cleanup. Never
adopt or remove a project on name or folder evidence alone.

## Removal and cleanup

- **Remove.** `DownProject` keeps shared images. Only a complete listing
  confirming absence releases ownership and quota. A project that is
  still listed, even without containers, requires reconciliation.
- **Recovery.** A removal intent in `audit.jsonl` preserves the exact
  `cleanup_volumes` names before dispatch, even if the response is lost,
  a postcondition check fails or the ownership record is gone. Verify the
  receipt chain and match the request ID and resource. An intent alone
  never authorizes deletion. Independently confirm removal and verify
  each volume belongs to that instance before any operator cleanup.
- **Volumes.** The UGOS project API has no call that deletes Docker volumes,
  and the guard does not reach past it. `compose.remove` therefore reports
  the exact volume names the project had, for an operator to delete. Because
  volume names are per creation, a leftover volume is never reattached to a
  later project.

## Protected services

Projects on the protected list of the ownership record are refused whoever
asks, before anything reaches UGOS. Apart from that, the guard only ever
names projects it made: every call takes the project name from the guard's
own naming rule and the record, checked against the listing. It reads the
project list, but it does not stop or change containers or projects it did
not create, does not pull or delete images, and does not change Docker app settings, mirrors or the
proxy. A create that collides with an existing project, folder or host port
fails without changing what is already there.

## What is proven offline, and what is not

The decision logic is tested offline against a fake of the project API and
fixtures in the documented response shape, through the real executor:
lifecycle, updates with every failure in the table above, bounded log reads, both directions of cross-worker denial, every forbidden setting
above, quotas, gone and replaced projects, replay, crash recovery, ambiguous
create recovery and ownership cleanup.

Before `compose.create`, `compose.start` or `compose.update` is used live, each
of these gates must be met. The code and its offline tests cannot meet them:

- **Running is not health.** The guard sees only that containers run. Something
  else must show that the new revision works.
- **Going back does not undo changes to volume data.** The previous revision
  gets the volumes as the failed one left them. Each revision change needs a
  backup, or proof that the old revision can still use the data.
- **The approved image id must match the pinned manifest.** For every entry of
  `image_ids`, show that the id is the `config.digest` of the manifest the
  digest names, for the NAS's platform.
- **Total capacity.** Quotas are per owner. The guard adds up all owners and
  reads the NAS before anything grows; see [guard-capacity.md](guard-capacity.md)
  for how, and for what must be shown live.
- **No other writers** in the managed namespace: no person, app or automation
  changes the guard's projects, containers or images while it is in use.
- **One call, one replacement.** Show that `UpdateProject` applies the content
  it was sent whenever it replaces the containers, that it replaces them at
  most once per call, and that a call which seems finished cannot act later,
  also after an error, a lost connection or a Docker app restart. That a
  call has finished must not be inferred from polling instead.
- **One start.** Show that `StartProject` acts at most once per call, and that
  a call which seems finished cannot act later, also after an error, a lost
  connection or a Docker app restart.
- **One stop.** Show that `StopProject` acts at most once per call, and that a
  call which seems finished cannot act later, for example on a project that was
  started again since. Until then, a stop followed by a start is not a proven
  restart and not for routine use.
- **No pull.** Show that UGOS honours `pull_policy: never` in `CreateProject`,
  `StartProject` and `UpdateProject`.
- **A tested recovery procedure** for a pending update.

These also need a real NAS and are not yet verified:

- that `CreateProject` with `runProject: false` creates without starting;
- that `ContainerListV2` lists containers that were never started, with their
  `imageId`. If not, every create stays unresolved;
- that `StartProject` keeps the containers. If it replaces them, every start
  ends pending;
- that `StopProject` leaves every container listed, not running, with a project
  `status` other than 1. If not, no project can be started again;
- that UGOS accepts the JSON-form Compose file;
- how `GetProjectListV3` spells digest-pinned images in `imageName`, which
  the identity check compares;
- whether unstarted projects expose stable container IDs and creation
  timestamps, and whether `originalTotal` covers the complete list,
- whether a project is still listed after `DownProject`;
- whether `containerList` carries full container ids; if they are shortened,
  every `compose.logs` is refused;
- whether `ShowContainerLogsFollow` works for a stopped container and for the
  guard's own account, and whether its first piece arrives within the pause;
- that `UpdateProject` accepts the JSON-form Compose file, replaces every
  container when only labels or the image differ, keeps named volumes, and
  keeps the project's folder and `createTime`. If `createTime` changes, every
  update ends pending;
- whether `UpdateProject` answers before the containers are replaced, and
  whether 20 seconds are enough for it to finish;
- that `ContainerListV2` reports a full `imageId` and the same `containerId`
  as the project listing, and that its `originalTotal` covers all containers;
- that `status` is 1 when all services run, and what it is when one exited;
- that Compose finds an image pinned by digest when it was loaded from an
  archive rather than pulled;
- that Docker enforces `cpus`, `mem_limit` and `pids_limit` on the UGOS
  engine.

Running any of this against a NAS, including a disposable live
qualification, needs separate, explicit authorization from the owner, and so
does any later cutover of real workers to the guard. Nothing in this change
deploys, enables or grants anything.
