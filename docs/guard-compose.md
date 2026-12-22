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
   `StartProject`, `StopProject`, `RestartProject`, `GetProjectListV3`,
   `DownProject`; see [api-docker.md](api-docker.md)),
6. records the project as owned by the worker, with UGOS's project name as
   its backend id.

The guard never opens the Docker socket and never talks to the Docker engine
directly. Everything goes through the same UGOS endpoints the web UI uses.

| Action | Class | What happens |
|---|---|---|
| `compose.create` | create | Render from the template, `CreateProject` without starting, verify, record. |
| `compose.start` | operate | Verify identity, `StartProject`. |
| `compose.stop` | operate | Verify identity, `StopProject`. |
| `compose.restart` | operate | Verify identity, `RestartProject`. |
| `compose.status` | read | Verify identity, report the listed state. Owned projects only. |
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
| Network | `<project>_<owner>_net`, one per project |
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

`enabled` is off unless set; while it is off every compose action is
refused. `project_root` may be left out, and the Docker app's shared folder
is used.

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
`security_opt: ["no-new-privileges:true"]`, `restart: "no"` and the labels.
Nothing else is ever written.

## Quotas

Each principal named under `quotas` has limits on projects, total CPU (in
thousandths of a core), total memory, named volumes, budgeted volume storage
and published ports, plus its own host-port range. A principal with no entry
creates nothing.

Usage is counted from the ownership record: every compose project the
principal owns, through the template it was made from. If a template was
withdrawn from the configuration, its projects can no longer be counted, so
the principal may create nothing new until an operator restores the template
or removes those projects. Removing them still works.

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
to start the project; see rollback below.

## Isolation between workers

- Each project has its own bridge network, named after the project and its
  owner. Projects never share a network, so containers of one worker cannot
  reach another worker's by container network. With `internal_network`
  (the default) a project cannot reach anything outside itself at all.
- Each project's volumes are its own and named per creation.
- Host ports come from disjoint per-principal ranges.
- Every action other than create needs a project the record says the caller
  owns. The tests check both directions: worker A cannot status, start,
  stop, restart, remove or create over worker B's project, and B cannot do
  any of it to A's, and the NAS is not touched by any of those attempts.

## Identity checks and races

Before every start, stop, restart, status and remove, and right after a
create, the guard lists the projects again and checks that the one with the
recorded name:

- is still there,
- lives in the expected folder (`<root>/<project>`),
- still has its Compose file,
- has only containers named `<project>-<service>-<n>` for services of its
  template, running that service's image.

A project that vanished, moved or was replaced in between is refused with
`conflict`, the NAS is not touched, and the ownership record is kept for an
operator to reconcile. A record whose backend id disagrees with the naming
rule is refused the same way.

Creates are checked twice for an existing project: once by the executor
(listing and `CheckProjectName`, which also catches a taken folder) and once
right before `CreateProject`. An existing project is never adopted.

## Receipts, replay and crash recovery

Every compose request gets the same receipts as any other guard request: a
refusal, or an intent before UGOS is called and an outcome after. A request
id is never accepted twice, also after a restart.

If the guard stops between intent and outcome, the request is listed by
`AuditLog::unfinished`. Re-sending it is refused as a replay. A project UGOS
made in the meantime is not in the ownership record, so it is unmanaged:
nobody can operate it through the guard, and a new create for the same id is
refused because the project exists. An operator removes it or reconciles it.

## Rollback and cleanup

- **Failed create.** If `CreateProject` fails, the guard lists again. If a
  project of that name now exists and matches what it just tried to make,
  the guard takes it down (`DownProject`). A project of that name that does
  not match is left alone. The refusal says which happened. No ownership
  record is written for a failed create.
- **Create that UGOS reports but does not list, or lists differently.** The
  create fails with no record; the message says an operator must check.
- **Remove.** `DownProject` with images kept (they may be shared by other
  projects), then a fresh listing: containers still listed fail the remove
  and keep the record. On success the record is forgotten. The result
  includes `still_listed` (whether UGOS still shows the empty project) and
  `volumes_left`.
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
lifecycle, both directions of cross-worker denial, every forbidden setting
above, quotas, gone and replaced projects, replay, crash recovery, failed
create rollback and ownership cleanup.

These need a real NAS and are not yet verified:

- that `CreateProject` with `runProject: false` creates without starting;
- that UGOS accepts the JSON-form Compose file;
- how `GetProjectListV3` spells digest-pinned images in `imageName`, which
  the identity check compares;
- whether a project is still listed after `DownProject`;
- that Docker enforces `cpus`, `mem_limit` and `pids_limit` on the UGOS
  engine.

Running any of this against a NAS, including a disposable live
qualification, needs separate, explicit authorization from the owner, and so
does any later cutover of real workers to the guard. Nothing in this change
deploys, enables or grants anything.
