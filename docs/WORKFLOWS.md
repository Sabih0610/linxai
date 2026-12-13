# Typed provisioning, remote Linux and network-device development

Gate F extends the existing registry/service/jobs rather than executing legacy
recipe command strings. The current coherent paths are repeatable Python stdlib
project provisioning, strict authenticated SSH to a typed peer, and a persistent
development switch with inspect/diff/apply/verify/validated restoration. This is
partial breadth: Node, Go, C++, Docker and MERN project recipes exist, plus repository and
deployment recipes (week 5); package recipes, physical vendors and broader resource actions
remain in the requirements matrix, not silently removed.

## Python environment / DevOps recipe

`environment.python` and `project.scaffold` require an explicit path under the
owner's configured workspace. The fixed isolated OS-Python worker rejects root,
unsafe directories, traversal/symlinks, conflicting files and unmanaged existing
environments. It uses venv without pip/network downloads, copies the trusted OS
interpreter, records its digest and preserves existing packages/files. Generation
is fd-anchored; activation paths are rewritten to the final owned path. Existing
interpreter verification hashes it without executing potentially untrusted startup
files. Conflicting owner edits fail prerequisites before new work is performed.
No broad system pip, apt/curl fallback or project-supplied shell script is run.

Natural language examples: `create a python environment in demo` and
`provision a python project at demo`. Both produce the standard preview, exact
confirmation, mandatory checks, supervised execution and verified result. A failed
partial environment is left for review, not recursively deleted or blindly retried.

## Node.js, Go, C++ and Docker project recipes

`project.node`, `project.go`, `project.cpp` and `project.docker` (13 November 2026 for the
last three) share one fixed recipe table in the ordinary-user worker
(`operations/_workflow_program.py`). Each writes only its own template files (mode 0600,
atomic, exclusive create) into a new or already-managed folder under the workspace,
records a marker (`.linxai-<stack>.json`), refuses before writing anything if an owner
has edited a recipe file, and verifies every byte afterwards. Nothing is downloaded,
built or run by LINxAI; the result reports whether the toolchain is installed.

| Recipe | Files | Design points |
| --- | --- | --- |
| Node.js | `package.json`, `index.js`, `README.md`, `.gitignore` | stdlib HTTP server on 127.0.0.1 |
| Go | `go.mod`, `main.go`, `main_test.go`, `README.md`, `.gitignore` | stdlib only (builds offline), health handler with a unit test, listens on 127.0.0.1:8080 |
| C++ | `CMakeLists.txt`, `main.cpp`, `README.md`, `.gitignore` | C++17, `-Wall -Wextra -Wpedantic`, a `ctest` smoke test; also builds with plain `g++` |
| Docker | `Dockerfile`, `app.py`, `compose.yaml`, `.dockerignore`, `README.md` | slim base, **non-root user**, healthcheck; Compose publishes on **127.0.0.1 only**, read-only filesystem, `no-new-privileges` |

Natural language: `create a go project in svc`, `set up a golang service in svc`,
`create a c++ project in tool`, `scaffold a cmake app in tool`, `set up a docker
environment in box`, `create a dockerized app in box`. These are matched
deterministically; the model is not asked.

Real-toolchain proof (`scripts/validate_recipes.py`, WSL Ubuntu 24.04, 13 November 2026,
`evidence/qa-2026-11-13/recipes-validation.json`): 9/9. Every project was generated
through the typed service, regenerated to show idempotence, and an owner edit was
refused. Then:
* C++ built warning-free with host `g++ -Werror`, ran and passed its self-test;
  CMake configure, build and `ctest` passed in an Alpine container.
* Go `vet`, `test` and `build` passed offline in `golang:1.22-alpine`.
* The Docker image built from the generated Dockerfile; the container served its
  health check on 127.0.0.1, on a read-only filesystem, as uid 10001.

Containers mount the project read-only; the official images are pulled by Docker.

## Repository and deployment recipes (week 5, D6 stretch)

Same fixed recipe table, same guarantees (private files, exclusive create, owner edits refused,
every byte verified, nothing run). Both can be added to a folder that already holds another
managed project.

| Recipe | Files | Design points |
| --- | --- | --- |
| `project.repository` | `.github/workflows/ci.yml`, `.github/dependabot.yml`, `.editorconfig`, `.gitattributes`, `SECURITY.md`, `CONTRIBUTING.md` | none of the files another recipe writes; CI token is `contents: read`, checkout keeps no credentials, the test step picks `make test`, `npm test` or `go test ./...`; LINxAI does not run `git` |
| `project.deploy` | `deploy/linxai-app.service`, `deploy/README.md` | systemd **user** unit (`WantedBy=default.target`, `NoNewPrivileges=yes`) running `docker compose up` in the project; the absolute project path is filled in and must use only letters, digits and `. _ - /`; LINxAI does not link, enable or start the unit |

Natural language (fixed rules, the model is not asked): `create a repository in app`, `add ci to
app`, `add repository files to app`, `create a deployment for app`, `add a systemd user unit to
app`, `deploy app as a user service`. The path must be one word (no spaces), so a request such as
"create a repository in app and restart ssh" is not read as a folder name.

Status: offline tests (`test_workflows`: phrases, refusals, template table) and a native Linux
test (`tests/test_native_workflows.py`). The generated CI workflow has not run on GitHub and the
unit has not been linked on the VM; both are owner steps.
Installing Docker, Go or CMake themselves is a package installation (root) and is not
part of these recipes.

## MERN project recipe (6 December 2026)

`project.mern` uses the same recipe table and is the first recipe with subfolders. Folders
are created parents first with mode 0700; before any file beneath an existing folder is read
or written, that folder must be a private, owned, non-symlink directory (a symlinked or
group/world-writable `server/` or `client/` is refused at the check step, before anything
is written). Marker: `.linxai-mern.json`; recipe id `mern-v1`.

| Part | Files | Design points |
| --- | --- | --- |
| API | `server/package.json`, `server/app.js`, `server/index.js`, `server/app.test.js` | Express 5 + Mongoose; listens on 127.0.0.1:5000; 10 KiB JSON limit; item names validated (1-100 characters) before the database; client errors answered as `bad request`, server errors as `internal error` without details; `npm test` (node:test) runs without a database |
| Client | `client/package.json`, `client/vite.config.js`, `client/index.html`, `client/src/main.jsx`, `client/src/App.jsx` | React 18 + Vite 6; dev server on 127.0.0.1:5173 forwarding `/api` to the API |
| Database | `compose.yaml` | MongoDB 7 for development, published on **127.0.0.1 only**, `no-new-privileges`, named volume; no authentication, so it is for local development only |
| Project | `README.md`, `.gitignore` | Run order; `node_modules/`, `dist/`, `.env` ignored |

LINxAI downloads nothing for this recipe: dependencies are declared in the two
`package.json` files and installed by the owner with `npm install`, which is why the
MongoDB/React parts are now in scope (the earlier matrix excluded them because they need
package downloads). Natural language: `create a mern project in shop`,
`set up a mern stack app in shop`, matched deterministically.

Checks run on 6 December 2026 (Windows owner PC, Node 26.13.1, npm 11.20.0, packages
installed with `--ignore-scripts` in a scratch copy of the exact template bytes): server
`npm test` 2/2 (health without a database; empty, blank, 101-character and malformed JSON
items all rejected with 400), resolved express 5.3.0 and mongoose 8.24.12; client
`npm run build` passed with vite 6.4.6, @vitejs/plugin-react 4.7.0 and React 18.3.1. Not
yet run: the native Linux tests in `tests/test_native_workflows.py` (WSL was not installed
on the owner PC after the Windows reinstall), a live API against a real MongoDB, and the
VM lab.

## Configured assets and strict SSH

The agent reads a private owner-owned ~/.linxai/assets.json at startup; it is not
accepted from model/request fields. At most 32 named assets are admitted. Example:

```json
{
  "switch": {"platform":"development_file", "path":"/home/OWNER/linxai-work/switch.json", "ports":["port1","port2"]},
  "lab": {"platform":"linux_ssh", "host":"example.invalid", "username":"owner", "port":22,
    "expected_uid":1000, "python":"/home/owner/.local/share/linxai/venv/bin/python",
    "key_path":"/home/OWNER/.ssh/LAB_KEY", "known_hosts":"/home/OWNER/.ssh/known_hosts"}
}
```

These are metadata examples, not real credentials/devices. The development file's
parent must already be private/owned. SSH key and known-hosts files are checked for
ownership, links, permissions and change since approval. Existing VPSServer endpoint
fields are reused through vps/server_types.py; the legacy Paramiko manager remains
outside this trusted route. No AutoAddPolicy is used by the new path.

`remote.operation` uses /usr/bin/ssh as an exact argument array with shell=False,
BatchMode, StrictHostKeyChecking, a configured known-hosts file and no user SSH
configuration, agent forwarding, local command, control-master or host-key update.
SSH necessarily invokes a **fixed quoted remote bootstrap**, never a model command:
the configured interpreter runs -I -B -m operations.remote_peer. Only typed JSON is
sent on stdin. The peer derives identity from the OS SSH login, loads its own private
~/.linxai/remote.json workspace configuration, rejects replay and invokes the same
registry/service/broker. Local caller UID/model claims cannot grant remote privilege.
Remote service changes still require that host's trusted OS authorization.

The peer result binds UUID, expected remote UID and verified outcome. Missing
credentials, host mismatch, malformed output and timeouts fail explicitly; lost
responses are not automatically retried. `on lab show memory usage` uses this route.
For remote create operations, use paths relative to the peer's independently
configured workspace. Recursive remote requests and raw command fields are rejected.

Actual SSH authentication requires a prepared known host/key/ordinary account;
none was available for this task. Native tests execute the real peer protocol and
replay database locally through pipes; that is **not SSH authentication evidence**.

## Device interface and development adapter

Stable contracts are device.initialize, device.inspect, device.interface.set and
device.interface.restore. `development_file` implements the shared protocol with
real private JSON state and exclusive transaction snapshots. Other platforms fail
explicitly; this adapter does not claim router/switch vendor compatibility.

The Assets view initializes/inspects the configured development device and previews
interface up/down changes. The backend obtains its own revision before constructing
the mutation; omitted client preconditions cannot omit this check. Approval binds
the asset/interface/state/revision/transaction. Stale state, unknown interfaces,
symlinks and consumed transaction IDs reject dispatch. Atomic replacement and
fsync preserve the captured state; all product writers use the per-device lock.
Concurrent external writers are unsupported and must be reconciled by the owner.

A verified interface change offers a typed restoration only after prior state is
captured and current restoration checks pass. Restoration is a new preview/action,
requires the exact post-change revision, same asset/UID, an unconsumed snapshot and
300-second lifetime. It never executes a rollback string or overwrites intervening
edits. Failed/uncertain operations require review; no universal recovery is claimed.

## Actual verification and pending acceptance

Windows: 166 tests run, 163 passed/3 POSIX skips (1.537 s). Four new native tests
passed in 25.851 s: real repeatable Python project/interpreter; preservation of
owner edits; development-device diff/apply/verify/restore/replay/stale/symlink cases;
actual local typed remote peer with durable replay rejection. No physical device,
real SSH login or service mutation was tested. Full combined runs are recorded in
VERIFICATION.md. Vendor/emulator selection remains a deployment decision; the
shared contract and development adapter are usable meanwhile.

Requirement coverage advances environment/DevOps scope, 15–25, 52–62 and 63–70
partially. Predictive resources (50), full legacy recipe breadth, multi-host lab
acceptance and performance remain explicitly pending. All original 1–72 identifiers
and unknown source labels are preserved.
