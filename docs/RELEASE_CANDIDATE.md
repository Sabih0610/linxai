# Integrated development candidate and continuation

Current status: **PARTIAL**. This is a development candidate, not an accepted
full-scope release. No gate is PASS only from mocks, WSL or the presence of source.
Acceptance gates are A–H. Original inventory items **1–72** stay in
REQUIREMENTS_TRACEABILITY.md with their evidence and gaps. Older completion claims
in other documents are historical.

This page was rewritten on 7 December 2026 against the code on branch
`feat/mern-recipe` (uncommitted work included). Each statement below was checked
against the named source or evidence file.

## Typed actions

`operations/registry.py` defines **43** `ActionContract` entries. 9 need
authenticated administrative authorization through the root broker. 34 run as
the ordinary user. Model command text and model privilege flags give no authority.
An action that is not in the registry is refused.

| Area | Actions | Privilege |
| --- | --- | --- |
| Host reads | `disk.usage`, `memory.usage`, `ports.listen`, `service.status`, `process.list`, `path.inspect`, `user.lookup`, `resource.forecast` | user |
| Workspace files | `file.create`, `directory.create` | user |
| Services | `service.start`, `service.stop`, `service.restart` | admin (broker) |
| Firewall | `firewall.inspect` (read-only) | admin (broker) |
| Process priority | `process.priority.lower` | user |
| | `process.priority.restore` | admin (broker) |
| Projects and environments | `environment.python`, `project.scaffold`, `project.node`, `project.go`, `project.cpp`, `project.docker`, `project.mern`, `project.repository`, `project.deploy` (week 5) | user |
| Network devices | `device.initialize`, `device.inspect`, `device.interface.set`, `device.interface.restore`, `device.config.read`, `device.config.set`, `device.config.restore`, `device.config.batch`, `device.config.probe`, `device.discover` | user |
| IoT (MQTT, Modbus/TCP) | `iot.inspect`, `iot.point.set`, `iot.point.restore` | user |
| Remote hosts | `remote.operation` (typed SSH peer, agentless Linux, agentless Windows) | user |
| Incident response | `response.network.block`, `response.policy.revoke` | admin (broker) |
| Face authorization | `auth.face.enroll`, `auth.face.revoke` | admin (broker) |

The `device.interface.*` actions work on a development switch file or a NETCONF
asset. The `device.config.*` and `device.discover` actions need a NETCONF asset.
The development-file adapter is not a vendor compatibility claim.

## What is implemented

**Project recipes.** Node.js, Go, C++, Docker and MERN recipes share one fixed
recipe table in `operations/_workflow_program.py`. Each writes only its own
template files, records a marker, refuses if the owner edited a recipe file and
verifies the bytes. LINxAI downloads, builds and runs nothing for them. Go, C++
and Docker came with commit 801a954. MERN (`project.mern`, recipe `mern-v1`) adds
an Express 5 + Mongoose API, a React 18 + Vite 6 client and a loopback-only
MongoDB 7 compose file. See WORKFLOWS.md for files and checks.

**Resource forecast.** `resource.forecast` samples `/proc/stat` and
`/proc/meminfo` (5–40 samples, 0.5 s apart). It fits a least-squares trend and
an EWMA level, and predicts CPU and memory use 10–600 s ahead. It flags expected
CPU (≥80 %) or memory (≥90 %) pressure. It may list up to five of the owner's own
background processes as candidates. Lowering one still needs a separate
`process.priority.lower` preview. Forecast accuracy has not been measured.

**Model warm-up.** When `linxai-agent` starts, it sends one background load
request to the local Ollama endpoint (127.0.0.1:11434) with an empty message
list (`ai/local_http.warm`, called from `operations/agent.py`). It waits up to
180 s and ignores failure. Each chat request asks Ollama to keep the model loaded
for 30 minutes (`keep_alive`). Nothing is downloaded or pulled. The default
planner model name is `qwen2.5:1.5b`. Deterministic plans work with no model.

**Firewall inspection (new this week).** `firewall.inspect` takes one port and
tcp or udp. Firewall rules are root-only, so it goes through the broker with the
polkit action `org.linxai.firewall.read` (`auth_admin`). The root worker reads the
nftables ruleset and `ufw status`, changes nothing and returns a bounded report.
There is no firewall-change action.

**Standard audit records (new this week).** `operations/audit.py` adds
`timestamp`, `session_id`, `host`, `module`, `event_type` and `level`
(error/warning/info from the status word) to every record. A value the writer
already set is kept. Ledgers that use it: operations (agent and CLI), remote,
broker, face and policy. A ledger rotates at 8 MiB and keeps three older
generations.

**Log viewer and status (new this week).** `linxai --logs N` (1–200) reads the
owner's `~/.linxai/operations.jsonl` directly, so it works while the agent is
stopped. `--module`, `--level`, `--summary` and `--follow` work only with
`--logs`. Root daemon ledgers are not shown. `linxai --status` reports core,
broker, eBPF, policy, face, voice, model, remote and logging. Each check runs on
its own, so one broken part shows as unavailable without hiding the others. It
starts or authorizes nothing (`operations/status.py`).

## Components and boundaries

The ordinary-user CLI and the Qt desktop (Assistant, Operations, Assets, Security
and Activity tabs) use the authenticated user agent and the existing
OperationService and registry. The local service refuses every administrative
action. Administrative work needs the separate root broker and polkit, or a
qualified protected face proof. The broker accepts only the 9 admin actions.

The sensor, the deterministic monitor, the kernel policy daemon and the face
daemon are separate supervised services. Monitoring and policy logic do not
depend on the desktop or the model. Root code is packaged separately and verified
before it is loaded. App installation and startup enable no privileged service,
BPF hook, camera, microphone or model.

**Automatic response stays off by default.** `deployment/response.example.json`
sets `auto_enabled: false`, and automatic reuse runs only when that value is
exactly `true` and the kernel is qualified. Face as the primary method is off by
default (`deployment/face.example.json`, `primary_enabled: false`).

## Install and use as an ordinary Linux account

Use native Linux storage and CPython 3.11–3.13 (`pyproject.toml`). Keep BCC and
protected camera bindings in their OS interpreter. Never use sudo for these steps.

```sh
python3 scripts/setup_dev.py
.venv/bin/python -B scripts/test.py offline
.venv/bin/python -B scripts/test.py linux
sh install.sh --desktop
# Optional only: sh install.sh --desktop --voice
mkdir -m 700 "$HOME/linxai-workspace"
"$HOME/.local/share/linxai/bin/linxai-agent" --workspace "$HOME/linxai-workspace"
# In another ordinary-user terminal:
"$HOME/.local/share/linxai/bin/linxai-desktop"
# Optional existing local speech weights:
# linxai-desktop --voice-model /absolute/existing/whisper-model
```

Ask for things like `show memory usage`, `show listening ports`, `create a mern
project in shop` or `is port 22 open in the firewall`. Review the preview and
its mandatory checks, then confirm. Voice creates a preview and never confirms it.

CLI: `linxai --ask '...'`, `--confirm ID --digest DIGEST`, `--jobs`, `--logs N`,
`--explain ID`, `--timeline N` and `--status`. A direct typed CLI action uses the
local service, so a direct administrative action is refused. Use the agent
preview workflow for administrative actions.

Installation refuses an existing prefix. For upgrades, install to a new
`--prefix`, verify it, then switch. `sh uninstall.sh --prefix ...` removes only
that install and keeps configuration and audit. See INSTALLATION.md.

## Candidate and artifact commands

```sh
.venv/bin/python -B scripts/run_candidate.py --offline --desktop --report candidate-acceptance.json
# Exit 3 = ordinary-user checks passed; lab acceptance still pending.
.venv/bin/python -B scripts/soak.py --seconds 30 --report soak-report.json
# After reviewing and committing all changes:
.venv/bin/python -B scripts/package_candidate.py --offline --output dist/candidate-COMMIT
.venv/bin/python -B scripts/verify_candidate.py dist/candidate-COMMIT --desktop --report artifact-acceptance.json
```

`package_candidate.py` refuses a dirty Git tree. It writes `source.tar`, the
application wheel, a separate `trusted-components.tar` and `manifest.json` with
the repository, branch, commit and SHA-256 hashes. It does not install, publish,
sign or enable anything. This is not a signed supply-chain attestation.
`soak.py` covers only the operations/audit workload. It is not the 24-hour
full-system stress test.

## Checks run for this rewrite

- Windows, 7 December 2026, `.venv-windows`, `scripts/test.py offline`: first run
  345 run, 0 failures, 1 error, 17 skipped. The error was a 5 s subprocess timeout
  in a typed SSH metadata import check. The immediate rerun: 345 run, 0 failures,
  0 errors, 17 skipped. Linux-only tests are among the skips.
- No Linux or VM run was made for this rewrite. Earlier results are in
  PROGRESS.md and VERIFICATION.md.

## What is not proven

- **Kernel enforcement.** The Gate E qualification passed on 9 November 2026 on
  kernel 6.8.0-147 (`docs/evidence/vm-lab-2026-11-08/gate-e/`). That run had no
  alternate-path cases. On 7 December, on kernel 6.8.0-155, the new qualification
  failed at the TCP Fast Open baseline before installing anything. The probe was
  fixed the same day. The rerun with the fixed probe has not happened yet.
- **Face authorization.** Real-camera enrollment worked on 13-14 December 2026, but the
  first spoof run did not qualify it and the self-paced check has not run on hardware
  (`evidence/face-2026-12-14/RESULTS.md`). The liveness heuristic is unqualified and
  primary face use stays off.
- **Hardware.** Physical display, input, audio and camera accuracy are not measured.
- **New this week, on Linux.** `firewall.inspect` has not yet run through the
  broker and polkit on the VM. The MERN native Linux tests
  (`tests/test_native_workflows.py`) and a live API against MongoDB have not run.
- **Load.** The longest integrated soak was 13.05 h (shortened, owner accepted; `evidence/soak-2026-12-12/README.md`). There is no 24-hour result.

## Remaining work

| Area | Still partial | Next evidence |
| --- | --- | --- |
| AI/planning | Intent accuracy 83/99 on the 7 Dec per-label set (`docs/evidence/intents-2026-12-07/`); nuanced follow-ups | More corpus runs with the real local model |
| DevOps | No repository, package or deployment recipes; no firewall-change action | Typed recipes in `operations/workflow_contracts.py` with native tests |
| Resources | Forecast accuracy and lowering benefit unmeasured | Forecast error on recorded samples; five-load lab |
| Kernel/SOC | Alternate-path qualification not yet passed on 6.8.0-155 | `qualify.sh` on the VM with the fixed probe, then red-team block, daemon restart and reboot checks |
| Adaptive response | Scoped IPv4 TCP (and IPv4-mapped IPv6) only; automatic mode off | Gate E rerun, then first-response/near-match/recurrence/revoke/expiry with desktop and model stopped |
| Auth | Camera heuristic unproven | Controlled `accept_face.py` with repeated spoof and account tests; keep primary off |
| Remote/devices | Lab hosts only; no separate physical hosts | Real multi-host lab |
| Voice/desktop | Physical accuracy not measured | Opt-in desktop/hardware groups, `accept_voice.py` with a local model |
| Release | 24-hour load, target fresh install/upgrade and owner acceptance | Full target run; no PASS until every criterion has evidence |

Legacy `main.py` and the legacy executor stay outside the supported agent and
desktop route and must not come back as a fallback. Continue in
`operations/registry.py` and `operations/service.py`; do not add a competing
backend. Local commits are not on GitHub until the owner pushes them.
