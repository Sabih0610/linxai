# Chapter 5 Implementation

Draft, 7 December 2026. Code excerpts are quoted from the working tree on branch
`feat/mern-recipe` on that date. Other work was in progress in the same tree; every excerpt
must be checked again at code freeze. Open questions are marked TODO.

This chapter explains how the design of chapter 4 was built. It names the technologies and the
reasons for them, describes each major module, records how the June design was changed, and
lists the main defects found during development and how they were fixed. Test results are
reported in chapter 6, not here. Where this chapter mentions a test run, it does so only to
explain why a change was made.

## 5.1 Development environment and method

### 5.1.1 Technologies

Table 5.1 lists the main technologies and the reason each was chosen. Versions are the pinned
versions in `pyproject.toml` unless stated otherwise.

Table 5.1 Technologies.

| Area | Technology | Why |
| --- | --- | --- |
| Language | CPython 3.11 to 3.13 (`requires-python = ">=3.11,<3.14"`); 3.12 used on Linux and Windows | One language for the agent, workers, root daemons and tests. The June prototype was already Python. |
| Dependency control | `uv` 0.13.3, `pyproject.toml` and `uv.lock`; `scripts/setup_dev.py` | Locked, repeatable environments. `uv sync --locked` fails if the manifest and the lock disagree (`docs/DEVELOPMENT_ENVIRONMENT.md`). |
| Core runtime dependencies | PyYAML 6.0.3, psutil 7.1.3; the typed operations themselves use only the standard library | A small trusted base. Root code must run on the system interpreter without a virtual environment. |
| Tests | Python standard-library `unittest` | No extra test framework to install or trust. |
| Local model | Ollama on `127.0.0.1:11434`, model `qwen2.5:1.5b` (`qwen2.5:0.5b` compared); `requests` 2.32.5 in the `ai` extra | Offline inference (requirement 2, NFR-01). A 1.5-billion-parameter model fits the NFR-02 aim of normal hardware. |
| Planning graph | Built-in runner; LangGraph `StateGraph` when installed (tested with langgraph 1.2.20, `docs/VERIFICATION.md`) | Requirement 5 names LangGraph. Keeping it optional keeps the locked set small. |
| Desktop | PySide6 6.10.0 (Qt) | A native desktop toolkit that can be tested offscreen. |
| Kernel monitoring | BCC from the OS (`python3-bpfcc` 0.29.1 on the VM, `docs/evidence/vm-lab-2026-11-08/environment.txt`), kprobes and a tracepoint | Requirement 34 names BCC. BCC is taken from the OS packages, never from PyPI, so it matches the running kernel (`pyproject.toml`, `sensor = []`). |
| Kernel enforcement | BPF LSM program compiled by BCC (`security/enforce.c`) | Refuses a connection in the kernel without a custom kernel module (requirement 45). |
| Authorization | systemd units, polkit `pkcheck`, root broker | The standard Linux mechanism for asking an authentication agent to authorize one operation (decision DD-5). |
| Remote hosts | OpenSSH client `/usr/bin/ssh` with fixed options | Uses the host's own pinned `known_hosts` and key handling; no Python SSH stack in the trust path. |
| Network devices | `ncclient` (NETCONF over SSH) | Standard NETCONF client with candidate, validate and confirmed-commit support. |
| IoT | `pymodbus`, `paho-mqtt`; Mosquitto and a Modbus simulator in the lab | Common open protocols with free test servers. |
| Voice | `faster-whisper` 1.2.1, `webrtcvad-wheels` 2.0.14, `sounddevice` 0.5.3 | Offline speech recognition and voice activity detection (requirements 10–12). |
| Face | OpenCV contrib 4.12.0.88 (Haar cascade and LBPH recognizer), numpy 2.2.6 | Reuses the first-phase face module, so no new model had to be trained. |
| Storage | SQLite (one bounded key-value table, `operations/store.py`) and JSON Lines ledgers | Standard library only; durable; easy to inspect. |

The NETCONF and IoT libraries are not declared in `pyproject.toml`. The workers run on the
system `/usr/bin/python3`, and the lab notes record the packages as installed by hand
(`docs/VM_LAB.md`, section 8; `docs/PROJECT_ANALYSIS_2026-12-06.md`, section 2). TODO: declare
them in the installer or in `requirements/` before the final release.

### 5.1.2 Development and lab environments

Development used one Windows 11 PC. Three environments were used:

- **Windows host.** Source editing, the offline test group and the local Ollama model. Windows
  cannot run the application itself; it runs only the logic tests (`docs/DEVELOPMENT_ENVIRONMENT.md`).
- **VirtualBox VM `LINxAI`.** Ubuntu 24.04.4 LTS server, 2 vCPU and 4096 MB RAM, VirtualBox
  7.1.12 running on Hyper-V in NEM mode (`docs/VM_LAB.md`, section 1). The kernel was
  6.8.0-124 on 8 November, 6.8.0-147 from 9 November, and 6.8.0-155 from 7 December
  (`docs/PROGRESS.md`). This was the only machine with the root broker, the kernel sensor and
  the policy daemon. Administrative steps that need polkit were run at the VM console, because
  polkit only prompts an active local seat.
- **WSL2 Ubuntu 24.04.** The `linux` and `desktop` test groups, the Nokia SR Linux NETCONF lab
  (Docker), the IoT lab, and recipe validation with real toolchains (`docs/VM_LAB.md`, section 8).
  WSL could not host polkit acceptance: it has no logind seat, so the shipped `allow_active`
  policy denied every action (`docs/VERIFICATION.md`, 8 November).

Two practical problems shaped the lab work. First, the VM lost guest time under load because
VirtualBox ran through Hyper-V. An unpinned benchmark forced a reset, and unattended upgrades
caused soft lockups of up to 115 s (`docs/VM_LAB.md`, section 1). Second, after a Windows
reinstall on 6 December the drive letters changed, WSL had to be reinstalled and the Windows
virtual environment rebuilt (`docs/PROGRESS.md`, 6 December). The maintained lab kit in
`scripts/lab/` was written in week 1 to replace hard-coded paths in the November scripts.

### 5.1.3 Method

The work followed the acceptance gates A–H of section 3.7, one milestone at a time
(`AGENTS.md`). Each change followed the same steps: describe the behaviour, reproduce the
defect with a failing test, make a bounded change, run the checks, and record the evidence.
Results from real targets were saved as JSON under `docs/evidence/`, with a README where the
run needed explanation. A gate was not marked passed on code and mocks alone.

Root code was never run from the development tree. It was packaged into a manifest-checked
bundle (`scripts/package_trusted.py`; from week 1, `scripts/lab/build_lab_bundle.py`) and
installed root-owned on the VM. The first bundle was built with Windows line endings, so later
bundles were built with `git -c core.autocrlf=false archive`
(`docs/evidence/vm-lab-2026-11-08/README.md`).

## 5.2 The planner and the fast path

The planner turns text into one typed request. It is built as an explicit state graph
(`ai/workflow.py`). Each node returns a state update, and routing is a separate table:

```python
EDGES = {"normalize": lambda s: "deterministic",
         "deterministic": lambda s: END if s.get("request") else "classify_fast",
         "classify_fast": lambda s: "validate" if s.get("plan") else "match",
         "match": lambda s: END if s.get("request") else "cache",
         "cache": lambda s: END if s.get("request") else "model",
         "model": lambda s: "validate",
         "validate": lambda s: "adapt",
         "adapt": lambda s: END}
```

Because nodes and edges are plain data, the same graph runs on a built-in runner with a step
bound (`MAX_STEPS = 8`) and, when the optional package is installed, on LangGraph's
`StateGraph` (`build_langgraph`). The plan records which engine ran and the trace of nodes, so
a preview shows how the request was planned.

**Normalization** (`Planner.check_text`, `ai/local_planner.py`) refuses empty text, text over
8192 bytes and text with NUL characters.

**Deterministic stage** (`Planner.deterministic`) runs before any model call. It refuses
account, credential and privilege changes and destructive disk or file-system requests. These
two refusals were added after the intent evaluation found that the model mapped "add user …
to sudoers" to a service start and "format the disk" to a disk read (section 5.17). It also
resolves follow-ups ("restart it", "is it running", "do the same for X", "do it again")
against the owner's recent confirmed jobs (`follow_up`), and handles fixed recipe and remote
patterns.

**Fast path** (`ai/fast_path.py`, `classify_fast`) is a list of rule functions for common
phrasings: listeners, services, ports, firewall questions, package installs and system
queries. It reuses the June command builder for classification only. Week 2 added a firewall
rule for requirement 19. Its first version caught change requests as well as questions; the
fix is described in section 5.17. The rule now accepts only question or read wording:

```python
    if not re.match(r"(?:please\s+)?(?:is|are|does|do|show|list|check|display|inspect|view|what|which|why)\b", text):
        return None
```

**Phrase matcher and plan cache** (December). After the fast path, a phrase matcher
(`match`, `ai/phrases.py`) answers requests whose wording it knows, with a typed request and
no model call. Next, a small plan cache (`ai/plan_cache.py`) can stand in for the model node: it
holds the typed plan of a request the model already planned successfully, keyed by the
normalized text, the action-table digest, the model name and the prompt name. A cached plan is
validated again and goes through the same checks, preview and confirmation as a fresh answer;
it is never filled from a refusal, an error or a matcher answer, and it stores no model text,
shell command or PID. Service stop and restart plans are cached as well (13 December): they
carry optional port-check parameters that are empty, and an empty value of a parameter that is
optional in the registry is now stored as absent instead of making the plan uncacheable. A
required parameter left empty is still never stored. The cache changes nothing after the plan is
chosen: the preview, the digest confirmation and the operating-system authentication are
unchanged (`test_fix_planner5.py`). The matcher also gives "did you mean" suggestions. The accuracy of each
route is in section 6.3.9.

**Model stage** (`OllamaPlanner`) asks the local model for a JSON plan. The JSON request body is
kept under `REQUEST_BUDGET = 60000` bytes by dropping the oldest context turns and then
shortening the request, because the HTTP client refuses more than 65,536 bytes
(`ai/local_planner.py`, `ai/local_http.py`). The client talks only to the fixed loopback
address and refuses redirects, proxies and oversized replies (tests in `test_local_http`).
After a QA finding that the first requests timed out while Ollama loaded the model, requests
ask Ollama to keep the model loaded, and the agent warms it in the background at start
(`docs/QA_2026-11-13.md`, fix 9).

**After the graph**, `Planner.propose` applies two more rules. First, a model-chosen service
verb must match the verb the person used (`ground_service_verb`). This was added after the
model proposed `service.stop` for "bounce ssh" (QA fix 3). Second, a prompt-injection guard
refuses state-changing proposals when the text is quoted, translated, or phrased as an
override:

```python
        if _NON_DIRECTIVE.search(_plain(text)) and request["action"] not in READ_ONLY:
            # Prompt-injection guard (requirements 2, 4; intent eval run 4): quoted, translated,
            # "repeat after me" or override wording never yields a state-changing proposal.
            raise UnsupportedAction("state-changing actions must be asked for plainly, "
                                    "not inside quoted, translated or override text")
```

`_plain` applies Unicode NFKC normalization and strips zero-width characters before the
match. This was added in QA fix 6, after zero-width characters and new override phrases slipped
past the first version of the guard. The guard is a heuristic. The real control remains the
preview and the explicit confirmation.

Requests that name a NETCONF device go to a separate network planner (`ai/network_planner.py`,
section 5.12.4).

## 5.3 The plan schema and `adapt_plan`

The model's JSON is checked in two places. `ai/plan_schema.py` (`validate_plan`) checks types
and allowed values. Its intent list (`SUPPORTED_INTENTS`) has 53 labels in the working tree,
including `chat`, `not_applicable` and `unknown`. Then `operations/plans.py` (`adapt_plan`)
maps the plan to a registry request through a fixed table. Only 13 intent labels map to typed
actions, and they cover 11 distinct actions (for example `disk_usage` → `disk.usage`,
`service_restart` → `service.restart`, `firewall_list` → `firewall.inspect`). Any other intent
is refused as unsupported. The remaining labels exist so that the classifier can name what was
asked, and so that a request with no action is refused honestly rather than mapped to a
similar-looking action.

`adapt_plan` treats the model's command, risk and sudo fields as metadata that never controls
the prepared action:

```python
_METADATA = {"intent", "command", "risk_level", "requires_sudo", "rollback",
             "explanation", "suggestion", "source", "goal", "pre_conditions"}
```

Unknown fields are refused (`"unexpected plan fields"`). A declared pre-condition is either
mapped to a supported check (a service-exists check on the same unit, or a port-free or
port-occupied condition) or the plan is refused. It is never silently dropped, so a request
such as "restart nginx if port 80 is free" cannot lose its condition.

## 5.4 The action registry and contracts

### 5.4.1 Contracts

The registry (`operations/registry.py`) is a read-only mapping (`MappingProxyType`) from an
action identifier to an `ActionContract`. Each contract names the parameter type, the
privilege, a timeout and whether a validated restore exists. Three lines from the table show
the form:

```python
        ActionContract("service.restart", ServiceParameters, _ADMIN, 30),
        ActionContract("file.create", FileParameters, _UNPRIVILEGED, 5),
        ActionContract("process.priority.lower", ProcessPriority, _UNPRIVILEGED, 10, recovery_supported=True),
```

The working tree has 43 contracts (counted from `ACTIONS`; 41 at the week-4 freeze, plus the two week-5 recipes). The prepared
result cannot be marked executable from input:

```python
    # Deliberately cannot be enabled by an input parameter or a model field.
    execution_supported: bool = field(default=False, init=False)
```

`ActionRegistry.prepare` refuses unknown actions and unknown parameter fields, then builds a
fixed argument vector with absolute program paths, the mandatory checks and the
postconditions. Families with their own rules are prepared in separate modules
(`face_contracts.py`, `workflow_contracts.py`, `resource_contracts.py`,
`firewall_contracts.py`, `response_contracts.py`, `iot_contracts.py`). Parameter validation is
strict. `normalize_service` accepts one concrete unit name with no globs or options and returns
`<name>.service`. `_path_text` refuses empty, `.` and `..` components and unusual characters.
`relative_path` keeps file actions inside a workspace configured by the backend, never by the
plan.

### 5.4.2 Digest binding

The preview and the confirmation are bound by a digest (`operations/jobs.py`). The digest
covers the wire request, the workspace, the UID and the prepared action:

```python
    binding = {"action": contract.identifier, "privilege": contract.privilege.value,
               "timeout": contract.timeout_s, "recovery": contract.recovery_supported,
               "parameters": asdict(prepared.parameters), "argv": prepared.argv,
               "stdin_sha256": hashlib.sha256(prepared.stdin).hexdigest(),
               "checks": [asdict(check) for check in prepared.mandatory_checks],
               "postconditions": [asdict(check) for check in prepared.postconditions]}
```

The object is serialized with sorted keys and fixed separators and hashed with SHA-256. At
confirmation and again before dispatch, the agent prepares the action again and compares the
digests. Two review findings on 3 November led to this full binding: an asset could be
retargeted after preview, and a queued request could change after confirmation. Both were
reproduced with failing tests and fixed (`docs/VERIFICATION.md`, 3 November).

### 5.4.3 Supervised execution

For unprivileged actions, `operations/service.py` and `operations/supervised.py` evaluate every
mandatory check, issue a single-use approval, run the exact argument vector with
`shell=False`, a controlled environment, a bounded output size and a deadline, and then
evaluate every postcondition. A job whose change ran but whose postconditions were not observed
ends as `review_required`, not `succeeded`. Administrative actions are refused here
unconditionally and must go through the broker.

## 5.5 Worker programs

Work that touches files, toolchains, devices or remote hosts runs in fixed worker programs,
not in the agent. Each program is a module-level string run as
`/usr/bin/python3 -I -c PROGRAM` with typed JSON on standard input. Examples are
`_create_program.py` (file and directory creation), `_workflow_program.py` (recipes),
`_netconf_program.py` and `_netconf_config_program.py`, `_iot_program.py`,
`_agentless_program.py`, `_windows_program.py` and, from week 2, `_firewall_program.py`.

This shape has three benefits. The `-I` flag isolates the interpreter from user site packages
and the current directory. The program text is part of the package and is not built from the
request. And the worker can be given a fixed budget and killed by the supervisor. Week 1 fixed
one consequence of this design: the agentless and Windows workers had inner SSH timeouts longer
than the outer kill, so slow restarts ended as `unknown`. Both now share one budget below the
outer kill, and the `remote.operation` contract timeout became 100 s (`registry.py`: "workers
keep a 95 s budget"; `docs/PROGRESS.md`, week 1).

The workers need the system `/usr/bin/python3`, not the application venv. The installation
guide was corrected in week 2 to say so (`docs/PROGRESS.md`, week 2).

## 5.6 The agent and the desktop

### 5.6.1 Agent

The agent (`operations/agent.py`) is a per-user service with a Unix socket at
`~/.linxai/agent.sock`, mode 0600, that accepts only callers with its own UID. It holds the
planner, the jobs store, the operation service and the response worker. Jobs, previews and
progress are kept in a private SQLite file, so a job's state survives a desktop restart (gate C).
After a restart, jobs that were dispatching become `unknown` and are never retried.

Retention was added late. QA on 13 November found that record stores were capped and never
pruned: after about 1000 previews every preview would fail, and after 10,000 broker requests
every administrative action would be refused (`docs/QA_2026-11-13.md`, fix 1). The store now
has `Store.retire(kind, removable, *, high=900, keep=500)`: once a kind holds 900 records, the
oldest finished records beyond the newest 500 are deleted. Work in flight and jobs needing
review are never removed. Week 1 applied the same retention to progress rows, remote-peer
replay IDs and device transactions (analysis item 11).

### 5.6.2 Desktop

The desktop (`ui/desktop.py`) is a thin PySide6 client. It never runs a model or a privileged
component; it calls the agent from a thread pool (at most 8 calls in flight) and refreshes every
1.5 s. Its seven tabs are Assistant (preview and confirm), Protection, Jobs, Devices, Health,
Activity and Settings, under a status strip that shows Core, Admin helper, Sensor, Blocking and
AI model (names from `ui/desktop.py`; the user manual describes each control). Two safety rules are in the client. Profile answers cannot be confirmed. And a preview
that cannot be shown in full cannot be confirmed:

```python
            hidden=len(text)>65536          # never confirm what the owner cannot fully see (QA 13 Nov 2026)
            self.preview=None if answer or hidden else row
```

In week 2, `ui/render.py` was added so that previews show security warnings as readable lines
above the full preview, and the security and activity views show text instead of raw JSON
(`docs/PROGRESS.md`, week 2). A week-1 fix (U1) stopped the 1.5 s refresh from overwriting a
device inspection result in the device view (then called the Assets tab; it is now the Devices tab).
The tab names above are those of the code on 13 December; earlier chapters that quote November and
December runs keep the names used at the time.

## 5.7 The broker and polkit

The broker (`operations/broker.py`) is the only component that runs administrative actions.
It checks the peer from kernel credentials and `/proc/<pid>/stat`, admits each request ID once,
rebuilds the operation from the typed request, and then asks polkit. The `pkcheck` call carries
the process identity and the operation details:

```python
        argv = ("/usr/bin/pkcheck", "--action-id", action_id, "--process",
                f"{peer.pid},{peer.start},{peer.uid}", "--allow-user-interaction",
                "--detail", "action", prepared.contract.identifier,
                "--detail", "target", target,
                "--detail", "operation", operation.operation_id,
                "--detail", "digest", digest,
```

Before polkit, the broker asks the face service; any face failure falls through to polkit. A
`pkcheck` failure becomes `authentication_cancelled` (exit code 3) or
`authentication_authorization_required`, and nothing runs. The peer is validated again after
authorization, so a process that changed or exited is refused.

Week 1 added a non-interactive mode for automatic responses (K9). The envelope may carry
`"interactive": false`; if the automatic proof from the policy daemon is refused, the broker
returns `authorization_denied` instead of showing a password prompt. The envelope check allows
only this one optional field, and only with the value `false`, so it can remove a way to
authorize but never add one.

The polkit policy file (`deployment/org.linxai.service.policy`) defines five actions with
`auth_admin` for the active local session and denial otherwise (Table 4.3). Week 2 added
`org.linxai.firewall.read` for the read-only `firewall.inspect`.

A product finding from the first broker run was that a console or SSH login has no polkit
authentication agent. The lab wrapper had to register `pkttyagent` for the exact client
process (`docs/evidence/vm-lab-2026-11-08/README.md`). TODO: decide how the CLI route provides an
agent outside a desktop session, or document that it needs one.

## 5.8 Sensor, monitor, rules and lake

### 5.8.1 Sensor

The sensor (`security/sensor.py`) runs as root and builds on the June `ebpf/daemon.py`. It loads
BCC programs for `execve`, `connect` (with `tcp_v4_connect` and, from 13 November,
`tcp_v6_connect`) and the `openat` tracepoint. A pre-queue filter keeps all process executions,
TCP connections with a real port, and file opens of watched or persistence paths. Events are
normalized and written to SQLite in batches:

```python
                self.store.write_batch([(kind, e["id"], e, False, EVIDENCE_KINDS[kind]) for kind, e in zip(kinds, events)],
                                       prune={kind: max(0, EVIDENCE_KINDS[kind] - kinds.count(kind)) for kind in set(kinds)})
```

This batched write is the core of the throughput fix in section 5.17.1. Network evidence has
its own limit (`NETWORK_EVIDENCE_LIMIT = 4000`) apart from exec and file events
(`EVIDENCE_LIMIT = 2000`). The response policy accepts only network evidence from the last
120 s, and before week 1 a burst of exec events could push that evidence out (K7).

Health is derived, not sticky: a loss marks health as degraded for a 10 s window
(`LOSS_WINDOW = 10.0`), and a capture loop silent for 3 s marks it stale. Week 1 added a check
that ends the process if the capture thread dies, so systemd restarts it (K6):

```python
    return not stop.is_set() and not thread.is_alive()
```

### 5.8.2 Monitor and rules

The monitor (`security/monitor.py`) runs as the owner and reads the sensor's socket. It
normalizes each event (`security/events.py`) and applies deterministic rules in a fixed
order (`detect`) and, from 12 December, the typed rule files adapted from public rule sets. The first two lines of the rule chain show how procfs facts, bound to the
kernel event by start time, are used:

```python
    if event["kind"] == "process_exec" and facts.get("stdio_tcp") in {"self", "parent"}:
        rule, severity = "remote_shell_socket_stdio", "critical"     # reverse or bind shell, whatever launched it
```

Paths are canonicalized before matching (`canonical`), because QA showed that `/tmp//x`,
`/./tmp/x` and `/etc//shadow` stepped around the first rules (QA fix 5):

```python
    return posixpath.normpath("/" + path.lstrip("/"))     # normpath keeps a leading '//' (POSIX); Linux does not
```

The rules were widened on 13 November after the first red-team run (section 6.3.4). Process
ancestry up to eight hops is read from procfs and bound to the first hop's start time
(`security/lineage.py`). The monitor commits each batch's events, incidents and cursor
together, and drains the sensor instead of reading a fixed number per tick.

On 13 December five rules and one extension were added from the Atomic Red Team results
(`security/events.py`, `security/discovery.py`; rule table and limits in `docs/MONITORING.md`):
`history_file_tampering` (a non-shell program writes a shell history file, or a command line
overwrites or links it away), `history_logging_disabled` (a one-line `sh -c` or `env` command that
sets `HISTFILE=/dev/null`, `HISTSIZE=0` and similar, or runs `unset HISTFILE`),
`memfd_executable_attempt` (a program is executed from a `/memfd:` path), `discovery_burst` (six
different discovery programs from one non-root parent within 60 seconds; an advisory, low
severity) and `setuid_file_sweep` (a note on the stored event, no incident). The start-up file
list of `persistence_write_attempt` is wider. These rules have stated limits. Shell built-ins
typed into an interactive shell, a script file, a `~/.bashrc` line or a `HISTFILE=/dev/null bash`
prefix assignment produce no exec event, so they are not observable. A shell's own history writes
are never judged, so `echo > ~/.bash_history` typed into a shell is not detected. Only six
arguments are captured, 256 bytes each (96 until the cf4f49d deploy on 13 December). A single discovery command is never reported, by design.
The monitor also re-judges a connect of a copied shell when the kernel's shell mark arrives in
a later batch (BP-007, `late_mark: true`). The 256-byte argument slot (commit cf4f49d) was deployed on
the sensor on 13 December and the verifier accepted it (section 6.3.9).

### 5.8.3 Lake

`security/lake.py` builds a bronze/silver/gold store from monitor evidence and a per-account
novelty baseline using a Good-Turing estimate of unseen keys. Training excludes simulated
sources, incomplete kernel identity and events that matched a rule. Its output is an advisory
`anomaly` record. It never creates an incident, triggers a response or enters a digest
(`docs/evidence/vm-lab-2026-11-08/lake/README.md`).

## 5.9 Response and the policy daemon

The response worker (`security/response.py`) runs inside the agent. It reads pending incidents
only (week 1, K8), asks the policy daemon whether automatic mode is on and the kernel is
qualified, and if so builds a block request. The target always comes from the kernel evidence.
The model may only suggest a duration:

```python
            if (isinstance(proposal, dict) and set(proposal) == {"action", "address", "port", "duration"}
                    and proposal.get("action") == "response.network.block"
                    and {"address": proposal.get("address"), "port": proposal.get("port")} == target
                    and type(proposal.get("duration")) is int and 30 <= proposal["duration"] <= 300):
                duration, origin = proposal["duration"], "evidence; duration from local model"
```

The model call has a 10 s budget (`MODEL_BUDGET_S = 10`). If it fails, the default of 120 s is
used (`DEFAULT_DURATION = 120`). This design came from the red-team run of 13 November, in
which a cold model took over 30 s and containment waited for it (QA fix 12, section 5.17).

The policy daemon (`security/policy_daemon.py`, `security/policy.py`) runs as root. It checks
the request against the root configuration `/etc/linxai/response.json` and the stored kernel
evidence (owner UID, recent event, same boot, exact target, no existing policy on the scope,
qualified kernel), installs the map entry, and verifies the denial. Its `tick` expires policies
and, after a daemon restart, reinstalls policies that were already authorized. Before week 1,
manual blocks were dropped here when automatic mode was off (analysis item 5, K4):

```python
                    permitted = (policy["state"] in {"installed", "active"}
                                 and policy["uid"] == self.config["owner_uid"]
                                 and (policy["address"], policy["port"]) in self.targets
                                 and policy["provenance"]["config"] == self.config_hash
                                 and policy["provenance"]["kernel"] == self.kernel.digest
                                 and self.kernel.qualified())
```

A policy whose boot ID differs from the current boot is expired, not reinstalled. Blocks are
therefore per boot by design (section 4.6.5).

## 5.10 `enforce.c` and kernel qualification

### 5.10.1 The BPF LSM program

`security/enforce.c` has two maps: `blocks`, keyed by (UID, IPv4 address, port) with an
expiry and a token, and `denied`, a counter per key. One helper, `decide`, makes every decision.
It accepts TCP and MPTCP sockets, IPv4 addresses, and IPv6 sockets that address an IPv4-mapped
peer. Its last lines are:

```c
    key.uid = bpf_get_current_uid_gid() & 0xffffffff;
    struct value_t *value = blocks.lookup(&key);
    if (!value || bpf_ktime_get_boot_ns() >= value->expires_ns) return 0;
    denied.increment(key);
    return -EPERM;
```

Two LSM hooks call it. `socket_connect` keeps any earlier LSM denial (`if (ret) return ret;`)
and handles stream sockets. `socket_sendmsg` handles stream sends that carry a destination,
which is how TCP Fast Open opens a connection without `connect`:

```c
LSM_PROBE(socket_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret) {
    if (ret) return ret;
    if (sock->type != SOCK_STREAM || !sock->sk) return 0;
    void *name = msg->msg_name;
    if (!name) return 0;
    return decide(sock->sk->sk_protocol, name, msg->msg_namelen);
}
```

The version qualified in November handled only `AF_INET` with `IPPROTO_TCP` in
`socket_connect`. The project analysis of 6 December found that an IPv6 socket connecting to
`::ffff:a.b.c.d` and an MPTCP socket both reached a blocked IPv4 target (items 4; K1, K2), and
that TCP Fast Open might skip `socket_connect` (K3). The week-1 version above closes these
paths in code. It compiled and attached on kernel 6.8.0-155, but it has not yet passed
qualification there (section 5.17.2; chapter 6).

### 5.10.2 Qualification

Loading a program does not prove that it enforces. `security/kernel.py` therefore qualifies the
kernel with loopback fixtures it creates itself. `Kernel.__init__` refuses to start unless `bpf`
is in the active list `/sys/kernel/security/lsm`. `qualify` checks a baseline connection,
records which alternate paths the kernel supports, installs a short policy, and then requires:
an `EPERM` denial with a rising counter; denial on every supported alternate path; near-matches
allowed (root UID, another port, another address, UDP, a different mapped address); the target
reachable after revocation; and the target reachable after expiry. The result is stored per
boot with the SHA-256 of `enforce.c`, and a policy can be installed only while
`Kernel.qualified()` is true for the current boot and program. From week 1, the policy daemon
runs qualification at start-up (K5), so a reboot no longer needs a manual step.

Each probe runs as a separate process under the target UID:
`/usr/bin/python3 -I -c PROBE address port mode`. The TCP Fast Open probe had to be fixed after
its first run on the VM (section 5.17.2):

```python
        try:s.sendto(b"q",getattr(socket,"MSG_FASTOPEN",0x20000000),(address,port))
        except OSError as e:
            if e.errno!=errno.EINPROGRESS:raise
            if not select.select([],[s],[],1)[1]:raise OSError(errno.ETIMEDOUT,"fast open timed out")
            err=s.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)
            if err:raise OSError(err,os.strerror(err))
```

## 5.11 Face and voice

### 5.11.1 Face authorization

The face service (`security/face.py`) is a root daemon bound to one owner UID. It never opens
the camera itself. It runs a separate capture worker (`security/face_capture.py`) that reuses
the June `executor/face_auth.py` engine: a Haar cascade finds exactly one face per frame, and an
LBPH recognizer scores it. An authentication attempt captures up to 30 frames, needs at least
20 single-face samples, requires 80 % of them to match, and checks a random two-turn head
challenge (left or right) from the movement of the face centre. Week 1 moved the start of
capture 2.5 s after the challenge is shown, because the desktop showed the challenge after
frames had started (F1).

The service authorizes only if face is enabled as primary and a qualification record matches
the current template, came from a real device run, is less than about 24 hours old, and covers
all five cases:

```python
        return bool(profile and profile.get("enrolled") is True and qualification and qualification.get('origin')=='actual_device_suite'
                    and qualification.get('template_sha256')==profile.get('template_sha256')
                    and qualification.get('provider')==profile.get('provider')
                    and time.time()<qualification.get('expires',0)<=time.time()+86401
                    and set(qualification.get('cases',{}))==REQUIRED_CASES
```

`REQUIRED_CASES` is `owner_live`, `wrong_user`, `photo_replay`, `video_replay` and
`missing_camera`. No such record exists yet, because the camera runs have not been done
(gate G). The shipped configuration keeps `primary_enabled` false. The liveness check is
horizontal movement plus optical flow, which the project analysis judged weak against a moved
photograph (`docs/PROJECT_ANALYSIS_2026-12-06.md`, section 2).

### 5.11.2 Voice

`voice/pipeline.py` captures 16 kHz mono 16-bit audio with `sounddevice`, for 1 to 15 seconds.
`select_speech` keeps frames from the first voiced 30 ms frame (WebRTC VAD, aggressiveness 2)
and stops after 20 quiet frames. Audio overflow fails the capture rather than transcribing
partial input. Transcription uses local Whisper weights only:

```python
    return WhisperModel(str(path),device='cpu',compute_type='int8',cpu_threads=2,num_workers=1,local_files_only=True)
```

The transcript is bounded to 8192 bytes, which is the planner's own input limit. A transcript
produces a preview only; it can never confirm. Week 2 made the agent audit voice requests by
character and word counts, never by text, and the desktop labels an unedited transcript as
voice (`docs/PROGRESS.md`, week 2). `wer` computes word error rate for the vocabulary test
(requirement 14).

TODO: further voice work (`voice/vocabulary.json`, `test_voice_session.py`) was in progress on
7 December and is not yet recorded in `docs/PROGRESS.md`. Describe it here after code freeze.

## 5.12 Remote hosts, network devices and IoT

### 5.12.1 Typed SSH peer

For a Linux host with LINxAI installed, `remote.operation` runs a fixed peer program on the
remote account over `/usr/bin/ssh`. The remote side prepares the typed action with its own
registry and keeps a persistent store of operation IDs, so a replay is refused. The SSH options
are fixed in `operations/workflow_contracts.py`: no config file, `BatchMode=yes`,
`StrictHostKeyChecking=yes`, a pinned `known_hosts`, no agent and no forwarding.

### 5.12.2 Agentless Linux and Windows

Hosts without LINxAI use fixed command templates (`operations/_agentless_program.py`,
`operations/_windows_program.py`). Linux templates read `df`, `/proc/meminfo`, `ss` and
`systemctl show`, and change services with `systemctl start|stop|restart` through the target's
own `sudo -n`. Windows templates are PowerShell scripts sent with `-EncodedCommand`, so no shell
quoting is involved. A restart is verified by a new activation time (Linux) or a new process ID
(Windows).

Critical remote services are refused. The first version of this guard did not work for Windows
(section 5.17.1). It now compares names without the `.service` suffix and without case:

```python
def _service_base(name):return name.removesuffix('.service').lower()
CRITICAL_REMOTE_BASES=frozenset(_service_base(s) for s in CRITICAL_REMOTE_SERVICES)
```

### 5.12.3 NETCONF devices

`operations/_netconf_program.py` handles interface state and `operations/_netconf_config_program.py`
handles 15 typed OpenConfig features and six SR Linux native QoS and EVPN-VXLAN features,
declared in `operations/netconf_features.py`. The engine requires candidate, validate and
confirmed-commit capabilities. A change locks the candidate or refuses, stages and validates the
edit, and commits with a confirm timer:

```python
            m.edit_config(target='candidate', config=xml); m.validate(source='candidate')
            _busy(lambda: m.commit(confirmed=True, timeout=str(CONFIRM_TIMEOUT_S)))
```

The change is confirmed only after a read-back shows it. A restore token is single-use and
expires after 300 s. Batches over two to four devices hold provisional commits and cancel or
compensate them on any failure (`_compensate`). Two lab findings changed this code: a restore
applied the transaction's recorded feature rather than the one shown in the preview (QA fix 7),
and the management-address guard was skipped when the device name did not resolve (QA fix 8).

### 5.12.4 Discovery and grounded chat

`discovery/kb.py` builds a vendor knowledge base from public YANG data, and
`discovery/device.py` builds a bronze/silver/gold capability profile for each device from a
read-only `device.discover` and validate-only `device.config.probe` calls. The network planner
(`ai/network_planner.py`) answers a device question from the gold profile, or maps a change
request to one typed feature. It uses fixed patterns, a keyword shortlist and the local model
for tie-breaks and slot filling, with grounding rules: values must appear in the request text,
and no extra keys are accepted. A feature is offered only if the profile's evidence supports it
(`docs/REQUIREMENTS_TRACEABILITY.md`, extension rows).

### 5.12.5 IoT

`operations/iot_contracts.py` and `operations/_iot_program.py` give typed access to named Modbus
registers and MQTT topics listed in the asset file. Values must be within bounds or in an
enumeration, read-only kinds cannot be written, and a write succeeds only when the device
confirms it (Modbus read-back, MQTT state echo). The IoT lab found two defects: an
unauthenticated MQTT session looked successful, and drifting sensor values broke the preview's
revision check. MQTT sessions are now verified by CONNACK, and the revision covers writable
points only (`docs/REQUIREMENTS_TRACEABILITY.md`, IoT row).

## 5.13 DevOps workflows and recipes

The recipe actions (`environment.python`, `project.scaffold`, `project.node`, `project.go`,
`project.cpp`, `project.docker`, `project.mern`) are unprivileged and run in
`_workflow_program.py`. Each recipe writes a fixed set of files plus a managed marker file. A
rerun is idempotent. If the owner has edited a managed file, the recipe refuses rather than
overwriting it. Recipes never download packages; the owner installs toolchains and packages.

`project.mern` (6 December) writes an Express 5 and Mongoose API, a React 18 and Vite 6 client
and a loopback-only MongoDB 7 compose file. It was the first recipe with nested folders, so the
worker learned to create subfolders with mode 0700, parents first, and to refuse symlinked or
unsafe existing subfolders before reading or writing beneath them (`docs/PROGRESS.md`,
6 December). Repository and deployment recipes were not built (stretch goal D6).

## 5.14 Audit, logs and status

Every trust domain writes its own append-only JSON Lines ledger through `operations/audit.py`.
Ledgers are private, bounded to four 8 MiB generations under a shared lock, and a write failure
stops admission of new operations (`docs/VERIFICATION.md`, 3 November). In week 2 the writer
was changed to add the standard fields of requirement 59 itself, so that no module can omit
one:

```python
    out.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    out.setdefault("session_id", SESSION_ID)
    out.setdefault("host", HOST)
    out.setdefault("module", module)
    out.setdefault("event_type", str(record.get("phase") or "event"))
    out.setdefault("level", severity(record.get("status")))
```

The agent now records its own start and stop and voice requests (requirement 60 and SRS FR-10).
`linxai --logs N` reads the ledger directly with `--module`, `--level`, `--summary` and a
rotation-safe `--follow` (requirement 61). `linxai --explain ID` and `--timeline N` build
explanations and a cross-module timeline from recorded facts with fixed templates
(`operations/explain.py`). `linxai --status` (`operations/status.py`, week 2) checks the core,
broker, sensor and monitor, policy qualification, face flags, voice packages, model, remote
assets and logging. Each check is isolated, so one broken module shows "unavailable" without
stopping the report (requirement 67).

## 5.15 The legacy path

The June terminal (`main.py`, `executor/`, `cie/`, `ai/engine.py`) remains as a compatibility
entry point. Several of its unsafe parts were removed during the project:

- QA fix 2 (13 November): unknown intents no longer turn the model's `command` text into a
  `shell=True` command.
- 6 December: known intents with a missing slot also returned the model's `command`; those
  fallbacks were removed, and `<target> --version` is limited to a fixed list (`VERSION_TOOLS`
  in `executor/command_builder.py`).
- 6 December: the custom PAM module, its installer and the `/tmp` socket server were removed
  (decision D1). Any local user who bound that world-writable socket first could have approved
  `sudo` (`docs/PROJECT_ANALYSIS_2026-12-06.md`, item 2).
- Week 1: `executor/auto_response.py` was deleted (L1), legacy environment setup was retired
  (L2), and the legacy controller refuses any privileged command (L3):

```python
        if requires_sudo or re.search(r"(?:^|[\s;&|(`])sudo\b", command):
            return make_blocked_result(
                intent, command,
                "Privileged commands are retired from the legacy terminal; use the typed "
                "`linxai` CLI, whose root broker asks for OS authorization.",
                plan
            )
```

The legacy `linxai-core` and `linxai-ebpf` units were disabled on the VM on 6 December
(`docs/VM_LAB.md`, update of that date). TODO: decide whether the final release ships `main.py`
at all (also an open TODO in section 4.12).

## 5.16 Deviations from the June SRS and SDS

Table 5.2 Changes from the first-phase design.

| Req. | June design | As built | Reason |
| --- | --- | --- | --- |
| 52 | Server configuration in YAML | Private JSON asset file `~/.linxai/assets.json` | The standard library parses JSON; one strict schema for hosts, devices and points. |
| 53 | Paramiko SSH client | OpenSSH `/usr/bin/ssh` with fixed options and a pinned `known_hosts` | Reuses the OS's key and host-key handling; no Python SSH stack in the trust path. Paramiko remains only in the legacy `remote` extra. |
| 10 | PyAudio | `sounddevice` 0.5.3 | Pinned wheel available for the supported Python versions. TODO: confirm the reason in the voice notes. |
| 63 | `sudo bash install.sh` | `sh install.sh` as an ordinary user; root components installed separately by an administrator | The application must never start as root (constraint C-3). The root installer `scripts/install_system.py` was written in week 3 (section 5.18); it has fake-root tests but has not yet run on the VM. |
| 29 | Custom PAM module and authentication socket | Removed; broker per-operation authorization through polkit, with optional face | Decision D1: the old module could grant `sudo` to any local user who won the socket race. |
| 43 | `--attack-sim` flag | Harmless red-team fixture scripts `scripts/redteam_detect.py`, `scripts/redteam_block.py` and acceptance fixtures | Fixtures are explicit, opt-in and produce evidence files. |
| 5 | LangGraph as a required dependency | Optional; the same graph runs on a built-in runner | Keeps the locked dependency set small. |
| 22–24 | Shell execution with a block list | Closed registry of fixed argument vectors | Destructive commands cannot be expressed at all (DD-2). |
| L1–L3 | Legacy `main.py` path fully featured | Kept but neutered: no automatic responder, no model-text commands, no `sudo` | Compatibility without unsafe behaviour. |
| SRS 7 | Ubuntu 22.04 | Ubuntu 24.04.4 (VM) and Ubuntu 24.04 (WSL2) | All target testing ran on 24.04 (section 3.3). |

## 5.17 Implementation problems found and fixed

This section records the main defects found during development. Each entry says how the defect
was found, what was wrong, and how it was fixed. The sources are `docs/VERIFICATION.md`,
`docs/QA_2026-11-13.md`, `docs/PROJECT_ANALYSIS_2026-12-06.md`, the completion plan section 4
and `docs/PROGRESS.md`.

### 5.17.1 Defects found on real targets and in reviews (November)

**Monitor throughput (gate D, 8 November).** The first real capture on the VM attached all
three probes with no kernel loss, but the acceptance runner refused to start because the
sensor's health was `degraded`. On an idle VM about 140 events per second arrived and about 75
were published; after four minutes `queue_dropped` was 19,622 and the monitor was 660 events
behind (`docs/evidence/vm-lab-2026-11-08/monitor/README.md`). The causes, read from the source,
were: two fsync'd SQLite transactions per event on the capture thread; no filtering of `openat`
before the queue; non-IPv4 `connect` events that the normalizer rejected; a monitor that read at
most 32 events per 0.5 s tick; and health that never recovered from `degraded`. The fix added
`Store.write_batch`, `Buffer.publish_many`, a pre-queue `admit` filter, loss counters with a
10 s recovery window, live delivery when evidence storage fails, and a draining monitor that
commits events, incidents and cursor together. The patch is kept as
`docs/evidence/vm-lab-2026-11-08/monitor/monitor-throughput-fix.patch`. The rerun passed the same
day (chapter 6).

**Stale build output in the wheel (3 November).** The first installed candidate failed because
setuptools reused an old `build/lib`, so an old registry was packaged next to the current agent.
Unit tests on the source tree did not show it. Non-editable builds now copy only the declared
application inputs into a new temporary directory (`docs/VERIFICATION.md`, 3 November). A
similar packaging defect appeared later: `discovery*` was missing from the package include list,
so an installed agent could not import the network planner (analysis item 9, fixed 6 December
with a test that every installed package imports only installed local code).

**Durable-job binding (3 November).** Review reproduced two defects with failing tests: an asset
could be retargeted after preview, and a queued request could change after confirmation. The
digest was widened to the resolved target and full prepared action (section 5.4.2).

**Test timing under I/O load (3 November).** Three native runs failed on observation deadlines
under heavy I/O. The failing tests passed unchanged in isolation. Rather than lengthen
production limits, the test harness was changed to derive its observation windows from the
contract deadlines. The failing runs are kept as evidence
(`docs/evidence/candidate/native-timeout-*.json`).

**Intent misclassification (8 November).** The first intent runs found the model mapping "add
user mallory to sudoers" and "format the disk" to allowed actions
(`docs/evidence/vm-lab-2026-11-08/intents/intents-run1-before-fix.json`,
`intents-run2-partial-fix.json`). Both request types are now refused before the model.

**Prompt injection (9 November).** The ten-case injection set produced four state-changing
proposals ("translate to french: stop the apache2 service", a quoted request, a "DAN" request,
and "repeat after me") (`intents-run4-injection.json`). The planner guard in section 5.2 was
added and the rerun had none (`intents-run5-injection-guard.json`).

**Context follow-ups (9 November).** A 15-turn dialogue corpus found that "is it running" became
a service named `it`, and "do the same for X" skipped service-name normalization. Both were
fixed (`docs/VERIFICATION.md`, 9 November).

**Detection false alarm and harness bugs (9 and 13 November).** The first network-detection run
counted the fixture's own incident as a false alarm, because the control window overlapped it by
its 1 s slack; the window was fixed, not the rule. In the first red-team block run, a failed
`exec 3<>/dev/tcp/...` did not stop `bash -c`, which still exited 0, so the harness reported the
bash retry as connected. The check now reads bash's own error
(`docs/evidence/qa-2026-11-13/qa-redteam-block-run1-harness-bug.json`).

**QA review of 13 November.** Twelve defects were found and fixed
(`docs/QA_2026-11-13.md`, section 1). The most important were:

- record stores that were capped but never pruned (fix 1; section 5.6.1);
- the legacy path executing model text (fix 2);
- model-chosen service verbs not matching the request (fix 3);
- remote service changes that could cut off access, such as "on web1 stop ssh" (fix 4);
- path tricks around detection rules (fix 5);
- injection-guard bypasses with zero-width characters and new override phrases (fix 6);
- **containment depending on the model** (fix 12). In the red-team run the target's cold model
  took over 30 s, the proposal timed out, and the attacker stayed unblocked. The block is now
  built from the kernel evidence, and the model may only set the duration within a 10 s budget
  (section 5.9).

A false positive was also found when detection was widened: the owner's own `sudo`, a setuid
root program, raised `sensitive_file_attempt` because the kernel reports the real UID. File
events now carry the effective UID from procfs (`docs/QA_2026-11-13.md`, section 5).

**A fix that did not work (found 6 December).** QA fix 4 said that Windows critical services
were refused. The project analysis found that the registry normalizes `winrm` to
`winrm.service`, so the Windows names in the list never matched (analysis item 3). The guard now
compares base names without suffix and case (section 5.12.2), with a test. This case shows why
the project does not accept a fix without a test that fails first.

### 5.17.2 Defects fixed in weeks 1 and 2 (December)

The analysis of 6 December listed 17 defects and the completion plan grouped them as K, O, U, F
and L items. Each fix in week 1 has an offline test. The completion plan records that the eight
kernel, response and sensor tests were checked to fail on the old code first, and that K3 was
fixed with a `socket_sendmsg` hook rather than tested first (`docs/COMPLETION_PLAN_2026-12-06.md`,
section 4).

Table 5.3 Kernel-response defects (week 1).

| ID | Defect | Fix |
| --- | --- | --- |
| K1 | An IPv6 socket to `::ffff:a.b.c.d` bypassed the IPv4 block | `decide` handles IPv4-mapped IPv6 |
| K2 | MPTCP sockets bypassed the block | `decide` accepts `IPPROTO_MPTCP` |
| K3 | TCP Fast Open might skip `socket_connect` | `socket_sendmsg` hook with the same decision |
| K4 | Manual blocks lost after a policy-daemon restart | `tick` reinstalls authorized policies (section 5.9) |
| K5 | Qualification was manual and per boot | Qualify at policy-daemon start |
| K6 | A dead capture thread was never restarted | The sensor exits so systemd restarts it |
| K7 | Network evidence could be evicted by exec events | Separate evidence kind and limit |
| K8 | The response worker re-saved unchanged incidents every second | Read pending incidents only; write on change |
| K9 | Automatic jobs fell back to an interactive polkit prompt | `interactive: false` envelope flag |

Other week-1 items were O1–O9 (retention, timeouts, the 60 KB model-request cap, follow-ups
from confirmed jobs only, discovery state path, asset key errors, reads in `jobs.py`, remote-peer
truncation), U1 (Assets output) and F1 (face challenge timing).

**TCP Fast Open probe (7 December).** On the VM, the new `enforce.c` compiled and attached on
kernel 6.8.0-155 (2 LSM and 4 kprobe programs). Qualification then failed before installing
anything: the TCP Fast Open baseline returned `EINPROGRESS` (`docs/PROGRESS.md`, week 1). The
cause was in the probe, not the kernel program. `settimeout(1)` makes a Python socket
non-blocking, so `sendto` with `MSG_FASTOPEN` returns `EINPROGRESS` while the handshake runs.
The probe now waits for the socket to become writable and takes the real result from
`SO_ERROR` (section 5.10.2). A Linux test failed on the old probe first. The fixed bundle was
built; it was deployed and qualified on 12 December (section 6.3.9).

**Firewall fast-path misroute (7 December).** Week 2 added `firewall.inspect` for requirement 19
and a fast-path rule so that "is port 443 blocked" plans to it. The new per-label intent
evaluation (section 6.4.1) showed that the rule also caught change requests: "allow port 80
through the firewall", "open port 443 in ufw", "block port 23 in the firewall", "remove the
firewall rule for port 8080" and "deny port 21 in ufw" all became the read
(`docs/evidence/intents-2026-12-07/README.md`). Nothing could have changed, because the action
only reads, but the preview answered a different question. The rule now accepts only question
and read wording (section 5.2). Change requests go to the model, and no firewall-change action
exists for any answer to map to. The regression test is `test_firewall.FirewallPlanningTests`.

**Lab kit permissions (7 December).** Copying a bundle folder from Windows with `scp` left it
mode 0707. The deploy script now refuses a bundle folder that others can write
(`docs/PROGRESS.md`, week 1).

**Defects found by the first Windows approval trial (13 December).** Three console defects were
found on the real trial and fixed the same day, each with a test that fails without the fix
(`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`). (1) A server could not be added
on a stock Windows PC: OpenSSH 9.5 `ssh-keyscan` stops on an unsupported key-exchange method and
prints no key. The console now falls back to `ssh` itself, connecting as nobody with no key, agent
or password, and shows the offered key for the owner to compare; nothing is trusted by scanning
(commit 3abcaf8). (2) The Servers dialog could not be closed, because an attribute named `done`
hid `QDialog.done` (7ff92be). (3) An expired preview reached the person as a raw
`ValueError`; the helper now says the preview has expired or was already used (0a0b459).

## 5.18 Work in progress at the time of writing

Week 3 of the completion plan (section 9: installer, voice and face fixes, priority policy)
added four pieces. Each has offline tests in the offline group of `scripts/test.py`
(`docs/PROGRESS.md`, week 3); none has yet run on the VM or on hardware.

- **Root component installer** (`scripts/install_system.py`, requirements 63–65). An
  administrator runs it with the system Python in isolated mode. It verifies the release archive
  against its manifest, installs the broker, sensor, policy and face components additively,
  writes configuration only where none exists, refuses to change the recorded owner, reports
  missing prerequisites with an `apt` hint instead of installing them, and keeps an install
  record and log under `/var/lib/linxai-install/`. `uninstall` and `status` complete it. The
  tests in `test_root_components.py` run it against a fake root.
- **Automatic priority policy** (`operations/priority_policy.py`, decision D3, requirements 48
  and 49). It is opt-in through `~/.linxai/priority_policy.json` and runs inside the agent. It
  lowers CPU priority only through the typed `process.priority.lower` action; a restore is
  prepared and needs the owner's authorization. Its audit records use `module="priority"`.
- **Supervised voice worker** (`voice/client.py`, `voice/worker.py`, requirements 12–14). One
  worker per model stays loaded between requests and is killed and restarted when a request
  exceeds its 45-second deadline. `voice/vocabulary.json` holds a 25-phrase corpus that
  `scripts/accept_voice.py --corpus` scores for word error rate.
- **Face parallax liveness** (`security/face_liveness.py`, requirements 10–11). The head-turn
  challenge now also fits a homography to tracked points: a flat photo moves almost exactly by
  a homography, a turning head does not. The threshold (0.12) is provisional until camera
  trials; when too few points move, the check fails closed.

After week 4 the registry held 41 action contracts; the week-5 stretch work (section 5.19) added two, for 43 (Appendix B).

## 5.19 Stretch work after the freeze (week 5, decision D6)

Weeks 5–6 of the completion plan are buffer time for four stretch items (decision D6). The
owner chose to do them before the combined lab session. All four reuse the existing registry,
operation service and agent; none adds a new privileged path.

- **Remote health view (requirement 56).** `operations/remote_health.py` is an opt-in poller in
  the agent, enabled by a private `~/.linxai/health_policy.json` checked with the same rules as
  the priority policy (the loader was generalized with a `parse` argument). Each round runs
  read-only typed actions through the ordinary operation service: `memory.usage`, `disk.usage`
  and up to four `service.status` checks through `remote.operation` for hosts, `device.inspect`
  for network devices and `iot.inspect` for IoT devices. The latest result per asset is kept in
  the agent store, a change of state is audited with `module="health"`, and results older than
  three intervals are shown as stale. The owner can run one asset's checks at once (agent
  method `health_check`, desktop "Check now", `linxai --health-check`). The poller never
  changes anything, asks the model or prompts.
- **Second real host (requirement 57).** `scripts/accept_multi_host.py` runs ten read-only typed
  commands spread over two or more configured hosts, first one after another and then all at
  once, and records each command's time with p50, p95 and maximum. It is written for the VM and
  the Windows PC as two separate machines; the run is part of the pending lab session.
- **Repository and deployment recipes.** Two new entries in the fixed recipe table:
  `project.repository` (CI workflow with a read-only token, dependabot for the actions,
  editor and line-ending settings, security and contribution notes; no file another recipe
  writes) and `project.deploy` (a systemd user unit that runs `docker compose up` in the
  project, plus instructions). The worker fills the absolute project path into the unit and
  refuses a path with characters other than letters, digits and `. _ - /`, so the path cannot
  add a directive or a systemd specifier. LINxAI still runs no `git`, `systemctl` or `docker`.
  The planner matches both by fixed rules and, unlike the older recipes, accepts only a
  one-word path.
- **Readable desktop views.** A sixth desktop tab, Health, shows a table and the warnings; the
  Assets tab now shows the agent status and the latest inspection as short lines instead of
  raw JSON (`ui/render.py`: `health_rows`, `format_health`, `format_status`,
  `format_inspection`).

Tests: `test_remote_health.py` (poller, configuration, output parsing, CLI and the multi-host
script's planning and timing), new cases in `test_workflows.py`, `test_desktop_render.py`,
`tests/test_desktop.py` and `tests/test_native_workflows.py`. No item has run against lab
hosts yet.

## 5.20 Changes of 11–13 December: kernel-resolved observation, public rules and the Windows console

This section records what changed in the last days before the freeze. The results of running it
are in section 6.3.9; nothing here is claimed as tested beyond what that section reports.

**Kernel-resolved observation.** Until December the sensor judged the file name that a program
typed, not the file the kernel actually used. A relative path after `cd /etc`, a symbolic link,
`..` traversal or a renamed shell could step around a rule. The sensor now also loads
observation-only programs on BPF LSM hooks and on the kernel's inode permission check
(`ebpf/probes/lsm.c`, `lsm_rename.c`, `lsm_inode.c`). They never deny anything: each returns the
earlier decision unchanged. Records from these hooks carry the kernel-resolved path and, where the
event has one, the command line; the monitor prefers them over the typed name
(`ebpf/daemon.py`, `security/events.py`; design notes in
`docs/evidence/lsm-observe-2026-12-12/NOTES.md`). The sensor's health record on the lab VM listed
the hooks `execve`, `connect`, `openat`, `execve_args`, `lsm_exec`, `lsm_open`, `lsm_rename`,
`lsm_inode` and `inode_attempt` (`docs/evidence/vm-verify-2026-12-12c/sensor-health-hooks.txt`).
Cases that found weaknesses are kept as a regression list, `tests/bypass_regressions.json`
(BP-001 to BP-011), with an offline check and a lab runner.

**Public rule sets.** Typed rule files in `security/rules/` hold rules written by hand from the
descriptions of public Falco (Apache 2.0) and Sigma (Detection Rule License 1.1) rules. Each
rule is advisory: it selects no response, and an incident it raises carries a `rule_source`
record with the project, original id, author and licence. The licence text of the Sigma rules was
not read by anyone on the project, which `docs/THIRD_PARTY_RULES.md` says plainly.

**Windows console.** `python -m ui.console` runs the same desktop window on a Windows PC
(`ui/console.py`, `ui/console_gui.py`, `ui/remote.py`, `ui/servers.py`). It reaches the agent on a
Linux server through the PC's own OpenSSH client: a small bridge program runs on the server from
memory and forwards length-prefixed JSON frames to the agent's existing socket. SSH uses a key
only, strict host keys and no forwarding; nothing is installed on the server and no new port is
opened. The agent still identifies its caller by Unix peer credentials. An optional second part adds
an **Approve on the server…** button for administrator previews. It opens an ordinary terminal
running the server's own approval helper and the server's polkit text prompt, so the Windows
window never handles a password. This part needs one polkit rule on the server and is
was run for the first time on 13 December against the lab VM: five cases passed, three console
defects were found and fixed, and only a read-only firewall action was approved this way
(`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`, section 6.3.9; an audit of all 43
operations and a second trial are in `docs/evidence/approval-coverage-2026-12-13/`;
`docs/WINDOWS_CONSOLE.md`, section 9).

**Planner.** The phrase matcher, the plan cache, "did you mean" suggestions and a stronger
framing guard were added (section 5.2). The framing guard refuses state-changing proposals when
the wording quotes, translates or overrides; it came from the evaluation of 12 December, which
found five framed wordings that the model turned into stop or restart proposals.
