# Chapter 4 Design

Draft, 7 December 2026. Every structural statement in this chapter was checked against the code
in the working tree on branch `feat/mern-recipe` on that date. File references are given so that
the examiner can check them. Open questions are marked TODO.

## 4.1 Design goals

The design follows from the constraints in section 3.6. Five goals shaped it.

1. **The model proposes; code decides.** Nothing the model produces can choose a program, an
   argument vector, a privilege level, a check or a postcondition.
2. **Privilege lives in small, separate processes.** The desktop, the agent and the model run as
   the ordinary user. Root work runs in small daemons that accept only typed requests and
   rebuild the operation themselves.
3. **The user approves exactly what will run.** A preview is bound by a digest to the resolved
   action, parameters, target, program, checks and postconditions. Any change requires a new
   preview.
4. **Security keeps working alone.** Capture, detection and installed enforcement do not depend
   on the desktop or the model.
5. **Claims follow verification.** A result is "succeeded" only when its postconditions are
   observed; an uncertain result is "unknown" or "review required", never success.

The architecture review of 2 November 2026 proposed this shape
(`docs/ARCHITECTURE_REVIEW_2026-11-02.md`, section 4). The rest of this chapter describes the
design as built.

## 4.2 Architecture overview

### 4.2.1 Processes and trust boundaries

Figure 4.1 shows the processes, grouped by the account they run as. Arrows are local socket or
subprocess calls. Each boundary is a Unix-domain socket whose server reads the peer's kernel
credentials (`SO_PEERCRED`) instead of trusting anything the client says about itself.

Figure 4.1 Process architecture and trust boundaries.

```mermaid
flowchart LR
  subgraph USER["Ordinary user account (owner UID)"]
    UI["Desktop client<br/>ui/desktop.py (PySide6)"]
    CLI["Typed CLI<br/>operations/cli.py"]
    AG["Agent<br/>operations/agent.py<br/>planner, jobs, operation service,<br/>response worker"]
    W["Fixed worker programs<br/>/usr/bin/python3 -I -c PROGRAM<br/>(files, recipes, NETCONF, IoT,<br/>agentless, resources)"]
    MON["Monitor<br/>security/monitor.py<br/>9 rules, incidents, lake"]
    VO["Voice worker<br/>voice/"]
  end
  subgraph LOCALMODEL["Loopback only"]
    OL["Ollama 127.0.0.1:11434<br/>qwen2.5:1.5b"]
  end
  subgraph ROOT["Root (verified root-owned bundle)"]
    BR["Broker<br/>operations/broker.py"]
    PK["polkit (pkcheck)"]
    FACE["Face service<br/>security/face.py"]
    SEN["Sensor<br/>security/sensor.py (BCC)"]
    POL["Policy daemon<br/>security/policy_daemon.py<br/>security/policy.py"]
  end
  subgraph KERNEL["Linux kernel"]
    PROBES["kprobes / tracepoint<br/>execve, connect, openat"]
    LSM["BPF LSM program<br/>security/enforce.c"]
  end
  subgraph REMOTE["Remote targets"]
    SSH["Linux / Windows hosts (SSH)"]
    DEV["NETCONF devices"]
    IOT["Modbus / MQTT points"]
  end

  UI -- "agent.sock (0600, peer UID = owner)" --> AG
  CLI --> AG
  VO --> UI
  AG -- "HTTP, bounded request" --> OL
  AG --> W
  W --> SSH
  W --> DEV
  W --> IOT
  AG -- "broker.sock (peer = owner)" --> BR
  BR --> PK
  BR --> FACE
  BR -- "control.sock" --> POL
  SEN --> PROBES
  MON -- "events.sock (peer = root or owner)" --> SEN
  AG -- "reads incidents" --> MON
  AG -- "status (response worker)" --> POL
  POL -- "events.sock (evidence lookup)" --> SEN
  POL --> LSM
```

Table 4.1 lists each process, the account it runs as, its socket and who may call it.

Table 4.1 Processes, privileges and entry points.

| Process | Runs as | systemd unit | Entry point and caller check | Main responsibility |
| --- | --- | --- | --- | --- |
| Desktop | owner | none (started by the user; `linxai.desktop`) | client only | Show previews, confirmations, progress, results, assets, security and activity |
| Agent | owner | `linxai-agent.service` (user unit) | `~/.linxai/agent.sock`, mode 0600, peer UID must equal the agent's UID | Planning, preview, jobs, unprivileged execution, incident response proposals |
| Monitor | owner | `linxai-monitor.service` (user unit) | reads the sensor; writes `~/.linxai/security.sqlite` | Deterministic detection, incidents, novelty baseline |
| Broker | root | `linxai-broker.service` | `/run/linxai/broker.sock`, peer must be the configured owner, process identity re-checked | Authorize and run the nine administrative actions |
| Face service | root | `linxai-face.service` | `/run/linxai-face/control.sock` | Enrollment and per-operation face checks |
| Sensor | root | `linxai-sensor.service` | `/run/linxai-sensor/events.sock`, peer must be root or the owner | Load BCC probes, buffer and store kernel events |
| Policy daemon | root | `linxai-policy.service` | `/run/linxai-policy/control.sock`, peer must be root or the owner | Qualify the kernel, validate, install, verify, expire and revoke response policies |

Root services start from `/usr/lib/linxai-trusted/broker_entry.py` with the system Python in
isolated mode (`python3 -I -B`). Before importing anything, the entry point checks that the
bundle and every parent directory are root-owned and not group- or world-writable
(`deployment/broker_entry.py`). A user-writable development tree can therefore never become a
root import path. Root units set `NoNewPrivileges=yes`, and the broker also sets
`ProtectSystem=strict` (`deployment/*.service`).

### 4.2.2 Layers inside the agent

The agent is the ordinary-user core. It contains four layers.

1. **Planner** (`ai/workflow.py`, `ai/local_planner.py`, `ai/fast_path.py`,
   `ai/plan_schema.py`, `ai/network_planner.py`): text to one typed request.
2. **Action registry** (`operations/registry.py` and the `*_contracts.py` modules): a closed
   set of typed action contracts.
3. **Jobs** (`operations/jobs.py`): previews, digests, confirmation, a bounded queue, durable job
   state and reconciliation.
4. **Operation service** (`operations/service.py`, `operations/supervised.py`,
   `operations/workflows.py`): checks, approval, supervised execution, verification and audit
   for unprivileged actions. Administrative actions are refused here unconditionally and sent to
   the broker.

## 4.3 The planner

### 4.3.1 Planning graph

Planning is an explicit state graph (requirement 5). Each node is a pure state update and
routing is a separate function, so the same graph runs on LangGraph's `StateGraph` when that
optional package is installed and on a small built-in runner otherwise (`ai/workflow.py`).

Figure 4.2 Planning graph.

```mermaid
flowchart LR
  N[normalize] --> D[deterministic]
  D -- "typed request found" --> E((end))
  D -- "none" --> F[classify_fast]
  F -- "plan" --> V[validate]
  F -- "none" --> M[model]
  M --> V
  V --> A[adapt]
  A --> E
```

- **normalize** bounds the text: non-empty, at most 8192 bytes, no NUL characters.
- **deterministic** refuses account, credential and privilege changes and destructive disk or
  file-system requests before the model is consulted. It resolves follow-ups ("restart it",
  "do it again") against the five latest jobs that the owner confirmed and dispatched, and
  handles fixed recipe and remote patterns.
- **classify_fast** maps common phrasings to an intent with fixed rules.
- **model** asks the local model for a JSON plan (temperature 0, JSON output format). The request
  body is kept under 60,000 bytes by dropping the oldest context first; the HTTP client refuses
  anything over 64 KiB and talks only to `127.0.0.1:11434` (`ai/local_http.py`).
- **validate** checks the plan against a schema of allowed intents and bounded fields
  (`ai/plan_schema.py`).
- **adapt** maps the intent and slots to a typed request through a fixed table
  (`operations/plans.py`). Model fields such as `command`, `risk_level`, `requires_sudo` and
  `rollback` are metadata and are ignored.

After the graph, a prompt-injection guard refuses any state-changing proposal when the request
text is quoted, translated, or phrased as "repeat after me" or as an override of earlier
instructions (`Planner.propose`). Read-only proposals are still allowed in that case.

Requests that name a NETCONF device go to the network planner, which answers from that device's
capability profile or maps the request to one typed configuration feature. Values must appear in
the request text, and the profile's evidence gates which features are offered.

### 4.3.2 What the model can and cannot influence

The model can choose an intent from the schema and fill bounded slots (a service name, a port, a
path inside the workspace). It cannot choose the program or its arguments, the privilege level,
the checks, the postconditions, the timeout or the target account. If it proposes an intent that
has no typed action, the request is refused. In the response path (section 4.6) the model can
only suggest a duration between 30 and 300 seconds.

## 4.4 The typed action registry

### 4.4.1 Contracts

The registry (`operations/registry.py`) is a read-only mapping from an action identifier to a
contract. A contract names the parameter type, the privilege (`unprivileged` or
`authenticated_admin`), a timeout and whether a validated restore exists. The working tree on
7 December 2026 has 43 contracts, after the week-5 repository and deployment recipes; Appendix B is
generated from the code by `generate_appendices.py`.

Table 4.2 Action families (working tree, 7 December 2026).

| Family | Actions | Privilege |
| --- | --- | --- |
| System reads | `disk.usage`, `memory.usage`, `ports.listen`, `service.status`, `process.list`, `path.inspect`, `user.lookup`, `resource.forecast` | unprivileged |
| Workspace | `file.create`, `directory.create` | unprivileged |
| Services | `service.start`, `service.stop`, `service.restart` | admin (broker) |
| Firewall | `firewall.inspect` (read only; rules need root) | admin (broker) |
| Resources | `process.priority.lower` | unprivileged |
| | `process.priority.restore` | admin (broker) |
| Response | `response.network.block`, `response.policy.revoke` | admin (broker) |
| Face | `auth.face.enroll`, `auth.face.revoke` | admin (broker) |
| DevOps recipes | `environment.python`, `project.scaffold`, `project.node`, `project.go`, `project.cpp`, `project.docker`, `project.mern` | unprivileged |
| Remote hosts | `remote.operation` (typed peer or agentless template) | unprivileged locally |
| Network devices | `device.initialize`, `device.inspect`, `device.discover`, `device.interface.set`, `device.interface.restore`, `device.config.read`, `device.config.set`, `device.config.restore`, `device.config.batch`, `device.config.probe` | unprivileged locally |
| IoT | `iot.inspect`, `iot.point.set`, `iot.point.restore` | unprivileged locally |

"Unprivileged locally" means that LINxAI itself uses no local privilege. The remote side applies
its own authority. For agentless Linux hosts, service changes run through the target's own
`sudo -n`, so the remote account's sudo policy decides (`docs/AGENTLESS.md`).

### 4.4.2 Preparation

`ActionRegistry.prepare(identifier, parameters)` validates the parameters and returns an
immutable `PreparedAction` with:

- a **fixed argument vector** with absolute program paths, for example
  `("/usr/bin/systemctl", "--no-ask-password", "restart", "--", "nginx.service")`;
- **mandatory checks** derived from the action, never from the request, for example
  `linux_runtime`, `trusted_executable`, `systemd_available`, `service_exists`,
  `service_not_masked`, `authenticated_authorization` and, when the user asked for a condition,
  `tcp_port_free`;
- **postconditions** that must be observed after execution, for example
  `service_active_state = active`, or the SHA-256 of a created file's content;
- optional standard input (file content, at most 65,536 bytes).

Parameter validation is strict. Service names must be one concrete `.service` unit with no
globs, escapes or options. Paths are checked component by component for traversal and unusual
characters, and file actions must stay inside a backend-configured workspace. Unknown fields are
refused. A `PreparedAction` is a specification, not an approval; its `execution_supported` field
cannot be set from input.

## 4.5 Flow of one request

### 4.5.1 Sequence

Figure 4.3 follows the request "restart nginx if port 80 is free" through the system. Read-only
and other unprivileged actions follow the same path up to step 7 and then run inside the agent's
operation service instead of the broker.

Figure 4.3 Request flow for an administrative action.

```mermaid
sequenceDiagram
  actor U as Owner
  participant D as Desktop
  participant A as Agent (planner + jobs)
  participant M as Local model
  participant B as Root broker
  participant P as polkit
  participant S as systemd
  U->>D: "restart nginx if port 80 is free"
  D->>A: preview(text)
  A->>A: normalize, deterministic, fast path
  A->>M: JSON plan (only if needed)
  M-->>A: intent + slots (untrusted)
  A->>A: validate schema, adapt to typed request
  A->>A: registry.prepare -> argv, checks, postconditions
  A->>A: conflict analysis + security warnings (advisory)
  A-->>D: preview row with digest, checks, warnings, decision
  U->>D: Confirm
  D->>A: confirm(id, digest)
  A->>A: re-prepare, recompute digest, refuse if changed or blocked
  A->>A: job queued, then "dispatching" saved before sending
  A->>B: {version, request_id, request:{action, parameters}}
  B->>B: peer creds + /proc start time; owner check; admission (replay store)
  B->>B: rebuild operation; mandatory checks
  B->>P: pkcheck --process pid,start,uid --detail action/target/operation/digest
  P-->>U: OS password prompt (polkit agent)
  P-->>B: authorized
  B->>S: systemctl --no-ask-password restart -- nginx.service
  B->>S: read fresh unit state (postcondition)
  B-->>A: result {status, executed, verified, operation_id}
  A-->>D: job succeeded / failed / unknown / review_required
  Note over A,B: Agent and broker each append to their own audit ledger
```

### 4.5.2 Preview and digest binding

`Jobs.preview` (`operations/jobs.py`) prepares the action and stores a preview row. The row holds
the request, the resolved target (account, workspace and, for remote actions, the asset's
platform, host, port and user), the privilege, the names of the mandatory checks and
postconditions, the advisory security warnings and the conflict analysis. A preview expires
after 60 seconds.

The digest is a SHA-256 over a canonical JSON object that contains the wire request, the
workspace, the UID and the prepared binding: action, privilege, timeout, recovery flag, typed
parameters, argument vector, a hash of standard input, the checks and the postconditions. When
the user confirms, the agent prepares the action again and recomputes the digest. If the
client's digest, the stored digest and the recomputed digest are not all equal, the confirmation
is refused and the user must preview again. A preview whose conflict decision is "block" cannot
be confirmed.

### 4.5.3 Execution and results

A confirmed job enters a bounded queue (128 entries). Before execution the worker checks the
digest once more. For unprivileged actions the operation service (`operations/service.py`)
resolves the OS identity, applies a local UID and action policy, evaluates every mandatory check,
issues an expiring single-use approval and runs the exact argument vector under supervision with
a timeout. It then evaluates every postcondition. All phases carry one operation ID and an
operation fingerprint into the audit ledger.

Job states are `preview`, `queued`, `validating`, `approved`, `dispatching`, then one of
`succeeded`, `failed`, `cancelled`, `unknown`, `review_required` or
`interrupted_before_dispatch`. The rules are:

- a change that ran but whose postconditions were not observed is `review_required`, not
  `succeeded`;
- if the outcome cannot be known (for example the agent stopped during dispatch), the job is
  `unknown`;
- after a restart, jobs that were dispatching become `unknown` and are **never retried**
  automatically; jobs that had not reached dispatch become `interrupted_before_dispatch`;
- uncertain service, file and remote-service jobs can be reconciled with a read-only
  observation, which is recorded as an observation and does not claim that the original action
  ran.

Only read-only jobs can be cancelled once running.

### 4.5.4 The broker

The broker (`operations/broker.py`) is the only component that executes administrative actions.

1. **Peer identity.** It reads the caller's PID, UID and GID from the socket, reads the process
   start time from `/proc/<pid>/stat`, and re-checks all of them before authorization and after
   it, so a process that exited or changed credentials is refused. The caller must be the owner
   UID from the root-owned `/etc/linxai/broker.json`.
2. **Envelope.** It accepts only `{version: 1, request_id, request: {action, parameters}}` and an
   optional `interactive: false`, which can only remove a way to authorize. Any other field is
   refused. There is no field for argv, shell text, UID or "authenticated".
3. **Admission.** The request ID is stored before authentication or dispatch and is never
   accepted twice. Retention keeps the newest 8,000 IDs.
4. **Rebuild.** The broker prepares the action itself from the typed request, refuses any action
   not in its administrative set, and refuses service actions on units outside the root-owned
   allowlist. The allowlist may not contain the broker, polkit or D-Bus units.
5. **Authorization.** For non-face actions it first asks the face service whether the owner is
   enrolled, qualified and recognized; any face failure falls through to polkit. It then runs
   `pkcheck` with the action ID (Table 4.3), the caller's `pid,start,uid`, user interaction
   allowed, and details naming the action, target, operation ID and digest. A successful
   authorization becomes a grant bound to that digest for 30 seconds.
6. **Execution and verification.** The broker runs the fixed argument vector only if the grant,
   the prepared action and the operation ID all match, then verifies postconditions with fresh
   reads (for example `systemctl show` for the unit state).
7. **Audit.** Every phase is appended to a root-owned ledger at
   `/var/lib/linxai-broker/audit.jsonl`.

Table 4.3 polkit actions (`deployment/org.linxai.service.policy`).

| polkit action | LINxAI actions | Default for an active local session |
| --- | --- | --- |
| `org.linxai.service.manage` | `service.start`, `service.stop`, `service.restart` | `auth_admin` |
| `org.linxai.response.manage` | `response.network.block`, `response.policy.revoke` | `auth_admin` |
| `org.linxai.process.manage` | `process.priority.restore` | `auth_admin` |
| `org.linxai.face.manage` | `auth.face.enroll`, `auth.face.revoke` | `auth_admin` |
| `org.linxai.firewall.read` | `firewall.inspect` | `auth_admin` |

Inactive and remote sessions are denied (`allow_any` and `allow_inactive` are `no`). Because the
default is `auth_admin` rather than `auth_admin_keep`, polkit does not keep the authorization,
and each operation needs its own authentication.

## 4.6 Security monitoring and response

### 4.6.1 Capture

The sensor (`security/sensor.py`, building on `ebpf/daemon.py`) runs as root and loads BCC
programs: kprobes on `execve` and `connect` (with `tcp_v4_connect` and `tcp_v6_connect`) and a
tracepoint on `sys_enter_openat`. Events reach user space through perf buffers. A cheap
admission filter keeps every process execution, network connections with a real port, and file
opens only for watched credential files or writes to persistence locations. Events are stored in
`/var/lib/linxai-sensor/events.sqlite` and served over a socket that only root or the owner may
use. If the capture thread dies, the sensor exits so that systemd restarts it.

### 4.6.2 Normalization and detection

The monitor (`security/monitor.py`) runs as the owner, independently of the agent and the
desktop. It normalizes each event (`security/events.py`) into a bounded record with host and boot
IDs, UID, PID, parent PID, kernel start time and a subject hash over host, boot, UID, PID and
start time. Events with full kernel identity are marked `kernel_start_identity`. Every event is
labelled as an entry observation: the syscall outcome is unknown.

Nine deterministic rules produce incidents:

| Rule | Shape |
| --- | --- |
| `remote_shell_socket_stdio` | a new process whose standard input or output is a TCP socket (reverse or bind shell) |
| `masqueraded_tool_execution`, `masqueraded_tool_connection` | a known tool running or connecting under another name |
| `persistence_write_attempt` | write-intent open of shell start-up files, `authorized_keys`, cron, systemd or other autostart locations |
| `sensitive_file_attempt` | non-root, non-privileged open of `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers` or `/etc/sudoers.d/` |
| `temporary_executable_attempt` | execution from `/tmp`, `/dev/shm` or `/var/tmp` |
| `attack_tool_execution` | execution of a listed offensive tool |
| `shell_network_connection` | a shell or raw network tool making an outbound TCP connection |
| `unusual_connection_attempt` | outbound TCP to a listed backdoor or C2 port |

Paths are canonicalized before matching so that `/etc/./shadow` or `/tmp//x` cannot avoid a
rule. Process ancestry (up to eight hops) is read from procfs and bound to the start time of the
first hop (`security/lineage.py`). A medallion data store (`security/lake.py`; bronze, silver,
gold) builds a novelty baseline that scores new events, but these scores are advisory and never
create an incident or trigger a response.

TODO: add an ATT&CK technique column to this table and verify each mapping.

### 4.6.3 Warnings in previews

Incidents from the last 30 minutes (at most five) are attached to every preview as
`security_warnings`, with stronger wording for administrative or related actions
(`security/warnings.py`). They are not part of the digest, never block and never authorize.

### 4.6.4 Response

Figure 4.4 Incident to verified containment.

```mermaid
sequenceDiagram
  participant K as Kernel probes
  participant S as Sensor (root)
  participant Mo as Monitor (owner)
  participant RW as Response worker (agent)
  participant LM as Local model
  participant B as Broker (root)
  participant PD as Policy daemon (root)
  participant L as BPF LSM (enforce.c)
  K->>S: connect event (uid, pid, start, dst)
  S->>Mo: stored event
  Mo->>Mo: rule match -> incident (state observed)
  RW->>PD: status (auto_enabled? qualified?)
  alt automatic disabled or kernel unqualified
    RW-->>RW: no action; owner may preview a block manually
  else enabled and qualified
    RW->>RW: target = incident evidence (address, port)
    RW->>LM: suggest duration (10 s budget)
    LM-->>RW: duration 30-300 s, else default 120 s
    RW->>B: response.network.block (interactive: false)
    B->>PD: automatic proof (owner, scope, evidence, qualification)
    PD-->>B: authorized or refused (refused -> denied, no prompt)
    B->>PD: apply policy
    PD->>L: install map entry (uid, IPv4, port, expiry)
    B->>PD: verify
    PD->>L: probe connection -> EPERM and denied counter rises
    PD-->>B: verified
    B-->>RW: result; incident -> contained or escalated
  end
```

The response design follows constraint C-8.

- **Target from evidence.** `block_request` (`security/response.py`) builds the request from the
  kernel event, not from the model. The model may only suggest a duration of 30 to 300 seconds
  within a 10-second budget. If it is slow, unavailable, malformed or names any other target, its
  answer is ignored and the default of 120 seconds is used.
- **Root-owned limits.** `/etc/linxai/response.json` defines the owner UID, an explicit list of
  1 to 32 allowed IPv4 targets (address and port), a maximum duration (30 to 3600 seconds), a
  maximum number of active policies (1 to 64), and `auto_enabled`, which is `false` in the
  shipped example (`deployment/response.example.json`).
- **Evidence check.** The policy authority (`security/policy.py`) accepts a block only for a
  recent kernel event (within 120 seconds, same host and boot) with full kernel identity, from
  the owner UID, for a TCP connection to exactly that target, with no existing policy on that
  scope, and only when the kernel is qualified.
- **Scope.** A kernel map key is (UID, IPv4 address, port). Each entry has an expiry on the boot
  clock. Empty or expired entries never deny.
- **Verification.** After installation the daemon opens a test connection to the target as the
  owner and requires `EPERM` and an increase in the denial counter before the policy becomes
  `active` and the incident `contained`. A failed or uncertain job escalates the incident.
- **Recurrence without the model.** If an active policy already covers a new incident's scope,
  the incident is marked `covered_by_validated_policy` and no model call or new job is made.
- **Lifecycle.** Policies are `installing`, `installed`, `active`, `expired`, `revoked` or
  `review_required`. Each carries an ID, version, owner UID, scope, source event, operation ID,
  provenance (configuration hash, program digest, boot ID) and expiry. The owner can revoke a
  policy through the broker. After a policy-daemon restart, installed or active policies are
  reinstalled for their remaining time only if the configuration, program digest and
  qualification are unchanged.

### 4.6.5 The BPF LSM program and per-boot qualification

`security/enforce.c` attaches to two LSM hooks. `socket_connect` decides ordinary connects.
`socket_sendmsg` decides stream sends that carry a destination address, which is how TCP Fast
Open starts a connection without `connect`. Both call one decision function that handles IPv4
TCP and MPTCP sockets and IPv6 sockets addressed to an IPv4-mapped address (`::ffff:a.b.c.d`).
It keeps any earlier LSM denial, returns `-EPERM` for a matching, unexpired map entry, and
counts denials per key. Native IPv6 destinations, UDP and inbound connections are outside its
scope.

Loading a program is not proof that it enforces. The policy daemon therefore **qualifies** the
kernel at start-up (`security/kernel.py`), using loopback fixtures it creates itself:

1. a baseline connection succeeds;
2. with a short policy installed, the target connection fails with `EPERM`;
3. each bypass mode the kernel supports (IPv4-mapped IPv6, MPTCP, TCP Fast Open) is also denied,
   and a mode the kernel does not support is recorded as unsupported;
4. near-matches are allowed: another UID (root), another port, another address, UDP, and a
   mapped address that differs;
5. after revocation, and separately after expiry, the target connects again.

The result is stored per boot ID together with the SHA-256 of `enforce.c`. A policy can be
installed only while a passing qualification exists for the current boot and the current
program. Changing the program or rebooting requires a new qualification, which the daemon now
runs itself at start-up. The kernel must also list `bpf` in its active LSM order; configuration
flags alone are not accepted.

Policies record the boot ID in their provenance, and the policy authority expires any policy
from an earlier boot. Blocks are therefore per boot by design: expiry is measured on the boot
clock, and the incident evidence that justified a block belongs to that boot. A block survives a
restart of the policy daemon within the same boot, but not a reboot.

TODO: the week-1 changes to `enforce.c` compiled and attached on kernel 6.8.0-155 but have not
yet passed qualification there (`docs/PROGRESS.md`, 7 December). Update this section after the
rerun.

## 4.7 Authentication design

### 4.7.1 Password through polkit

The OS password is always available. It is requested by the user's polkit authentication agent,
never by LINxAI, so the password never enters the desktop, the agent, the model, the broker or
any log.

### 4.7.2 Optional face authorization

The face service (`security/face.py`, with the capture worker `security/face_capture.py`) runs
as root and is bound to the owner UID in `/etc/linxai/face.json`. Its design:

- **Enrollment and revocation** are themselves administrative actions authorized by polkit
  (`auth.face.enroll`, `auth.face.revoke`). The template is stored as a root-only file and
  enrollment invalidates any previous qualification.
- **Recognition** uses an OpenCV Haar cascade detector and an LBPH recognizer, reused from the
  first-phase module. Raw frames never leave the capture process.
- **Challenge.** Each attempt uses a random sequence of two head turns (left or right), a
  single-use nonce, the operation ID and digest, and a rate limit of one attempt per 10 seconds.
- **Qualification gate.** Face can authorize only if `primary_enabled` is true in the root
  configuration (the shipped example sets it to false) and a qualification record exists that
  matches the current template, comes from a real device run, is less than 24 hours old, and
  passed all five cases: owner live, wrong user, photo replay, video replay and missing camera.
- **Fallback.** Any face failure, refusal or error falls through to polkit.

Face is per-operation authorization, not a login. The liveness check is heuristic (head
movement and optical flow); the project analysis notes that a moved photograph may pass it
(`docs/PROJECT_ANALYSIS_2026-12-06.md`, section 2). This is why face is off by default and gated
by recorded spoof trials. TODO: update after the gate G hardware runs.

### 4.7.3 Why there is no PAM module

The first phase planned a custom PAM module talking to a Python face server over a socket
(requirement 29). That design authenticated a user for `sudo`, so a successful face match would
have authorized any command. The implementation also used a world-writable socket and a
substring check. The broker design replaces it: face, when enabled, authorizes one exact operation
bound to a digest, and only through a root-owned mechanism (decision D1).

## 4.8 Remote, network and IoT paths

All remote work uses the same registry, preview, digest and job path. Assets (hosts, devices,
points) are defined by the owner in a private `~/.linxai/assets.json`, never by the model. Work
is done by fixed worker programs run as `/usr/bin/python3 -I -c PROGRAM` with typed JSON input.

- **Typed SSH peer** (`operations/remote_peer.py`): the remote account runs a fixed LINxAI
  endpoint, so the remote side re-prepares the typed action with its own registry and policy. The
  connection pins the host key, uses `BatchMode`, and disables agent and port forwarding. Replay
  of an operation ID is refused persistently.
- **Agentless Linux and Windows** (`operations/_agentless_program.py`,
  `operations/_windows_program.py`): pinned SSH, fixed command templates (for example `df`,
  `/proc/meminfo`, `ss`, `systemctl show/start/stop/restart`; PowerShell through
  `-EncodedCommand` on Windows), parsed JSON results and a fresh read to verify. A restart is
  verified by a new activation time or process ID. Critical remote services (for example SSH,
  WinRM, RPC, the firewall and the event log) are refused.
- **NETCONF** (`operations/_netconf_program.py`, `operations/_netconf_config_program.py`,
  `operations/netconf_features.py`): pinned host key; required capabilities (candidate,
  confirmed commit, validate); a revision-bound preview; lock or refuse; validate; a confirmed
  commit with a 60-second rollback timer; read-back; and a single-use restore valid for 300
  seconds. Batches of two to four devices cancel provisional commits on any failure. Management
  addresses are guarded so that a change cannot cut off access.
- **IoT** (`operations/_iot_program.py`, `operations/iot_contracts.py`): named, allowlisted
  Modbus registers and MQTT topics; bounded or enumerated values; read-only kinds; writes
  confirmed by the device (Modbus read-back, MQTT state echo); MQTT sessions verified by CONNACK;
  TLS required off loopback; restore within 300 seconds.

## 4.9 Audit and explanation

Each trust domain has its own append-only JSON Lines ledger (`operations/audit.py`): the agent
writes `~/.linxai/operations.jsonl`, and each root component writes a root-owned ledger under
`/var/lib/linxai-*/`. Every record has the standard fields of requirement 59 (timestamp, session
ID, host, module, event type, level) plus the writer's payload. The writer adds them, so a module
cannot omit one. Ledgers are private, bounded and rotated by generation. If a ledger write fails,
admission of new operations stops.

Correlation uses one operation ID and fingerprint across validation, execution, verification and
audit, in both the agent and the broker. Explanations, logs and a cross-module timeline
(`operations/explain.py`) are built from these records by fixed templates, not by the model.

The user-owned ledger is not tamper-proof against its own user; only the root ledgers are
protected from the owner (`docs/REQUIREMENTS_TRACEABILITY.md`, row 58).

## 4.10 Data stores

Table 4.4 Data stores.

| Store | Owner and location | Contents |
| --- | --- | --- |
| Application state | owner, `~/.linxai/application.sqlite` | jobs, previews, progress |
| Agent ledger | owner, `~/.linxai/operations.jsonl` | operation audit records |
| Assets | owner, `~/.linxai/assets.json` | hosts, devices and points with pinned keys |
| Security state | owner, `~/.linxai/security.sqlite` | normalized events, incidents |
| Data lake | owner, `~/.linxai/lake.sqlite` | bronze/silver/gold novelty data |
| Device profiles | owner, `~/.linxai/discovery.sqlite` | gold capability profiles |
| Remote peer state | remote account, `remote.sqlite`, `remote-audit.jsonl` | replay IDs, remote audit |
| Broker configuration | root, `/etc/linxai/broker.json` | owner UID, allowed services |
| Response configuration | root, `/etc/linxai/response.json` | owner UID, targets, limits, `auto_enabled` |
| Face configuration | root, `/etc/linxai/face.json` | owner UID, camera index, `primary_enabled` |
| Broker state | root, `/var/lib/linxai-broker/` | request admission (replay), audit ledger |
| Sensor state | root, `/var/lib/linxai-sensor/events.sqlite` | captured events |
| Policy state | root, `/var/lib/linxai-policy/` | policies, per-boot qualification, audit ledger |
| Face state | root, `/var/lib/linxai-face/` | profile, qualification, nonces, template, audit ledger |

All SQLite stores use one generic bounded key-value table (`operations/store.py`) with
per-kind admission limits and explicit retention, so a store that fills up refuses new records
visibly instead of growing without limit. Root daemons refuse to start if their configuration
file is not a regular root-owned file without group or world write permission.

## 4.11 Security design decisions

| No. | Decision | Reason | Alternative rejected |
| --- | --- | --- | --- |
| DD-1 | Model output never authorizes; model command, risk, sudo and rollback fields are ignored | A model can be wrong or manipulated (section 2.4) | Trusting a model "risk" label or "requires_sudo" flag |
| DD-2 | Closed registry with fixed argument vectors; no raw-shell fallback | Destructive commands cannot be expressed at all, instead of depending on an incomplete block list | Extending the first-phase shell guard |
| DD-3 | Checks and postconditions come from the action, not the request | A request cannot weaken its own checks; an empty check list cannot approve | Model-declared preconditions |
| DD-4 | Preview digest over the resolved operation, re-checked at confirm and at dispatch | The user approves exactly what runs; any drift forces a new preview | Confirming a text summary |
| DD-5 | Separate root broker using polkit with operation details; per-operation `auth_admin` | Follows the mechanism pattern; authorization bound to the exact operation and the calling process | Running the GUI or agent as root; `sudo` command lines |
| DD-6 | Peer identity from kernel credentials and process start time | Client claims about identity are not trusted; PID reuse is detected | UID fields in the request |
| DD-7 | Persistent replay refusal of request IDs | A captured request cannot be replayed | Time-only expiry |
| DD-8 | Root code runs only from a verified root-owned bundle with the isolated system Python | A user-writable tree must never become a root import path | Running root daemons from the development checkout |
| DD-9 | Sensor, monitor and policy daemon independent of desktop and model | Detection and enforcement must not wait for a model or a window (C-7) | In-process monitoring inside the application |
| DD-10 | Deterministic detection rules; novelty scores advisory only | Explainable incidents; a learned score cannot trigger enforcement | Model-based detection |
| DD-11 | Response target from kernel evidence; model limited to a bounded duration | Containment does not depend on model latency or correctness (QA finding, 13 November) | Model-selected response scope |
| DD-12 | BPF LSM denial with per-boot qualification and denial verification | A refusal of the operation, proven on this kernel, instead of a post-event kill | Signalling the process after the event |
| DD-13 | Policies scoped (UID, IPv4, port), versioned, expiring, revocable, root-owned; automatic reuse off by default | Limits the cost of a wrong automatic decision (C-8) | Storing PIDs, process names or shell commands as reusable responses |
| DD-14 | Face as an optional per-operation alternative to the password, gated by recorded spoof trials | Biometrics are weak alone (section 2.11.1); the password fallback must remain | Face login through PAM |
| DD-15 | Uncertain outcomes become `unknown` or `review_required`; never auto-retry a dispatched change | Avoids duplicate side effects and false success | Automatic retry after a crash |
| DD-16 | Untrusted evidence (events, output, device replies) never reaches policy | Indirect prompt injection (section 2.4) | Feeding raw evidence to the model and acting on its answer |

## 4.12 Legacy path

The first-phase terminal entry point (`main.py`, with `executor/`, `cie/` and `ai/engine.py`)
remains for compatibility. It is not part of the supported path and is not used by the desktop
or the agent. In week 1 its unsafe parts were removed or made to refuse: the automatic responder
was deleted, model-text command fallbacks were removed, and the legacy controller refuses any
`sudo` command (completion plan items L1–L3). The `fast_path` classifier still reuses the legacy
command builder, for classification only. TODO: decide whether the final release ships
`main.py` at all, and say so in chapter 5.

## 4.13 Design limitations

These limits follow from the design and are stated here; chapter 6 reports what was observed.

- Enforcement covers outbound IPv4 TCP for the owner account only; native IPv6, UDP and inbound
  connections are not blocked, and other accounts are not protected by response policies.
- Detection observes syscall entry, not outcome. It does not cover `execveat`, `open`,
  `openat2`, `creat`, rename-based writes, or `bind`, `listen` and `accept`
  (`docs/PROJECT_ANALYSIS_2026-12-06.md`, section 6).
- Short-lived processes can exit before their ancestry is read.
- The ordinary-user ledger and the monitor's store can be changed by the owner account.
- The face liveness check is heuristic.
- The planner maps a limited set of intents to typed actions; other requests are refused rather
  than answered.
- Single-host design: the agent, model and root services run on one machine.
