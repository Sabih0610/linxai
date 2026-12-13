# Chapter 3 Requirements

Draft, 7 December 2026. Open questions are marked TODO.

This chapter states what LINxAI is required to do. It does not report results. Whether each
requirement was met, and the evidence for it, is reported in chapter 6.

## 3.1 Sources of requirements

The requirements come from four sources.

1. **The original requirement inventory, IDs 1–72** (`docs/REQUIREMENTS_INVENTORY.md`). It was
   recovered on 2 November 2026 from the project's master record. By decision D7
   (`docs/COMPLETION_PLAN_2026-12-06.md`, section 8) these 72 items are the full original scope.
   Their numbers are kept unchanged throughout this report.
2. **The simplified SRS and SDS from the first phase** (`docs/SRS.md`, `docs/SDS.md`). The SRS
   has functional requirements FR-01 to FR-12 and non-functional requirements NFR-01 to NFR-07.
   The original proposal document used a different FR numbering (FR-01 to FR-36), which is the
   numbering quoted in the "Source" labels of the inventory. The two numberings are separate
   and are not merged. In this report, "SRS FR-xx" always means the checked-in `docs/SRS.md`.
3. **The extension scope agreed with the owner** during the second phase
   (`docs/REQUIREMENTS_TRACEABILITY.md`, "Complete agreed scope beyond recovered inventory
   labels"). These items have no original numbers.
4. **Engineering constraints** set by the project owner in `AGENTS.md` and by the architecture
   review (`docs/ARCHITECTURE_REVIEW_2026-11-02.md`).

TODO: if the approved proposal is found on the university portal (completion plan section 1),
add any requirement it contains that is not in 1–72.

## 3.2 Stakeholders

| Stakeholder | Interest | How the requirements reflect it |
| --- | --- | --- |
| Owner/operator (primary user) | Runs the desktop under an ordinary Linux account; performs routine administration, DevOps and security tasks | Every operation is previewed and confirmed by this user; administrative work needs their OS authorization |
| Linux administrators and DevOps engineers | Faster, safer routine operations; remote hosts and network devices | Typed actions, state checks, remote and device paths (areas C, D, G and extension scope) |
| Junior system operators and cybersecurity students | Plain-English access; explanations; visible security events | Natural-language input, explain mode, security warnings (areas A, E, H) |
| Small managed-service providers | Several hosts, Windows and Linux, network gear | Remote, agentless and NETCONF paths (area G and extension scope) |
| Other local users of the same machine | Must not gain power through LINxAI | Owner-only sockets, peer checks, root-owned configuration (constraints C-3 to C-6) |
| Owners of remote hosts, network devices and IoT devices | Changes must be bounded and reversible | Pinned keys, allowlists, confirmed commit and restore |
| Supervisor and evaluation panel | A working demonstration with honest evidence | Acceptance gates A–H; evidence-based status (constraint C-10) |

The threat model also includes parties who are not stakeholders: a local unprivileged attacker
on the same host; an attacker who controls text the system reads (files, logs, command output,
device replies); and a remote attacker reached through a reverse shell or a command-and-control
connection.

## 3.3 Operating environment

- **Target:** an Ubuntu Linux desktop, run by an ordinary account. The SRS assumed Ubuntu 22.04
  (SRS section 7); all target testing used Ubuntu 24.04 (a VirtualBox VM with kernel 6.8 and
  WSL2). The report treats 24.04 as the supported release. TODO: confirm with the supervisor
  that this change of assumption is acceptable.
- **Model runtime:** Ollama on the local host, model `qwen2.5:1.5b`, reached only on loopback
  (`127.0.0.1:11434`).
- **Kernel:** BCC for monitoring; BPF LSM active in the boot LSM list for enforcement.
- **Authorization:** systemd and polkit with an authentication agent on the user's session.
- **Optional hardware:** a webcam for face authorization and a microphone for voice input.

## 3.4 Functional requirements

Each table gives the original ID, the requirement stated as a "shall" sentence, the SRS FR
mapping from the traceability matrix, and the acceptance gate. Where the project changed how a
requirement is met, the change is noted under the table. These notes describe agreed
interpretations, not results.

### 3.4.1 Area A: user interaction and AI reasoning (SRS FR-01 to FR-03; gate C)

| ID | Requirement |
| --- | --- |
| 1 | The system shall accept Linux administration requests in plain English. |
| 2 | The system shall interpret requests with a locally hosted model (Qwen2.5 1.5B through Ollama) and no cloud API. |
| 3 | The system shall classify requests into at least 30 Linux administration intent categories, covering process, service, network and file operations. |
| 4 | The system shall guide the model with structured system prompts and examples. |
| 5 | The system shall organize classification, planning, validation hand-off and result handling as an explicit agent workflow (LangGraph). |
| 6 | The system shall produce machine-readable execution plans containing intent, action, parameters, risk information and an explanation. |
| 7 | The system shall store recent request history in SQLite and use the five latest turns as context. |
| 8 | The system shall resolve follow-up requests ("restart it", "do it again") against previous context. |
| 9 | The system shall normalize and bound input text before processing. |

Notes. For 5, LangGraph is an optional dependency; the same graph also runs on a built-in
runner. For 6, the plan is advisory: it is converted into a typed request, and model fields such
as a command string, a risk label or a sudo flag are ignored (constraint C-2). For 8, a follow-up
is always planned, validated and previewed again; it is never replayed.

### 3.4.2 Area B: voice command module (SRS FR-11; gate G)

| ID | Requirement |
| --- | --- |
| 10 | The system shall capture spoken requests from a microphone. |
| 11 | The system shall apply voice activity detection to select speech and drop silence. |
| 12 | The system shall transcribe speech offline with Faster-Whisper. |
| 13 | The system shall pass transcripts into the same planning pipeline as typed requests. |
| 14 | The system shall achieve a word error rate of 15 % or lower on Linux technical vocabulary. |

Notes. For 10, capture uses the `sounddevice` library rather than PyAudio, which the original
text named. For 13, a transcript produces a preview only and can never confirm an operation.

### 3.4.3 Area C: command intelligence (state validation) (SRS FR-04; gates A/B/C)

| ID | Requirement |
| --- | --- |
| 15 | The system shall detect TCP port conflicts before actions that need a port. |
| 16 | The system shall check service state through systemd before service operations. |
| 17 | The system shall check process and resource state before execution. |
| 18 | The system shall check files, users and permissions as part of validation. |
| 19 | The system shall detect firewall restrictions and service dependency conflicts. |
| 20 | The system shall return an approve, warn or block decision with a reason before execution. |
| 21 | The system shall suggest alternative actions when a conflict is found. |

Notes. For 19, firewall rules are read only (`firewall.inspect`); changing firewall rules is not
an action. For 21, alternatives are suggested and must be previewed and confirmed separately;
they are never applied automatically.

### 3.4.4 Area D: safe execution and privilege control (SRS FR-05, FR-06; NFR-03; gates B/C/G)

| ID | Requirement |
| --- | --- |
| 22 | The system shall execute an operation only after validation and explicit approval. |
| 23 | The system shall terminate operations that exceed a defined timeout. |
| 24 | The system shall prevent destructive operations such as recursive root deletion, disk formatting, disk wiping and fork bombs. |
| 25 | The system shall return structured results with output, error output, return code, duration and status. |
| 26 | The system shall manage privilege for administrative operations. |
| 27 | The system shall offer facial recognition to authenticate privileged operations. |
| 28 | The system shall detect face liveness to resist photographs and replays. |
| 29 | The system shall integrate face authentication through a custom PAM module and an authentication socket. |

Notes. For 22–24, the supported path executes only fixed argument vectors from a closed
registry, so destructive commands, reboot and shutdown (SRS FR-06) cannot be expressed at all,
rather than being matched by a block list. For 23, each action contract has its own timeout.
For 26, privilege is handled by a root broker that asks polkit to authorize each exact
operation; the supported path does not call `sudo`. For 27, face is a per-operation
authorization option, not a login, and it is off by default; the OS password through polkit
always remains available. Requirement 29 is **descoped** by decision D1: the earlier PAM module
could have let any local user approve `sudo`, and the broker's per-action authorization replaces
it (section 1.6.2).

### 3.4.5 Area E: eBPF kernel monitoring and cybersecurity (SRS FR-07; NFR-02, NFR-03; gates D/E)

| ID | Requirement |
| --- | --- |
| 30 | The system shall run a kernel monitoring daemon based on eBPF. |
| 31 | The system shall observe process execution (`execve`). |
| 32 | The system shall observe outbound network connections (`connect`). |
| 33 | The system shall observe file access (`openat`) relevant to security. |
| 34 | The system shall compile and load probes with BCC. |
| 35 | The system shall move kernel events to user space through kernel buffers and report lost events. |
| 36 | The system shall detect defined suspicious patterns in process, file and network activity. |
| 37 | The system shall detect suspicious access to credential files. |
| 38 | The system shall detect suspicious outbound connections and data-exfiltration patterns. |
| 39 | The system shall detect reverse shells and execution of attack tools. |
| 40 | The system shall store detected security events persistently. |
| 41 | The system shall warn the user about recent security events when they submit later requests. |
| 42 | The system shall keep evidence that links detected activity to process identity and ancestry. |
| 43 | The system shall provide a way to simulate attacks to demonstrate detection. |
| 44 | The system shall keep monitoring CPU overhead at or below 2 %. |
| 45 | The system shall intercept selected malicious activity in the kernel, not only detect and log it. |

Notes. For 41, warnings are advisory: they never block or authorize. For 43, simulation is
provided by harmless red-team fixture scripts (`scripts/redteam_detect.py`,
`scripts/redteam_block.py`) rather than a `--attack-sim` flag. For 45, interception is defined
as a BPF LSM denial of outbound IPv4 TCP connections (including IPv4-mapped IPv6, MPTCP and TCP
Fast Open) for the owner account, within root-configured targets and durations. Automatic use
is off by default.

### 3.4.6 Area F: resource management (SRS FR-08; gates F/H)

| ID | Requirement |
| --- | --- |
| 46 | The system shall monitor CPU and memory usage. |
| 47 | The system shall classify processes as foreground (interactive), background or system. |
| 48 | The system shall lower the priority of background processes when CPU usage is high (the original text gives 80 %). |
| 49 | The system shall restore adjusted priorities when load returns to normal. |
| 50 | The system shall predict resource pressure beyond simple thresholds. |
| 51 | The system shall measure the benefit of resource optimization across five load scenarios. |

Notes. For 48, lowering is an unprivileged, owner-only action bound to the process identity
(PID, start time, UID). For 48 and 49, automatic triggering is an opt-in policy, off by default
(decision D3). For 50, the forecast recommends; it never applies a change.

### 3.4.7 Area G: remote server management (SRS FR-09; gate F)

| ID | Requirement |
| --- | --- |
| 52 | The system shall store remote server details (host, port, user, authentication settings) in configuration. |
| 53 | The system shall authenticate to remote servers with SSH keys. |
| 54 | The system shall execute operations on remote Ubuntu servers and return structured results. |
| 55 | The system shall apply the destructive-operation restrictions to remote operations. |
| 56 | The system shall observe the status of remotely managed servers. |
| 57 | The system shall manage at least two remote targets and run ten commands within defined response limits. |

Notes. For 52, configuration is a private JSON asset file rather than YAML. For 53, the system
uses the OpenSSH client with a pinned host key and `BatchMode`, rather than Paramiko. For 54 and
55, remote operations are typed actions sent to a fixed peer program, or fixed command templates
for agentless hosts; raw remote shell text is refused.

### 3.4.8 Area H: logging, auditing and explainability (SRS FR-10; NFR-04; gates C/D/H)

| ID | Requirement |
| --- | --- |
| 58 | The system shall record important activity in a central JSON Lines audit log. |
| 59 | Each audit record shall carry a timestamp, session ID, host, module, event type, severity and payload. |
| 60 | The audit system shall collect AI, validation, execution, kernel, resource, remote, voice and startup/shutdown events (SRS FR-10). |
| 61 | The system shall provide a command-line log viewer with summaries, module filters and follow mode. |
| 62 | The system shall explain recent events in plain English on request. |

Notes. For 58, there is one ledger per trust domain rather than one shared file: the
ordinary-user agent writes its own private ledger, and each root component writes a root-owned
ledger. For 62, explanations are generated from recorded facts by fixed templates, not by the
model.

### 3.4.9 Area I: deployment, configuration and integration (SRS FR-12; NFR-05 to NFR-07; gates A/C/D/H)

| ID | Requirement |
| --- | --- |
| 63 | The system shall provide a native installer for Ubuntu. |
| 64 | The system shall install optional components (voice, remote, security) separately. |
| 65 | The system shall run monitoring as a systemd service that starts in the background and at boot. |
| 66 | The system shall keep settings, module choices and server configuration in configuration files. |
| 67 | The system shall report the readiness of each module (`linxai --status`). |
| 68 | The system shall connect planning, validation, execution and logging in one working pipeline. |
| 69 | The system shall integrate all principal modules, including voice and security feedback, in one verified system. |
| 70 | The system shall be tested on native Linux, with hardware-dependent features. |
| 71 | The project shall complete at least 100 test cases, end-to-end integration tests and final bug fixing. |
| 72 | The system shall run continuously for 24 hours under test, with a 99 % availability target. |

Notes. For 63, the application installs as an ordinary user (`sh install.sh`, never with
`sudo`); privileged components (broker, sensor, policy daemon, face service) are installed
separately by an administrator. For 70, decision D2 limits testing to a VM and WSL2; no
bare-metal machine is tested.

### 3.4.10 Extension scope agreed during development

These requirements were agreed with the owner after the original inventory. They have no
original IDs and are not given new numbers. Their source is the "Complete agreed scope" table in
`docs/REQUIREMENTS_TRACEABILITY.md`.

| Extension | Requirement | Gate |
| --- | --- | --- |
| Linux desktop application | The system shall provide an unprivileged desktop client (assistant, operations, assets, security and activity views) that shows previews, confirmations, progress and results, and whose closing does not stop monitoring. | C, H |
| DevOps recipes | The system shall create development environments and project skeletons (Python, Node, Go, C++, Docker, MERN) idempotently, without overwriting the owner's edits and without downloading packages itself. Repository and deployment recipes are a stretch goal (decision D6). | F |
| Agentless remote hosts | The system shall read state from, and manage services on, Linux and Windows hosts over pinned SSH using fixed command templates, without installing an agent. | F |
| Network devices over NETCONF | The system shall read, change and restore a fixed set of typed device configuration features over NETCONF with validation and confirmed commit, including coordinated changes on two to four devices. | F |
| Device discovery and grounded chat | The system shall build a capability profile for each device and answer or plan device requests only from that profile. | F |
| IoT device points | The system shall read and set allowlisted Modbus and MQTT points within bounds, confirm writes from the device, and restore them. | F |
| Incident handling | The system shall keep an incident life cycle (observed, response proposed, contained or escalated) with evidence. | D, E |
| Validated response-policy memory | The system shall store each response as a scoped, versioned, expiring, revocable policy with provenance, and reuse it for matching incidents without the model. | E |

TODO: confirm with the supervisor whether the extension scope is assessed as requirements or
reported as additional work.

## 3.5 Non-functional requirements

The SRS gives seven non-functional requirements. The table adds the measurable targets that the
original inventory attaches to specific IDs, so that chapter 6 can test them.

| ID | Requirement (SRS) | Measurable target used in this project |
| --- | --- | --- |
| NFR-01 | Offline operation: no cloud AI API during normal use. | Model reached only on loopback; no network call from the planner other than to `127.0.0.1:11434`. |
| NFR-02 | Low resource usage: practical on normal machines. | Monitoring CPU overhead ≤ 2 % (ID 44); model of 1.5 billion parameters. |
| NFR-03 | Security: validate before execution; block dangerous patterns. | Constraints C-1 to C-9 below; no raw shell on the supported path. |
| NFR-04 | Auditability: structured logs for traceability. | Standard record fields (ID 59); one operation ID across preview, checks, execution, verification and audit. |
| NFR-05 | Performance: interactive latency. | Report median and cold-start preview latency; no target number was set in the SRS. TODO: agree a target with the supervisor or report measurements only. |
| NFR-06 | Reliability: each phase passes its tests before moving on. | Acceptance gates A–H (section 3.7); 24-hour run with 99 % availability (ID 72). |
| NFR-07 | Modularity: independent modules. | Separate processes per privilege and responsibility (chapter 4). |

Other measurable targets in the inventory: at least 30 intent categories (ID 3); WER ≤ 15 %
(ID 14); two remote targets and ten commands (ID 57); at least 100 test cases (ID 71).

## 3.6 Constraints

The constraints below come from `AGENTS.md` and the architecture review. The labels C-1 to C-10
are introduced in this report for reference only.

| Label | Constraint |
| --- | --- |
| C-1 | Product inference stays local through Ollama. The development tool used to write code does not change the product's runtime model. |
| C-2 | Model output never authorizes anything. Model risk or sudo flags, command strings and rollback strings are ignored. |
| C-3 | The user interface and the reasoning process run unprivileged. Root startup of the application is refused. |
| C-4 | Administrative execution happens only behind an explicit operation policy and Linux authentication, in a separate root broker that accepts typed requests, never argv or shell text. |
| C-5 | All operations come from a closed action registry with typed parameters and mandatory checks derived from the operation, not from the request. |
| C-6 | Incident data, command output, repository content and remote replies are untrusted evidence and can never change action policy. |
| C-7 | Detection and installed enforcement keep working while the model is busy and while the desktop is closed. Observation is not called prevention. |
| C-8 | Reusable response policies are scoped, versioned and expiring, and are promoted only after their outcome is verified. Raw shell commands and bare PIDs are never stored as reusable threat policies. Automatic response stays off until identity, policy and verification work passes. |
| C-9 | Face authorization requires account binding, protected enrollment, spoof testing and a trusted password fallback. A model or a user-interface boolean cannot authorize root actions. |
| C-10 | Status is reported from checks actually run. Syntax passing or an older document does not make a module complete. No latency or completion figures are invented. |

Further practical constraints: eBPF and BPF LSM need root and a suitable kernel; voice and face
need a microphone and a camera; remote testing needs an SSH server; model output must stay
structured (SRS section 8).

## 3.7 Acceptance gates

The gates come from `docs/ARCHITECTURE_REVIEW_2026-11-02.md`, section 5. A gate passes only
with the target evidence listed; code plus mocks does not pass a gate
(`docs/IMPLEMENTATION_PLAN.md`).

| Gate | Scope | Completion evidence required |
| --- | --- | --- |
| A Runnable Linux baseline | Supported Python and BCC setup, ordinary-user installer, root launch refused | Selected source on Linux; six unprivileged action smoke tests; root application refused; launcher works as an ordinary user; documented environment |
| B Privileged operations | Authenticated broker, password-backed OS authorization, bounded service changes bound to the exact operation | Correct user succeeds on a lab service; denied, cancelled, wrong-user, replayed and altered requests never dispatch; correlated verification and audit |
| C First complete desktop workflow | Natural-language read and service requests through the typed path; durable jobs; thin desktop | Request → preview/authorization → progress → verified result in the desktop; no raw fallback; job status survives a desktop restart |
| D Independent security monitoring | Sensor ownership, background consumer, events and incidents, readiness and error handling, live Security view | Controlled benign and suspicious workloads; no duplicate collector; visible event loss; monitoring continues under model load and with the desktop closed |
| E Adaptive prevention loop | Bounded AI response, verified containment, policy validation, persistence, installation and revocation | First lab incident gets a verified response; a matching repeat is denied without a model call; a benign near-match is allowed; expiry and revocation work |
| F DevOps and network breadth | Typed recipes, remote Linux, one router/switch platform | Repeated environment setup is safe; failed prerequisites stop honestly; remote identity verified; device diff/apply/verify/restore succeeds |
| G Face and voice | Account-bound face enrollment and authorization, spoof testing, password fallback, voice input | Owner, wrong-user, photo, video and missing-camera cases recorded; failure keeps the password fallback; technical-vocabulary WER measured |
| H Release and academic evidence | Integrated tests, sustained load, measured performance, packaging, report, manual, demo | Fresh-target installation and repeatable demo; requirement-to-test evidence for every claimed feature; remaining limits signed off |

The mapping of requirement IDs to gates is given in each table header in section 3.4.

## 3.8 Main use cases

The use cases below drive the demonstration (completion plan section 10) and the integrated
acceptance run. The labels are for reference in later chapters.

| Label | Use case | Requirements |
| --- | --- | --- |
| UC-1 | Ask a read question ("how much memory is free"), see a preview, confirm, see a verified result | 1–9, 17, 22, 25 |
| UC-2 | Restart a service only if a port is free; authorize with the OS password through polkit | 15, 16, 20, 22, 26 |
| UC-3 | The same request is blocked by a conflict, with an alternative suggested | 19–21 |
| UC-4 | Follow up with "restart it" or "do it again" | 7, 8 |
| UC-5 | Speak a request and receive a preview | 10–13 |
| UC-6 | A suspicious connection is detected, a scoped block is installed, and denial is verified | 32, 36, 38, 39, 45 |
| UC-7 | Revoke an active block, or let it expire | 45 |
| UC-8 | Change a network-device setting by chat, then restore it | extension scope |
| UC-9 | Create a development project; rerun it safely | extension scope |
| UC-10 | Read logs, a timeline and an explanation of a past job or incident | 58–62 |
| UC-11 | Enroll a face, then authorize an operation by face with password fallback | 27, 28 |

## 3.9 Out of scope

The SRS states that LINxAI does not replace Ubuntu, Kubernetes, Prometheus, Ansible or a full
SIEM. In addition, the items listed in section 1.6.2 are out of scope: custom PAM, raw shell
execution, firewall rule changes, account and credential changes, destructive disk operations,
native IPv6 and inbound enforcement, and general conversation.
