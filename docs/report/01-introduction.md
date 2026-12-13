# Chapter 1 Introduction

Draft, 7 December 2026. Open questions are marked TODO.

## 1.1 Background

Linux runs a large share of servers, cloud machines, network appliances and embedded
devices. It is managed mainly through a command shell. The shell is powerful and precise,
but it trusts its user completely. It runs whatever it is given. It does not check whether a
port is already taken before a service is restarted, whether the unit name is spelled
correctly, or whether a file is about to be overwritten. Administrative power is usually
granted through `sudo`, which, once accepted, runs the whole command line with root
privileges. Mistakes in this setting are easy to make and can be costly.

Two recent developments change this picture. First, large language models (LLMs) can now
turn plain English into shell commands, and several tools already offer this inside the
terminal. This lowers the skill needed to administer a system, but it also adds new ways to
fail: the model can propose a wrong or destructive command, and text that the model reads
(a file, a log line, a web page) can carry instructions that steer it. Second, the extended
Berkeley Packet Filter (eBPF) lets a program observe, and with the BPF Linux Security Module
(LSM) also refuse, kernel operations such as process execution and network connections. This
makes host monitoring and narrow, kernel-level prevention possible without a custom kernel
module.

LINxAI sits between these two developments. It is an offline-first Linux operations desktop
application. A user asks for an operation in plain English (or by voice). A local model helps
to plan it, but the plan becomes a typed action with fixed checks, an exact preview, an
explicit confirmation, operating-system authorization for administrative work, and a verified
result. In parallel, a kernel sensor and an independent monitor watch for suspicious activity,
and a root policy daemon can install a scoped, expiring block in the kernel.

## 1.2 Problem statement

The project addresses four related problems.

1. **Unchecked execution.** A shell command runs without checking live system state, so a
   correct-looking command can fail or cause damage because of a conflict the user did not
   see (an occupied port, a masked or missing service, an existing file).
2. **Coarse privilege.** `sudo` authorizes a command line, not a bounded operation. Once a
   password is accepted, nothing ties the authorization to what the user saw and approved.
3. **Unsafe AI assistance.** Tools that translate natural language into shell text pass model
   output, which may be wrong or manipulated, straight to an interpreter. A model's own
   "risk" or "needs sudo" label is not a safety control.
4. **Detection separated from administration.** Security monitoring usually runs in a separate
   product. Its alerts do not reach the administrator at the moment they are about to act, and
   a response, if any, is often a process kill after the event rather than a refusal of the
   operation.

## 1.3 Motivation

The intended users (section 3.2) include junior operators, Linux administrators, DevOps
engineers, cybersecurity students and small managed-service providers. Many of them work on
single hosts or small fleets, sometimes without reliable internet access or with data that
must not leave the machine. For them a cloud AI service is either unavailable or unwanted.
A small local model run through Ollama keeps requests and system data on the host
(NFR-01 in `docs/SRS.md`).

The project is also motivated by a design question: can a natural-language interface be added
to Linux administration without letting the model, the user interface or untrusted data decide
what runs as root? The approach taken is to treat everything the model produces as a proposal,
and to put every decision that matters (which program runs, with which arguments, under which
account, after which checks) in code that the model cannot change.

## 1.4 Aim

The aim is to design, build and evaluate an offline Linux operations application in which
natural-language requests lead only to typed, checked, user-confirmed, OS-authorized and
verified operations, and in which kernel-level monitoring and bounded, validated responses keep
working when the user interface or the model is not available.

## 1.5 Objectives

| No. | Objective | Main requirement IDs | Gate |
| --- | --- | --- | --- |
| O1 | Plan plain-English and voice requests with a local model behind deterministic rules, producing only typed, schema-validated requests | 1–14 | C, G |
| O2 | Validate requests against live state (ports, services, processes, files, users, firewall) and return approve, warn or block with typed alternatives | 15–21 | B, C |
| O3 | Execute only fixed, typed operations with exact preview binding, timeouts, structured results and verified postconditions; send administrative work to a separate root broker that asks the operating system (polkit) to authorize each exact operation | 22–26 | B, C |
| O4 | Offer account-bound face authorization as an optional alternative to the password, never as a replacement for it | 27–29 | G |
| O5 | Monitor process execution, network connections and sensitive file access with eBPF, detect defined suspicious patterns with deterministic rules, and warn the user in later previews | 30–44 | D |
| O6 | Respond to selected incidents with a scoped, expiring, revocable kernel block, chosen from evidence rather than by the model, and verify that the kernel denies the connection | 45 | E |
| O7 | Manage resources, remote Linux and Windows hosts, network devices (NETCONF) and IoT points through the same typed path, with preview, verification and restore | 46–57 and extension scope | F |
| O8 | Record correlated audit evidence, explain events, install as an ordinary user, and demonstrate the system end to end with measured results | 58–72 | A, H |

The gates A–H are the acceptance stages defined in `docs/ARCHITECTURE_REVIEW_2026-11-02.md`
section 5 and repeated in section 3.7 of this report.

## 1.6 Scope

### 1.6.1 In scope

The full original scope is the 72 numbered requirements recovered in
`docs/REQUIREMENTS_INVENTORY.md` (decision D7). They cover user interaction and AI reasoning,
voice input, state validation, safe execution and privilege control, eBPF monitoring, resource
management, remote server management, audit and explanation, and deployment.

During development the owner agreed an extended scope (recorded in
`docs/REQUIREMENTS_TRACEABILITY.md`, "Complete agreed scope beyond recovered inventory
labels"). It adds a Linux desktop application, DevOps project recipes, network-device
configuration over NETCONF, IoT device points over Modbus and MQTT, agentless remote Linux and
Windows hosts, incident handling, and validated response-policy memory. These items have no
original requirement numbers and are reported separately.

The target platform is an Ubuntu Linux desktop. All target testing in this project used
Ubuntu 24.04 (a VirtualBox virtual machine and WSL2), not the Ubuntu 22.04 that the original
SRS assumed.

### 1.6.2 Descoped or deliberately excluded

The following were removed or excluded on purpose. Each is discussed again where it applies.

- **Custom PAM module and authentication socket (requirement 29).** Formally descoped by
  decision D1 (6 December 2026). The earlier module talked to a world-writable socket under
  `/tmp`, decided success by searching the reply for a substring, and was installed as
  `auth sufficient` for `sudo`. Any local user who bound that socket first could have
  approved `sudo` (`docs/PROJECT_ANALYSIS_2026-12-06.md`, defect 2). It was removed. Per-action
  authorization inside the root broker, through polkit with an optional account-bound face
  check, replaces it.
- **Bare-metal testing (part of requirement 70).** Decision D2: testing uses the VM and WSL2
  only. The report states that no bare-metal machine was tested.
- **Automatic priority changes (requirements 48 and 49).** Decision D3: an opt-in automatic
  policy, off by default, limited to the owner's own background processes. It was implemented
  in week 3 (`operations/priority_policy.py`, section 5.18) with offline tests; a run under load
  on the VM is pending (section 6.7).
- **Raw shell execution.** The supported path has no raw-shell fallback. Requests that do not
  map to a typed action are refused.
- **Firewall changes.** The firewall can be inspected (`firewall.inspect`), but changing rules
  is not an action.
- **Account, credential and privilege changes, and destructive disk operations.** These are
  refused before the model is consulted (`ai/local_planner.py`).
- **Native IPv6 and inbound enforcement.** Kernel blocks cover outbound IPv4 TCP (including
  IPv4-mapped IPv6 addresses, MPTCP and TCP Fast Open) for the owner account only.
- **General conversation.** The supported path answers operational requests; it is not a
  general chat assistant.
- **Replacing existing platforms.** As the SRS states, LINxAI does not aim to replace
  Kubernetes, Prometheus, Ansible or a full SIEM.

The legacy terminal entry point from the first phase (`main.py`, `executor/`) remains as a
compatibility interface. Its unsafe parts (model-text fallbacks, `shell=True` with `sudo`, the
automatic responder) were removed or made to refuse (completion plan items L1–L3).

### 1.6.3 Pending at the time of writing

Some parts are implemented but not yet proven on real hardware or the current kernel. These
are stated here so that later chapters are read correctly.

- Face authorization and voice input have no hardware evidence yet (gate G).
- The kernel enforcement program was changed in week 1 (IPv4-mapped IPv6, MPTCP, TCP Fast
  Open). Qualification failed on a probe defect on 7 December and passed on kernel 6.8.0-155
  after the fix and a root redeploy on 12 December
  (`docs/evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`). The red-team block with the
  new modes and the restart and reboot checks have not been rerun. The sensor was redeployed
  again as ccf475a and then cf4f49d (256-byte argument slots) on 13 December; its probe checks passed (section 6.3.9).
- The 24-hour soak (requirement 72) has not been run. The longest integrated run was 13.05
  hours, accepted by the owner as a shortened run (`docs/evidence/soak-2026-12-12/README.md`).
- Approving an administrator action from the Windows console ("Approve on the server…") had its
  first real trial on 13 December: five cases passed on the lab VM and three console defects
  were found and fixed (`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`). Only a
  read-only firewall action was approved in that trial and no graphical polkit prompt was tried. A
  second trial approved service restart and stop, a firewall inspection and a priority lower and restore,
  but the requests were created on the server and the Windows window's own clicks were not used
  (`docs/evidence/approval-coverage-2026-12-13/TRIAL_RESULTS.md`); network block and policy revoke were
  not trialled.
- The priority policy has not been measured under load: two attempts on the 2-vCPU VM ended in a
  guest stall (`docs/evidence/priority-load-2026-12-13/README.md`).

TODO: update this subsection at code freeze.

## 1.7 Development history

The project ran in two phases. The first phase (FYP-I) produced a terminal prototype with a
simplified SRS and SDS (`docs/SRS.md`, `docs/SDS.md`): a natural-language pipeline, a
"Command Intelligence Engine" that checked system state, an executor that blocked dangerous
patterns, BCC probes, a resource manager, a Paramiko-based VPS manager and a JSONL logger.

A review on 2 November 2026 (`docs/ARCHITECTURE_REVIEW_2026-11-02.md`) found that this design
could not give the guarantees the project needed. Model text could still reach a shell, the
installed launcher ran the application with `sudo`, and the in-process monitor needed root. The
second phase rebuilt the product around a closed registry of typed actions, a shared operation
service, an ordinary-user agent, a separate root broker and separate security daemons, while
keeping useful earlier modules. Progress was measured against acceptance gates A–H, and a
requirement was counted as done only with evidence from a named test or lab run.

TODO: confirm the FYP-I submission date and whether the FYP-I report should be cited.

## 1.8 Contributions

TODO: finalize after chapter 6. Candidate list:

1. A typed action design in which the model can only fill bounded parameters, while the
   program, arguments, mandatory checks, privilege and postconditions come from code, and the
   confirmed preview is bound to all of them by a digest.
2. A root broker that asks polkit to authorize the exact operation (action, target, operation
   ID and digest) for the calling process, with replay refusal and a root-owned audit ledger.
3. A monitoring and response path that runs without the user interface or the model, where the
   response target comes from kernel evidence, the model may only suggest a bounded duration,
   and a BPF LSM program enforces a scoped, expiring block after a per-boot qualification.
4. One typed path that covers local Linux, remote Linux and Windows hosts, NETCONF network
   devices and IoT points, each with preview, verification and restore where supported.
5. An evidence-first evaluation that separates implemented, unit-tested and target-accepted
   work for all 72 original requirements.

## 1.9 Report structure

- **Chapter 2** reviews related work on natural-language shells and LLM agents and their
  safety problems, local inference, speech and face interfaces, kernel observability and
  enforcement, intrusion detection, incident response, privilege separation, configuration
  management and network automation, and ends with a gap analysis.
- **Chapter 3** states the stakeholders, the functional requirements (original IDs 1–72 and the
  extension scope), the non-functional requirements, the constraints and the acceptance gates.
- **Chapter 4** presents the design: processes and trust boundaries, the flow of one request
  and one incident, the security design decisions and the data stores.
- **Chapter 5** describes the implementation of each subsystem and the deviations from the
  original specification.
- **Chapter 6** describes the test strategy and reports the results gate by gate, with the
  evidence file for each result.
- **Chapter 7** concludes, lists the limitations and proposes future work.
