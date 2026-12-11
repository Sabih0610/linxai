# LINxAI completion plan: 6 December 2026

This is the plan to finish the final-year project within 2 to 6 weeks. It brings together:

- a requirement-by-requirement audit of IDs 1–72 against the code and the evidence files
- a check of every defect in `PROJECT_ANALYSIS_2026-12-06.md`, plus new ones found while checking
- a map of acceptance gates A–H: what was accepted, what must be re-run and in what order
- a search of all drives for the original proposal, report or slides

Everything here comes from reading code, docs and evidence. Nothing on the VM or WSL was
changed by the analysis itself, apart from the 6 Dec lab restore recorded in `VM_LAB.md`.

Deliverables the owner named: a **live demo**, the **final report (thesis)**, **presentation
slides**, and **source code with a manual**. Hardware available: the laptop's **webcam** and
**microphone**.

## 1. Scope sources

No proposal, mid-term report or slide deck for LINxAI exists on C:, D:, E:, F: or G:.
The PDFs in `C:\Users\Sabih\Downloads\1\` belong to a different project (Raabta campus SRS).
The scope therefore rests on:

| Source | Location | What it holds |
| --- | --- | --- |
| Requirement inventory, IDs 1–72 | `docs/REQUIREMENTS_INVENTORY.md`, `docs/REQUIREMENTS_TRACEABILITY.md` | The 72 original requirements and their status |
| June SRS and SDS | `F:\FYP\code\docs\SRS.md`, `SDS.md` (copies in `F:\FYP\backup\code\docs`) | Functional and non-functional requirements, design, future work |
| Expanded scope | `REQUIREMENTS_TRACEABILITY.md` lines 99–117 | Desktop, DevOps recipes, NETCONF, IoT, agentless, SOC, response memory |

**Action for the owner:** if the university portal or your supervisor holds the approved
proposal, download it. Any requirement in it that is not in 1–72 must be added before the
report is written.

## 2. Where the project stands

| Status | Count | IDs |
| --- | --- | --- |
| DONE: code and real-target evidence | 42 | all IDs not listed below |
| DONE-CODE: unit-tested, no target or hardware evidence | 7 | 5, 10, 11, 12, 13, 50, 66 |
| PARTIAL: part of the requirement is missing | 23 | 3, 14, 19, 27, 28, 29, 38, 44, 45, 48, 49, 56, 57, 59, 61, 63, 64, 65, 67, 69, 70, 71, 72 |
| Not started | 0 | |

Gates:

| Gate | Accepted | Never done |
| --- | --- | --- |
| A install | WSL only (2 Nov) | systemd target, CI |
| B broker | VM, f3519e8 (8 Nov); restore 9 Nov | wrong password, cancel, desktop polkit agent, reboot lifecycle |
| C planner to broker | integrated 13/13 on VM (9 Nov) | physical desktop |
| D sensor and monitor | monitor, detection 4/4, red-team 14/14 (13 Nov) | long false-positive run, restart lifecycle, flood |
| E kernel response | qualify digest 5515d15b, block 8/8 (13 Nov) | automatic path on a real kernel, IPv6/v4-mapped, MPTCP, restart and reboot |
| F remote and devices | SSH, agentless Linux 9/9, Windows 8/8, NETCONF 11/11, IoT 19/19, recipes 9/9 | separate physical hosts, MERN on Linux |
| G face and voice | **nothing** | everything |
| H release | artifact 0cb5a90, 8.9 h soak at 98.42 % | 24 h soak, fresh install, upgrade |

Uncommitted on branch `feat/mern-recipe`: the MERN recipe, four safety fixes (Windows guard,
discovery packaging, command-builder fallbacks, PAM removal), the analysis and this plan.
Offline suite: 289 tests, 0 failures, 16 Linux-only skips on Windows.

## 3. All 72 requirements

Effort: S = under half a day, M = 1–2 days, L = 3 days or more.

| ID | Requirement | Status | Left to do | Effort |
| --- | --- | --- | --- | --- |
| 1 | NL command line | DONE | none; optionally a test corpus | – |
| 2 | Offline Ollama model | DONE | cap request size (defect O4) | S |
| 3 | Intent classification (≥30) | PARTIAL | 52 labels, only 11 map to actions; held-out accuracy 73 %. Run a 30-category classification eval, report per-label accuracy | M |
| 4 | Prompt engineering | DONE | – | – |
| 5 | LangGraph workflow | DONE-CODE | pin `langgraph` as an optional extra, re-run `test_workflow_graph`, save the output (9 Nov pass has no file) | S |
| 6 | Structured JSON plans | DONE | – | – |
| 7 | SQLite context memory | DONE | – | – |
| 8 | Follow-up commands | DONE | confirmed jobs only (O6, week 1); confirmed failed jobs kept on purpose, see note | S |
| 9 | Text normalization | DONE | – | – |
| 10 | Microphone capture | DONE-CODE | run on the laptop microphone | S |
| 11 | VAD | DONE-CODE | same run | S |
| 12 | Offline speech-to-text | DONE-CODE | same run; keep the Whisper model loaded between clicks | S |
| 13 | Voice → AI pipeline | DONE-CODE | same run from the desktop; audit voice events (SRS FR-10) | S |
| 14 | Technical vocabulary WER ≤15 % | PARTIAL | write a 20–30 phrase Linux vocabulary corpus, loop `accept_voice.py`, report WER | M |
| 15 | Port conflict detection | DONE | – | – |
| 16 | Service status validation | DONE | missing/failed-unit cases on the VM | S |
| 17 | Process/resource validation | DONE | – | – |
| 18 | File/user/permission checks | DONE | – | – |
| 19 | Firewall/dependency conflicts | PARTIAL | firewall check is only "ufw enabled"; add a read-only broker action for nftables/ufw rules on the port | M |
| 20 | Approve/block/warn | DONE | – | – |
| 21 | Alternatives | DONE | design note: alternatives are suggested, never auto-applied | S |
| 22 | Execution controller | DONE | neuter the legacy `executor/controller.py` shell path (L3) | S |
| 23 | Timeout handling | DONE | align agentless timeouts (O2) | S |
| 24 | Destructive command protection | DONE | legacy path as 22 | S |
| 25 | Structured results | DONE | – | – |
| 26 | Privilege management | DONE | wrong-password and cancel cases on the VM console | S |
| 27 | Face authentication | PARTIAL | camera run, enrollment, repeated genuine/impostor trials | L |
| 28 | Face liveness | PARTIAL | photo and video replay trials; strengthen the challenge if a moved photo passes | L |
| 29 | Custom PAM + auth socket | PARTIAL | descoped (D1): record that broker face authorization replaces PAM, and why | S |
| 30–35 | eBPF daemon, execve, connect, openat, BCC, buffering | DONE | fix capture-thread restart (K6); update stale traceability rows | S |
| 36 | Suspicious activity detection | DONE | false-positive count from the 24 h soak | – |
| 37 | Credential-file detection | DONE | – | – |
| 38 | Exfiltration detection | PARTIAL | port list only; add an outbound-volume rule per process, or record the limit | M |
| 39 | Reverse shell / attack tools | DONE | – | – |
| 40 | Alert memory | DONE | – | – |
| 41 | Security-aware warnings | DONE | show as text, not raw JSON, in the desktop | S |
| 42 | Causal tracking | DONE | – | – |
| 43 | Attack simulation | DONE | doc: simulation is the red-team scripts, not a CLI flag | S |
| 44 | ≤2 % eBPF overhead | PARTIAL | add in-kernel probe cost (`bpftool prog show` run time, `kernel.bpf_stats_enabled`) | S |
| 45 | Kernel threat interception | PARTIAL | K1–K5, K7–K9, then Gate E rerun | M–L |
| 46 | CPU/memory monitoring | DONE | – | – |
| 47 | Process classification | DONE | – | – |
| 48 | Automatic priority lowering | PARTIAL | opt-in automatic policy (D3) plus a VM run | M |
| 49 | Automatic priority restoration | PARTIAL | automatic restore when load drops (D3) | S–M |
| 50 | Predictive resources | DONE-CODE | measure forecast error on recorded samples | S–M |
| 51 | Resource performance validation | DONE | – | – |
| 52–54 | Remote config, SSH auth, remote execution | DONE | doc deviations: JSON not YAML, OpenSSH not Paramiko | S |
| 55 | Remote safety guard | DONE | Windows guard fix run on Linux; add a refusal step to the agentless runners | S |
| 56 | Remote status monitoring | PARTIAL | periodic health poll of configured assets plus a desktop view | M |
| 57 | Multi-server verification | PARTIAL | use WSL or the Windows host as a second real host; time 10 commands | M |
| 58 | JSONL audit logger | DONE | – | – |
| 59 | Standardized audit records | PARTIAL | add session_id, host, module, event_type, level | S |
| 60 | Cross-module audit | DONE | add voice and startup/shutdown events | S |
| 61 | CLI log viewer | PARTIAL | add module filter, follow mode, summary statistics | S |
| 62 | AI explain mode | DONE | optional desktop button | S |
| 63 | Native installer | PARTIAL | supported privileged installer for broker/sensor/policy (from the lab scripts) with uninstall | M |
| 64 | Modular installers | PARTIAL | same installer with components (broker, sensor, policy, face) | M |
| 65 | systemd service | PARTIAL | enable/reboot lifecycle on the VM; K6 | S–M |
| 66 | Configuration management | DONE-CODE | doc only; remove dead `config/*.yaml` references | S |
| 67 | Module status interface | PARTIAL | `linxai --status` with voice, eBPF, policy, logging readiness | S |
| 68 | Partial integration | DONE | – | – |
| 69 | Full eight-module integration | PARTIAL | voice and face step in the integrated run | M |
| 70 | Native Linux compatibility | PARTIAL | run the linux group on the VM and WSL; state that no bare metal was tested (D2) | M |
| 71 | Testing and stabilization | PARTIAL | close the defects in section 4; linux group green | L |
| 72 | 24 h stress test | PARTIAL | full 24 h soak at ≥99 % | M + 1 day |

Outside 1–72, from the SRS/SDS:

- **FR-06** (block reboot/shutdown and destructive permission changes): the typed path cannot
  express them. Record that in the report with a test.
- **FR-10** (audit voice and startup/shutdown events): add with ID 60.
- **NFR-05** (latency): measure and report preview latency, warm and cold (median about 5.4 s
  on the model route, about 30 s cold start). Do not invent numbers.
- **Ubuntu 22.04 assumption**: everything ran on 24.04. Say so in the report.
- **SDS run_many, log stats/follow**: run_many → descope or a small batch read; log viewer → ID 61.
- **SDS future work** (Flask dashboard, plugins, Windows ETW, bootable USB): keep as future work.
- **Expanded scope**: repository and deployment recipes are still partial (stretch, section 8).

## 4. Defects to fix

Fixed on 6 Dec (uncommitted): legacy model-text fallbacks (analysis #1), legacy PAM (#2),
Windows guard (#3), discovery packaging (#9).

Week 1 status (7 Dec, uncommitted until the week ends): K1–K9, U1, O1–O9, F1 and L1–L3 are
implemented, each with an offline test; the eight kernel, response and sensor tests were
checked to fail on the old code first. K1–K3 are code only: `enforce.c` has not been compiled
on the VM kernel yet, and K3 was fixed with a `socket_sendmsg` hook rather than tested first.
Kernel proof waits for the VM rerun (section 6).

Week 2 status (7 Dec, uncommitted until the week ends): 59, 60/FR-10, 61, 67, 19 (firewall
read), 44 (bench written), 3 (per-label eval, 83.8 %), 8 and 41 are done in code with offline
tests; section 5 docs are corrected. Lab steps 7–9: IoT rerun passed 19/19 and the WSL
linux/desktop groups pass. Still open: NETCONF (needs `srl-netconf.sh` as root in WSL), steps 7–8
and every VM step, and the kernel-cost run. Chapters 1–4 drafted in `docs/report/`.

Week 3 status (7 Dec, uncommitted): installer 63/64/65 (`scripts/install_system.py`), D3
automatic priority 48/49, voice 12/14 (model kept loaded, vocabulary corpus) and face 28
(parallax check) are done in code with offline tests; chapters 5 and 6 drafted. Owner decision
(7 Dec): every lab test for weeks 1–3 runs in one later session; the list is at the end of
PROGRESS.md.

Week 4 status (7 Dec, uncommitted; code freeze, fixes only): user and install manuals
(`docs/USER_MANUAL.md`, `docs/INSTALL_MANUAL.md`), demo runbook (`docs/DEMO.md`), slides
(`docs/presentation/`), report completed to a full draft (chapter 7, front matter, generated
appendices A–C, `build_report.py`). Fixes from the manual review: an owner-confirmed incident
response can now ask for the password (it was always refused), `install_system.py status` gives a
clear message without root, the packager sets the archive mode itself, and two misleading desktop
texts. Still open: the combined lab session (rehearsal and backup video included), report TODO and
[verify] markers, and the department's declaration wording.

Week 5 status (7 Dec, uncommitted; buffer, D6 stretch first by owner choice): remote health view
(56), multi-host timing script (57), repository and deployment recipes and readable Assets/Health
views are done in code with offline and native tests. Their lab runs join the combined session
(PROGRESS.md, item 7).

### Kernel response (blocks Gate E rerun)

| ID | Defect | Fix | Proof | Severity |
| --- | --- | --- | --- | --- |
| K1 | IPv6 socket to `::ffff:a.b.c.d` bypasses the IPv4 block (`enforce.c:15`) | handle AF_INET6 v4-mapped addresses | new qualify case | high |
| K2 | MPTCP sockets bypass (`enforce.c:18`, protocol 262) | accept IPPROTO_MPTCP | new qualify case | high |
| K3 | TCP Fast Open (`sendto` with MSG_FASTOPEN) may skip `socket_connect` | test first; fix only if it bypasses | VM test | unverified |
| K4 | Manual blocks lost after a policy-daemon restart (`policy.py:124-135`) | reinstall active, unexpired manual policies at start | restart check | high |
| K5 | Qualification is manual and per boot | qualify at policy-daemon start (`startup_qualify`) | reboot run | medium |
| K6 | Dead sensor capture thread never restarted | raise in the accept loop so systemd restarts it | offline + VM kill | medium |
| K7 | Evidence kept by count (2,000) but the policy allows 120 s | store `network_connect` under its own kind and cap | offline | medium |
| K8 | ResponseWorker reads 8 incidents, re-saves unchanged rows every second | read pending incidents only, write on change | offline | medium |
| K9 | Automatic jobs fall back to an interactive polkit prompt | `interactive: false` envelope flag | offline | medium |

### Operations and demo-visible

| ID | Defect | Fix | Severity |
| --- | --- | --- | --- |
| U1 | Desktop Assets result overwritten by the 1.5 s refresh (#10) | keep the result until the next action | demo-visible |
| O1 | Store records never retired: progress, remote peer, and the 1000-change transaction cap in NETCONF/IoT/workflow programs (#11) | retire/prune | medium |
| O2 | Agentless inner timeouts exceed the 30 s outer kill; `remote.operation` cannot be reconciled (#12) | one deadline, contract timeout about 100 s, reconcile branch | medium |
| O3 | Network chat can exceed the 40 s client timeout (#13) | per-method client timeout about 150 s | medium (demo) |
| O4 | Model request can exceed 64 KiB (#14; prompt is about 18 KB) | drop oldest history until ≤60 KB | low |
| O5 | `discover.py` usage line points at the wrong state path (#15) | fix the line/default | low |
| O6 | Follow-ups use unconfirmed or failed jobs (#16) | filter to confirmed jobs (done week 1). Failed jobs the owner confirmed stay in history so "try again" works; a follow-up is always re-planned, re-validated and previewed, never replayed | low |
| O7 | Missing `asset['python']`/`expected_uid` raises KeyError | raise InvalidParameters | low |
| O8 | `device.inspect` and remote reads not treated as reads in `jobs.py` | add them | low |
| O9 | Remote peer stores up to 1 MiB before truncating; row limit 192 KiB | truncate first | low |
| F1 | Face challenge shown after capture starts (1 s lead, 1.5 s poll) | 2.5 s lead | low |

### Legacy path (keep the compatibility entry point, remove what is unsafe)

| ID | Item | Fix |
| --- | --- | --- |
| L1 | `executor/auto_response.py` substring match and bare-PID kill; unreachable | delete it and its hook in `main.py` |
| L2 | Legacy env_setup always fails; eBPF branch unreachable | refuse with a pointer to `project.*` actions |
| L3 | `executor/controller.py` still has `shell=True` and sudo | refuse privileged/shell plans, route to the typed CLI |

Refuted: launching voice with `-I` is fine in supported setups.

## 5. Docs to correct

- `RELEASE_CANDIDATE.md`: rewrite (40 actions, MERN done, forecast done, model warmed).
- `REQUIREMENTS_TRACEABILITY.md`: rows 30–35 (they ran on the VM), 45 (off by default, not
  "disabled by design"), 59/61/67 (claims beyond the code), 10–14 (no hardware evidence),
  29 (descoping), line 112 (model sets only duration).
- `IMPLEMENTATION_PLAN.md:70,142`: same response wording.
- `MONITORING.md`: list all 9 rules. `RESPONSE_POLICIES.md`: native enforcement now exists.
- Gate C wording: agentless `service.*` uses the target's `sudo -n`.
- `INSTALLATION.md`: `/usr/bin/python3` runs every worker, not only file creation.
- Say "face authorization", not "face login".
- `VM_LAB.md` body: D:/E: paths → F:/G: (done 7 Dec).
- Add a README to `docs/evidence/vm-lab-2026-11-08/gate-e/`.

## 6. Lab scripts and re-run order

### Fix before any VM run

Done in week 1: items 1–5 and 8 are replaced by the maintained kit in `scripts/lab/`
(VM_LAB.md "Lab kit"); 6 and 7 are in the runners and tests. The November scripts stay in
`docs/evidence/` as the record.

1. `deploy-sensor.sh` ignores its argument and always extracts `linxai-trusted-lf.tar`.
2. `gate-e-2-qualify.sh` hard-codes `linxai-trusted-dev.tar` and `src-dev`.
3. `run-acceptance.sh` runs from the old f3519e8 `src`.
4. Add the missing pkttyagent wrapper for `redteam_block.py` to the repo.
5. `lab-user-prep.sh` uses `/mnt/e` and `rm -rf ~/linxai-dev`; NETCONF/IoT scripts hard-code `/home/sabih`.
6. Add opt-in variables to `accept_detection.py` and `soak_integrated.py`.
7. New coverage: v4-mapped and MPTCP qualify/block cases, policy-daemon restart, capture-thread
   kill, critical-service refusal in both agentless runners.
8. Uninstall scripts must remove `linxai-policy.service`, `response.json` and face files.

### Order (after commit)

1. Windows: build LF bundles from the commit (`git -c core.autocrlf=false archive`,
   `package_trusted.py`), copy to `~/linxai-lab/`.
2. VM: apply the 122 pending updates and reboot (check BTF headers and `lsm=...bpf`), then
   pause unattended-upgrades for the test window.
3. Console: `deploy-broker.sh`, `deploy-sensor.sh`, `gate-e-2-qualify.sh` (new digest).
4. SSH: monitor, `accept_monitor`, `accept_detection`, `redteam_detect`, capture-thread kill.
5. Console: `run-acceptance.sh` (+ wrong password, cancel), `run-restore.sh`, `redteam_block`
   with v4-mapped/MPTCP, policy restart check.
6. Reboot, confirm automatic re-qualification and that blocks from the previous boot are
   expired, not reinstalled (expiry uses the boot clock and evidence is bound to the boot ID,
   `security/policy.py` `tick`). Blocks do survive a policy-daemon restart in the same boot.
7. SSH: `accept_remote`, `accept_agentless`; redo Windows OpenSSH setup, `accept_windows_agentless`.
8. SSH: `accept_integrated`; `setup_dev.py`, `test.py offline` and `linux`; `run_gate_a_lab.py`.
9. WSL: `test.py linux` (MERN), `validate_recipes`, NETCONF and IoT regressions, candidate
   package/verify/run, live MERN against MongoDB.
10. Hardware: voice and face (section 7).
11. Last: 24 h integrated soak, updates paused, Windows sleep disabled.

Stays valid without a rerun: NETCONF, IoT, Cisco XR, discovery evaluations, benchmarks,
intent runs 1–5.

## 7. Hardware (webcam and microphone)

The VM is the only Linux machine with the broker. Options:

| Option | Mic | Webcam | Notes |
| --- | --- | --- | --- |
| VirtualBox audio input | yes, built in | – | `VBoxManage modifyvm LINxAI --audio-in on` (VM off) |
| VirtualBox webcam passthrough | – | yes | needs the Oracle Extension Pack 7.1.12 (22 MB, PUEL licence, free for personal and educational use). Needs your OK to download |
| Ubuntu 24.04 live USB with persistence on the laptop | yes | yes | real hardware, also counts for ID 70 (bare metal) |

Face needs OpenCV contrib on the VM, a `linxai-face.service` deploy script (none exists),
enrollment at the console, then `accept_face.py` with: you (repeated), another person, a
printed photo, a phone video. Voice needs the voice extra, local faster-whisper weights and a
phrase corpus.

## 8. Decisions (agreed with the owner, 6 Dec)

| # | Decision | Agreed |
| --- | --- | --- |
| D1 | PAM (ID 29) | Formally descoped. The broker's per-action face authorization replaces it; the report explains the security reason (the old module could grant sudo). |
| D2 | Bare metal (ID 70) | VM + WSL only. Re-run the Linux groups on both and state in the report that no bare-metal machine was tested. |
| D3 | Automatic priority (48/49) | Build an opt-in automatic policy, off by default: lower only the owner's own background processes above a CPU threshold, restore when load drops, audit every change. |
| D4 | Webcam path | VirtualBox Extension Pack 7.1.12 (Oracle, about 22 MB, to `D:\FYP-setup`). Microphone through VirtualBox audio input. |
| D5 | VM updates | Apply the pending updates and reboot once, check BPF LSM and headers, then pause automatic updates until testing ends. |
| D6 | Stretch (weeks 5–6, only after the core) | All four: repository/deployment recipes, remote health view (closes 56), a second real host (closes 57), readable desktop views. |
| D7 | Report format | No university template. Requirements 1–72 are the full scope. Draft with standard FYP chapters; adjust if a template appears. |

## 9. Schedule (4 core weeks, 2 weeks buffer)

| Week | Code | Labs | Deliverables |
| --- | --- | --- | --- |
| 1 | Commit current work. Kernel fixes K1–K9 with offline tests. O1–O9, U1, L1–L3. Lab-script fixes. | VM updates; rerun steps 1–6 | Report outline and chapter list |
| 2 | Small requirement gaps: 59, 61, 67, 60/FR-10, 19 firewall read, 44 kernel cost, 3 eval, 8, 41 desktop text. Doc corrections. | Rerun steps 7–9 | Draft chapters: introduction, literature, requirements, design |
| 3 | Installer (63/64/65), D3 priority, voice/face fixes | Hardware runs (mic, webcam), start 24 h soak | Draft implementation and testing chapters from evidence |
| 4 | Code freeze; only fixes | Demo rehearsal on the VM, record a backup video | Slides, user and install manual, final report |
| 5–6 | Buffer; stretch (D6): repository/deployment recipes, remote health view, second host, desktop views | Re-runs as needed | Final edits, viva preparation |

## 10. Demo outline (about 15 minutes)

1. Desktop: ask in plain English → typed preview with checks and warnings → confirm → verified result.
2. Follow-up ("restart it"), explain mode and the timeline.
3. Privileged action: broker with polkit (password), then face authorization.
4. Voice request to preview.
5. Security: run the red-team fixture, show the incident, show the BPF LSM block and restore.
6. DevOps recipe (MERN or Go) created and tested.
7. Network: SR Linux chat to change to restore; IoT read.
8. Close with the evidence table (gates, test counts, soak result).

Keep a recorded backup of every step in case the VM or the model is slow on the day.

## 11. Before any commit

Git refuses this repo after the reinstall. Run once in PowerShell:

```
git config --global --add safe.directory "F:/FYP/code 2/linxai"
```
