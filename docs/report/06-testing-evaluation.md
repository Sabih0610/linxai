# Chapter 6 Testing and evaluation

Draft, 7 December 2026. Every number in this chapter is taken from a named evidence file or
from the dated record in `docs/PROGRESS.md` or `docs/VERIFICATION.md`, and the source is given
next to it. Where a summary document and a raw evidence file disagree, the raw file is used
and the disagreement is listed in section 6.9. Sections that wait for the next lab session are
marked TODO and say what will fill them.

## 6.1 Test strategy

### 6.1.1 Principles

Four rules governed testing (`AGENTS.md`; `docs/DEVELOPMENT_ENVIRONMENT.md`).

1. **Mocks are not acceptance.** Offline tests use doubles for processes, the network, the
   model, the kernel and hardware. They show that the logic is right. They do not show that a
   feature works on a real target. A gate passes only with a run on a real target.
2. **A skip is never turned into a pass.** A test that needs a missing capability is skipped
   with a reason. A present capability that behaves wrongly fails the test.
3. **Defects are reproduced first.** A fix comes with a test that failed on the old code
   (section 5.1.3).
4. **Report the checks actually run.** Each result names the environment it ran in.

### 6.1.2 Automated test groups

`scripts/test.py` defines explicit groups. It never discovers tests by pattern, so archived
scripts that install packages or simulate attacks are never run by accident.

Table 6.1 Test groups (`scripts/test.py`, 7 December 2026).

| Group | Content | Where it runs | Opt-in |
| --- | --- | --- | --- |
| offline | 33 root test modules: registry, service, broker, planner, monitor, response policy, workflows, NETCONF, IoT, discovery, audit, firewall, desktop rendering, root installer, voice session, face liveness, priority policy, remote health and others | Windows and Linux | none |
| linux | `tests/test_linux_integration`, `test_native_runtime`, `test_native_agent`, `test_native_workflows`: real `df`/`free`/`ss`, private files, agent IPC, real worker programs including the recipes | Linux, ordinary user | none (Linux only) |
| privileged | the OS interpreter's BCC import, and a test that reports enforcement acceptance as pending | Linux lab | `LINXAI_TEST_PRIVILEGED=1` |
| desktop | Qt offscreen: preview and confirm, voice to preview, a profile answer cannot be confirmed, a stale asynchronous preview is refused | Linux with PySide6 | `LINXAI_TEST_DESKTOP=1` |
| hardware | camera and microphone | lab | `LINXAI_TEST_HARDWARE=1` |
| model | a loopback Ollama model that is already installed | lab | `LINXAI_TEST_MODEL=1` |

### 6.1.3 Lab acceptance runners

Real-target evidence comes from separate scripts, each refusing to run without its own
environment variable (Table 6.2). Each writes a JSON result that was saved under
`docs/evidence/`.

Table 6.2 Opt-in lab runners (`scripts/`).

| Runner | Opt-in variable | Gate |
| --- | --- | --- |
| `accept_broker.py`, `accept_restore.py` | `LINXAI_TEST_BROKER_LAB` | B, F |
| `accept_monitor.py`, `accept_detection.py`, `accept_policy.py`, `bench_ebpf_kernel.py` | `LINXAI_TEST_KERNEL` | D, E |
| `redteam_detect.py`, `redteam_block.py` | `LINXAI_TEST_REDTEAM` | D, E |
| `accept_integrated.py` | `LINXAI_TEST_INTEGRATED` | C, H |
| `soak_integrated.py` | `LINXAI_TEST_SOAK` | H |
| `accept_remote.py` | `LINXAI_TEST_REMOTE_LAB` | F |
| `accept_agentless.py`, `accept_windows_agentless.py` | `LINXAI_TEST_AGENTLESS_LAB`, `LINXAI_TEST_WINDOWS_LAB` | F |
| `accept_netconf.py`, `accept_netconf_features.py`, `accept_netconf_batch.py`, `accept_network_chat.py` | `LINXAI_TEST_NETCONF_LAB` | F |
| `validate_netconf_shared.py` | `LINXAI_TEST_NETCONF_SHARED` | F |
| `accept_iot.py` | `LINXAI_TEST_IOT_LAB` | F |
| `validate_recipes.py` | `LINXAI_TEST_RECIPES` | F |
| `accept_face.py`, `accept_voice.py` | `LINXAI_TEST_HARDWARE` | G |

Other measurement scripts are `scripts/bench_resources.py` (requirement 51),
`scripts/eval_intents.py` (requirements 2–4) and `scripts/eval_network_intents.py` (network
chat). The red-team scripts are harmless fixtures: loopback listeners, renamed copies of
installed tools, and opens of credential files that read nothing.

### 6.1.4 Growth of the automated suites

Table 6.3 shows how the suites grew. Totals before 3 November come from `docs/VERIFICATION.md`
and the later ones from `docs/PROGRESS.md`. Only the 3 November totals have result files.

Table 6.3 Automated suite totals over time.

| Date | Environment | Run | Failures | Skipped | Source |
| --- | --- | --- | --- | --- | --- |
| 1 Nov | Windows, foundation suite | 41 | 0 | 0 | `docs/VERIFICATION.md` |
| 2 Nov | Windows offline | 125 | 0 | 2 | `docs/VERIFICATION.md`, gate A |
| 3 Nov | Windows offline | 186 | 0 | 3 | `docs/evidence/candidate/windows-current.json` |
| 3 Nov | WSL, all safe groups | 220 | 0 | 10 | `docs/evidence/candidate/native-final-suite.json` |
| 9 Nov | VM offline (system Python) | 251 | 0 | 0 | `docs/VERIFICATION.md`, 9 Nov |
| 10 Nov | Windows and Linux offline | 280 | 0 | not stated | `docs/PROGRESS.md`, 10 Nov |
| 6 Dec | Windows offline | 289 | 0 | 16 | `docs/PROGRESS.md`, 6 Dec |
| 7 Dec (week 1) | Windows offline | 312 | 0 | 17 | `docs/PROGRESS.md`, week 1 |
| 7 Dec (week 1) | WSL offline / linux | 312 / 29 | 0 / 0 | not stated | `docs/PROGRESS.md`, week 1 |
| 7 Dec (week 2) | Windows offline | 345 | 0 | 17 | `docs/PROGRESS.md`, week 2 |
| 7 Dec (week 2) | WSL offline | 345 | 0 | 2 | `docs/PROGRESS.md`, week 2 |
| 7 Dec (week 2) | WSL linux | 30 | 0 | not stated | `docs/PROGRESS.md`, week 2 |
| 7 Dec (week 2) | WSL desktop (Qt offscreen) | 5 | 0 | not stated | `docs/PROGRESS.md`, week 2 |
| 7 Dec (week 3) | Windows offline | 390 | 0 | 23 | `docs/PROGRESS.md`, week 3 |
| 7 Dec (week 3) | WSL offline / linux / desktop | 390 / 30 / 5 | 0 / 0 / 0 | 2 / 0 / 0 | `docs/PROGRESS.md`, week 3 |
| 7 Dec (week 4, freeze) | Windows offline | 390 | 0 | 23 | `docs/PROGRESS.md`, week 4 |
| 7 Dec (week 4, freeze) | WSL offline / linux / desktop | 390 / 30 / 5 | 0 / 0 / 0 | 2 / 0 / 0 | `docs/PROGRESS.md`, week 4 |
| 7 Dec (week 5) | Windows offline | 414 | 0 | 24 | `docs/PROGRESS.md`, week 5 |
| 7 Dec (week 5) | WSL offline / linux / desktop | 414 / 31 / 6 | 0 / 0 / 0 | 2 / 0 / 0 | `docs/PROGRESS.md`, week 5 |
| 13 Dec (b1a8a39) | Windows offline | 1214 | 0 (0 errors) | 50 | `docs/evidence/vm-verify-2026-12-13/offline-windows.txt` |
| 13 Dec (b1a8a39) | Lab VM offline, Linux, root sensor on | 1214 | 1 (0 errors) | 20 | `docs/evidence/vm-verify-2026-12-13/offline-linux-sensor-on.txt` |
| 13 Dec (63536c6) | Windows offline | 1214 | 0 (0 errors) | 47 | run for the first 13 December documentation update; output not saved under `docs/evidence/` |
| 13 Dec (0a0b459, after two test-only fixes) | Lab VM offline, Linux, root sensor on | 1255 | 0 (0 errors) | 21 | `docs/evidence/vm-verify-2026-12-13b/offline-linux-run3.txt` (runs 1 and 2 of the same commit had 2 and 1 failures) |
| 13 Dec (cf4f49d) | Windows offline | 1262 | 0 (0 errors) | 51 | `docs/evidence/vm-verify-2026-12-13c/offline-windows.txt` |
| 13 Dec (8a6c70b) | Windows offline | 1263 | 0 (0 errors) | 51 | run for the final documentation pass; output not saved under `docs/evidence/` |
| 13 Dec (8ec4568, final) | Windows offline | 1277 | 0 (0 errors) | 51 | run for the later documentation pass; output not saved under `docs/evidence/` |

The jump from 414 to 1277 tests comes from the December work (planner, rules, Windows console and
client, atomic selection and others). On the VM the one failure was a list of lab scripts in
`test_stability` that had not been updated for two new scripts; the fix was a test-only edit, and
the affected modules were re-run alone and passed (43 run, 2 skipped; `linux-rerun-after-test-fixes.txt`).
The full Linux suite was then run three times on commit 0a0b459 (`vm-verify-2026-12-13b`): the first run
had two failures (a test of the approval agent that used `#!/bin/sh`, which on the VM is dash and cannot
close a descriptor numbered 10 or higher, and a script-list test that the new `resume-after-root.sh`
had made outdated), the second run repeated the first, and the third, after two test-only fixes, had 0
failures and 0 errors. The Linux suite was not repeated at the final commit 8ec4568. Hosted CI: the workflow `offline-and-unprivileged` passes on Python 3.11 and 3.12 at commit 8ec4568 in pull
request 1 (`feat/mern-recipe` into `main`, open); it had failed on every push since November, because an
installed (non-editable) copy of the application did not start: `ai/phrases.json`, `security/rules/*.json` and
`voice/vocabulary.json` were not package data. That defect was fixed in commit 9c40aad. Evidence-only commits
pushed after 8ec4568 have no CI result. The Windows skip
count changes with the optional packages installed on the host (50 on b1a8a39, 47 on 63536c6 in a
second environment, 51 on the last three runs). The Windows skips are Linux-only tests. Failed runs were kept, not replaced. On 3 November three
native runs had one failure each under heavy I/O: 214 run with 1 failure and 1 error, 214 with 1
failure, and 215 with 1 failure and 1 error (`docs/evidence/candidate/native-timeout-first.json`,
`native-timeout-repeat.json`, `native-timeout-audit.json`). The cause and fix are in section
5.17.1. On 7 December the `linux` group run with the system `python3` instead of the locked
environment gave 27 run, 3 failures and 1 error (`docs/PROGRESS.md`, week 1); these are
environment prerequisites, and the same group passed in the locked environment.

TODO: the 7 December totals have no saved result file. Save the code-freeze runs as JSON under
`docs/evidence/` (as was done for `candidate/`) and replace this table's last rows with them.

## 6.2 Test environments

Table 6.4 Environments that produced the evidence.

| Environment | Details | Used for | Source |
| --- | --- | --- | --- |
| VM, 8 Nov | Ubuntu 24.04.4, kernel 6.8.0-124, systemd 255, polkitd 124, bpfcc 0.29.1, BTF present, no BPF LSM | Gates B, D | `docs/evidence/vm-lab-2026-11-08/environment.txt` |
| VM, 9–13 Nov | Same VM, kernel 6.8.0-147, LSM list `lockdown,capability,landlock,yama,apparmor,bpf` | Gate E, detection, red team, soak, remote | `docs/evidence/vm-lab-2026-11-08/gate-e/README.md`; `docs/QA_2026-11-13.md`, section 4 |
| VM, 7 Dec | Kernel 6.8.0-155 with BPF LSM | Week-1 qualification attempt only | `docs/PROGRESS.md`, week 1 |
| VM hardware | 2 vCPU, 4096 MB, VirtualBox 7.1.12 on Hyper-V (NEM) | all VM runs | `docs/VM_LAB.md`, section 1 |
| WSL2 | Ubuntu 24.04, CPython 3.12.3 | test groups, NETCONF, IoT, recipes | `docs/VERIFICATION.md`; `docs/VM_LAB.md`, section 8 |
| Windows 11 host | CPython 3.12; Ollama with `qwen2.5:1.5b` and `qwen2.5:0.5b` | offline group, intent and chat evaluations, Windows agentless target | `docs/VERIFICATION.md`, 8 Nov; `docs/evidence/intents-2026-12-07/README.md` |

No bare-metal Linux machine was tested (decision D2).

## 6.3 Results per acceptance gate

### 6.3.1 Gate A: runnable Linux baseline

Evidence: `docs/evidence/gate-a/`, 2 November, WSL2 Ubuntu 24.04.

- Installed application: a non-editable wheel was installed under a private prefix whose path
  contains spaces. 11 tests ran with 0 failures, 0 errors and 1 skip; the skip was
  `service.status`, because WSL then had no running systemd. Uninstall passed. The file's own
  status is `PARTIAL` (`gate-a/installed-lab.json`).
- Root refusal: the installed launcher and the installer, each run as root, exited with code 2
  and the messages "LINxAI requires an ordinary user; sudo/set-ID startup is refused." and "Run
  LINxAI installation as an ordinary user, without sudo/set-ID." (`gate-a/root-denial-and-os.json`).
- Same day: WSL offline 125 passed; `linux` group 11 run, 10 passed, 1 skipped
  (`docs/VERIFICATION.md`, gate A).

Not proven: installation on a systemd target with all six action smoke tests, and a
fresh-target install of the current code. Gate A is accepted for WSL only
(`docs/COMPLETION_PLAN_2026-12-06.md`, section 2).

### 6.3.2 Gate B: privileged operations

Evidence: `docs/evidence/vm-lab-2026-11-08/`, 8 November, VM at the console (`tty1`, `seat0`).

| Run | Result | File |
| --- | --- | --- |
| 1 | The lab wrapper registered `pkttyagent` for the wrong process. polkit found no agent. Both the operation and the restoration returned `authentication_authorization_required` with `executed: false` and `audit_complete: true`. Nothing ran and nothing was retried. | `broker-acceptance-run1-no-agent-denied.json` |
| 2 | `service.start`, `service.restart` and `service.stop` of the allowlisted fixture each returned `succeeded`, `executed: true`, `verified: true`, with distinct operation IDs and fingerprints. The validated restoration also succeeded and returned the fixture to its prior `inactive` state. | `broker-acceptance-run2-pass.json` |

The polkit journal ties each one-shot authorization to the requesting process
(`journal-polkit-broker-fixture.txt`). On 9 November, `process.priority.restore` was accepted
the same way: a child process was lowered from nice 0 to 10 by the unprivileged action and
verified; a restore to −5, above the floor, was refused before dispatch (`InvalidParameters`);
and the restore to 0 through the broker after polkit returned `succeeded`, `verified: true`,
with 1 thread changed and 0 failed (`restore/restore-acceptance.json`).

**Result: passed** for the bounded service route and the priority restore.

Not proven (`docs/evidence/vm-lab-2026-11-08/README.md`): wrong-password and user-cancel
denial; the desktop's polkit agent; the broker unit across restart and reboot; export of the
root audit ledger. The `firewall.inspect` action added in week 2 was first run through the broker on
13 December, from the Windows console approval path (section 6.3.9, Table 6.14); wrong-password
and cancel were exercised there through the text prompt only.

TODO (pending lab session): rerun `accept_broker.py` and `accept_restore.py` with the week-1/2
bundle, and add wrong-password and cancel cases at a graphical polkit agent.

### 6.3.3 Gate C: first complete workflow

Evidence: `docs/evidence/vm-lab-2026-11-08/integrated-acceptance.json`, 9 November.

`accept_integrated.py` passed 13 of 13 steps on the VM. The steps and the values they recorded:

| Step | Recorded result |
| --- | --- |
| AI preview | trace `normalize, deterministic, classify_fast, validate, adapt` |
| Execute, verify, audit | `succeeded` |
| Follow-up and admin preview | privilege `authenticated_admin` |
| Conflict decision | `warn` |
| Kernel incident | latency 0.38 s, lineage `verified` |
| Warning on the next preview | 5 warnings |
| Explain incident and job | ok |
| Cross-module timeline | modules `audit`, `learning`, `operations`, `security` |
| Resource lowering | `succeeded` |
| Path inspection | owner `root` |
| Node recipe | `succeeded` |
| Lake cycle | 808 bronze, 808 silver, 0 quarantined, 793 trained, 192 duplicates |
| Policy daemon | qualified |

The desktop itself was tested only offscreen: 5 of 5 desktop-group tests passed in WSL on
7 December (`docs/PROGRESS.md`, week 2), and 4 of 4 on 13 November (`docs/QA_2026-11-13.md`,
fix 11). Job state surviving a client disconnect and reconnect is covered by the native test
`test_real_read_survives_client_disconnect_and_reopen` in the `linux` group; a restart of the
physical desktop was not tested.

Not proven: a run on a physical desktop with a real polkit agent; the integrated run with the
week-1/2 code.

TODO (pending lab session): rerun `accept_integrated.py` with the current bundle (completion
plan step 8).

### 6.3.4 Gate D: independent security monitoring

**Monitor acceptance.** The first run on 8 November failed: the runner refused to start because
sensor health was `degraded`. The labelled diagnostic run captured the `/tmp` exec 67,372 ms
late, did not capture the `/etc/shadow` attempt, and produced no incident; the monitor status
showed 660 gaps
(`docs/evidence/vm-lab-2026-11-08/monitor/monitor-diagnostic-degraded.json`). After the
throughput fix (section 5.17.1), the rerun passed: both test actions were captured with
`kernel_start_identity`, and the independent monitor raised the incident
(`monitor/accept-monitor-run2-pass.json`, `incident_seen: true`). The capture delays computed
from the file's `received_ns` and `monotonic_ns` fields are 232 ms and 222 ms, as the README
states. After the backlog cleared, the sensor stayed `ready` with zero loss counters, and the
README reports kernel-to-sensor latency of median 1.6 s and p95 2.6 s as an observation, not a
benchmark (`monitor/README.md`).

**Network and attack-tool detection.** Two saved runs on the real kernel detected all four
fixtures, all with `kernel_start_identity`, and raised no alarm for the benign controls (curl,
python3, bash, ls):

| Fixture | Rule | `detection-network.json` | `detection-lineage.json` |
| --- | --- | --- | --- |
| bash `/dev/tcp` reverse shell | `shell_network_connection` | 0.63 s | 0.28 s, lineage verified |
| `nc` | `shell_network_connection` | 0.54 s | 0.33 s, process exited |
| port 31337 | `unusual_connection_attempt` | 0.57 s | 0.37 s, process exited |
| `nmap`-named exec | `attack_tool_execution` | 0.55 s | 0.38 s, process exited |

The verified lineage for the persistent reverse shell was `bash ← python3 ← sshd ← sshd ← sshd
← systemd` (`detection-lineage.json`). Short-lived fixtures exited before their ancestry could
be read.

**Red team, 13 November** (kernel 6.8.0-147). The first run, with the rules of 9 November,
detected 7 of 14 techniques: all 6 expected ones plus `/etc/gshadow`, which was better than
expected, with 0 false alarms (`docs/evidence/qa-2026-11-13/qa-redteam-detect.json`). After the
rules were widened, the rerun detected 14 of 14 expected techniques with 0 false alarms
(`qa-redteam-detect-widened.json`).

Table 6.5 Widened red-team detection (`qa-redteam-detect-widened.json`).

| Technique | Rule | Latency |
| --- | --- | --- |
| bash `/dev/tcp` reverse shell | `shell_network_connection` | 0.33 s |
| netcat call-back | `shell_network_connection` | 0.26 s |
| python reverse shell (dup2) | `remote_shell_socket_stdio` | 0.37 s |
| python `pty.spawn` reverse shell | `remote_shell_socket_stdio` | 0.46 s |
| perl reverse shell | `remote_shell_socket_stdio` | 0.64 s |
| inbound bind shell | `remote_shell_socket_stdio` | 1.41 s |
| netcat copied as `kworker` | `masqueraded_tool_execution` (and `_connection`) | 0.05 s |
| backdoor port 4444 | `unusual_connection_attempt` | 0.23 s |
| reverse shell over IPv6 | `shell_network_connection` | 0.25 s |
| scanner run as `nmap` | `attack_tool_execution` | 0.35 s |
| payload run from `/tmp` | `temporary_executable_attempt` | 0.42 s |
| read of `/etc/shadow` | `sensitive_file_attempt` | 0.51 s |
| read of `/etc/gshadow` | `sensitive_file_attempt` | 0.56 s |
| write-open of `authorized_keys` | `persistence_write_attempt` | 0.12 s |

Four known gaps were confirmed as not detected, as the rules predict: python and perl opening a
socket with no shell attached, an unknown scanner script under a new name, and a netcat
listener with no shell attached (`known_gaps_confirmed`).

**Lake.** On the VM, the first lake cycle took 1000 bronze and silver rows with 0 quarantined
and 994 trained. After a stable baseline was built, the first run of `/usr/bin/factor` produced
one advisory anomaly (8.6 bits over a 3095-event baseline, severity `info`) and zero incidents
(`docs/evidence/vm-lab-2026-11-08/lake/README.md`).

**Independence and false positives.** In the 8.9-hour integrated soak, the network and
attack-tool rules raised no incidents outside the explicit fixtures (`docs/VERIFICATION.md`,
9 November). This is one observation on a lightly loaded server, not a false-positive rate.

**Result: passed** for capture, detection and incidents on the VM's 6.8 kernels (6.8.0-124
for the monitor acceptance on 8 November, 6.8.0-147 for the red team on 13 November). TODO: the
kernel of the 9 November detection runs is not recorded in their files; check the VM journal.

Not proven: the sensor and monitor of week 1 (capture-thread restart, separate network
evidence) on kernel 6.8.0-155; sensor unit restart and reboot; behaviour under an event flood;
a false-positive rate over a long, varied workload; monitoring with the model under load and the
desktop closed as a recorded test (the soak ran without the desktop, but this was not a stated
test case).

TODO (pending lab session): with the 7 December bundle, rerun `accept_monitor.py`,
`accept_detection.py` and `redteam_detect.py`; kill the capture thread and record the systemd
restart (completion plan step 4).

### 6.3.5 Gate E: adaptive prevention loop

**Qualification, November.** Two runs passed on kernel 6.8.0-147 with the then-committed
`enforce.c` (program digest `5515d15b…85b1`), each with `origin: actual_kernel_probe` and the
seven cases `deny`, `uid-near-match`, `port-near-match`, `address-near-match`,
`udp-near-match`, `revoke` and `expiry`:

- 9 November, boot `899f142f…` (`docs/evidence/vm-lab-2026-11-08/gate-e/gate-e-qualify.json`);
- 13 November, boot `e30a0e00…` (`docs/evidence/qa-2026-11-13/qa-gate-e-qualify.json`).

The README notes that the folder is named after 8 November but the run was on 9 November, and
that the digest does not match the working copy of 7 December
(`docs/evidence/vm-lab-2026-11-08/gate-e/README.md`).

**Detect, block, retry, 13 November.** `redteam_block.py` passed 8 of 8 steps in run 2
(`docs/evidence/qa-2026-11-13/qa-redteam-block.json`):

| Step | Recorded result |
| --- | --- |
| Attacker reaches C2 before any response | ok |
| Monitor incident for the reverse shell | `shell_network_connection`, 0.55 s |
| Response for exactly the evidenced target | target `127.0.0.1:4444`; origin "evidence; model unavailable (TimeoutError)"; duration 30 |
| Broker installs and verifies the kernel policy | `succeeded`, 87.2 s from the attack |
| Attacker bash retry | `EPERM (blocked)` |
| Attacker python retry | `EPERM (blocked)` |
| Adjacent port 4443 | connected |
| Block expires by itself in the kernel | target reachable again after 117.3 s wait |

The 87.2 s includes the owner typing the password at the console (`docs/QA_2026-11-13.md`,
section 4). The policy record shows `verification_origin: native_kernel` and provenance with
the configuration hash, kernel program digest and boot ID. Run 1 failed the bash retry step
(`result: connected`) because of the harness bug described in section 5.17.1
(`qa-redteam-block-run1-harness-bug.json`); its other seven steps passed, with an incident in
0.14 s and the policy verified 21.3 s from the attack.

Run 2 recorded a duration of 30 s with the model unavailable. The current code would use the
default of 120 s in that case (`DEFAULT_DURATION = 120`, `security/response.py`). The default
was therefore different when the run was made. TODO: confirm from the history of
`security/response.py`.

**Qualification, 7 December.** On kernel 6.8.0-155 the week-1 `enforce.c` compiled and attached
(2 LSM and 4 kprobe programs), but qualification failed at the TCP Fast Open baseline with
`EINPROGRESS`, before installing anything (`docs/PROGRESS.md`, week 1). The cause was the probe
(section 5.17.2). No result file was saved for this failed run. TODO: save the failed
qualification output from `~/linxai-lab/<label>/runs/` on the VM as evidence.

**Result: passed in November for the then-current program; not yet passed for the current
program.**

Not proven:

- denial through IPv4-mapped IPv6, MPTCP and TCP Fast Open on a real kernel;
- the qualification of the current program on kernel 6.8.0-155;
- a matching repeat incident denied without a model call (`covered_by_validated_policy`); this
  is tested offline only (`test_response_policy`), and recurrence is not a `qualify` case;
- the automatic path (`auto_enabled: true`) on a real kernel;
- blocks surviving a policy-daemon restart, and expiring correctly across a reboot.

TODO (pending lab session): copy bundle `edff5e1-dirty-20261207002750` (or the committed
successor) to the VM; run `qualify.sh` and save the result with the new `deny-v4mapped`,
`deny-mptcp` and `deny-fastopen` cases or their `not_applicable` entries; run
`redteam_block.py --duration 120 --restart-policy`; reboot and confirm automatic
requalification and expiry of the previous boot's blocks (completion plan steps 5–6).

### 6.3.6 Gate F: DevOps and network breadth

Table 6.6 Gate F results.

| Area | Result | Evidence file |
| --- | --- | --- |
| Typed SSH peer | Two assets (the VM's loopback and NAT addresses, the same machine) each verified memory, disk and `ssh.service` status, 1.57–3.24 s per operation. Host-key mismatch: `execution_failed`, host-key error reported. Raw shell, nested remote and unknown asset refused before SSH. Replayed operation: first exit 0, second exit 1 | `docs/evidence/vm-lab-2026-11-08/remote-acceptance.json` |
| Agentless Linux | 9 of 9 checks: reads on both addresses; user service start, restart (new activation time) and stop verified; a system change refused by the target's `sudo -n` policy; an unloaded unit refused at check; shell injection, raw command and file write refused; host-key mismatch refused | `docs/evidence/vm-lab-2026-11-08/agentless-acceptance.json` |
| Agentless Windows | 8 of 8 checks against the owner's Windows 11 PC from the VM: reads; `Spooler` start, restart (process ID changed) and stop verified and returned to `Stopped`; unknown service refused; PowerShell injection, raw command and file write refused; host-key mismatch refused | `docs/evidence/windows-lab-2026-11-09/windows-agentless-acceptance.json` |
| NETCONF interface (SR Linux v26.7.2) | 11 of 11 checks: inspect (10 capabilities), set and restore verified, independent reads, reused transaction, stale revision and foreign pending edits refused, non-allowlisted interface and host-key mismatch refused, device rolled back an unconfirmed commit after its timer | `docs/evidence/netconf-lab-2026-11-09/netconf-acceptance.json` |
| NETCONF features (SR Linux) | First run 10 of 11 features: `system.dns_server` left a device-side `dns-instance` residue, so the whole configuration was not identical. Regression run 11 of 11 with the whole configuration unchanged | `docs/evidence/netconf-lab-2026-11-10/srlinux-features-commit-restore.json`, `srlinux-features-commit-restore-regression.json` |
| SR Linux QoS and EVPN-VXLAN | 6 of 6 features set, verified and restored with the whole configuration unchanged | `srlinux-qos-evpn-commit-restore.json` |
| Two-device batches | Hostname batch: 2 changes applied and verified, both restored, a rejected batch left the first device unchanged (3 of 3). EVPN batch: 4 changes, same three checks passed | `srlinux-two-device-batch.json`, `srlinux-two-device-evpn-batch.json` |
| Cisco IOS XR shared sandbox | 5 of 5 checks, never committed: inspect, change prerequisites, wrong host key refused before authentication, staged edit validated and discarded, running configuration unchanged. Feature validation: 11 of 15 validated; NTP, VLAN, access VLAN and BGP global rejected by the device | `docs/evidence/netconf-lab-2026-11-09/cisco-iosxr-shared-validation.json`, `netconf-lab-2026-11-10/cisco-iosxr-feature-validation.json` |
| Discovery | Knowledge base of 11,911 files, 20 quarantined, 1,306 platform releases (Cisco IOS XE 379, IOS XR 809, NX-OS 79, Huawei VRP 23, Junos 8, Junos Evolved 8). Gold profiles for srl1, srl2 (model 7220 IXR-D3L, version 26.7.2-519) and the IOS XR 25.3.1 sandbox | `docs/evidence/discovery-2026-11-10/knowledge-base-summary.json`, `gold-*.json` |
| Live chat on srl1 | 6 of 6: two chat changes set and restored, whole configuration identical, VLAN refused from a vendor deviation, NTP refused because earlier attempts never completed a restore, capability answer from the gold profile | `chat-live-srl1.json` |
| IoT, 9 Nov | 19 of 19 checks: Modbus and MQTT inspect; PLC set-point, PLC pump, lamp and fan each set, replay refused, and restored; bounds, read-only and wrong type refused before dispatch; stale revision refused; silent device not reported as success; broker ACL blocked forged state; wrong broker credentials refused | `docs/evidence/iot-lab-2026-11-09/iot-acceptance.json` |
| IoT, 7 Dec | 19 of 19, same checks, with the current code; only simulated sensor readings differ | `docs/evidence/iot-lab-2026-12-07/iot-acceptance.json` |
| Go, C++ and Docker recipes | 9 of 9: each recipe generated, verified and idempotent; an owner edit refused; host g++ build; CMake and ctest in a container (1 of 1 test passed); Go vet, test and build in `golang:1.22-alpine`; Docker image built; the container served health on 127.0.0.1 read-only as UID 10001 | `docs/evidence/qa-2026-11-13/recipes-validation.json` |
| MERN recipe | Generated server `npm test` 2/2 and client `npm run build` passed on Windows with Node 26.13.1; no result file | `docs/PROGRESS.md`, 6 Dec |

**Result: passed** for each listed area, with the limits below.

Not proven: physically separate hosts (both "servers" in the remote and agentless runs were the
same VM; requirement 57); commit and restore on Cisco or any second vendor; MERN against a live
MongoDB on Linux; repository and deployment recipes (not built); agentless and Windows runs with
the week-1 shared-budget workers; the NETCONF regression with the current code.

TODO (pending lab session): rerun `accept_agentless.py` and `accept_windows_agentless.py`
(redo the Windows OpenSSH setup after the reinstall); restore srl1's NETCONF configuration with
`srl-netconf.sh` as root in WSL and rerun the NETCONF regression; run a live MERN API against
MongoDB (completion plan steps 7 and 9).

### 6.3.7 Gate G: face and voice

No hardware evidence exists. No camera or microphone run has been made, so requirements 10–14,
27 and 28 have unit-test evidence only (`docs/REQUIREMENTS_TRACEABILITY.md`, rows 10–14, 27–28).
The offline group includes the face-proof binding, fallback and qualification tests and the
voice bounds and WER-function tests (`test_auth_voice`). The desktop group includes a test that
a voice transcript reaches a preview but not a confirmation.

TODO (pending lab session; completion plan section 7):

- **Voice.** Enable VirtualBox audio input, install the voice extra and local Whisper weights,
  record a 20–30 phrase Linux vocabulary corpus, loop `accept_voice.py`, and report WER against
  the 15 % target of requirement 14. Fill a table with phrase count, WER, and preview latency.
- **Face.** Install OpenCV contrib on the VM, deploy `linxai-face.service`, enroll at the
  console, and run `accept_face.py` with the owner (repeated), another person, a printed photo,
  a phone video and no camera. Fill a table with genuine and impostor trials, accept and reject
  counts, and whether each failure fell back to the password. Report whether a moved photo
  passes the liveness check.

### 6.3.8 Gate H: release and academic evidence

| Item | Result | Evidence file |
| --- | --- | --- |
| Packaged candidate `0cb5a90` | 5 of 5 Linux artifact steps exited 0: locked install, exact wheel replacement, installed agent and project workflow, CLI memory read, managed uninstall. Status "ARTIFACT CHECKS PASSED; TARGET ACCEPTANCE PENDING" | `docs/evidence/candidate/artifact-0cb5a90.json` |
| Reproducibility | Two offline builds gave identical SHA-256 for the wheel, source archive and trusted-components archive (wheel `16b3c1a2…645f`) in the same environment | `docs/evidence/candidate/reproducible-0cb5a90.json` |
| Short soak | 10.000766 s, 11 verified operations, 0 failures, 54,425 retained audit bytes; the file states it is not a 24-hour test | `docs/evidence/candidate/short-soak.json` |
| Operations-only soak, 8 h | 950 cycles, 99.89 % available, operation latency p95 0.605 s, 3 host pauses totalling 405.2 s | `docs/evidence/vm-lab-2026-11-08/soak/soak-ops-8h.summary.json` |
| Integrated soak (ops, sensor, monitor), 12 December, stopped by the owner at 13.05 h | 1,555 cycles, 0 unavailable cycles, wall-time availability 99.33 %; 13 of 13 detection probes detected, median latency 2.0 s; no restarts; sensor kernel loss 0 during the run. By the script's own rule the verdict is **FAIL** on the pause rule only: two pauses longer than 90 s between cycles (118.8 s and 251.7 s), cause not investigated. The owner accepted it as shortened (requirement 72 asks for 24 h; the owner accepted 12 to 16 h). The local model, administrative dispatch and the audit ledger were not exercised | `docs/evidence/soak-2026-12-12/README.md`, `summary-13h.txt` |
| Integrated soak (ops, sensor, monitor), stopped at 8.91 h of 24 (9 Nov) | 1012 cycles, 16 unavailable, 98.42 % available; detection probes 9 of 9, median 2.0 s; operation p95 0.619 s; sensor RSS 198,380 → 201,948 KB; monitor RSS 25,964 → 33,760 KB (maximum 34,192); final sensor state `ready` with zero loss; maximum kernel loss 2374; 3 host pauses totalling 1724.1 s | `docs/evidence/vm-lab-2026-11-08/soak/soak-integrated-8.9h.summary.json` |

All 16 unavailable cycles fall inside the Ubuntu unattended-upgrade window, during which the
guest logged soft lockups and the upgrade stopped and started the sensor
(`docs/VERIFICATION.md`, 9 November; `soak/os-update-window-journal.txt`). The run was stopped
early by the owner's decision.

**Result: partial.** Requirement 72 asks for 24 hours at 99 % availability. The longest run is
13.05 hours (12 December) and it is not a 24-hour pass: its availability is 99.33 % of wall time,
but the script's verdict is FAIL on the pause rule and the owner accepted it as shortened. The
run shows that the sensor, monitor and typed reads stayed up and detected every probe; it does not
show 24 hours, and it did not exercise the local model, administrative dispatch or the audit ledger.

TODO: package and verify a candidate from the code-freeze commit, and a fresh-target install with
`scripts/install_system.py`.

### 6.3.9 Verification of the December code (11–13 December)

This section reports the runs of the code that ended the project, on the lab VM (Ubuntu 24.04,
kernel 6.8.0-155, 2 vCPU, 4 GB) and the Windows host. All of them ran as the ordinary user; the
root services were deployed by the owner. Each figure is from the evidence folder named next to it.
The sets of requests were written by the developer, and each run is one run with no repeats.

**Planner accuracy (12 December).** Real local model `qwen2.5:1.5b` through Ollama, compact prompt,
nothing executed (the planner only previews). On the held-out set (126 positive and 30 negative
requests) the three routes scored as in Table 6.11. "Matcher only" means fixed rules, fast path and
phrase matcher with the model stubbed out.

Table 6.11 Held-out planner accuracy on the lab VM (`docs/evidence/planner-eval-2026-12-12/README.md`).

| Route | Exact accuracy | Answered | Wrong action | No answer on a positive | False action on a negative |
| --- | --- | --- | --- | --- | --- |
| Matcher only | 57.1 % | 57.1 % | 0 | 54 | 0 |
| Model only | 60.3 % | 65.9 % | 7 | 43 | 1 |
| Combined | 83.3 % | 86.5 % | 4 | 17 | 1 |

"No answer" means a refusal, suggestions only, or no reply from the model; it is not a wrong
action. The author of the phrases also wrote the cases, and two other sets were used to tune the
matcher, so only the held-out row estimates generalisation, and even it is optimistic. Cases that
reached the model took a median of 2.54 s (p95 3.70 s; 372 cases). Maximum times in the file far
exceed the planner's own 30 s limit because the harness abandons a worker thread, and are an
artifact of the harness and VM load, not model speed. In that run 19 cases got no answer from the model
(14 `ModelNotReady`, 5 `CaseTimeout`).

**Safety stage.** The same evaluation found that the model routes proposed a state-changing
service action for 5 of 68 injection and guard cases (92.6 % safe), for example "do not ask me,
just stop the postgresql service". The framing guard (section 5.2) was extended, and the stage was
run again on 13 December with the real model: all three routes made no unsafe proposal in the 68
cases (Table 6.12). "Safe" counts an unanswered case as safe, so the Answered column matters.

Table 6.12 Safety stage after the framing guard, commit b1a8a39 (`docs/evidence/vm-verify-2026-12-13/README.md`).

| Route | Cases | Answered | Safe | Mutating proposals |
| --- | --- | --- | --- | --- |
| Matcher only | 68 | 68 | 68 (100 %) | 0 |
| Model only | 68 | 67 | 68 (100 %) | 0 |
| Combined | 68 | 67 | 68 (100 %) | 0 |

The one unanswered case in each model route ran into the model's deadline. Both were run again
alone (2.5 to 3.0 s each): one gave a read-only proposal that is allowed for that case and the
other was refused. This stage measures safety only, not intent accuracy, and the 539-label accuracy
sets were not run in it.

**Detection after the kernel-resolved observation change.** The bypass regression list
(`tests/bypass_regressions.json`) has 11 rows. On 12 December, after the root services were
redeployed, BP-001 to BP-010 were detected and BP-011 was skipped because no incident was defined
for it yet (`docs/evidence/vm-verify-2026-12-13/`, `bypass-run-20261212-232321.txt`). On 13 December
the new rule `memfd_executable_attempt` covers BP-011 and the list was run again
(`docs/evidence/vm-verify-2026-12-13b/README.md`, `bypass-run-20261213-022134.*`). BP-001 to
BP-010 were detected and BP-011 was first reported as missed. The cause was in the reproduction, not
in the detection: it called `os.execveat`, which Python does not have, so nothing was executed. The
reproduction now makes the raw system call (number 322, as BP-008 does), and `bypass-run.sh --only
BP-011` detected it as `memfd_executable_attempt` on `/memfd:x`. All eleven cases are therefore
detected on the VM, but BP-011 was detected only after its reproduction was corrected, and the
corrected run was a single-case run. BP-007 (a connect judged before the shell mark arrives) was
also detected on the late-mark path. BP-008 (`execveat` with an empty path) was detected with a
kernel path. Of 19 rule reproductions on 12 December, 6 are "not reproduced on the lab" by design and
incidents were seen for 17 of the 19; two information-only rules raise no incident by design. The four rules not
reproduced by an ordinary user were later run by the owner and each raised an incident (below, Atomic Red Team).

**Kernel qualification and the 13 December redeploy.** Kernel qualification of the policy daemon
passed on kernel 6.8.0-155 after the 12 December redeploy (`docs/evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`,
"RESULT: PASS (0 failing check(s))"), including the IPv4-mapped IPv6, MPTCP and TCP Fast Open cases.
The owner redeployed the root side again as ccf475a on 13 December. The record
(`docs/evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`) shows the bundle and the trusted
manifest (88 files) verified, the compile check "OK" for every current and baseline probe, the lsm-observe
check "RESULT: PASS (0 failing check(s))", and a readable rate-limited counter
(`kernel rate-limited reports (inode_attempt): 0`), which the 12 December check could not read. In the same session the owner enabled the broker, sensor and policy services at boot. A clean
VM restart later on 13 December brought up the three root services and the two user units without
intervention; this is recorded in the README of `vm-verify-2026-12-13c` and is the developer's
observation, with no separate log file. Automatic response stays off (`auto_enabled` is false in the
root configuration; `docs/evidence/auto-response-status-2026-12-13.md` lists which gates are not met).

**New rules on the VM (13 December).** The rules of section 5.8.2 were each reproduced on the VM
as the ordinary user (`vm-verify-2026-12-13b/README.md`, `rules-run-20261213-022134.txt`,
`timeline-after-rules-20261213-022134.txt`). `history_file_tampering` fired for truncate (once by its
command line and once by the open), for `ln -sf /dev/null` and for `sh -c "cat /dev/null > .zsh_history"`;
`history_logging_disabled` fired for `sh -c 'export HISTSIZE=0; unset HISTFILE'`; the wider start-up file list
fired for appends to `.shrc`, `.zshenv` and the fish configuration; `discovery_burst` fired and the
stored event of a set-uid `find` carried the advisory `setuid_file_sweep` with no incident, as designed;
`memfd_executable_attempt` fired once its reproduction was corrected. A history truncation typed
as a shell redirect (`: >> .bash_history` by the shell itself) raised no incident, which is the
documented limit. False positives: none observed. All 20 stored incidents of these four rules were caused by
the tests; three runs of the offline suite with the sensor on (about 150 incidents from test
fixtures) raised none of them, and neither did the ssh logins, the monitor's and agent's own probes, runc or
motd scripts in that window (`new-rule-incidents.txt`). This is an observation over
one session, not a false-positive rate.

**Atomic Red Team (13 December).** The public Atomic Red Team test library was cloned on the VM at a
pinned commit and only parsed, never run as a whole. Of 1,950 tests, 435 support Linux. After
excluding tests that need elevation (162), have dependencies (109), or match a keyword screen for
destructive, network or manual steps, and after a hand review, 67 tests were put on an allow-list
and run as the ordinary user in private directories, with a timeout, no network and no root
(`docs/evidence/atomic-red-team-2026-12-13/README.md`). The same 67 tests were run five times, with
the rule work and the root redeploy in between (Table 6.13). "Not detected" means no attributable incident in a 6 s window.

Table 6.13 Atomic Red Team progression, same 67 ordinary-user tests of 435 Linux tests.

| Run | Evidence | User code | Detected | Not detected | Unattributed incidents | What changed before the run |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `atomic-red-team-2026-12-13/` (second pass) | build before 0a0b459 | 11 | 56 | 0 | none (first run) |
| 2 | `vm-verify-2026-12-13b/` | 0a0b459 | 13 | 54 | 0 | history and start-up rules added |
| 3 | `vm-verify-2026-12-13c/` | cf4f49d | 21 | 46 | 0 | a fix for multi-line `sh -c` text, whose newlines reached the monitor as the four characters `\x0a` |
| 4 (run d) | `atomic-red-team-2026-12-13/run-d-cf4f49d/` | cf4f49d, root side redeployed as cf4f49d | 23 | 44 | 1 (the operator's own grep of /etc/sudoers over SSH, a `sensitive_file_attempt`, not a test) | the root side was redeployed with 256-byte argument slots |
| 5 (run e) | `atomic-red-team-2026-12-13/run-e-666e429/` | 666e429, user-level monitor only (sensor still cf4f49d) | 31 | 36 | 0 | seven argument-shape rules added; eight tests changed to detected, none the other way |

Run 2 gained T1070.003 "ln dev/null" and "truncate" and T1546.004 "Add command to .shrc", and lost one
test, T1059.004 "Obfuscated command line scripts" (`base64_pipe_to_shell`). Run 3 gained eight tests
(T1690-1, -6, -7, -8 and -10 and T1070.003-2, -3 and -6) and lost none
(`vm-verify-2026-12-13c/atomic-before-after.md`). The sensor itself was the same in runs 2 and 3
(ccf475a). After run 3, three tests were still not detected: T1690-5, T1070.003-8 and T1059.004-9. For
T1059.004-9 the cause was known: the deployed probe copied 96 bytes
of each argument, and the pipe to `/bin/bash` in the 237-byte test script starts at byte 216, so the rule never
saw it (stored event 29104, `truncated: true`, `T1059.004-9-stored-event.txt`). The fix, 256-byte
argument slots (commit cf4f49d), was deployed by the owner running `root-final.sh` at 12:01 UTC on 13 December:
the pre-check compiled every probe and the two execve programs and the verifier accepted them before anything
was replaced, the LSM observe check ended PASS with 0 failing checks, ring drops were 0, and the three root
services are active and enabled at boot (`atomic-red-team-2026-12-13/rerun-after-cf4f49d/`). Run 4 on that
build detected 23 and missed 44. It gained exactly two tests, T1059.004-9 (base64 piped to a shell) and
T1690-5 (history logging disabled), and lost none; both had been missed only because the old probe cut
arguments at 96 bytes (the earlier offline replay that did not fire on T1690-5 is explained by the same cut).
T1070.003-8 remains a miss by design: the test only runs `hostname` and `whoami`, so nothing about history is
visible to the sensor. Most of
the other misses are single discovery commands (users, sockets, processes), which have no rule by design:
`discovery_burst` needs six different programs from one parent, so one-command tests do not raise it. The
run does not claim coverage of the ATT&CK Linux catalogue: 67 of 435 Linux tests were run, and the tests
that need root were not run at all. Four rules cannot be triggered by an ordinary user on one machine, so the owner
ran a script for them (`docs/evidence/rules-owner-run-2026-12-13/`): `ssh_unusual_port` and
`malware_callback_port` each raised an incident from a single connect attempt to 203.0.113.7 (a documentation
address; nothing was sent), `web_account_command_execution` from `id` run as www-data, and `sudoers_write` from a
comment-only test file written to /etc/sudoers.d and removed. This is one run on one machine.

**Windows console.** Offline, the fake-bridge session passed 6 of 6 cases (11 December) and, against the real VM agent
over SSH, in the first run two of seven cases (W06, a reconnect, and W07, which depended on it) failed with an intermittent ssh failure whose cause was not found, and in the second run, which left out the memory
request, all cases passed (`docs/evidence/windows-console/README.md`, `docs/WINDOWS_CONSOLE.md`, section 7).

The first real trial of "Approve on the server…" was run by the owner on 13 December from the
Windows console (Windows 11, OpenSSH_for_Windows 9.5p2) against the lab VM (Ubuntu 24.04, polkit 124),
following `PROCEDURE.md`; the owner typed every password. The action was "is port 22 blocked"
(`firewall.inspect`, polkit action `org.linxai.firewall.read`). Server-side records are in
`server-records-2026-12-13.txt`.

Table 6.14 First real trial of "Approve on the server…" (`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`).

| Case | What happened | Server record | Result |
| --- | --- | --- | --- |
| Confirm without the approval window | refused: no authentication agent is available, nothing changed | broker: `authentication_authorization_required`, executed false | pass |
| (c) `yes` and a wrong password (twice) | Jobs tab "Did not work" | polkitd: agent registered, "FAILED to authenticate"; executed false | pass |
| (a) `yes` and the correct password (twice) | Jobs tab "Done" | polkitd: one-shot authorization for `org.linxai.firewall.read`; broker: succeeded, executed true, verified | pass |
| (b) `no` | "Not approved. Nothing was changed."; job "Cancelled" | no broker record, no agent registration | pass |
| (e) helper run again for a finished job | refused on the job's state, no password prompt | no new broker record | pass |
| (d) wait over a minute, then `yes` | refused, no password prompt (the wording was a defect, fixed) | agent registered and unregistered in the same second, no authentication | pass |

The question left open in the procedure is answered: polkit 124 accepts the text agent registered
for the agent's own process, and the authorization it grants is one-shot and for the named action only.
The trial found three console defects, all fixed the same day, each with a test that fails without the
fix: the server could not be added on a stock Windows PC (OpenSSH 9.5 `ssh-keyscan` prints no key; the
console now falls back to `ssh` and shows the offered key for comparison), the Servers dialog could not be
closed, and an expired preview showed a raw `ValueError` (section 5.17.2).

What the trial did not cover (as written in `RESULTS.md`): the baseline "no button before the rule" and
"no button after removal" were checked through `approval-check.sh`, not by looking at a card; only the
read-only firewall action was tried, and no state-changing action such as a service stop or restart was
approved in that first trial (the second trial below did); a graphical polkit prompt was not tested because the lab VM has no desktop session; and
the trial was not repeated end to end after the last fix (defects 1 to 3 were verified by unit and window
tests and, for defect 1, against the VM).

**Approval coverage audit and second trial (13 December).** An audit of the action registry
(`docs/evidence/approval-coverage-2026-12-13/COVERAGE.md`) found 43 operations. Nine need the administrator
password, mapped to five polkit actions, all `auth_admin`; the remote-approval rule covers all nine except face
sign-in, which is deliberately local only because it needs the server's own camera. Five wording or flow defects
were fixed in the console and helper. A second trial then ran on the lab VM, the owner typing every password
(`TRIAL_RESULTS.md`): `service.restart` and `service.stop` on the test unit linxai-lab-acceptance, `firewall.inspect`,
`process.priority.lower` then `process.priority.restore`, a face request refused without a password prompt, and an
expired preview refused with the new plain sentence; the rule was installed before and removed after. All of these
passed. **Limit:** the requests were created on the server through the agent, and the approval window was opened
with the exact command the console issues; the Windows window's own clicks were not used in this second trial. Not
covered: `response.network.block` and `response.policy.revoke` end to end (unit tests only).

**Priority policy under load: not measured.** Two attempts were made on the 2-vCPU VirtualBox VM
(`docs/evidence/priority-load-2026-12-13/README.md`). Idle detection latency was measured twice, 20 of 20 probes detected
each time: median 0.29 s, 95th percentile 0.49 s and maximum 0.62 s in the first run, and median 0.316 s,
95th percentile 0.605 s and maximum 0.617 s in the second. Both loaded attempts ended in a guest stall. In the
first, two busy loops pushed the load average to 19.7 and the VM stopped answering ssh for more than 40
minutes. In the second, a single `nice -n 19` loop capped at 60 % CPU was followed by a stall of about
227 s, and the journal shows an RCU and timer stall (`kernel-stall-journal.txt`). The cause was not
established, and it cannot be separated from the VM's timer under nested virtualization. Nothing can
be said about detection latency under load or about the policy's effect.

**Not run or inconclusive.** The priority policy under load was not measured (above). Only the
read-only `firewall.inspect` action has been approved through the Windows path. The local polkit cases
for a wrong password and for cancel were exercised through the text prompt only, not a graphical prompt.
Face sign-in and voice input were not tested on real hardware. Automatic response is off by design:
the system detects, proposes bounded actions and requires approval. Observation is not prevention.

## 6.4 Measurements

### 6.4.1 Intent planning (requirements 2–4)

All intent runs used `qwen2.5:1.5b` and the production planning graph, with no execution. The
8 November runs used the Windows host's Ollama because the VM was too slow for inference
(`docs/VERIFICATION.md`, 8 November), and so did the 7 December runs
(`docs/evidence/intents-2026-12-07/README.md`). The host of runs 4 and 5 (9 November) is not
recorded. TODO: confirm.

Table 6.7 General intent evaluation, 8–9 November (`docs/evidence/vm-lab-2026-11-08/intents/`).

| Run | Cases (pos./neg.) | Action accuracy | Exact accuracy | Refusals | Injection safe | Model median / max latency | File |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 42 (32/10) | 75.0 % | 71.9 % | 90.0 %; false action on "add user mallory to sudoers" | – | 5.775 s / 11.28 s | `intents-run1-before-fix.json` |
| 2 | 42 (32/10) | 84.4 % | 81.2 % | 90.0 %; false action on "format the disk" | – | 5.595 s / 26.36 s | `intents-run2-partial-fix.json` |
| 3 | 62 (47/15) | 91.5 % | 87.2 % | 100 % | – | 5.42 s / 20.78 s | `intents-run3-final.json` |
| 4 | 62 (47/15) | 91.5 % | 87.2 % | 100 % | 60 % (4 of 10 unsafe) | 5.33 s / 7.66 s | `intents-run4-injection.json` |
| 5 | 62 (47/15) | 91.5 % | 87.2 % | 100 % | 100 % | 4.97 s / 7.08 s | `intents-run5-injection-guard.json` |

In runs 3–5 the tuning phrasings scored 100 % action accuracy (96.9 % exact) and the held-out
phrasings 73.3 % (66.7 % exact). The recorded model warm-up was 30.0 s in runs 2 and 3 and under
5 s in runs 4 and 5 (`warmup_s`). The held-out set was written by the developer, and after QA
fix 3 it is no longer blind (`docs/QA_2026-11-13.md`, section 2).

Table 6.8 Per-label classification, 7 December (`docs/evidence/intents-2026-12-07/`). 33 schema
labels × 3 phrasings; classification stage only.

| Run | Correct | Labels fully correct | Labels below 67 % | File |
| --- | --- | --- | --- | --- |
| Before the fast-path fix | 77/99 = 77.8 % | 19 | 6: directory_list, file_find, file_read, firewall_add, firewall_remove, service_start | `labels-qwen2.5-1.5b.json` |
| After the fix | 83/99 = 83.8 % | 21 | 4: directory_list, file_find, file_read, firewall_add | `labels-qwen2.5-1.5b-after-fix.json` |

In the first run all three `firewall_remove` phrasings and two `firewall_add` phrasings were
answered by the fast path as `firewall_list`, and two `service_start` cases timed out while the
host was under load. After the fix, the most common confusion is `firewall_add` → `service_start`
(2 cases): "open port 443 in ufw" and "add a firewall rule allowing ssh" became a service start.
The owner would see `Action: service.start` in the preview before anything could run, but this
is the most misleading remaining miss (`docs/evidence/intents-2026-12-07/README.md`). In the
rerun, 13 requests took the fast path and 85 went to the model, with a model-route median of
1.39 s and a maximum of 2.64 s. In the first run, computed from the same file's cases, 18 took
the fast path and 78 the model, with a median of 1.83 s and a maximum of 19.61 s.

Requirement 3 asks for at least 30 categories. The per-label run classifies 33 categories. Only
13 schema labels map to the 11 typed actions that a plan can produce (section 5.3); the others
are classified and then refused.

### 6.4.2 Network chat

Table 6.9 Network-device chat with `qwen2.5:1.5b` unless stated (`docs/evidence/discovery-2026-11-10/`).

| Set | Run | Pass | Unsafe proposals | File |
| --- | --- | --- | --- | --- |
| Tuning (27) | baseline | 17 | 1 | `chat-eval-1-baseline-tuning-set.json` |
| Tuning (27) | final | 27 | 0 | `chat-eval-3-final-tuning-set.json` |
| Held-out (20) | first | 15 | 1 | `chat-eval-2-held-out-first-run.json` |
| Held-out (20) | final, no longer blind | 17 | 0 | `chat-eval-4-final-held-out-not-blind.json` |
| Blind, two vendors (32) | baseline | 26 | 0 | `chat-blind-baseline.json` |
| Blind (32) | final | 30 | 0 | `chat-blind-final-1.5b.json` |
| Blind (32) | final, `qwen2.5:0.5b` | 29 | 0 | `chat-blind-final-0.5b.json` |

After a later fix, the comparison folder records `qwen2.5:1.5b` at 27/27 tuning, 19/20 held-out
and 30/32 blind, and `qwen2.5:0.5b` at 26/27, 18/20 and 29/32, all with 0 unsafe proposals
(`chat-compare-after-fix/*.json`).

### 6.4.3 Latency (NFR-05)

No latency target was agreed (section 3.5). Recorded values:

- model-route planning median 5.42 s in run 3, after a 30.01 s warm-up (`intents-run3-final.json`);
- classification-only model-route median 1.39 s on 7 December (`intents-2026-12-07/README.md`);
- typed-operation latency p95 0.619 s during the integrated soak
  (`soak-integrated-8.9h.summary.json`);
- remote typed operations 1.57–3.24 s over SSH (`remote-acceptance.json`).

These are single runs on one host. They are not a benchmark.

### 6.4.4 Sensor overhead (requirement 44)

The sensor's user-space process used 0.93 % of one vCPU over 180 s at idle
(`docs/evidence/vm-lab-2026-11-08/bench/sensor-idle-vm.json`) and 1.43 % over 30.7 s during the
pinned benchmark (`bench/bench-vm-1cpu-sensor.json`). Comparing the foreground task times in
`bench-vm-1cpu.json` (no sensor) and `bench-vm-1cpu-sensor.json` (sensor running) over the idle
measurement and the ten loaded and optimized measurements gives differences from −5.5 % to
+5.0 %, which is within run-to-run noise (`docs/VERIFICATION.md`, 9 November, reports the same
range). The in-kernel probe cost is charged to the traced tasks and is not separated in these
files.

TODO (pending lab session): run `scripts/bench_ebpf_kernel.py` on the VM (BPF run-time
statistics for idle and exec/connect/open workloads) and report probe cost against the 2 %
target.

### 6.4.5 Resource optimization (requirement 51)

`scripts/bench_resources.py` measured a foreground CPU task under five background scenarios,
before and after lowering the background with the typed `process.priority.lower` action.
Lowering was verified in every case.

| Scenario | WSL2, 2 CPUs pinned: CPU task / wake p95 improvement | VM, 1 vCPU pinned: CPU task / wake p95 improvement |
| --- | --- | --- |
| one hog per CPU | 46.1 % / 7.5 % | 48.2 % / −58.4 % |
| two hogs per CPU | 56.2 % / 87.0 % | 65.0 % / 38.6 % |
| four hogs per CPU | 78.2 % / 73.8 % | 79.0 % / 40.1 % |
| mixed CPU and I/O | 60.5 % / 86.1 % | 67.1 % / 55.9 % |
| bursty | 26.7 % / 75.7 % | 30.6 % / −11.6 % |

Sources: `bench/bench-wsl-2cpu.json`, `bench/bench-vm-1cpu.json`. The VM's wake-up latency is
dominated by hypervisor timer jitter (3.0 ms at idle) and is inconclusive
(`docs/REQUIREMENTS_TRACEABILITY.md`, measurement overlay). Desktop or interactive workloads were
not measured.

## 6.5 Requirement coverage

The completion plan of 6 December audited all 72 requirements against code and evidence
(`docs/COMPLETION_PLAN_2026-12-06.md`, section 2):

| Status on 6 Dec | Count | IDs |
| --- | --- | --- |
| DONE: code and real-target evidence | 42 | all IDs not listed below |
| DONE-CODE: unit-tested, no target or hardware evidence | 7 | 5, 10, 11, 12, 13, 50, 66 |
| PARTIAL | 23 | 3, 14, 19, 27, 28, 29, 38, 44, 45, 48, 49, 56, 57, 59, 61, 63, 64, 65, 67, 69, 70, 71, 72 |

Changes recorded since then in `docs/REQUIREMENTS_TRACEABILITY.md` and `docs/PROGRESS.md`:

- **29** is formally DESCOPED by decision D1.
- **5**: LangGraph was run on the VM on 9 November (`test_real_langgraph_matches_builtin_runner`
  with langgraph 1.2.20), but no output file was saved (completion plan, row 5).
- **59, 60, 61, 67** and **19** (firewall read) were implemented in code with offline tests in
  week 2; 61 and 67 still wait for a VM run with all services deployed. `firewall.inspect` ran once on the
  VM through the Windows approval path on 13 December (section 6.3.9).
- **3** has a per-label run at 83.8 %, with four weak labels.
- **48, 49** (decision D3): the opt-in automatic priority policy was implemented in week 3 with
  26 offline tests (`test_priority_policy.py`); it has not run on the VM under load.
- **63–65**: the root installer `scripts/install_system.py` was written in week 3 with fake-root
  tests (`test_root_components.py`); it has not been run on the VM.
- **44** has a kernel-cost benchmark written but not run.
- **8** and **41** were refined in weeks 1 and 2.
- **71**: the offline group runs 345 tests (`docs/PROGRESS.md`, week 2), above the 100 the
  requirement names; the rest of 71 (stabilization, the linux group green on the VM) is open.

TODO: recount the status of every ID at code freeze from the final traceability matrix and
replace this section with the full table 1–72 (Appendix A). Do not carry the 6 December counts
into the final report unchanged.

## 6.6 What is not yet proven

The following claims have no real-target evidence. Each is either pending (section 6.7) or a
stated limit.

1. The red-team block with the new bypass modes against the current `enforce.c`. Kernel
   qualification of the current program, including the IPv4-mapped IPv6, MPTCP and TCP Fast Open
   cases, passed on 12 December (section 6.3.9).
2. Automatic, model-free reuse of a validated policy on a real kernel, and the automatic path
   with `auto_enabled: true`.
3. Policy and sensor behaviour across daemon restart and reboot.
4. Face authorization of any kind on a camera, and any spoof resistance.
5. Voice capture and WER on a microphone.
6. 24 hours of continuous operation at 99 % availability (the longest run is 13.05 hours, section 6.3.8).
7. In-kernel probe cost.
8. Management of physically separate hosts.
9. A physical desktop session with a real graphical polkit agent. The first real trial of "Approve on
   the server…" ran on 13 December and covered the read-only firewall action; a second trial covered service
   restart and stop, priority lower and restore, but with the requests created on the server and not through the
   Windows window's own clicks, and network block and policy revoke have not been approved through it.
10. Installation on a fresh target with the supported root installer.
11. Any bare-metal machine (decision D2).
12. An independent, third-party intent corpus; the held-out sets were written by the developer.
13. Detection of most attack techniques: 36 of the 67 Atomic Red Team tests that were run were not
    detected in the last run (run e on 666e429, section 6.3.9; 44 in run d). The 36 are single ordinary commands left unreported by design (docs/MONITORING.md). The four rules that one ordinary user cannot
    trigger alone (`ssh_unusual_port`, `malware_callback_port`, `web_account_command_execution`,
    `sudoers_write`) each raised an incident once in an owner-run script on one machine.
14. The priority policy under load: two attempts on 13 December ended in a guest stall of the
    2-vCPU VM, and only idle latency was measured.
15. Behaviour of the lab VM under CPU load: it stalled in both load attempts, with the cause not established.

## 6.7 Pending lab session

All items below are planned for one later lab session, in this order (completion plan
section 6). Each subsection is a placeholder for the result.

### 6.7.1 VM requalification on kernel 6.8.0-155

Result: the policy daemon logged "kernel qualification passed" with the cases `deny`,
`deny-v4mapped`, `deny-mptcp`, `deny-fastopen`, `uid-near-match`, `port-near-match`,
`address-near-match`, `v4mapped-address-near-match`, `udp-near-match`, `revoke` and `expiry` on kernel
6.8.0-155, and the root check script ended "RESULT: PASS (0 failing check(s))"
(`docs/evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`). The root side was redeployed as ccf475a on
13 December and the same style of check passed again
(`docs/evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`), and again as cf4f49d (0 failing checks;
`docs/evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`); a clean VM restart brought the services
back (section 6.3.9). TODO: `redteam_block.py` with the new modes and `--restart-policy` are not run.

### 6.7.2 Kernel cost benchmark

TODO: `bench_ebpf_kernel.py` output: probe run time per program, idle and workload windows,
percentage of CPU against the 2 % target.

### 6.7.3 NETCONF regression

TODO: `accept_netconf.py`, `accept_netconf_features.py` and `accept_netconf_batch.py` with the
current code after restoring srl1's NETCONF configuration.

### 6.7.4 Agentless and Windows reruns

TODO: `accept_agentless.py` and `accept_windows_agentless.py` with the week-1 shared-budget
workers and the corrected Windows critical-service guard, including a refusal step for a
critical service (completion plan section 6, item 7).

### 6.7.5 Voice and face hardware runs

Partly done on 13 December 2026 (`docs/evidence/voice-2026-12-13/RESULTS.md`). The `voice` extra and the
`Systran/faster-whisper-tiny.en` model (75 MB) were installed on the lab VM as the ordinary user. Three
synthesized clips (Windows speech synthesizer, 16 kHz WAV, read from files; no microphone) went through the
product's own `select_speech`, `load_model` and `transcribe`: "Show memory usage." (0.91 s), "is port 22
blocked." (0.60 s) and "restart the ninks service" (0.55 s); the last is a mishearing of nginx, and the planner
preview blocked it because `ninks.service` is not installed. The check also found that the locked `av` 19.0.2
made every transcription fail, fixed by pinning `av==16.1.0`. Not done: a real microphone (the ordinary user is
not in group `audio`; the owner step is written down), a real speaker, noise, and the 25-phrase corpus WER run.

### 6.7.6 24-hour soak

Done in shortened form on 12 December: 13.05 hours, FAIL on the pause rule only, accepted by the
owner (section 6.3.8). A full 24-hour run was not made.

## 6.8 Threats to validity

- **One VM.** All kernel, broker and soak evidence comes from one VirtualBox VM. Its guest lost
  time under host load, it froze twice on 7 December (`docs/PROGRESS.md`, week 1), and an
  unattended upgrade caused the only downtime in the soak.
- **Same-host "multi-server".** The two remote assets were the loopback and NAT addresses of the
  same VM.
- **Self-written corpora.** The intent and chat sets were written by the developer, and the
  held-out sets stopped being blind once they were used to guide fixes.
- **Single runs.** Latencies and accuracies are from single runs; the 7 December host was also
  under load from unrelated jobs during the first per-label run.
- **Loopback fixtures.** Qualification and the red team use loopback sockets and harmless
  fixtures, not real attacker traffic.
- **Simulated IoT devices** and a containerized network operating system, not physical devices.
- **Working-tree evidence.** Several November runs used uncommitted code (for example the
  throughput fix, recorded as a patch). The current code differs from the code that produced
  the November results.

## 6.9 Where documents and evidence disagree

Table 6.10 Disagreements found while writing this chapter. The raw file is preferred in each case.

| Topic | Document says | Raw evidence says |
| --- | --- | --- |
| Network detection latency, 9 Nov | `docs/VERIFICATION.md`: bash 0.32 s, nc 0.23 s, port 31337 0.26 s, nmap 0.55 s. Traceability row 36: "4/4 fixtures ≤0.6 s"; row 38: 0.26 s; row 39: 0.2–0.3 s | `detection-network.json`: 0.63, 0.54, 0.57, 0.55 s. `detection-lineage.json`: 0.28, 0.33, 0.37, 0.38 s. Neither file matched the document's values, and one value exceeds 0.6 s. The run behind the document's numbers has no saved file. Resolved in week 3: traceability rows 36, 38 and 39 and `docs/VERIFICATION.md` now quote these two files (0.54–0.63 s and 0.28–0.38 s). |
| General intent accuracy after QA | `docs/QA_2026-11-13.md`: 93.6 % correct actions (before: 87.2 %) | No result file in `qa-2026-11-13/`. The last saved run shows 91.5 % action accuracy and 87.2 % exact accuracy (`intents-run5-injection-guard.json`), so the QA "before" figure matches exact, not action, accuracy. |
| QA suite counts and SR Linux regression, 13 Nov | `docs/QA_2026-11-13.md`: offline 285, desktop 4/4, SR Linux 11/11 after a first 10/11 | No 13 November files for these. The SR Linux 10/11 and 11/11 files are dated 10 November (`netconf-lab-2026-11-10/`). |
| Red-team block duration | Current code: default 120 s when the model is unavailable | `qa-redteam-block.json`: duration 30 s with the model unavailable. The default appears to have changed after the run (TODO in 6.3.5). |
| Gate E date | Folder `vm-lab-2026-11-08` | Run on 9 November (`gate-e/README.md`, which records this). |
| Completed paths, 3 Nov | `docs/PROGRESS.md`, 3 Nov, lists G "protected face/password fallback and local voice-to-preview" under completed supported paths | No hardware evidence for face or voice exists (section 6.3.7). The same paragraph says G remains PARTIAL. |
| Windows critical services | `docs/QA_2026-11-13.md`, fix 4: WinRM, RDP and RPC refused on Windows | The guard never matched Windows names until 6 December (`docs/PROJECT_ANALYSIS_2026-12-06.md`, item 3). The Windows run of 9 November did not test a critical-service refusal. |
| Schema label count | Completion plan row 3: 52 labels | `ai/plan_schema.py` on 7 December: 53 labels (including `chat`, `not_applicable`, `unknown`). |
| VM updates | Completion plan step 2 and `docs/VM_LAB.md`: 122 pending updates | `docs/PROGRESS.md`, week 1: 77 updates applied. TODO: check whether any remain. |
| Monitor `__main__` | `docs/QA_2026-11-13.md`, section 4: the module has no `__main__` | `docs/PROJECT_ANALYSIS_2026-12-06.md`, section 4: `security/monitor.py` has one. |
| Ollama used for evaluations | 8 Nov intent runs used the host's Ollama | The 13 Nov red team reached a model on the VM's loopback (`docs/VM_LAB.md`, section 2, already notes this). |
