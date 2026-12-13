# VM verification 13 Dec 2026 (second run): new user build 0a0b459, sensor ccf475a

VM clock UTC. Everything ordinary-user; no sudo, no PAM/network/VM change, no model request, no push.

## 1. User code (PASS)
`~/linxai-lab/0a0b459-user/src` (tarball of HEAD 0a0b459) with a `cp -a` of the b1a8a39 `.venv`. In the NEW copy only, removed
`__editable__.linxai-0.1.0.pth`, `__editable___linxai_0_1_0_finder.py` and `linxai-0.1.0.dist-info` (the finder mapped `ai`, `security`... to the
`edff5e1-dirty-20261207064637` tree). Proof: from `/` without PYTHONPATH `import ai` -> `ModuleNotFoundError`; from `/` with PYTHONPATH=new src ->
`.../0a0b459-user/src/ai/__init__.py` and `security/__init__.py`; from the src folder `ai.__file__` is the new src. Note: the venv's console scripts
(`pip` etc.) still have the old shebang; only `python -B` is used. Nothing was pip-installed.

## 2. Persistent user units (PASS)
`linxai-monitor-lab.service`, `linxai-agent-lab.service` (copies here and in scripts/lab/vm/units/): WorkingDirectory the new src, venv python
`-B -m security.monitor` / `-B -m operations.agent --workspace %h/linxai-ws`, Restart=on-failure, WantedBy=default.target. Transient units stopped,
daemon-reload, `enable --now`: both `active (running)`, UnitFileState enabled, NRestarts=0. Monitor status was `degraded` for the first minutes
only because the sensor had been restarted at 02:01:27 (loss hold of 900 s, health itself `ready`/not stale); `ready` from about 02:18. The old
monitor (b1a8a39 code) had been reporting "The kernel sensor has stopped delivering events" after that sensor restart (status-before-units.txt).
`resume-after-root.sh` rewritten for unit files (still refuses without the sensor and refuses when a unit file is missing); its
offline test was updated accordingly.

## 3. Offline suite on Linux (after two test fixes: PASS)
| file | result |
|---|---|
| offline-linux-run1.txt | 1255 run, 21 skipped, 2 failures: `test_windows_approval...test_registration_is_awaited_and_a_failed_one_is_ended`, `test_fix_atomic...test_resume_script_refuses_without_sensor...` (the second is my own change to the script, test updated) |
| offline-linux-run2.txt | 1255 run, 21 skipped, 1 failure (the first one again; it passes alone, 3 of 3) |
| offline-linux-run3.txt | 1255 run, 21 skipped, 0 failures, 0 errors (93 s) |
Windows after the changes: 1256 run (one test added), 51 skipped, 0 failures after updating test_stability's script list.
Cause of the recurring failure (found by bisecting the module list): the test's fake polkit agent is `#!/bin/sh` = dash, which cannot close a descriptor
numbered 10 or higher (`exec 12>&-` -> "not found"); in the full run earlier tests leak descriptors so the pipe gets fd >= 10. Fixed in the test by using `#!/bin/bash`.
Real incidents raised by the suite (sensor on): 3 runs added about 150 incidents (persistence_write_attempt on /tmp/tmp*/home/.config/systemd/user/*.service,
temporary_executable_attempt on test fixtures, /etc/shadow from test_resources, unusual_connection loopback); baseline-before-detection.txt = counts after
the suite, monitor `ready` and settled before bypass-run started. None of history_file_tampering, history_logging_disabled, discovery_burst, memfd_executable_attempt.

## 4. Detection runs (bypass 10/11 then 11/11, rules, atomic 13/67)
Files: bypass-run-20261213-022134.*, rules-run-20261213-022134.txt, timeline-after-rules-*.txt, atomic-run-20261213-022951.*, atomic-before-after.md, new-rule-incidents.txt.
* Bypass first run: BP-001..BP-010 DETECTED, **BP-011 MISSED: REGRESSION**. Cause: the reproduction used `os.execveat`, which Python does not have
  (AttributeError, exit 1, nothing executed): a test-script defect, not a detection defect. Fixed (raw syscall 322 via ctypes, as BP-008) in
  tests/bypass_regressions.json and rules-run.sh; `bypass-run.sh --only BP-011`: DETECTED (`memfd_executable_attempt` on `/memfd:x`). BP-007 (late mark): DETECTED (kernel path works).
* Rules run, each new case (first run, timeline): history truncate FIRED (x2: exec by argv + open); `ln -sf /dev/null` FIRED; `sh -c "cat /dev/null > .zsh_history"` FIRED;
  history_logging_disabled `sh -c 'export HISTSIZE=0; unset HISTFILE'` FIRED; start-up file appends .shrc/.zshenv/fish config FIRED (3); wget and dd stand-ins FIRED;
  discovery_burst FIRED (on the 5th program); setuid find: the stored event carries advisory `setuid_file_sweep` (info, no incident, as designed);
  memfd: first run exit 1 (same os.execveat defect), rerun after the fix FIRED; history shell-control case (`: >> .bash_history` by the shell): NO incident (correct), in both runs.
  Rerun counts in the second pass: history_file_tampering x4, history_logging_disabled x1, discovery_burst x1, memfd x1 (no extras).
* Atomic (67 executed, ordinary user, allow-list): **13 detected, 54 not** (before 11/56). See atomic-before-after.md. Changed rows: T1070.003 "ln dev/null" and "truncate" now detected
  (history_file_tampering), T1070.003 "rm" additionally history_file_tampering, T1546.004 "Add command to .shrc" now detected (persistence_write_attempt),
  and one regression: **T1059.004 "Obfuscated command line scripts" no longer detected (base64_pipe_to_shell)**.
  T1690 (all five run: -1,-5,-6,-7,-8,-10) and the discovery tests (T1033, T1049, T1057, T1082, T1083, T1087, T1069, T1018...): not detected.
* Diagnosis (events in the store, reproduced with the same commands, /tmp/diag.py): the exec events ARE delivered with argv (`source: kernel, masked`), so the sensor works; two defects:
  1. Multi-line `sh -c` scripts reach the monitor with each newline written as the four characters `\x0a`, so `HISTSIZE=0\x0aecho` and `.bash_history\x0a` never matched the rules
     (T1690-1/6/7/8, T1070.003-2/3). User-side logic (security/events.py `_words`), fixed and committed with a test that fails without the fix. Offline replay
     (replay-history-rules-with-fix.txt, NOT a sensor run) shows T1690-1,6,7,8 and T1070.003-2,3 would fire; T1690-5 and -10 would not (the value or the assignment is beyond the cut).
     events.py is under `security/`: if the root side evaluates rules too it needs the owner redeploy; the monitor here runs from the user tree.
  2. **Root-side limit, needs another owner redeploy**: the kernel argument copy is 6 args x 96 bytes (ebpf/probes/execve.c ARG_LEN 96). The T1059.004-9 script
     (`... | base64 -d |/bin/bash`) is cut at 96 bytes before the pipe, `truncated: true`; previously the full command line was read from /proc and the rule fired, so this is a
     regression of the new capture for any long `sh -c` one-liner. I did not change ebpf/ (BPF stack budget needs a design decision: larger ARG_LEN, or a bounded /proc read at exec time for truncated args).
  Discovery tests: single commands; `discovery_burst` needs 7 different programs from one parent in a window, so one-command atomics are not expected to fire it. Not a defect.
* False positives (history_file_tampering, history_logging_disabled, discovery_burst, memfd_executable_attempt): none. All 20 stored incidents of these rules are test-caused (new-rule-incidents.txt).
  Not raised by the ssh logins, the offline suite (3 runs), the monitor's/agent's own probes, runc or motd scripts during the window.

## 5. Priority policy: see docs/evidence/priority-load-2026-12-13/ (INCOMPLETE: VM became unreachable under load)

## 6. Health after everything: NOT OBTAINED
The VM stopped answering ssh during step 5 (about 02:37 UTC) and was still unreachable 40 minutes later (VirtualBox: running; port accepts TCP; sshd resets).
Last known (02:34): sensor/policy/broker active, NRestarts 0, monitor `ready`, health counters kernel_lost 20159, queue_dropped 0, buffer_evicted 279542 (unchanged from
02:05), store_errors 0, clients_dropped 0; units MemoryCurrent monitor 17 MB / agent 38 MB at 02:06. Leftovers unknown: `prio-load` transient unit (RuntimeMaxSec 240),
a possible `~/.linxai/priority_policy.json`, `/tmp/linxai-prio.*`, `/tmp/diag.py`, `/tmp/stat.py`, `/tmp/bis.py`.
Owner steps: check the VM console; if the policy file exists delete it (`rm ~/.linxai/priority_policy.json`), `systemctl --user stop prio-load`.
