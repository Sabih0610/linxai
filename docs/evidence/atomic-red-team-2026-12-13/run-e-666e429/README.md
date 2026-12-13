# Atomic Red Team run "e" on the 666e429 build (13 December 2026)

What was measured: seven new argument-shape rules (`security/events.py argv_shape`, commit 666e429; list in `docs/MONITORING.md`) on the lab VM, as the
ORDINARY user (`linxai`), no sudo, no load generator, no root-side change. The sensor (root) is unchanged cf4f49d; only the two user units
`linxai-monitor-lab` and `linxai-agent-lab` were repointed to `~/linxai-lab/666e429-user/src` (the `.venv` there is a symlink to the cf4f49d-user venv) and restarted.
Monitor `ready` before every run (`operations.cli --status`, line `ebpf`; 61721 events lost in total, unchanged from before to after). Kernel 6.8.0-155.

1. `atomic-run-20261213-135247.*`: `atomic-run.sh --only` for the eight affected tests (T1552.001-17, T1552.003-4, T1555.005-5, T1059.004-14, T1546.005-5,
   T1070.006-4, T1036.008-1, T1518.001-4): 8 executed, **8 detected**, 0 unattributed.
2. `atomic-run-20261213-140009.*` (console `atomic-run-e-stdout.txt`): ONE full run of the 67-test allow-list (atomics a0e3f9bc), 13:52-14:00 UTC:
   **67 executed, 31 detected, 36 not detected, 0 unattributed incidents** (run d: 23 / 44 / 1 manual one). Versus run d: exactly the eight tests above went
   not detected -> detected; no test went the other way. Each of them was detected by the rule named for it (`credential_store_search` T1552.001-17 and T1555.005-5,
   `database_history_read`, `shell_spawn_escape`, `shell_command_logging_trap`, `timestamp_copied_from_system_file`, `security_software_discovery`, `script_with_media_name`).
3. False-positive check: every incident of the seven new rules stored on the VM since the deploy was matched to a test window of runs 1 and 2 (time of the incident
   inside the test's start/end) or to the `rules-run.sh` reproduction that followed; none came from another test and none from ordinary activity during the full run
   (no operator command touched the VM during it). Incidents are severity low (response `advisory`) or warning (shell_spawn_escape, shell_command_logging_trap).
4. `rules-run-e.txt`, `timeline-after-rules-e.txt`: `rules-run.sh` (38 reproductions incl. the seven new cases) after the full run; each new case raised its incident.
5. `hashes-before-run-e.txt` / `hashes-after-run-e.txt`: SHA-256 of `~/.bashrc`, `~/.bash_history`, `~/.ssh/authorized_keys` before/after the full run: identical.

Not measured / limits: only one full run (no repeat, no variance); a single quiet-VM window, so false positives from other real workloads are not excluded (the rules
match structure, see the benign tests in `test_fix_detect7.py`); the unattributed check relies on the runner's own attribution plus the manual time-window match above;
the VM load was not recorded; the symlinked venv is shared with cf4f49d-user.
