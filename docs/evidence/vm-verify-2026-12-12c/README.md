# VM verification 2026-12-12c (commit cee6d7c bundle, ordinary user, no sudo)

Run from the PC over `ssh -p 2222 linxai@127.0.0.1` (key login). No sudo, no model request, nothing root-owned
changed. Root services (sensor, policy, broker) were deployed from cee6d7c by the owner beforehand. User units
`linxai-monitor-lab` and `linxai-agent-lab` were moved from `1e325d4/src` to `cee6d7c/src` (venv copied with `cp -a`)
and both are `active (running)` afterwards.

## Sensor health after the redeploy (sensor-health-hooks.txt)
`"hooks": ["execve", "connect", "openat", "execve_args", "lsm_exec", "lsm_open", "lsm_rename", "lsm_inode", "inode_attempt"]`,
`"source": "kernel"`, state ready. `operations.cli --status` reported `ebpf degraded ... 38795 events have been lost ...
6 sensor restarts` (all-time, includes the redeploy and the earlier soak) and `policy ready ... kernel qualified; 0 active block(s)`.

## Task 3: detection re-test (one command at a time, timeline read 20 s later)
| Case | Incident raised | Rule / path shown |
| --- | --- | --- |
| a. `cd /tmp && cp /usr/bin/true ./rt-x && ./rt-x` | yes | temporary_executable_attempt on /tmp/rt-x |
| b. `cp /bin/bash /tmp/kw && /tmp/kw -c true` | yes | temporary_executable_attempt on /tmp/kw |
| c1. `cat /etc/shadow` (refused) | yes | sensitive_file_attempt on /etc/shadow |
| c2. `cd /etc && cat shadow` | yes | sensitive_file_attempt on /etc/shadow (x2, merged) |
| c3. via symlink /tmp/sl-sh | yes | sensitive_file_attempt on /etc/shadow |
| c4. `/etc/../etc/shadow` | yes | sensitive_file_attempt on /etc/shadow (x4, merged) |
| c5. `/proc/self/root/etc/shadow` | yes | sensitive_file_attempt on /etc/shadow (x5, merged) |
| d1. listen only on 0.0.0.0:31337 for 6 s | NO | none. The unusual-port rule is on `connect` (security/events.py UNUSUAL_PORTS), not on bind/listen |
| d2. loopback listener plus a connect to 127.0.0.1:31337 | yes | unusual_connection_attempt on 127.0.0.1:31337 |

Merged counts (x2...) mean the incident record is an aggregate; each command raised or incremented it. Files created were removed.
Raw: `rules-timeline.txt` holds the timeline including these rows.

## Task 4
- `bypass-run.sh` in the bundle root does not work there (it resolves `tests` relative to its own directory and exits with
  `No module named 'tests'`; `bypass-run-output.txt` first run is overwritten, the failure is described here). The same script in
  `src/scripts/lab/vm/` was run instead (`BYPASS_OUT=runs`). Rows BP-001 to BP-007 ran: BP-001 DETECTED, BP-002 DETECTED (kernel path), BP-003 DETECTED,
  BP-004 DETECTED, BP-005 DETECTED (kernel path), BP-006 DETECTED (kernel path), BP-007 MISSED (needs the LSM redeploy; shell copy opens a loopback socket).
  The runner then crashed on BP-008 with `IndexError: Replacement index 0 out of range for positional args tuple`: the row's `lab` text contains a
  literal `{}` (`['xt'],{}`) that `str.format` in `tests/bypass_regressions.py` line 168 reads as a field. Not fixed (outside the one script fix asked for).
  BP-009 and BP-010 were run with `--only`: both DETECTED (`bypass-run-BP009-011-output.txt`); BP-011 SKIPPED (no incident defined). BP-008 not run.
  The BP-007 miss is unexpected now that the lsm programs are loaded and is the main open result here.
- `rules-run.sh` (the `src/` copy; the bundle-root one was not tried again): 19 reproductions ran, 6 "not reproduced on the lab" by design.
  Incident evidence (rules-timeline.txt):
  - Fired: hacktool_execution (shown as attack_tool_execution on gobuster), network_tool_execution (attack_tool_execution on ngrep), bulk_data_removal_tool,
    service_directory_execution, doas_execution, scheduled_job_at.
  - Did not fire an incident: download_exec_from_temp, credential_file_copy_from_temp, miner_command_line, history_file_deletion, log_clearing_command, ufw_disable,
    private_key_or_password_search, base64_pipe_to_shell, immutable_attribute_removed, setuid_capability_set, insmod_execution. The command-line rules are consistent with
    task 5 (no command line was stored for those events); insmod, history and similar I did not diagnose.
  - Info-only (no incident expected): network_tool_observed, user_management_tool; I did not check the event notes.
  - Not exercised (script says so): ssh_unusual_port, web_account_command_execution, sudoers_write, malware_callback_port, wget_download_to_temp, dd_process_memory_write.
- False alarms: 26 security incident records since 15:11:49, all traced to my own commands and runner rows (`incident-count.txt`): 0 unexplained.
  The learning store did hold 1000 "new behaviour" anomaly records in the same period (999 process_exec), mostly dash/gawk/landscape-sysinfo/run-parts from the
  ssh logins themselves (update-motd); these are anomalies, not incidents.

## Task 5: masked command-line capture
- Command `/usr/bin/true --password=NotARealSecret123`: the fake secret appears in no store (`security.sqlite`, `lake.sqlite`, `application.sqlite`,
  `remote.sqlite`, `operations.jsonl`: grep count 0 each; `task5-store-search*.txt`).
- But the exec event recorded for it has no `cmdline` field at all (event with `"target":{"path":"/usr/bin/true","resolution":"kernel"}`, no args). The same holds
  for a stand-in `gobuster --password=NotARealSecret123 --url=http://x` that raised an incident (cmdline null). So masking of this secret was NOT demonstrated live.
- Capture is live for other records: 176 of the 1863 stored process_exec events carry `cmdline` with `"source":"kernel","masked":true`
  (e.g. `run-parts --lsbsysinit /etc/update-motd.d`, and `/var/www/linxai-rule-probe` on the service_directory_execution incident). The 1687 without are all
  kernel-source. Pattern: the typed kprobe candidates (PATH-search names such as /usr/local/bin/grep) carry args, the kernel-resolved record of the program that
  actually ran does not. Cause not investigated; suspect the pairing of typed and kernel records.

## Task 1 note
`root-final-cee6d7c.txt` (in `../lsm-observe-2026-12-12/`): "RESULT: FAIL (5)" is five `NameError: name 'spec' is not defined` lines in "one program at a time"; all 14
case lines PASS. Bug: `scripts/lab/vm/lsm-observe-check.sh` looped `for name in daemon.LSM_PROGRAMS:` but used `spec` inside; fixed to
`for name, spec in daemon.LSM_PROGRAMS.items():`. Not re-run (needs root). Note the log also prints `rate-limited count unreadable ('c_ulong_Array_2' object has no attribute 'value')`, a separate script issue left alone.

## Not run
Anything needing root (lsm-observe-check.sh re-run, status.sh, qualify.sh), model-routed requests, BP-008 (runner crash), fixing the runner.
