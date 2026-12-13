# VM verification 2026-12-12d (commit 0f60f7f, ordinary user, no sudo)

Run from the PC over `ssh -p 2222 -o BatchMode=yes linxai@127.0.0.1`. No sudo, no password, no model-routed request, no model pull,
nothing root-owned, PAM, firewall, network or VM setting changed. `~/linxai-lab/eval-2c454fc` was not touched. Times are UTC (VM clock).
Root services were redeployed from 0f60f7f by the owner (`root-final.sh`); the previous run is `../vm-verify-2026-12-12c/README.md`.

## Task 1: root-final log
`../lsm-observe-2026-12-12/root-final-0f60f7f.txt` (copy of `~/linxai-lab/0f60f7f/runs/root-final.log`). It ends `RESULT: PASS (0 failing check(s))`.
The one remaining script message, **an open check-script bug, not fixed**: `rate-limited count unreadable (invalid literal for int() with base 10: b'\x00\x00...')`
(the earlier cee6d7c message was a different text, `'c_ulong_Array_2' object has no attribute 'value'`; the script still cannot read the counter).

## Task 2: user units moved to 0f60f7f
`cp -a cee6d7c/src/.venv 0f60f7f/src/.venv` (imports resolve to `0f60f7f/src`), stopped both units (`reset-failed` said "not loaded", nothing to reset),
started `linxai-monitor-lab` and `linxai-agent-lab` with the two `systemd-run --user` commands from the brief at 16:14:42. Both `active (running)`
(`Main PID 527937` monitor, `527939` agent, ExecStart under `0f60f7f/src/.venv`). `operations.cli --status` (status-and-loss-reading1.txt): core ready, broker ready,
policy `kernel qualified; 0 active block(s); automatic mode off`, model ready, remote ready, ebpf `degraded`, face not running, voice not installed (as before).

**"ebpf degraded / 43026 events lost / 7 sensor restarts": history, not growing now.**
- Code: `security/monitor.py::_account_loss` adds sensor counters (`kernel_lost`, `queue_dropped`) and `gaps` (unread) into all-time totals that survive restarts
  (`loss["total"]`); state is held `degraded` for `LOSS_HOLD_S = 900` s after `loss["last"]`, which is only set when a counter grew outside the 30 s `STARTUP_GRACE_S`.
  `operations/status.py` prints those fields ("all-time total", "last event loss N min ago").
- Stored counters in the monitor record of `~/.linxai/security.sqlite`, read at 16:14:33 (before my unit restart), 16:15:32, 16:16:24, 16:19:49, 16:20:24:
  identical every time: `kernel_lost 13360, queue_dropped 0, gaps 29666, total 43026, sensor_restarts 7, last_events 16:11:37, last_restart 16:10:13`
  (epoch started 16:10:13, same sensor process throughout). Between the first and last read there were ~6 minutes, my restart of the monitor, and bursts of about
  1800 process_exec events, with no growth. The last loss was 84 s after the owner's root redeploy restarted the sensor (the root-final lsm-observe check ran then),
  so it belongs to today's redeploys. Previous total was 38795 / 6 restarts (cee6d7c run); the delta, 4231 events and 1 restart, is the 0f60f7f redeploy.
  `degraded` is the 15-minute hold; it was due to lapse at about 16:26:37 (see the follow-up reading at the end).

## Task 3: command-line capture (cmdline on the record of the program that ran)
Commands (one ssh call, 3 s apart): `/usr/bin/true --password=NotARealSecret123`; `openssl enc -k NotARealSecret456 -in /dev/null -out /dev/null -aes-256-cbc`;
`openssl enc -pass pass:NotARealSecret789 ...`; `openssl version -k NotARealSecret456` (exit 1, unknown option; harmless). Stored events (cmdline-masked-events.txt):

| Command | Stored event: `target.path`, resolution | `cmdline.args` |
| --- | --- | --- |
| true --password=... | /usr/bin/true, kernel | `["/usr/bin/true", "--password=<masked>"]` |
| openssl enc -k ... | /usr/bin/openssl, kernel | `["openssl","enc","-k","<masked>","-in","/dev/null"]` (truncated: true, six-argument cap) |
| openssl enc -pass pass:... | /usr/bin/openssl, kernel | `["openssl","enc","-pass","pass:<masked>","-in","/dev/null"]` |
| openssl version -k ... | /usr/bin/openssl, kernel | `["openssl","version","-k","<masked>"]` |

Fix (A) and (F) confirmed: the kernel-resolved record now has `cmdline` (`"source":"kernel","masked":true`), and both openssl forms are masked. The parent `bash -c` record was masked too.

Secret search (secret-store-search.txt): `security.sqlite` is the only store with a hit; `lake.sqlite`, `application.sqlite`, `remote.sqlite`, `operations.jsonl` (+ .1 .2 .3),
`direct-audit.jsonl`, `remote-audit.jsonl` and `security.sqlite-journal` have 0. **The hits in security.sqlite are caused by my own search commands:** my `grep -rac NotARealSecret123 .`,
`timeout 60 grep ...`, the `bash -c` that held the loop and `python3 ev.py NotARealSecret ...` are themselves stored as exec events with the literal word on their command lines
(the masker only knows option patterns, a bare argument to grep is not a secret to it). I listed all 21 matching records by script: every one is such a search command
(grep, timeout, bash, python3); none is a record of `true` or `openssl`. A regex form (`NotARealSecre[t][0-9]`) that does not put the literal on my own command line
still matched 6 records for the same reason (they were created by the first searches). Net: the clear secret was not stored by any of the four target commands; it can be seen
in the store only where I typed it as a search argument. Lesson for the next run: search with a script that reads the needle from a file, then the search itself leaves nothing.
(The previous run's "0 each" was taken before any search was stored.)

**Fraction with cmdline** (cmdline-fraction.txt, window = events retained since the 16:14:42 unit start; the store keeps only the latest 2000 events and had rotated to 16:14:48):
process_exec stored 1864 (second read; first read 1862): 1340 with cmdline = **71.9%**. Breakdown: kernel-resolved records 1678, 1340 with cmdline = **79.9%**; 186 typed
PATH-search candidates (`resolution` absent, e.g. /usr/local/bin/grep, never the program that ran) carry none. Previous run: 176 of 1863 (9.4%).
The 338 kernel-resolved records without cmdline are 312 `dash` run by `run-parts`, 24 `dash` run by `97-overlayroot`, 1 python3 `50-landscape-sysinfo`, 1 `dash` sh: all interpreter
runs of motd scripts started at login (uid 0); a pattern, not diagnosed (likely the shebang interpreter exec; scripts' own records, e.g. `uname`, `date`, carry cmdline).

## Task 4a: bypass list (bundle root `bash ~/linxai-lab/0f60f7f/bypass-run.sh`; read first, ordinary user only, loopback only; works from the bundle root, fix D confirmed)
Output: bypass-run-output.txt, bypass-run-20261212-161640.json.txt.

| Row | Technique | Now (0f60f7f) | Previous (cee6d7c) |
| --- | --- | --- | --- |
| BP-001 | relative path under cd | DETECTED | DETECTED |
| BP-002 | ./name after cd in /tmp | DETECTED (kernel path) | DETECTED (kernel path) |
| BP-003 | /proc/self/root spelling | DETECTED | DETECTED |
| BP-004 | .. traversal | DETECTED | DETECTED |
| BP-005 | symlink to watched file | DETECTED (kernel path) | DETECTED (kernel path) |
| BP-006 | rename onto persistence file | DETECTED (kernel path) | DETECTED (kernel path) |
| BP-007 | renamed shell copy opens a socket | **DETECTED (kernel path works)**: `shell_network_connection on 127.0.0.1:35519` | MISSED |
| BP-008 | execveat AT_EMPTY_PATH | no crash (fix C confirmed); **MISSED** by the runner, see below | crashed runner |
| BP-009 | openat2 | DETECTED | DETECTED |
| BP-010 | noise filter | DETECTED | DETECTED |
| BP-011 | memfd fileless | SKIPPED (no incident defined) | SKIPPED |

11 rows, 0 failures, runner exit 0. Note BP-007's result shows an empty path in the runner (`paths: [""]`); the incident itself names the loopback address.

**BP-008 MISSED is a defective reproduction, not a sensor miss.** The row runs `os.execveat(...)` and the VM's Python 3.12.3 has no `os.execveat`
(`AttributeError: module 'os' has no attribute 'execveat'`, bp008-investigation.txt): the process never calls execveat, so no exec record for `xt` exists at all
(only cp, python3 and dash events). Using the raw syscall instead (`ctypes` `syscall(322, fd, "", argv, envp, AT_EMPTY_PATH)`, harmless /usr/bin/true copy in /tmp/bp8d) produced
`temporary_executable_attempt on /tmp/bp8d/xt`, event `process_exec /tmp/bp8d/xt python3 kernel ['xt']`: DETECTED by the kernel path. The row's `lab` command needs the ctypes
syscall (or the verdict text should not say "needs the LSM redeploy"). Not changed (product/test code is out of scope).

## Task 4b: rules (`bash ~/linxai-lab/0f60f7f/rules-run.sh`, bundle root; ordinary user, no network, private dir under /run/user)
19 reproductions ran, 6 "not reproduced on the lab" by design (rules-run-output.txt, rules-incidents.txt, timeline checked with `operations.cli --timeline`).

| Rule | Result now | Previous run |
| --- | --- | --- |
| hacktool_execution (attack_tool_execution on gobuster) | fired | fired |
| network_tool_execution (attack_tool_execution on ngrep) | fired | fired |
| bulk_data_removal_tool (shred) | fired | fired |
| service_directory_execution | fired | fired |
| doas_execution | fired | fired |
| scheduled_job_at | fired | fired |
| download_exec_from_temp | **fired** (high, on /usr/bin/dash) | ran, no incident |
| miner_command_line | **fired** | ran, no incident |
| history_file_deletion | **fired** | ran, no incident |
| log_clearing_command | **fired** | ran, no incident |
| ufw_disable | **fired** | ran, no incident |
| private_key_or_password_search | **fired** (grep) | ran, no incident |
| base64_pipe_to_shell | **fired** | ran, no incident |
| immutable_attribute_removed | **fired** | ran, no incident |
| setuid_capability_set | **fired** | ran, no incident |
| credential_file_copy_from_temp | ran, no incident (see below) | ran, no incident |
| insmod_execution | ran, no incident (see below) | ran, no incident |
| network_tool_observed (dig), user_management_tool (passwd) | info-only by design: the stored events carry `advisory.rule` with `severity: info` (no incident expected) | not checked |
| ssh_unusual_port, web_account_command_execution, sudoers_write, malware_callback_port, wget_download_to_temp, dd_process_memory_write | not exercised (script says so) | not exercised |

Totals: fired 15 incident rules (6 + 9 new), 2 ran-no-incident, 2 info advisories confirmed, 6 not exercised. 9 of 11 command-line/path rules that missed last time now fire.

Why the two still do not fire (stored events inspected, no code changed):
- **credential_file_copy_from_temp**: the cmdline was present (`["cp","/run/user/1000/linxai-rules.NXuCjn/etc/passwd",".../etc/copy"]`) but the rule needs `/tmp/` in the
  arguments (`args_text contains "/tmp/"`, security/rules/sigma.json). The script deliberately works under `/run/user/...` (outside /tmp), so the reproduction can never match. Script design issue, not a capture defect.
- **insmod_execution**: the stored record is `target /usr/bin/kmod, resolution kernel`, cmdline `["/usr/sbin/insmod","--version"]`. The rule matches `basename equals insmod` on the executed file,
  and the kernel resolves the symlink to `kmod`; argv[0] still says insmod. Real insmod runs will therefore not match as the rule is written (rule/basename issue, not capture).

## Task 5: regression recheck (regression-recheck.txt; one command at a time, read 12 s later)
- `cd /tmp && cp /usr/bin/true ./rt-x && ./rt-x`: `temporary_executable_attempt on /tmp/rt-x` (16:17:58).
- `cp /bin/bash /tmp/kw && /tmp/kw -c true`: `temporary_executable_attempt on /tmp/kw` (16:18:10).
- `cat /etc/shadow` (Permission denied): `sensitive_file_attempt on /etc/shadow` (16:18:23).
No regression. `/tmp/rt-x`, `/tmp/kw`, `/tmp/bp8d` removed (ls confirms).

## Task 6: false alarms and anomaly store
- Incident records created since 16:12:30 (after the owner's root redeploy log ended): 31, all traced to my commands: 8 sensitive_file_attempt (6 bypass rows, 1 `cat /etc/shadow`, one more bypass-row
  record), 5 temporary_executable_attempt, 2 persistence_write_attempt (BP-006/BP-010 temp dirs), 1 shell_network_connection (BP-007), 15 rule reproductions, 1 execveat check. **0 unexplained.**
- Before my session, 8 incidents at 16:12:18-16:12:21 (`/tmp/lsm-check.jMab88/kw, rt-x, .bashrc, .profile`, /etc/shadow x4) came from the owner's root-final `lsm-observe-check` cases, expected.
- Anomaly ("new behaviour") store: 1000 records (it is capped at 1000, oldest 15:20:18, newest 16:19:41); 127 created since 16:12:00 (all process_exec, 60 since the unit restart),
  e.g. `/usr/bin/dash`, `/usr/local/bin/bash`, `kmod`, `mktemp`: from my commands and the ssh login scripts. Advisory only, not incidents. The store cap means the count is a floor on churn, not a total.

## Not run
Anything needing root (lsm-observe-check re-run, status.sh, qualify.sh), model-routed requests, fixing the check script, the BP-008 row or the two non-firing rules.
Not checked: why motd-script dash execs lack cmdline; the per-record loss behind the 29666 unread gaps.

## Follow-up reading (status-and-loss-reading-final.txt)
At 16:26:59 and 16:28:09 the counters were still exactly 43026 (kernel 13360, unread 29666, 7 restarts) and `ebpf` changed from `degraded` to `ready`
(`recent: False`, "last event loss 16 min ago"): the 15-minute hold lapsed. This confirms the loss figure is history from the redeploy at 16:10-16:11. Both user units
remain `active` on 0f60f7f. The "(x)" merged-record counts and the 8th sensitive_file_attempt record in Task 6 are as the store shows them; I did not trace each record to a single command.
