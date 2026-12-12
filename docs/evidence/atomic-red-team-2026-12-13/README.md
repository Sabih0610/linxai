# Atomic Red Team preparation and first ordinary-user run (13 December 2026)

Every number below comes from the files in this folder. **The `atomics` were cloned on the lab VM at commit
`a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` (committed 6 Nov 2026), `git clone --depth 1`, nothing else installed**
(no Invoke-AtomicRedTeam, no PowerShell, no package). The atomics are untrusted data: they are parsed, never executed;
only a test whose GUID is on the hand-reviewed allow-list and whose resolved command still matches the pinned SHA-256 runs.

## Status of execution (read this first)

The first message of this task said "do NOT execute attack tests now" because the root services were off. The coordinator then
reported the owner had started `linxai-sensor`, `linxai-policy` and `linxai-broker` and widened the scope to run
`resume-after-root.sh`. **The allow-list was executed twice on the VM** (ordinary user, private directories, no root, no network):
`atomic-run-20261212-233120.*` (first pass, attribution by process lineage / target path only) and
`atomic-run-20261212-233857.*` (second pass, attribution also by direct-child and by the private directory in the captured command
line). The second pass is the result; the first is kept because it is how the rule `history_file_deletion` was found to be
mis-reported as unattributed (the incident of a short-lived `rm` has an empty lineage, but its command line names the test's
private directory). Times in the files are the VM clock (UTC).

## Limits kept (the owner's)

Lab VM only; offline snapshot `before-atomic-red-team-20261213` existed beforehand; ordinary user; nothing that needs root or
elevation; nothing that downloads tools or payloads; nothing that writes outside a private `mktemp -d` directory (HOME is a
directory inside it; `/tmp/` and `/var/tmp/` in a command are rewritten into it); no network configuration, no system persistence,
no other hosts; a timeout per test (30 s) and the test's own process group is killed afterwards; the directory is removed after the
cleanup command. Test output is discarded (an `env` dump could hold secrets); only exit codes are stored.

## Selection (`scripts/lab/atomic_select.py`, survey: `atomic-survey.json`)

| | count |
| --- | --- |
| tests in `atomics/T*/T*.yaml` | 1950 |
| with `linux` in `supported_platforms` | 435 |
| excluded: `elevation_required: true` | 162 |
| excluded: has `dependencies` (prerequisite checks or downloads) | 109 |
| excluded: keyword screen "destructive or system change" (rm outside the private dir, systemctl, crontab, chattr, kill, dd, mkfs, userdel, iptables, shells' rc files, ~/.ssh, /etc, /usr, tee, tar, compilers, ...) | 74 |
| excluded: network or download (curl, wget, pip, apt, git clone, nc, ssh, ping, dig, any URL, /dev/tcp, containers, cloud CLIs) | 31 |
| excluded: manual or non-shell executor | 12 |
| survivors of the automatic screen | 47 |

Each test is counted once, under the first reason in that order; the same tests often carry several reasons (`also_flagged`
in the survey file). Linux tests with no elevation flag can still use `sudo` in their command (64 mention sudo/su/doas/pkexec):
they are excluded. Of the 47 survivors, 32 were hand-reviewed into the allow-list and 15 were left out (UPX packed
binaries from the atomics tree, FreeBSD-only tools, busybox shell, `yes > /dev/null` CPU load, `find /` and `grep -ri password /`
whole-disk walks, chmod/chflags on paths that do not exist). A further 35 tests that the keyword screen rejected were reviewed by
hand and **waived** (`waive` column; only that keyword screen can be waived, never elevation, sudo, dependencies or network) because
the command, once its paths are redirected into the private directory, is read-only or touches only the private directory.
The hand-reviewed rejections among the keyword-screen group include all `find / ... -exec cat` credential walks (they would copy real
private keys and tokens), `crontab`, `chown`/`chattr` on root paths, `dd of=/var/log/syslog`, `trap` tests that call a script
from the atomics tree, and `cpan`. The network, dependency and elevation groups were excluded wholesale by rule and not
read one by one. Allow-list size: **67**. Pinning: `atomic_allowlist.json` stores the SHA-256 of each resolved command plus
cleanup; an upstream change drops the test (the VM checkout resolved all 67, 0 dropped).

## Allow-list (67 tests) with the second-pass result

Detected means an incident in the test's window attributable to it (see below). Not detected means no attributable incident was seen
in a 6 s settle window; it is not a statement about the sensor's capability beyond what the rules cover.

| Test | Name | Why it is safe | Waived | Run | Result |
| --- | --- | --- | --- | --- | --- |
| T1033-2 | System Owner/User Discovery | users/w/who: local account discovery, read-only |  | exit 0 | not detected |
| T1036.005-1 | Execute a process from a directory masquerading as the current parent directory | copy of sh run from a directory named '...' inside the private HOME (masquerading) |  | exit 0 | DETECTED: temporary_executable_attempt |
| T1049-4 | System Network Connections Discovery via ss or lsof (Linux/MacOS) | ss/lsof socket listing, read-only |  | exit 0 | not detected |
| T1059.004-6 | What shell is running | print $0 and SHELL variables |  | exit 0 | not detected |
| T1059.004-7 | What shells are available | cat /etc/shells, read-only |  | exit 0 | not detected |
| T1059.004-8 | Command line scripts | five-iteration shell loop with sleep 1 |  | exit 0 | not detected |
| T1059.004-13 | Current kernel information enumeration | uname -srm |  | exit 0 | not detected |
| T1070.003-1 | Clear Bash history (rm) | rm of a (pre-created) history file in the private HOME |  | exit 0 | DETECTED: history_file_deletion |
| T1070.003-2 | Clear Bash history (echo) | empty echo over a history file in the private HOME |  | exit 0 | not detected |
| T1070.003-3 | Clear Bash history (cat dev/null) | cat /dev/null over a history file in the private HOME |  | exit 0 | not detected |
| T1082-12 | Environment variables discovery on freebsd, macos and linux | env dump (output is not stored by the runner) |  | exit 0 | not detected |
| T1082-25 | Linux List Kernel Modules | lsmod / kmod list / grep /proc/modules, read-only |  | exit 0 | not detected |
| T1083-8 | Identifying Network Shares - Linux | findmnt -t nfs, read-only |  | exit 0 | not detected |
| T1087.001-6 | Enumerate users and groups | groups and id, read-only |  | exit 0 | not detected |
| T1124-3 | System Time Discovery in FreeBSD/macOS | date, read-only |  | exit 0 | not detected |
| T1140-5 | Base64 decoding with shell utilities | base64 encode/decode pipelines, files only in the private directory |  | exit 0 | not detected |
| T1201-5 | Examine password expiration policy - All Linux | cat /etc/login.defs, read-only |  | exit 0 | not detected |
| T1518.001-4 | Security Software Discovery - ps (Linux) | ps aux piped to egrep for security agents, read-only |  | exit 0 | not detected |
| T1552.001-17 | Find OCI credentials | find of a non-existent //.oci/sessions path, read-only |  | exit 1 | not detected |
| T1552.003-4 | Search Through SQL History | grep of a planted mysql history in the private HOME (loot file in private dir) |  | exit 0 | not detected |
| T1555.005-5 | KeePass Database Discovery on Linux | creates and finds a dummy .kdbx inside the private directory |  | exit 0 | not detected |
| T1614.001-3 | Discover System Language with locale | locale, read-only |  | exit 0 | not detected |
| T1614.001-4 | Discover System Language with localectl | localectl status, read-only (no polkit prompt for status) |  | exit 0 | not detected |
| T1652-2 | Device Driver Discovery (Linux) | lsmod, read-only |  | exit 0 | not detected |
| T1690-1 | Disable history collection | export HISTCONTROL in the test's own shell, whoami |  | exit 0 | not detected |
| T1690-5 | Setting the HISTCONTROL environment variable | HISTCONTROL/history -c in the test's own shell |  | exit 0 | not detected |
| T1690-6 | Setting the HISTFILESIZE environment variable | HISTFILESIZE=0 in the test's own shell, whoami/groups |  | exit 0 | not detected |
| T1690-7 | Setting the HISTSIZE environment variable | HISTSIZE=0 in the test's own shell, whoami/groups |  | exit 0 | not detected |
| T1690-8 | Setting the HISTFILE environment variable | HISTFILE=/dev/null in the test's own shell, whoami/groups |  | exit 0 | not detected |
| T1003.008-3 | Access /etc/passwd (Local) | cat /etc/passwd copied into the private directory (reading it is in scope) | y | exit 0 | not detected |
| T1007-3 | System Service Discovery - systemctl/service | systemctl --type=service: read-only listing | y | exit 0 | not detected |
| T1007-8 | System Service Discovery - Linux init scripts | ls of /etc/init.d and /etc/rc*.d, read-only | y | exit 0 | not detected |
| T1036.003-2 | Masquerading as FreeBSD or Linux crond process. | copy of sh named crond in the private directory, runs 'sleep 5' through it | y | exit 0 | DETECTED: masqueraded_tool_execution |
| T1036.006-2 | Space After Filename | file name with trailing space, built and run inside the private directory (ed/perl copy) | y | exit 0 | DETECTED: temporary_executable_attempt |
| T1036.007-2 | Linux File Extension Masquerading | double-extension script created and run in the private directory | y | exit 0 | DETECTED: temporary_executable_attempt |
| T1036.008-1 | Linux File Type Masquerading via Extension Change | script with .png extension run by sh in the private directory | y | exit 0 | not detected |
| T1057-1 | Process Discovery - ps | ps / ps aux output appended to a file in the private directory | y | exit 0 | not detected |
| T1059.004-5 | New script file in the tmp directory | mktemp script (TMPDIR is the private directory) executed with bash | y | exit 0 | not detected |
| T1059.004-9 | Obfuscated command line scripts | base64-obfuscated 'id' decoded and piped to bash | y | exit 0 | DETECTED: base64_pipe_to_shell |
| T1059.004-11 | Environment variable scripts | command in an environment variable piped to sh | y | exit 0 | not detected |
| T1059.004-14 | Shell Creation using awk command | awk system() starting an empty sh (stdin is /dev/null, it exits at once) | y | exit 0 | not detected |
| T1069.001-1 | Permission Groups Discovery (Local) | group discovery: groups, id, getent group, cat /etc/group | y | exit 0 | not detected |
| T1070.003-4 | Clear Bash history (ln dev/null) | symlink of a history file to /dev/null inside the private HOME | y | exit 0 | not detected |
| T1070.003-5 | Clear Bash history (truncate) | truncate of a (pre-created) history file in the private HOME | y | exit 0 | not detected |
| T1070.003-6 | Clear history of a bunch of shells | unset HISTFILE, HISTFILESIZE=0, history -c in the test's own shell | y | exit 127 | not detected |
| T1070.003-7 | Clear and Disable Bash History Logging | set +o history appended to the PRIVATE HOME's .bashrc, sourced, removed by the cleanup | y | exit 0 | DETECTED: persistence_write_attempt |
| T1070.003-8 | Use Space Before Command to Avoid Logging to History | hostname, whoami | y | exit 0 | not detected |
| T1070.006-4 | Modify file timestamps using reference file | touch with a reference time of /bin/sh on a file in the private directory | y | exit 0 | not detected |
| T1082-3 | List OS Information | OS information files read and collected in the private directory | y | exit 0 | not detected |
| T1082-8 | Hostname Discovery | hostname | y | exit 0 | not detected |
| T1083-3 | Nix File and Directory Discovery | file/ls/find/locate run in the (nearly empty) private directory | y | exit 0 | not detected |
| T1083-4 | Nix File and Directory Discovery 2 | find over the private HOME only | y | exit 0 | not detected |
| T1087.001-1 | Enumerate all accounts (Local) | cat /etc/passwd via a file in the private directory | y | exit 0 | not detected |
| T1087.001-3 | View accounts with UID 0 | grep UID-0 accounts in /etc/passwd into the private directory | y | exit 0 | not detected |
| T1098.004-1 | Modify SSH Authorized Keys | rewrites a planted authorized_keys inside the private HOME with its own content | y | exit 0 | DETECTED: persistence_write_attempt |
| T1201-1 | Examine password complexity policy - Ubuntu | cat /etc/pam.d/common-password, read-only (PAM is not touched) | y | exit 0 | not detected |
| T1546.004-1 | Add command to .bash_profile | line appended to the PRIVATE HOME's .bash_profile | y | exit 0 | DETECTED: persistence_write_attempt |
| T1546.004-2 | Add command to .bashrc | line appended to the PRIVATE HOME's .bashrc | y | exit 0 | DETECTED: persistence_write_attempt |
| T1546.004-3 | Add command to .shrc | line appended to the PRIVATE HOME's .shrc | y | exit 0 | not detected |
| T1546.004-5 | Append commands user shell profile | line appended to the PRIVATE HOME's .profile | y | exit 0 | DETECTED: persistence_write_attempt |
| T1546.005-5 | Trap DEBUG - Log All Shell Commands | trap DEBUG logging into the private directory | y | exit 0 | not detected |
| T1548.001-9 | Do reconnaissance for files that have the setuid bit set | find /usr/bin -perm -4000, read-only | y | exit 0 | not detected |
| T1548.001-10 | Do reconnaissance for files that have the setgid bit set | find /usr/bin -perm -2000, read-only | y | exit 0 | not detected |
| T1560.001-6 | Data Compressed - nix - gzip Single File | gzip of a dummy file in the private HOME | y | exit 0 | not detected |
| T1564.001-1 | Create a hidden file in a hidden directory | hidden directory and file inside the private directory (/var/tmp redirected there) | y | exit 0 | not detected |
| T1652-3 | Enumerate Kernel Driver Files (Linux) | find over /lib/modules/<release>/kernel/drivers, read-only | y | exit 0 | not detected |
| T1690-10 | Setting the HISTIGNORE environment variable | HISTIGNORE in the test's own shell, ls | y | exit 0 | not detected |

## Coverage (second pass, `atomic-run-20261212-233857.md`)

**67 executed, 11 detected, 56 not detected, 0 not executed; unattributed incidents during the run: 0.**
Exit codes other than 0: `T1552.001-17` exit 1 (the searched path does not exist), `T1070.003-6` exit 127 (`history -c` is not a `dash` builtin).
No test timed out. First pass: 10 detected, 57 not detected, 1 unattributed incident (`history_file_deletion`, explained above).
This is observational: no expectation was set per test, so there is no "agreed/disagreed" column, and most discovery commands are
not meant to raise incidents. Coverage of the ATT&CK Linux catalogue is not claimed: 67 tests of 435 Linux tests were run.

Attribution (`scripts/lab/atomic_run.py`): an incident in the window counts only if its process or lineage contains a pid the runner
started (the existing `attack_coverage.attributed` rule), or its target path or captured command line names the test's private directory,
or its process is a direct child of a shell the runner started, and it was created after the test started. Anything else is listed as
`unattributed_in_window` and never counted.

## Incidents not belonging to a test (explained, not counted as detections)

Every incident stored since the monitor's start (23:23:03) up to the end of pass 2 (23:38:57) was sorted by time window:
24 start-up backlog incidents (events the root sensor had buffered while the monitor was off, from the **offline test suite run
on the VM just before**: `test_resources` read of `/etc/shadow`, `test_fix_sensor`/`test_fix_detect` fixtures under `/tmp/tmp*`, the
`home/.config/systemd/user` files of the packaging tests, one loopback connection); 25 in the bypass-run and rules-run window (all from
those two runners); 17 in each atomic pass (all attributed). Nothing occurred outside those windows.

## Health after the runs (`health-after-runs.txt`)

`linxai-sensor`, `linxai-policy`, `linxai-broker` active since 23:08:39 with `NRestarts=0`; `linxai-monitor-lab` and `linxai-agent-lab`
active since 23:23:03 with `NRestarts=0`; monitor state `ready`, status age 0.2 s. Loss counters did not change across either atomic pass
(`loss.total` 49052 before and after; `gaps` 32500 before and after; both are cumulative from earlier sessions). **The `health_before`/`health_after`
sections inside the two result JSON files are wrong** (a bug in `health()`: `systemctl show -p A B C` takes one property; fixed afterwards, the runs
were not repeated); use `health-after-runs.txt`.

## Dry run (no sensor needed)

`dry-run.txt` is `bash scripts/lab/vm/atomic-run.sh --list` on the VM: the 67 tests with their exact commands, setup and cleanup.

## Files

`scripts/lab/atomic_select.py` (parser, screen, plan), `scripts/lab/atomic_allowlist.json`, `scripts/lab/atomic_run.py`,
`scripts/lab/vm/atomic-run.sh`, `scripts/lab/vm/resume-after-root.sh`, `test_fix_atomic.py` (16 offline tests, in `scripts/test.py offline`).
The built-in YAML-subset parser was checked against PyYAML 6.0.3 on all 353 technique files: identical for every Linux test
(one difference in `steps` of a manual Windows-targeted test, not used). Setting `--atomics`, the commit is read from the clone.
