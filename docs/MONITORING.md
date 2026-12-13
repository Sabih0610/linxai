# Independent capture and deterministic incidents

Gate D reuses ebpf/daemon.py and its three C probes. The deployed OS-interpreter
sensor is independent of the model, desktop and ordinary-user application agent.
The root sensor and user monitor have separate systemd unit templates; routine
installation does not enable them. Desktop Security reads the monitor's private
SQLite state and shows missing, degraded and stale capture explicitly.

The protected bootstrap verifies the immutable root-owned bundle before imports.
Its `sensor` component loads OS BCC only during explicitly deployed startup.
Root owner configuration controls the read-only local event socket. Clients verify
root peer credentials; the sensor independently checks peer UID. It accepts only
bounded poll/event lookups, never commands or raw event injection. A lifetime lock
prevents duplicate collectors. A four-entry socket backlog and absolute two-second
read deadline bound slow clients. Missing BCC/load failures become unavailable;
partial probe loads are cleaned up. No model/UI dependency is in either unit.

Kernel callbacks enqueue at most 1024 records; transport retains 2048 entries and
serves 32 at a time. Kernel lost samples, callback drops, buffer eviction, cursor
gaps, invalid records and stale capture are visible. Root event evidence retains
2000 private SQLite records. User monitoring retains 2000 events and 1000 incident
snapshots, with explicit eviction and degraded-storage behavior. Authoritative
response policy is not stored in this user-writable incident database.

Normalized evidence includes schema/version, host/boot identity, UID, PID, parent
when supplied, kernel monotonic time, group-leader process start time, target and
transport provenance. Missing identity is marked incomplete; PID/process name
alone is never a reusable process authorization key. The existing x86_64 syscall
wrapper exec argument handling was corrected; other architectures are unverified.
Kernel start-time reads and BCC attachment still require actual target compilation.

## Detection rules

`detect()` in security/events.py has 9 deterministic rules. An incident is
deterministic suspicion, not proof of malicious intent. Rules are checked in the
order below; the first match wins, so one event makes at most one incident.
Severity is `warning` unless the table says otherwise.

Some rules use procfs facts (security/procfacts.py). The monitor reads them only
for real-kernel events. It reads metadata only: fd links, the TCP inode tables,
`stat`, `status` and the executable's bytes. A PID whose start time does not match
the event gives no facts. Any read failure gives no facts, and the other rules
still run.

| # | Rule | Event kind | Fires when | Severity | Exclusions |
|---|---|---|---|---|---|
| 1 | `remote_shell_socket_stdio` | process_exec | A shell, interpreter or network tool (sh, bash, python, perl, nc, socat and others) starts with stdin/stdout/stderr on a TCP socket. The same holds if its parent is such a program with stdio on TCP. | critical | Terminals, pipes and SSH sessions do not use a TCP socket for stdio. |
| 2 | `masqueraded_tool_execution` | process_exec | The executable is byte-identical (size + SHA-256) to a known tool installed on this host (nc, ncat, socat, telnet, nmap, masscan, hydra, chisel, openssl and others) but runs under another name. | high | Running the tool under one of its own names does not fire. |
| 3 | `masqueraded_tool_connection` | network_connect | The same renamed-tool check, for the process making the connection. | high | As rule 2. |
| 4 | `persistence_write_attempt` | file_open | Open with write intent (write, create, truncate or append) of a persistence location: shell start-up files (.bashrc, .profile, .zshrc and others), `~/.ssh/authorized_keys`, cron, `/etc/systemd/system/`, user systemd and autostart folders, `/etc/profile.d/`, `/etc/init.d/`, `/etc/rc.local`, `/etc/ld.so.preload`, `/etc/environment`, `/etc/update-motd.d/`. | warning | Read-only opens never fire. For root (UID 0) only `/etc/ld.so.preload` and `authorized_keys` count, because package upgrades write the other system paths. |
| 5 | `sensitive_file_attempt` | file_open | A non-root account opens `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers` or a file under `/etc/sudoers.d/`. | warning | Root (UID 0) does not fire. A setuid-root program (effective UID 0, for example sudo checking the owner's password) is not a non-root credential read. |
| 6 | `temporary_executable_attempt` | process_exec | A program is executed from `/tmp/`, `/dev/shm/` or `/var/tmp/`. | warning | None. |
| 7 | `attack_tool_execution` | process_exec | The executed file name is a known offensive tool (nmap, masscan, hydra, john, hashcat, msfconsole, msfvenom, sqlmap, nikto, ncat, nc.traditional, socat, chisel, mimipenguin, linpeas.sh). | warning | Advisory: administrators may use some of these tools. |
| 8 | `shell_network_connection` | network_connect | A shell or raw network tool (sh, bash, dash, zsh, ksh, fish, nc variants, socat, telnet) makes a non-UDP outbound connection. | warning | UDP connects do not fire. |
| 9 | `unusual_connection_attempt` | network_connect | Any process connects to port 1337, 4444, 5554, 6666, 6667, 9999, 12345 or 31337. | warning | Other ports do not fire. |

### Adapted public rules (13 Dec 2026)

After the nine rules above, `detect()` tries rules adapted from the public Falco and Sigma rule sets.
They are data in `security/rules/falco.json` and `security/rules/sigma.json` (a closed grammar over typed
event fields; no expression language), each with its source project, original id and title, author,
licence name, source address, a modified flag and the ATT&CK technique. An incident they raise carries a
`rule_source` record, and `--explain` and the desktop incident detail print "Rule ... Based on ...".
Rules that extend a built-in list (offensive tools, network tools) raise `attack_tool_execution`; the
others have their own names (`web_account_command_execution`, `service_directory_execution`,
`sudoers_write`, `insmod_execution`, `doas_execution`, `scheduled_job_at`, `malware_callback_port`,
`ssh_unusual_port`, `bulk_data_removal_tool`). Information-only rules (`network_tool_observed`,
`user_management_tool`) raise no incident: the match is noted on the stored event (`advisory`). Every
adapted rule is advisory and selects no response. The list, attributions and licence status are in
`docs/THIRD_PARTY_RULES.md`. The Sigma licence text has not been read yet. The owner settings are `web_uids` in
`~/.linxai/monitor.json` (accounts a web server runs as; default `[33]`) and the command-line switch below.

### Detection gaps closed after the Atomic Red Team run (13 Dec 2026)

The ordinary-user run (`docs/evidence/atomic-red-team-2026-12-13/`) left these gaps. **These are built-in rules in
`security/events.py`, `security/monitor.py` and `security/discovery.py` (trusted, root-side code under `security/`): they take effect
only after the owner redeploys the monitor and sensor** (the monitor and `events.py` run as the ordinary user but are part of the
deployed package; `admit()` also runs in the root sensor). Evidence added later on 13 Dec 2026: the rules were reproduced on the lab VM as
the ordinary user and each fired as listed here (`docs/evidence/vm-verify-2026-12-13b/README.md`); BP-011 and BP-007's late mark were detected;
the Atomic Red Team count went from 11 to 13, then 21, then 23 of 67 tests (`docs/evidence/vm-verify-2026-12-13c/atomic-before-after.md`; run d in
`docs/evidence/atomic-red-team-2026-12-13/run-d-cf4f49d/`), with no unattributed incident from these rules (run d had one, the operator's own grep of /etc/sudoers) and no false
positive from them seen in those runs. The root side was redeployed as ccf475a and later the same day as cf4f49d. Four rules that one user could not trigger alone
(`ssh_unusual_port`, `malware_callback_port`, `web_account_command_execution`, `sudoers_write`) each raised an incident in an owner-run script
(`docs/evidence/rules-owner-run-2026-12-13/`).
Auto-response stays off; all of these are detection only.

| Rule | Severity | Fires when | Does NOT cover |
|---|---|---|---|
| `history_file_tampering` | warning | (a) a write open of a shell history file (`.bash_history`, `.zsh_history`, `.sh_history`, `.ksh_history`, `.zhistory`, `.history`, fish's `fish_history`) by a program that is not a shell and does not only append (`truncate`, `cat`, `tee`, `python`, an editor); the sensor now lets these write opens through `admit()`. (b) a command whose captured arguments overwrite or link away the file: `truncate`, `ln ... /dev/null`, `cp /dev/null`, `tee` (without `-a`), `dd of=`, `mv`/`install` onto it, or a one-line `sh -c` whose text redirects (`>`, `>\|`, not `>>`, not `2>`) into it. | A shell's own writes are never judged: bash saves history with `O_APPEND` (histappend) or `O_TRUNC` at exit, zsh and fish rewrite theirs, so an open by a shell is the normal case. Therefore `: > ~/.bash_history`, `echo > ~/.bash_history` and `cat /dev/null > ~/.bash_history` typed into a shell (the shell opens the file, comm `bash`/`sh`) are **not** detected; only the visible `sh -c` one-liner form is. Atomic T1070.003 "echo" and "cat dev/null" are therefore expected to stay undetected when run from a shell script; "truncate" and "ln dev/null" should now be seen. Opens whose path the sensor could not place are judged by their file-name tail. `rm`/`unlink`/`shred` stay with `history_file_deletion`. |
| `history_logging_disabled` | warning | The captured arguments of `sh/bash/dash/zsh/... -c` or `env` set `HISTFILE=/dev/null` (or empty), `HISTSIZE=0`, `HISTFILESIZE=0`, `HISTCONTROL=ignorespace/ignoreboth`, `HISTIGNORE=*`, or run `unset HISTFILE`, `set +o history`, `history -c`. | **Not observable:** these are shell built-ins; typed into an interactive shell, set in a script file, in `~/.bashrc` (the write is seen by `persistence_write_attempt`, the content is not) or as a `HISTFILE=/dev/null bash` prefix assignment (the environment is not in the captured arguments) they produce no exec and no event. Only six arguments of 256 bytes are captured, so a long command may be cut. A legitimate `HISTCONTROL=ignorespace` in a one-line `sh -c` fires. |
| `memfd_executable_attempt` | high | A program is executed whose kernel-resolved path starts with `/memfd:` (memfd_create then execveat; BP-011). | Container runtimes (runc re-executes itself from a memfd) match too; the 30-per-minute incident budget bounds a flood. Needs the kernel path (LSM exec record); the older tracepoint record has no path to judge (BP-008). |
| `setuid_file_sweep` | info (advisory on the stored event, **no incident**) | `find ... -perm -4000 / /4000 / -2000 / -u=s` and similar set-uid/set-gid searches. | Reads and `ls -l` pipelines are not seen. |
| `discovery_burst` | low (advisory incident, response `advisory`) | Six different discovery programs (whoami, id, uname, ps, ss, lsmod, hostname, uptime, ip, getent, env, `find -perm -4000`, `sudo -l`, `docker ps` and others, see `security/discovery.py`) are started by the same non-root parent process within 60 seconds. One advisory per parent per window; memory is bounded (512 parents, 16 tool names each). | Shell built-ins and `cat /etc/passwd` are not exec events, so a discovery done that way does not count. Root is never counted. A login script or an installer that runs six of these raises it too (it is a hint, not an intrusion). Tools spread over several parents or over more than a minute do not count. A single discovery command is never reported, by design: about 40 of the 56 undetected atomics are plain discovery and a rule per command would bury real incidents. |

### Argument-shape rules (13 Dec 2026, second pass over Atomic run d)

Run d detected 23 of 67 and missed 44. Most misses are single ordinary commands (whoami, ps, hostname, ls, locale, date, systemctl list) that stay
unreported one by one, because reporting them would bury an operator in false alarms; a burst of them is `discovery_burst`. Seven misses show a specific,
uncommon, attack-shaped argument structure and now have a rule each. They are in `security/events.py` (`argv_shape`), run in the **user-level monitor only**
(they judge the exec record's program and captured arguments, which the root sensor already delivers; `admit()` keeps every exec record), so they need
**no root redeploy and no change under `ebpf/`**. Low rules are advisory incidents (severity `low`, response `advisory`: the response worker never acts
on them); nothing is stored as a policy and nothing is blocked. Matches use the program name plus the argument shape, never a bare word, at most six
arguments of 256 bytes. Unit tests: `test_fix_detect7.py` (a positive case from the Atomic test and at least five benign near-misses per rule).

| Rule | Severity | Fires when | Does NOT cover / known benign use |
|---|---|---|---|
| `credential_store_search` | low | `find`, `locate`, `plocate`, `mlocate`, `fd` with a start path inside `.oci`, `.aws`, `.azure` or `.config/gcloud`, or a name pattern `*.kdbx`, `*.kdb`, `*.ppk`, `.git-credentials`, `.netrc`, `.pgpass`, `.s3cfg` (T1552.001-17, T1555.005-5). | A cache directory below a credential directory is housekeeping and does not fire. `id_rsa`/`id_ed25519` name searches stay with the adapted rule `private_key_or_password_search`. A user looking for their own KeePass file fires it (hence low). A `cat` of the file is a file open, not this rule; `grep -r` searches are not covered. |
| `database_history_read` | low | `cat`, `less`, `more`, `head`, `tail`, `tac`, `grep`, `strings`, `cp`, `scp`, `base64`, `xxd` and similar named with `.mysql_history`, `.mariadb_history`, `.psql_history`, `.sqlite_history`, `.rediscli_history`, `.dbshell`, `mongosh_repl_history`, `cql_history` (T1552.003-4). | A database administrator reading their own history fires it (hence low). Editors, `ls`, `rm` and the database clients themselves do not. A read by a shell redirect is not an exec. |
| `shell_spawn_escape` | warning | `awk`/`gawk`/`mawk` `system("/bin/sh")`, `python* pty.spawn("/bin/bash")` or `os.system/popen/exec*` of a bare shell, `perl`/`ruby`/`lua`/`php`/`node` `exec`/`system`/`os.execute`/`spawn` of a bare shell, `find -exec /bin/sh [-p] \;` (T1059.004-14). | Only a shell with no script argument counts (`system("bash build.sh")`, `-exec sh -c ...`, `-exec sh {}` are ordinary). Escapes from `vim`, `less`, `man`, `git` and others are not covered. Administrators upgrading a TTY with `pty.spawn("/bin/bash")` fire it. |
| `shell_command_logging_trap` | warning | `sh -c`/`bash -c` whose text contains `trap '...$BASH_COMMAND...' DEBUG` (T1546.005-5). | `trap ... ERR`/`EXIT` and a DEBUG trap that does not use `BASH_COMMAND` do not fire. A trap typed into an interactive shell, or set in a script file or `.bashrc` (the write is seen by `persistence_write_attempt`), has no exec; a trap that calls a function is not matched. |
| `timestamp_copied_from_system_file` | low | `touch -r FILE` / `--reference=FILE` (also in a bundle such as `-acmr`) where FILE is under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin` (T1070.006-4). | `touch -r` with a local reference file (build and packaging tools), `-d`, `-t` and `touch -c` do not fire. `touch -r /etc/passwd f` and `touch -d` timestomping are not covered. |
| `security_software_discovery` | low | `grep`, `egrep`, `fgrep`, `pgrep`, `pidof`, `rg` whose arguments name at least three known security products (falcond, nessusd, cbagentd, osqueryd, filebeat, auditbeat, wazuh-agent, clamd, sysmon, suricata and others, see `SECURITY_AGENTS`) from at least two vendors (T1518.001-4). | One or two names, or three names of one vendor (`pgrep filebeat\|auditbeat\|packetbeat`), do not fire. `ps` and `systemctl` listings are not covered. |
| `script_with_media_name` | low | `sh`/`bash`/`dash`/`zsh`/`ksh` or `python*`/`perl*`/`ruby*` given as first file argument a name ending `.png .jpg .jpeg .gif .bmp .ico .webp .tif .pdf .mp3 .mp4 .wav .avi .mov .mkv .doc .docx .xls .xlsx .ppt .pptx` (T1036.008-1). | Not with `-c`, `-e`, `-m`; `.txt`, `.zip` and `.svg` are excluded (scripts are legitimately named so). Output redirects and scripts read from standard input are not seen. |

Misses left deliberately unreported, one reason each: T1140-5 base64 decoding (certificates, Kubernetes secrets and tokens use it daily; the pipe-to-shell form is `base64_pipe_to_shell`);
T1560.001-6 gzip of one file (the most ordinary command there is); T1003.008-3, T1087.001-1/-3, T1201-1/-5 `cat`/`grep` of world-readable `/etc/passwd`, `/etc/group`,
`login.defs`, `pam.d` (audit tooling and CIS checks do exactly this; reads of `/etc/shadow` are `sensitive_file_attempt`); T1564.001-1 hidden directory and file (`mkdir .config` is
everyday and the file write is a shell built-in with no exec); T1059.004-5 a shell running a `mktemp` file and T1059.004-11 `echo $ART | sh` (installers use `mktemp` then `sh`; a bare `sh` reading standard
input shows no argument to judge); T1059.004-8 a shell loop; T1548.001-9/-10 set-uid sweeps (decided earlier: an information note on the stored event, no incident, see `setuid_file_sweep` above, and a
counting tool for `discovery_burst`); and every single discovery command (T1033-2, T1049-4, T1057-1, T1069.001-1, T1070.003-8, T1082-3/-8/-12/-25, T1083-3/-4/-8, T1087.001-1/-3/-6, T1124-3,
T1614.001-3/-4, T1652-2/-3, T1007-3/-8, T1059.004-6/-7/-13).

Rule 4 (`persistence_write_attempt`) now also covers `~/.shrc`, `.zshenv`, `.zlogin`, `.zlogout`, `.kshrc`, `.cshrc`, `.tcshrc`, `.login`,
`.bash_logout` and `~/.config/fish/config.fish` (it already covered `.bashrc`, `.bash_profile`, `.bash_login`, `.profile`, `.zshrc`,
`.zprofile`). The kernel LSM hook's own name list (`ebpf/daemon.py WATCH_NAMES`) was **not** changed: the open tracepoint path, which
`admit()` filters, delivers these opens, and the LSM path stays an additional source for the older names.

**BP-007 cross-batch ordering (monitor).** A connect of a copied shell whose exec record (the one carrying the kernel's `exe_shell: size`
mark) is read in a later batch used to be judged with no mark and never again. The monitor now keeps connects that raised no incident for
10 seconds (at most 256, oldest dropped, TCP kernel connects of non-shell names only) and judges them again when the mark of their
process arrives; such an incident carries `late_mark: true`. A mark that arrives after 10 seconds is not applied.

### Command-line capture (13 Dec 2026)

Twelve more adapted rules (`download_exec_from_temp`, `credential_file_copy_from_temp`, `miner_command_line`,
`history_file_deletion`, `log_clearing_command`, `ufw_disable`, `base64_pipe_to_shell`,
`wget_download_to_temp`, `dd_process_memory_write`, `immutable_attribute_removed`,
`setuid_capability_set`, `private_key_or_password_search`) read the command line of a program start. They
are detection only: no response, no blocking. A rule that needs the command line does nothing for an
event that has none, so with capture off or unavailable these twelve are silent and the other rules are unchanged.

**How it is captured.** The execve probe copies the first 6 arguments, 256 bytes each (commit cf4f49d, **deployed on the lab VM on 13 December**; the
verifier accepted both execve programs, `docs/evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`). With the earlier 96-byte slots a
long `sh -c` line was cut before its pipe; Atomic T1059.004-9 and T1690-5 were missed for that reason and are detected on cf4f49d (run d). The probe copies the first 6 arguments beside the
file name (unrolled, constant sizes, no loop; an argument that filled its slot, or an argument past the
sixth, is marked truncated). The copy is off in the kernel until the loader sets `execve_args_on[0]`,
which it does only while capture is allowed. If the verifier refuses the current probe, the loader falls
back to the verified baseline probe, which copies no arguments; the sensor then supplements from
`/proc/<pid>/cmdline` (root, at most 100 reads a second; accepted only when the process start time matches
and argument 0 names the executed program), and marks such events `args_source: "proc"` because the process
may have changed its own command line by then. The sensor report lists the hook `execve_args` when the
kernel copy is active; `variants.execve` says which probe runs.

**Masking (security/cmdline.py).** Applied in the sensor before a record exists outside the kernel ring and
again when the monitor normalizes it (idempotent). Masked as `<masked>`: the value after `-p` (unless the
program uses `-p` for something else, such as mkdir, ssh, cp, mysql's attached `-pVALUE` is masked),
`--password`, `--passwd`, `--token`, `--secret`, `--key`, `--api-key` and similar flags, in both
`--flag value` and `--flag=value` form; the password of `curl -u user:pass`; the value of a
secret-looking `NAME=value` (also inside a longer string, as in `sh -c 'export TOKEN=...'`); the credentials
in a URL (`https://user:pass@host`); `Authorization`/`Bearer`/`X-Api-Key` header values; and any string of at
least 24 characters with high entropy that is not a path. Bounds: 8 arguments, 256 characters each, 1024 in
all; control characters are written `\xNN`. Raw arguments are never written to the sensor log, the event
store or the ledger. Command-line text is untrusted evidence: it is displayed escaped and no policy or
response reads it.

**What masking does not catch.** A short secret with no flag, name or URL around it (`tool hunter2`); a
secret passed on stdin, in the environment or in a file; a secret split across arguments; a flag the list
does not know (`--pw`); a high-entropy string under 24 characters or one that starts with `/`; any
argument past the sixth or beyond its first 95 bytes (those bytes are never captured, so they cannot leak,
but a rule cannot see them either). The command line of a program may itself reveal what a user typed; if that
is not acceptable on a host, turn capture off.

**Owner switches.** Both default to on; capture reads nothing while either is off.

* Root sensor, `/etc/linxai/broker.json`: `"capture_command_lines": false` stops the kernel copy and the
  `/proc` supplement. Any value other than a true boolean (a missing key means true) is treated as off.
* Monitor, `~/.linxai/monitor.json` (an ordinary file you own, not writable by group or others, under 4 KiB):
  `{"capture_command_lines": false}` removes the command line from every event before it is stored or judged.
  Only an explicit `false` turns it off.

Restart the sensor or the monitor after editing. The root-side value decides what the kernel copies; the
monitor-side value only ever reduces what is kept. The change takes effect on the next start of each service.

What masking does not catch is not a new route to anything privileged: an argument cannot select a response
and `security/kernel.py`, the broker and the response policies are unchanged.

Paths are canonicalized first, so `/tmp//x` or `/etc/./shadow` cannot step around
a rule. An IPv4-mapped IPv6 destination (`::ffff:a.b.c.d`) is judged as its IPv4
address. Before queuing, the sensor drops file opens that no rule can use and
connects without a real port.

Current probes observe syscall entry, so return/outcome is explicitly unknown.
Observation is not prevention: capture is not prevention, and an incident does
not block anything. Model output and event text cannot mutate the system through
the detector.

## Learned anomalies (advisory)

security/lake.py keeps a local per-account behaviour baseline. `score()` runs only
for real-kernel events that matched no rule, once the account has at least 200
events of that kind. It flags a behaviour key the account has never shown when
that key is rare enough (at least 6 bits). The result is an `anomaly` record with
severity `info`. Anomalies are never incidents and never response triggers. They
do not enter approval digests and grant no authority. Training excludes simulated
events, incomplete kernel identity and events that matched a rule. Nothing leaves
the host.

The ordinary-user monitor polls independently, validates bounded records,
deduplicates event IDs, preserves cursor/epoch and records state. UI closure and a
blocked model do not stop this path. Process supervision/readiness and kernel event
loss need real target evidence; deterministic thread tests are not that evidence.

Build a reviewed protected archive with scripts/package_trusted.py. Root extraction,
OS BCC packages/headers, service configuration and target hook access are separate
deployment/acceptance procedures. Never run root imports from the app's wheel or
user-owned checkout. Existing /opt units remain historical and are not installed.
Use the new deployment/linxai-sensor.service and user linxai-monitor.service only
after reviewing the actual target's privileges and paths. Sensor unit capability
reduction/hardening must be tested against BCC on that kernel before release;
the current template is an isolated-lab deployment input, not hardened acceptance.

```sh
# Ordinary-user deterministic checks; never attaches BPF:
.venv/bin/python -B -m unittest test_security_monitor -v
# Prepared isolated target, real sensor and monitor already running:
LINXAI_TEST_KERNEL=1 .venv/bin/python -B scripts/accept_monitor.py
```

The target runner executes a harmless owned temporary script and attempts to open
/etc/shadow without reading credentials. It requires real captured identities and
the correlated independently produced incident. It never installs/enables hooks
or changes permissions on host paths. Current WSL has no BCC/systemd and cannot
supply this acceptance; default invocation reports pending (exit 3).

Requirement coverage: original 30–44, 58–60, 65, 67–70 advance partially. Prevention
item 45 and adaptive policies are E; measured overhead/performance remain H. The
model/UI absence test uses a simulated event adapter and is labelled accordingly.

Sources: [BCC callback and perf-buffer contracts](https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md),
[BCC process start-time example](https://github.com/iovisor/bcc/blob/master/tools/exitsnoop.py).
