# Public Linux detection rule sources: what LINxAI could use

Status: research only, 12 December 2026. No product code was changed and nothing from the sources was copied into this repository. Companion data: [`detection_rule_sources.json`](detection_rule_sources.json) (one record per rule, 268 records, same verdicts as the tables below).

## 0. Summary and method

* **Falco** (stable + incubating, 57 rules): 35 apply to a host, 22 are container/Kubernetes only. Of the 35: **5 covered**, **7 portable**, **23 need new telemetry**.
* **Sigma Linux** (211 rule files under `rules/linux/`): 189 are in the four requested categories (process creation 123, file events 8, network connections 5, auditd 53); the other 22 (`builtin`: syslog, sshd, cron, vsftpd, ClamAV, Guacamole and shell-history log rules) were not assessed. Of the 189: **14 covered**, **32 portable**, **143 need new telemetry**.
* The single biggest gap is the **command line**. LINxAI's sensor records the executed file name but no arguments, so 120 of the 166 rules that need new telemetry need `ARGV`. Most of Sigma's Linux process-creation set is command-line matching.
* The second gap is **file events outside the current allow-list**, mostly a user-space filter change rather than a new kernel hook.
* "Covered" means *a LINxAI rule with the same intent exists in the code*. It does not mean verified: the 12 Dec VM run (`docs/evidence/vm-verify-2026-12-12/README.md`) missed relative-path execution from `/tmp` (step 3b), reported the wrong path for `cd /etc && cat shadow` (3a) and missed a renamed shell with a loopback socket (3c), so `temporary_executable_attempt`, `sensitive_file_attempt` and `masqueraded_tool_*` have known defects that carry over to every rule marked covered by them.

Verdicts used in the tables:

| Verdict | Meaning |
|---|---|
| covered | An existing LINxAI rule (named) detects the same behaviour. "Behavioural" means it sees the effect, not the command text the source rule matches. |
| portable | Every field the rule needs is in the events the monitor receives today (including the sensor's current `admit()` allow-list). A new LINxAI rule is enough. "partial" = only some branches of the source rule are portable; the note says which. |
| needs telemetry | A field, system call or hook the sensor does not produce or does not forward. The missing item is named (codes in section 3). |
| excluded | Container or Kubernetes only. |

### What was read, and what was not

* Falco: `falcosecurity/rules` at commit `e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428` (shallow clone, commit dated 2026-10-19 by `git log`). `rules/falco_rules.yaml` (25 rules, all tagged `maturity_stable`) and `rules/falco-incubating_rules.yaml` (32 rules, all `maturity_incubating`) were read: name, description, condition (first 700 characters; three conditions were longer, *Read sensitive file untrusted*, *Run shell untrusted* and *Change thread namespace*, and the unread tail is their program-exception lists) and tags for every rule. Macros and lists were read only for the ones named in conditions where a verdict depended on them (sensitive files, network tools, shell config files, UDP and SSH ports, user-management binaries, data-removal commands, proc/syscall macros). `falco-sandbox_rules.yaml` (39 rules) was **not** assessed: the brief limits "default" to stable and incubating.
* Sigma: `SigmaHQ/sigma` at commit `97a340da810a1dc0a0f937caf462c912a9923528` (shallow clone, dated 2026-12-10). The Windows checkout of this clone reported an error (git suggested `git restore --source=HEAD :/`) and `git status` listed 5,625 tracked paths as missing from the working tree; all 211 tracked files under `rules/linux/` are present (checked against `git ls-tree`), and nothing else was needed except `LICENSE` and `README.md`. For every rule in the four requested categories (189) the title, id, status, level, ATT&CK tags, log source and the detection block were read through a text extractor that truncated long blocks at 300 to 450 characters; in each truncated case the visible part already showed a command-line condition, so no verdict rests on unread text. `falsepositives` and `references` were not read. For the 22 `builtin` rules only title, id, status and tags were read.
* Nothing from either repository was executed. Rule files were read as text only. No rule text was copied into the repository; the tables use the rule names and short paraphrases.
* LINxAI side: `security/events.py`, `security/monitor.py`, `security/procfacts.py`, `security/exfil.py`, `security/sensor.py` (capture path), `security/lineage.py`, `security/lake.py` (feature key), `security/enforce.c` (hook list only), `ebpf/daemon.py`, `ebpf/probes/{execve,connect,openat}.c` and the 12 Dec VM README. The sensor behaviour below is from reading code; nothing was run, and the VM was not used. Another session is adding kernel hooks to `ebpf/` and `security/`; this inventory describes commit `49ed06f` of this branch.

## 1. Event inventory: what LINxAI collects today

### 1.1 Kernel probes (`ebpf/probes/*.c`, loaded by `ebpf/daemon.py`)

All hooks are entry observations: no return value, so a failed `open` or `connect` looks the same as a successful one. The execve and connect probes read x86_64 syscall-wrapper registers, so they are x86_64 only. "Current" variants add the 11 Dec hooks; if one does not compile the daemon falls back to the "baseline" variant (8 Dec) without them.

| Event | Hook(s) | Fields the probe sends |
|---|---|---|
| exec | kprobe `__x64_sys_execve`; kprobe `__x64_sys_execveat` (current variant, optional) | `monotonic_ns`, `start_ns` (group leader start time; boottime clock in the current variant), `pid` (tgid), `ppid` (real parent tgid), `uid` (low 32 bits of `uid_gid`, the real uid), `comm` (16 bytes), `filename` (first 128 bytes of the path argument as typed; `execveat` takes the second argument) |
| connect | kprobe `__x64_sys_connect` (protocol unknown); kprobes `tcp_v4_connect`, `tcp_v6_connect` (TCP); datagram kprobes `ip4_datagram_connect`, `__ip4_datagram_connect`, `ip6_datagram_connect`, `__ip6_datagram_connect` (protocol from `sk->sk_protocol`, current variant, wherever the symbol exists) | `protocol`, `monotonic_ns`, `start_ns`, `pid`, `uid`, `comm`, `family`, `dest_ip` (IPv4) or `dest_ip6` (16 bytes), `dest_port`. No source address or port, no result |
| open | tracepoints `syscalls:sys_enter_openat`; also `sys_enter_open` and `sys_enter_openat2` (current variant) | `monotonic_ns`, `start_ns`, `pid`, `uid`, `comm`, `filename` (128 bytes as typed), `flags`, `dfd` (current variant; -100 for `open`). No ppid |

In-kernel open filter: a name starting with `/etc/shadow`, `/etc/sudoers`, `/proc/keys`, or containing `id_rsa` or `authorized_keys`, is always sent. Names starting with `/proc` (except `/proc/<pid>/root/` and `/cwd/` in the current variant), `/sys`, `/usr/lib`, `/usr/share`, `/lib`, `/snap`, or containing `/.cache/` or `/locale`, are dropped in the kernel. Everything else is sent. Each probe has its own BPF ring buffer (64, 64 and 256 pages) and a per-CPU drop counter that is reported as kernel loss.

### 1.2 What the sensor forwards (`ebpf/daemon.py`, `security/sensor.py`, `security/events.admit`)

* The root sensor runs the daemon's decoder with `filter_noise=False`, so the daemon's own noise lists (noise process names, `.so`/`.conf` extensions, loopback) are **not** applied there; they apply only to the standalone legacy daemon.
* `admit()` is the allow-list in front of the sensor queue. **exec**: all kept. **open**: kept only if the path is *watched* (`/etc/shadow`, `/etc/sudoers`, `/etc/gshadow`, anything under `/etc/sudoers.d/`) or the open has write intent (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`) and the path is a *persistence target* (section 1.5). **connect**: kept only for family IPv4/IPv6 (or unknown) and a non-zero port, so `AF_UNIX` is dropped.
* Exec and open names are resolved against procfs where they are not plain absolute paths (`resolve_path`), giving `path_how` = `cwd`, `parent_cwd`, `dirfd`, `proc_link`, `exe`, `truncated` or `unresolved`. A name of 127 bytes is treated as cut.
* `ConnectCoalescer` merges the syscall-level and transport-level records of one connect into one (marking a lone syscall record `syscall_only`).

### 1.3 Normalized event (`security/events.normalize`)

| Field | Meaning | Present for |
|---|---|---|
| `schema`, `id`, `host`, `boot` | identity and boot id | all |
| `kind` | `process_exec`, `network_connect`, `file_open` (the only three kinds) | all |
| `uid`, `pid`, `ppid`, `start_ns`, `subject`, `start_clock` | real uid, tgid, parent tgid (**0 for open and connect**, the probes do not send it), start time, SHA-256 identity of host:boot:uid:pid:start | all |
| `process` | `comm`, at most 15 characters | all |
| `monotonic_ns`, `received_ns`, `received_boottime_ns` | kernel and receive times | all |
| `protocol` | `tcp`, `udp` or `unknown` | connect |
| `target.address`, `target.port` | destination (IPv4-mapped IPv6 folded to IPv4) | connect |
| `target.path`, `target.resolution`, `target.typed` | path to judge, how it was placed, the name as typed if different | exec, open |
| `target.write` | boolean from the open flags; the raw flags are not kept | open |
| `syscall_only` | transport twin missing | connect |
| `source`, `identity_quality`, `result` | `kernel` or `simulated`; fixed text "entry_observation; syscall outcome unknown" | all |

### 1.4 Added by the monitor (`security/monitor.py`, `procfacts.py`, `lineage.py`)

The monitor runs as the ordinary account, so procfs reads work only for that account's processes.

* `facts` (exec and connect events, and watched file opens): `stdio_tcp` (`self` or `parent`: stdio on a TCP socket), `tool_identity` (executable byte-identical, size + SHA-256, to a known tool or shell under another name), `shell_exe` (shell by executable name or content), `resolved_path`, `privileged` (open by a process whose effective uid is 0). Command lines, memory and environment are deliberately never read.
* `lineage` on an incident: up to 8 ancestors from procfs at processing time, each `pid`, `comm`, `uid`, `start_ticks`; only the first hop is bound by start time. It is evidence on an incident, not an input to rules.
* `exfil.Correlator`: remembers watched-file reads and exec parent links for 60 s and raises `possible_data_exfiltration` for a related outbound connection to a non-private address. Advisory only.
* `lake` (baseline): per account and kind a generalized key (protocol/scope/port for connects, path with temp prefixes collapsed otherwise); rare keys become advisory anomalies. Not a rule source.
* Separate from detection: `security/enforce.c` is the BPF LSM policy with hooks `socket_connect` and `socket_sendmsg` and a scoped, expiring IPv4 TCP deny map. It produces no events for this inventory.

### 1.5 Existing detection rules (`security/events.detect`)

Evaluated in this order; the first match wins.

| Rule | Severity | Fires when |
|---|---|---|
| `remote_shell_socket_stdio` | critical | exec of a shell or interpreter whose (or whose parent's) stdin/stdout/stderr is a TCP socket |
| `masqueraded_tool_execution`, `masqueraded_tool_connection` | high | executable identical to a known tool or shell but run under another name |
| `persistence_write_attempt` | warning | write-intent open of `~/.ssh/authorized_keys(2)`, `~/.bashrc`, `.bash_profile`, `.bash_login`, `.profile`, `.zshrc`, `.zprofile`, `/etc/cron*`, `/var/spool/cron/`, `/etc/systemd/system/`, `/etc/profile.d/`, `/etc/init.d/`, `/etc/rc.local`, `/etc/ld.so.preload`, `/etc/environment`, `/etc/update-motd.d/`, `~/.config/systemd/user/`, `~/.config/autostart/`, `~/.local/share/systemd/user/`. For uid 0 only `/etc/ld.so.preload` and authorized_keys |
| `sensitive_file_attempt` | warning | open of `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*` by a non-root uid whose effective uid is not 0 |
| `temporary_executable_attempt` | warning | exec of a path under `/tmp/`, `/dev/shm/`, `/var/tmp/` |
| `attack_tool_execution` | warning | exec basename in nmap, masscan, hydra, john, hashcat, msfconsole, msfvenom, sqlmap, nikto, ncat, nc.traditional, socat, chisel, mimipenguin, linpeas.sh |
| `shell_network_connection` | warning | TCP connect by a process named sh, bash, dash, zsh, ksh, fish, nc, ncat, netcat, nc.openbsd, nc.traditional, socat, telnet, or whose executable is a shell |
| `unusual_connection_attempt` | warning | connect to port 1337, 4444, 5554, 6666, 6667, 9999, 12345 or 31337 |
| `possible_data_exfiltration` | warning | correlation described in 1.4 |

### 1.6 What the monitor cannot see today

Command line and environment of any process; effective uid, gid, login uid, tty; the parent's executable or command line (only `ppid`); the current directory at exec time; the result of any call; bytes, source address, `bind`, `listen`, `accept`, `sendto`/`sendmsg` on unconnected sockets, DNS names; reads, writes, closes, `unlink`, `rename`, `chmod`, `chown`, `symlink`, `link`, `mkdir`, `mount`; `setuid`, `ptrace`, `bpf`, `setns`, `unshare`, module loads, `memfd_create`; container, cgroup and namespace identity; service state changes; log files. Open events for all paths outside the allow-list in 1.2.

## 2. Rule sorting

### 2.1 Falco: default Linux host rules (stable and incubating)

Source: `falcosecurity/rules` `e7b066bf`. Author given in the repository: The Falco Authors. Rule files carry `SPDX-License-Identifier: Apache-2.0`. ATT&CK codes are the ones in the rule's `tags`.

| # | Rule (maturity) | What it detects | ATT&CK | Verdict | Fields mapped / missing telemetry |
|---|---|---|---|---|---|
| 1 | Directory traversal monitored file read (stable) | Open of /etc or ssh files through a ../ path | T1555 | needs telemetry | Needs reads of /etc/* and ~/.ssh/*; the typed name (target.typed) is kept only for opens that pass admit(). Missing: `FILEWIDE`. |
| 2 | Read sensitive file trusted after startup (stable) | Server process reads a credential file after start-up | T1555 | portable (partial) | file_open on /etc/shadow, /etc/gshadow, /etc/sudoers, /etc/sudoers.d/ (watched list); process age from start_ns vs monotonic_ns; server list on comm. /etc/pam.conf, /etc/pam.d/, pwquality.conf are not delivered today. |
| 3 | Read sensitive file untrusted (stable) | Untrusted program reads a credential file | T1555 | covered: `sensitive_file_attempt` | sensitive_file_attempt (non-root, not set-uid; /etc/shadow, /etc/gshadow, /etc/sudoers, /etc/sudoers.d/). Falco also lists /etc/pam.conf, /etc/pam.d/, pwquality.conf, which LINxAI does not watch; Falco's long program exceptions have no LINxAI equivalent. |
| 4 | Run shell untrusted (stable) | Shell spawned below a server process | T1059.004 | needs telemetry | Needs the parent's name (web/db/mail servers). Missing: `PARENT`. |
| 5 | System user interactive (stable) | System account starts processes from a login session | T1059 | needs telemetry | uid maps to a user name in user space; 'interactive' needs ancestors sshd/login. Missing: `PARENT`. |
| 6 | Search Private Keys or Passwords (stable) | grep/find for private keys or passwords | T1552.001 | needs telemetry | grep/find arguments. Missing: `ARGV`. |
| 7 | Clear Log Activities (stable) | Log file truncated | T1070 | needs telemetry | Writes under /var/log with O_TRUNC; normalize() keeps only a write boolean. Missing: `FILEWIDE`. |
| 8 | Remove Bulk Data from Disk (stable) | shred / mkfs run | T1485 | portable | process_exec target.path basename shred, mkfs, mke2fs (mkfs.* variants need a prefix match). |
| 9 | Create Symlink Over Sensitive Files (stable) | Symlink created over a sensitive file | T1555 | needs telemetry | symlink/symlinkat target and link. Missing: `LINKS`. |
| 10 | Create Hardlink Over Sensitive Files (stable) | Hard link to a sensitive file | T1555 | needs telemetry | link/linkat old and new path. Missing: `LINKS`. |
| 11 | PTRACE attached to process (stable) | ptrace attach/inject into a process | T1055.008 | needs telemetry | ptrace request type. Missing: `PTRACE`. |
| 12 | PTRACE anti-debug attempt (stable) | Process asks to be traced by nobody | T1622 | needs telemetry | ptrace(PTRACE_TRACEME). Missing: `PTRACE`. |
| 13 | Find AWS Credentials (stable) | Search for AWS credential files | T1552 | needs telemetry | grep/find arguments. Missing: `ARGV`. |
| 14 | Execution from /dev/shm (stable) | Binary or script executed from /dev/shm | T1059.004 | covered: `temporary_executable_attempt` | temporary_executable_attempt (exec path under /dev/shm/). The rule's argument branches (sh -c /dev/shm/x) need ARGV. |
| 15 | Disallowed SSH Connection Non Standard Port (stable) | Outbound ssh to a web/DNS/backdoor port | T1059 | portable | network_connect: process (comm) ssh, protocol tcp, target.port in 80, 8080, 88, 443, 8443, 53, 4444, external address (events.external). |
| 16 | Fileless execution via memfd_create (stable) | Binary executed from a memfd | T1620 | needs telemetry | execveat is hooked and an empty name is resolved through /proc/<pid>/exe (path_how 'exe'), but nothing says the image is a memfd; not tested. Missing: `MEMFD`. |
| 17 | Modify Shell Configuration File (incubating) | Shell start-up file modified | T1546.004 | covered: `persistence_write_attempt` | persistence_write_attempt (~/.bashrc, .bash_profile, .bash_login, .profile, .zshrc, .zprofile, /etc/profile.d/). Not covered: /etc/profile, /etc/bashrc, .bash_logout, csh files; root writes are exempt except ld.so.preload and authorized_keys. |
| 18 | Modify Python Startup Hook File (incubating) | Python .pth / sitecustomize modified | T1546.018 | needs telemetry | Writes to *.pth in site-packages and sitecustomize.py. Missing: `FILEWIDE`. |
| 19 | Schedule Cron Jobs (incubating) | Cron job created or crontab run | T1053.003 | covered: `persistence_write_attempt` | persistence_write_attempt (/etc/cron*, /var/spool/cron/; non-root writers). The `crontab` execution branch is portable from process_exec. |
| 20 | Read ssh information (incubating) | ssh directory read by a non-ssh program | T1005 | needs telemetry | Reads under ~/.ssh other than the id_rsa / authorized_keys names the probe always emits. Missing: `FILEWIDE`. |
| 21 | DB program spawned process (incubating) | Database server starts a child process | T1190 | needs telemetry | Needs the parent to be mysqld/postgres/sqlplus. Missing: `PARENT`. |
| 22 | Change thread namespace (incubating) | setns() called | T1611 | needs telemetry | setns(). Missing: `SETNS`. |
| 23 | System procs network activity (incubating) | System binary makes network connections | T1059 | portable (partial) | network_connect where comm is a coreutils or user-management binary, or a shell, to a non-loopback address. accept/listen (inbound) are not hooked. |
| 24 | Program run with disallowed http proxy env (incubating) | curl/wget run with HTTP_PROXY set | T1204 | needs telemetry | HTTP_PROXY in the environment of curl/wget. Missing: `ENV`. |
| 25 | Unexpected UDP Traffic (incubating) | UDP to an unexpected port | TA0011 | portable (partial) | network_connect protocol udp, target.port not in the expected list. Only connect() on a UDP socket is seen; sendto() on an unconnected socket (typical DNS) is not. High volume. |
| 26 | Non sudo setuid (incubating) | Account switch by setuid outside sudo/su | T1548.001 | needs telemetry | setuid() family. Missing: `SETUID`. |
| 27 | User mgmt binaries (incubating) | Account-management program run | T1098 | portable (partial) | process_exec of login/passwd/shadow-utils binaries (useradd, usermod, chpasswd...). The exceptions on parent name and command line (cron, systemd, `passwd -S`) cannot be applied. |
| 28 | Create files below dev (incubating) | File created below /dev | T1543 | needs telemetry | Creates under /dev (O_CREAT); the sensor's admit() drops them. Missing: `FILEWIDE`. |
| 29 | Launch Suspicious Network Tool on Host (incubating) | Network tool executed on the host | T1059 | portable | process_exec basename nc, ncat, netcat, nmap, dig, tcpdump, tshark, ngrep, telnet, mitmproxy, socat, zmap. attack_tool_execution already covers nmap, ncat, nc.traditional, socat (not nc, netcat, dig, tcpdump, tshark, ngrep, telnet, mitmproxy, zmap). |
| 30 | Delete or rename shell history (incubating) | Shell history deleted, renamed or truncated | T1070 | needs telemetry | rename/unlink of history files and O_TRUNC opens. Missing: `RENAME`, `FILEWIDE`. |
| 31 | Set Setuid or Setgid bit (incubating) | chmod sets the setuid/setgid bit | T1548.001 | needs telemetry | chmod mode bits. Missing: `CHMOD`. |
| 32 | Adding ssh keys to authorized_keys (incubating) | authorized_keys written | T1098.004 | covered: `persistence_write_attempt` | persistence_write_attempt (authorized_keys, also for root). LINxAI has no exception for ssh tools, so ssh-copy-id alerts. |
| 33 | Potential Local Privilege Escalation via Environment Variables Misuse (incubating) | Process started with GLIBC_TUNABLES | TA0004 | needs telemetry | GLIBC_TUNABLES in the environment. Missing: `ENV`. |
| 34 | Backdoored library loaded into SSHD (CVE-2024-3094) (incubating) | sshd loads a known-bad liblzma | T1556 | needs telemetry | sshd opening liblzma.so.5.6.0/5.6.1. The openat probe skips /usr/lib, /lib, /usr/share, so this open never leaves the kernel. Missing: `FILEWIDE`. |
| 35 | BPF Program Not Profiled (incubating) | Unprofiled BPF program load | TA0003 | needs telemetry | bpf(BPF_PROG_LOAD). Missing: `BPF`. |

**Excluded: container / Kubernetes only, 22 rules** (9 stable, 13 incubating). Excluded because the condition requires a container; 21 of them are also not tagged `host`. The 22nd, *Linux Kernel Module Injection Detected*, is tagged `host` but its condition requires `container`. Names: Terminal shell in container; Contact K8S API Server From Container; Netcat Remote Code Execution in Container; Packet socket created in container; Redirect STDOUT/STDIN to Network Connection in Container; Linux Kernel Module Injection Detected; Debugfs Launched in Privileged Container; Detect release_agent File Container Escapes; Drop and execute new binary in container; Change namespace privileges via unshare; Launch Privileged Container; Launch Excessively Capable Container; Contact EC2 Instance Metadata Service From Container; Contact cloud metadata service from container; Launch Package Management Process in Container; Launch Suspicious Network Tool in Container; Launch Remote File Copy Tools in Container; Network Connection outside Local Subnet; Mount Launched in Privileged Container; Launch Ingress Remote File Copy Tools in Container; Read environment variable from /proc files; Exfiltrating Artifacts via Kubernetes Control Plane.

### 2.2 Sigma: process creation (123 rules, all listed)

Source: `SigmaHQ/sigma` `97a340da`, `rules/linux/process_creation/`. Authors are recorded per rule in the JSON. Sigma `Image` maps to the exec `target.path` (the file name given to `execve`, resolved where possible), `User` to `uid`, `CommandLine` to the missing argument vector, `ParentImage`/`ParentCommandLine` to the missing parent data. ATT&CK codes are as written in each rule's tags (some, such as T1685 and T1686, are newer than the common technique list; not checked against MITRE's catalogue).

| # | Rule (id) | ATT&CK | Verdict | Fields mapped / missing telemetry |
|---|---|---|---|---|
| 1 | Shell Invocation via Apt - Linux (`bb382fd5`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 2 | Scheduled Task/Job At (`d2d642d7`) | T1053.002 | portable | exec path /at, /atd |
| 3 | Audit Rules Deleted Via Auditctl (`bed26dea`) | T1685.004 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 4 | Kaspersky Endpoint Security Stopped Via CommandLine - Linux (`36388120`) | T1685 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 5 | Suspicious Invocation of Shell via AWK - Linux (`8c1a5675`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 6 | Decode Base64 Encoded Text (`e2072cab`) | T1027 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 7 | Linux Base64 Encoded Pipe to Shell (`ba592c6d`) | T1140 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 8 | Linux Base64 Encoded Shebang In CLI (`fe2f9663`) | T1140 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 9 | Bash Interactive Shell (`6104e693`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 10 | Enable BPF Kprobes Tracing (`7692f583`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 11 | BPFtrace Unsafe Option Usage (`f8341cb2`) | T1059.004 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 12 | Linux Setgid Capability Set on a Binary via Setcap Utility (`3a716279`) | T1548, T1554 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 13 | Linux Setuid Capability Set on a Binary via Setcap Utility (`ed447910`) | T1548, T1554 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 14 | Capabilities Discovery - Linux (`d8d97d51`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 15 | Capsh Shell Invocation - Linux (`db1ac3be`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 16 | Shell Spawned by Celery Worker Process (`904f6442`) | T1059.004 | needs telemetry | needs the parent's executable/command line. Missing: `PARENT`. |
| 17 | Remove Immutable File Attribute (`34979410`) | T1222.002 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 18 | Chmod Targeting Sensitive Directories (`6419afd1`) | T1222.002 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 19 | Linux Sudo Chroot Execution (`f2bed782`) | T1068 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 20 | Linux Logs Clearing Attempts (`80915f59`) | T1685.006 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 21 | Syslog Clearing or Removal Via System Utilities (`3fcc9b35`) | T1685.006 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 22 | Clipboard Collection with Xclip Tool (`ec127035`) | T1115 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 23 | Copy Passwd Or Shadow From TMP Path (`fa4aaed5`) | T1552.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 24 | Crontab Enumeration (`403ed92c`) | T1007 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 25 | Remove Scheduled Cron Task/Job (`c2e234de`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 26 | Linux Crypto Mining Indicators (`9069ea3c`) | T1496 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 27 | Curl Usage on Linux (`ea34fb97`) | T1105 | portable | exec path /curl. Alerts on every curl run: not recommended |
| 28 | Suspicious Download and Execute Pattern via Curl/Wget (`a2d9e2f3`) | T1059.004, T1203 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 29 | DD File Overwrite (`2953194b`) | T1485 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 30 | Potential Linux Process Code Injection Via DD Utility (`4cad6c64`) | T1055.009 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 31 | UFW Disable Attempt (`84c9e83c`) | T1686 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 32 | Linux Doas Tool Execution (`067d8238`) | T1548 | portable | exec path /doas |
| 33 | Shell Invocation via Env Command - Linux (`bed978f8`) | T1059.004 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 34 | ESXi Network Configuration Discovery Via ESXCLI (`33e814e0`) | T1033, T1007, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 35 | ESXi Admin Permission Assigned To Account Via ESXCLI (`9691f58d`) | T1059.012, T1098 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 36 | ESXi Storage Information Discovery Via ESXCLI (`f41dada5`) | T1033, T1007, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 37 | ESXi Syslog Configuration Change Via ESXCLI (`38eb1dbb`) | T1685, T1690, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 38 | ESXi System Information Discovery Via ESXCLI (`e80273e1`) | T1033, T1007, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 39 | ESXi Account Creation Via ESXCLI (`b28e4eb3`) | T1136, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 40 | ESXi VM List Discovery Via ESXCLI (`5f1573a7`) | T1033, T1007, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 41 | ESXi VM Kill Via ESXCLI (`2992ac4d`) | T1059.012, T1529 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 42 | ESXi VSAN Information Discovery Via ESXCLI (`d54c2f06`) | T1033, T1007, T1059.012 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 43 | File and Directory Discovery - Linux (`d3feb4ee`) | T1083 | portable (partial) | Image-only branches (find, tree, findmnt, mlocate); `ls -R` and `file` branches need ARGV. Informational |
| 44 | File Deletion (`30aed7b6`) | T1070.004 | portable | exec path rm/shred/unlink. Informational, extremely noisy |
| 45 | Shell Execution via Find - Linux (`6adfbf8f`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 46 | Shell Execution via Flock - Linux (`4b09c71e`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 47 | Shell Execution GCC  - Linux (`9b5de532`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 48 | Shell Execution via Git - Linux (`47b3bbd4`) | T1059 | needs telemetry | needs the parent's executable/command line. Missing: `PARENT`, `ARGV`. |
| 49 | OS Architecture Discovery Via Grep (`d27ab432`) | T1082 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 50 | Group Has Been Deleted Via Groupdel (`8a46f16c`) | T1531 | portable | exec path /groupdel |
| 51 | Install Root Certificate (`78a80655`) | T1553.004 | portable (partial) | Sigma matches CommandLine; execve filename containing /update-ca-certificates or /update-ca-trust approximates it (full-path invocations only) |
| 52 | Suspicious Package Installed - Linux (`700fb7e8`) | T1553.004 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 53 | Flush Iptables Ufw Chain (`3be619f4`) | T1686 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 54 | Local System Accounts Discovery Attempt - Linux (`b45e3d6f`) | T1087.001 | portable (partial) | Image-only branches (last, lastb, lastlog, id, who, w, users, finger); others need ARGV |
| 55 | Local Groups Discovery Attempt - Linux (`676381a6`) | T1069.001 | portable (partial) | Image-only branch (/groups); others need ARGV |
| 56 | Potential GobRAT File Discovery Via Grep (`e34cfa0c`) | T1082 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 57 | Named Pipe Created Via Mkfifo (`9d779ce8`) | none stated | portable | exec path /mkfifo |
| 58 | Potentially Suspicious Named Pipe Created Via Mkfifo (`999c3b12`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 59 | Mount Execution With Hidepid Parameter (`ec52985a`) | T1564 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 60 | Potential Netcat Reverse Shell Execution (`7f734ed0`) | T1059 | covered: `remote_shell_socket_stdio` | behavioural equivalent: the resulting shell exec with stdio on a TCP socket, not the command text |
| 61 | Shell Execution via Nice - Linux (`093d68c7`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 62 | Nohup Execution (`e4ffe466`) | T1059.004 | portable | exec path /nohup. Noisy |
| 63 | Suspicious Nohup Execution (`457df417`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 64 | OMIGOD SCX RunAsProvider ExecuteScript (`6eea1bf6`) | T1068, T1190, T1203 | needs telemetry | Microsoft SCX/OMI specific; needs command line and current directory. Missing: `ARGV`, `CWD`. |
| 65 | OMIGOD SCX RunAsProvider ExecuteShellCommand (`21541900`) | T1068, T1190, T1203 | needs telemetry | Microsoft SCX/OMI specific; needs command line and current directory. Missing: `ARGV`, `CWD`. |
| 66 | Potential Perl Reverse Shell Execution (`259df6bc`) | none stated | covered: `remote_shell_socket_stdio` | behavioural equivalent: the resulting shell exec with stdio on a TCP socket, not the command text |
| 67 | Potential PHP Reverse Shell (`c6714a24`) | none stated | covered: `remote_shell_socket_stdio` | behavioural equivalent: the resulting shell exec with stdio on a TCP socket, not the command text |
| 68 | Pnscan Binary Data Transmission Activity (`97de11cd`) | T1046 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 69 | Connection Proxy (`72f4ab3f`) | T1090 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 70 | PUA - TruffleHog Execution - Linux (`d7a650c4`) | T1083, T1552.001 | portable (partial) | Image branch (exec path /trufflehog) |
| 71 | Python One-Liners with Base64 Decoding - Linux (`55e862a8`) | T1059.006, T1027.010 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 72 | Python WebServer Execution - Linux (`3f0f5957`) | T1048.003 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 73 | Python Spawning Pretty TTY Via PTY Module (`c4042d54`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 74 | Python Reverse Shell Execution Via PTY And Socket Modules (`32e62bc7`) | none stated | covered: `remote_shell_socket_stdio` | behavioural equivalent: the resulting shell exec with stdio on a TCP socket, not the command text |
| 75 | Inline Python Execution - Spawn Shell Via OS System Library (`2d2f44ff`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 76 | Remote Access Tool - Team Viewer Session Started On Linux Host (`1f6b8cd4`) | T1133 | needs telemetry | needs the parent's executable/command line. Missing: `PARENT`, `ARGV`. |
| 77 | Linux Remote System Discovery (`11063ec2`) | T1018 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 78 | Linux Package Uninstall (`95d61234`) | T1070 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 79 | Shell Execution via Rsync - Linux (`e2326866`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 80 | Suspicious Invocation of Shell via Rsync (`297241f3`) | T1059, T1203 | needs telemetry | needs the parent's executable/command line. Missing: `PARENT`. |
| 81 | Potential Ruby Reverse Shell (`b8bdac18`) | none stated | covered: `remote_shell_socket_stdio` | behavioural equivalent: the resulting shell exec with stdio on a TCP socket, not the command text |
| 82 | Scheduled Cron Task/Job - Linux (`6b14bac8`) | T1053.003 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 83 | Security Software Discovery - Linux (`c9d8b7fd`) | T1518.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 84 | Disabling Security Tools (`e3a8a052`) | T1686 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 85 | Disable Or Stop Services (`de25eeb8`) | T1685, T1489 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 86 | Setuid and Setgid (`c21c4eaa`) | T1548.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 87 | Shell Invocation Via Ssh - Linux (`8737b7f6`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 88 | Potential Linux Amazon SSM Agent Hijacking (`f9b3edc5`) | T1219.002 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 89 | Container Residence Discovery Via Proc Virtual FS (`746c86fb`) | T1082 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 90 | Suspicious Curl File Upload - Linux (`00b90cc1`) | T1567, T1105 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 91 | Suspicious Curl Change User Agents - Linux (`b86d356d`) | T1071.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 92 | Docker Container Discovery Via Dockerenv Listing (`11701de9`) | T1082 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 93 | Process Execution From Shared Memory Directory (`5cd16c8f`) | T1027.011 | covered: `temporary_executable_attempt` | exec path under /dev/shm/ |
| 94 | Potentially Suspicious Execution From Tmp Folder (`312b42b1`) | T1036 | covered: `temporary_executable_attempt` | exec path under /tmp/ (also /var/tmp/, /dev/shm/); nextcloud exception not implemented. Known miss: relative exec from /tmp (VM run 12 Dec, step 3b). |
| 95 | Potential Discovery Activity Using Find - Linux (`8344c0e5`) | T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 96 | Suspicious Git Clone - Linux (`cfec9d29`) | T1593.003 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 97 | History File Deletion (`1182f3b3`) | T1565.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 98 | Print History File Contents (`d7821ff1`) | T1592.004 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 99 | Linux HackTool Execution (`a015e032`) | T1587 | portable | exec path basename in the tool list; attack_tool_execution covers a subset (hydra, john, hashcat, msfconsole, msfvenom, sqlmap, nikto, linpeas.sh) |
| 100 | Potential Container Discovery Via Inodes Listing (`43e26eb5`) | T1082 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 101 | Interactive Bash Suspicious Children (`ea3ecad2`) | T1059.004, T1036 | needs telemetry | needs the parent's executable/command line. Missing: `PARENT`, `ARGV`. |
| 102 | Suspicious Java Children Processes (`d292e0af`) | T1059 | needs telemetry | needs ParentImage /java; child is matched on its command line (child Image would approximate). Missing: `PARENT`. |
| 103 | Linux Network Service Scanning Tools Execution (`3e102cd9`) | T1046 | portable | exec path nc/ncat/netcat/socat/nmap/hping/telnet...; the listen-flag exception needs ARGV, so listeners alert too. attack_tool_execution covers nmap, ncat, nc.traditional, socat |
| 104 | Linux Shell Pipe to Shell (`880973f3`) | T1140 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 105 | Access of Sudoers File Content (`0f79c4d2`) | T1592.004 | covered: `sensitive_file_attempt` | file_open of /etc/sudoers by a non-root user (not the cat/grep names); root reads exempt |
| 106 | Linux Recon Indicators (`0cf7a157`) | T1592.004, T1552.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 107 | Script Interpreter Spawning Credential Scanner - Linux (`f0025a69`) | T1552, T1005, T1059.004 | needs telemetry | needs the parent's executable/command line. Missing: `PARENT`. |
| 108 | Potential Suspicious Change To Sensitive/Critical Files (`86157017`) | T1565.001 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 109 | Shell Execution Of Process Located In Tmp Directory (`2fade0b6`) | none stated | needs telemetry | needs the parent's executable/command line; largely redundant with temporary_executable_attempt on the parent's own exec. Missing: `PARENT`. |
| 110 | Execution Of Script Located In Potentially Suspicious Directory (`30bcce26`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 111 | System Information Discovery (`42df45e7`) | T1082 | portable | exec path uname/hostname/uptime/lspci/dmidecode/lscpu/lsmod. Informational |
| 112 | System Network Connections Discovery - Linux (`4c519226`) | T1049 | portable | exec path lsof/netstat/sockstat/ss. Informational |
| 113 | System Network Discovery - Linux (`e7bd1cfa`) | T1016 | portable (partial) | Image-only branch (exec path firewall-cmd/ufw/iptables/netstat/ss/ip/ifconfig/route); the /etc/resolv.conf branch needs ARGV |
| 114 | Mask System Power Settings Via Systemctl (`c172b7b5`) | T1653 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 115 | Touch Suspicious Service File (`31545105`) | T1070.006 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 116 | Triple Cross eBPF Rootkit Execve Hijack (`0326c3c8`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 117 | Triple Cross eBPF Rootkit Install Commands (`22236d75`) | T1014 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 118 | User Has Been Deleted Via Userdel (`08f26069`) | T1531 | portable | exec path /userdel |
| 119 | User Added To Root/Sudoers Group Using Usermod (`6a50f16c`) | none stated | needs telemetry | needs the command line. Missing: `ARGV`. |
| 120 | Vim GTFOBin Abuse - Linux (`7ab8f73a`) | T1059, T1083 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 121 | Linux Webshell Indicators (`818f7b24`) | T1505.003 | needs telemetry | needs ParentImage (web server) with child Image only; no ARGV needed beyond an optional filter. Missing: `PARENT`. |
| 122 | Download File To Potentially Suspicious Directory Via Wget (`cf610c15`) | T1105 | needs telemetry | needs the command line. Missing: `ARGV`. |
| 123 | Potential Xterm Reverse Shell (`4e25af4b`) | T1059 | needs telemetry | needs the command line. Missing: `ARGV`. |

### 2.3 Sigma: file events (8 rules, all listed)

| # | Rule (id) | ATT&CK | Verdict | Fields mapped / missing telemetry |
|---|---|---|---|---|
| 1 | Linux Doas Conf File Creation (`00eee2a5`) | T1548 | needs telemetry | create/write of /etc/doas.conf (not in the allow-list). Missing: `FILEWIDE`. |
| 2 | Persistence Via Sudoers Files (`ddb26b76`) | T1548.003 | portable | file_open on /etc/sudoers, /etc/sudoers.d/ with target.write for any uid (the dpkg README exception is portable: comm dpkg). sensitive_file_attempt covers non-root opens only; root writes (the point of this rule) need a new rule |
| 3 | New Cron File Created (`6c4e2f43`) | T1053.003 | covered: `persistence_write_attempt` | write-intent open under /etc/cron*, /var/spool/cron/; non-root writers only (root writes exempt by design) |
| 4 | Suspicious Filename with Embedded Base64 Commands (`179b3686`) | T1059.004, T1027 | needs telemetry | creation of files with '{echo' / '{base64,-d}' in the name (any path). Missing: `FILEWIDE`. |
| 5 | Potentially Suspicious Shell Script Creation in Profile Folder (`13f08f54`) | none stated | covered: `persistence_write_attempt` | write-intent open under /etc/profile.d/; non-root writers only |
| 6 | Triple Cross eBPF Rootkit Default LockFile (`c0239255`) | none stated | needs telemetry | file /tmp/rootlog created. Missing: `FILEWIDE`. |
| 7 | Triple Cross eBPF Rootkit Default Persistence (`1a2ea919`) | T1053.003 | needs telemetry | file named *ebpfbackdoor created. Missing: `FILEWIDE`. |
| 8 | Wget Creating Files in Tmp Directory (`35a05c60`) | T1105 | needs telemetry | wget (comm) writing under /tmp/ or /var/tmp/. Missing: `FILEWIDE`. |

### 2.4 Sigma: network connections (5 rules, all listed)

| # | Rule (id) | ATT&CK | Verdict | Fields mapped / missing telemetry |
|---|---|---|---|---|
| 1 | Linux Reverse Shell Indicator (`83dcd9f6`) | T1059.004 | covered: `shell_network_connection` | bash (and other shells, nc, socat, telnet) connecting over TCP; LINxAI does not exempt loopback |
| 2 | Linux Crypto Mining Pool Connections (`a46c93b7`) | T1496 | needs telemetry | destination host names of mining pools. Missing: `HOSTNAME`. |
| 3 | Communication To LocaltoNet Tunneling Service Initiated - Linux (`c4568f5d`) | T1572, T1090, T1102 | needs telemetry | destination host name. Missing: `HOSTNAME`. |
| 4 | Communication To Ngrok Tunneling Service - Linux (`19bf6fdb`) | T1567, T1568.002, T1572, T1090, T1102 | needs telemetry | destination host name. Missing: `HOSTNAME`. |
| 5 | Potentially Suspicious Malware Callback Communication - Linux (`dbfc7c98`) | T1571 | portable | network_connect target.port in 888, 999, 2200, 2222, 4000, 4444, 6789, 8531, 50501, 51820 to a non-private address; unusual_connection_attempt overlaps only on 4444. 2222, 4000, 51820 (WireGuard) and 8531 are common legitimate ports |

### 2.5 Sigma: auditd (53 rules, all listed)

These rules match auditd record types (`EXECVE` arguments `a0..aN`, `PATH` file names, `SYSCALL` exe/comm, `SERVICE_STOP`, `TTY`). LINxAI does not read auditd. The verdict is about the *underlying telemetry*: a rule that needs only `a0` (the program name) is portable as an exec rule; a rule that needs `a1..aN` needs the argument vector; a `PATH` rule needs file events.

| # | Rule (id) | ATT&CK | Verdict | Fields mapped / missing telemetry |
|---|---|---|---|---|
| 1 | Binary Padding - Linux (`c52a914f`) | T1027.001 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 2 | Bpfdoor TCP Ports Redirect (`70b4156e`) | T1686 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 3 | Linux Capabilities Discovery (`fe10751f`) | T1083, T1548 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 4 | File Time Attribute Change - Linux (`b3cec4e7`) | T1070.006 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 5 | Remove Immutable File Attribute - Auditd (`a5b977d6`) | T1222.002 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 6 | Clipboard Collection with Xclip Tool - Auditd (`214e7e6c`) | T1115 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 7 | Clipboard Collection of Image Data with Xclip Tool (`f200dc3f`) | T1115 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 8 | Possible Coin Miner CPU Priority Param (`071d5e5a`) | T1068 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 9 | Data Compressed (`a3b5e3e9`) | T1560.001 | portable (partial) | a0 = zip branch only (exec path); gzip/tar branches need ARGV. Low value |
| 10 | Data Exfiltration with Wget (`cb39d16b`) | T1048.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 11 | Overwriting the File with Dev Zero or Null (`37222991`) | T1485 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 12 | File or Folder Permissions Change (`74c01ace`) | T1222.002 | portable | a0 chmod/chown = exec path. Extremely noisy: not recommended |
| 13 | Credentials In Files - Linux (`df3fcaea`) | T1552.001 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 14 | Hidden Files and Directories (`d08722cd`) | T1564.001 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 15 | Steganography Hide Zip Information in Picture File (`45810b50`) | T1027.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 16 | Masquerading as Linux Crond Process (`9d4548fa`) | T1036.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 17 | Modify System Firewall (`323ff3f5`) | T1686 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 18 | Network Sniffing - Linux (`f4d3748a`) | T1040 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 19 | Screen Capture with Import Tool (`dbe4b9c5`) | T1113 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 20 | Screen Capture with Xwd (`e2f17c5d`) | T1113 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 21 | Steganography Hide Files with Steghide (`ce446a9e`) | T1027.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 22 | Steganography Extract Files with Steghide (`a5a827d9`) | T1027.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 23 | Suspicious Commands Linux (`1543ae20`) | T1059.004 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 24 | Suspicious History File Operations - Linux (`eae8ce9f`) | T1552.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 25 | Service Reload or Start - Linux (`2625cc59`) | T1543.002 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 26 | System Shutdown/Reboot - Linux (`4cb57c2f`) | T1529 | portable (partial) | exec path shutdown/reboot/halt/poweroff; `init 0/6` branch needs ARGV. Informational |
| 27 | Steganography Unzip Hidden Information From Picture File (`edd595d7`) | T1027.003 | needs telemetry | needs the argument vector (auditd EXECVE a0..aN). Missing: `ARGV`. |
| 28 | System Owner or User Discovery - Linux (`9a0d8ca0`) | T1033 | portable | exec path hostname/id/last/uname/users/w/who/whoami. Informational |
| 29 | Audio Capture (`a7af2487`) | T1123 | needs telemetry | arecord arguments; ecasound memfd_create syscall. Missing: `ARGV`, `MEMFD`. |
| 30 | ASLR Disabled Via Sysctl or Direct Syscall - Linux (`e497a24e`) | T1685, T1055.009 | needs telemetry | sysctl arguments; personality(0x40000) syscall. Missing: `ARGV`, `PERSONALITY`. |
| 31 | Linux Keylogging with Pam.d (`49aae26c`) | T1003, T1056.001 | needs telemetry | access to /etc/pam.d/system-auth, password-auth; TTY/USER_TTY audit records. Missing: `FILEWIDE`, `TTYAUDIT`. |
| 32 | Password Policy Discovery - Linux (`ca94a6db`) | T1201 | needs telemetry | access to /etc/login.defs, pam files; chage -l arguments. Missing: `FILEWIDE`, `ARGV`. |
| 33 | Network Or Data Transfer Tool Execution Via Auditd Watch (`f7158a64`) | none stated | portable | auditd execute-watch on wget/curl/etc. (key susp_activity) = exec path of the listed tools; the tool list lives in the rule's `definition` text, not the detection |
| 34 | System Information Discovery - Auditd (`f34047d9`) | T1082 | portable (partial) | a0 uname/uptime/lsmod/hostname/env = exec path; the PATH branch (/etc/lsb-release...) and grep/kmod branches need FILEWIDE/ARGV. Informational |
| 35 | Auditing Configuration Changes on Linux Host (`977ef627`) | T1685 | needs telemetry | file access/write events outside the admit() allow-list. Missing: `FILEWIDE`. |
| 36 | BPFDoor Abnormal Process ID or Lock File Accessed (`808146b2`) | T1106, T1059 | needs telemetry | file access/write events outside the admit() allow-list. Missing: `FILEWIDE`. |
| 37 | Use Of Hidden Paths Or Files (`9e1bef8d`) | T1574.001 | needs telemetry | file access/write events outside the admit() allow-list; matches any path containing '/.' (extremely noisy). Missing: `FILEWIDE`. |
| 38 | Modification of ld.so.preload (`4b3cb710`) | T1574.006 | covered: `persistence_write_attempt` | write-intent open of /etc/ld.so.preload (also for root) |
| 39 | Logging Configuration Changes on Linux Host (`c830f15d`) | T1685 | needs telemetry | file access/write events outside the admit() allow-list. Missing: `FILEWIDE`. |
| 40 | Potential Abuse of Linux Magic System Request Key (`ea61bb82`) | T1059.004, T1529, T1489, T1499 | needs telemetry | file access/write events outside the admit() allow-list; /proc and /sys opens are skipped in the probe. Missing: `FILEWIDE`. |
| 41 | System and Hardware Information Discovery (`1f358e2e`) | T1082 | needs telemetry | file access/write events outside the admit() allow-list; /proc and /sys opens are skipped in the probe. Missing: `FILEWIDE`. |
| 42 | Systemd Service Creation (`1bac86ba`) | T1543.002 | covered: `persistence_write_attempt` | write-intent open under /etc/systemd/system/ and ~/.config/systemd/user/; /usr/lib/systemd/system/ is not covered (the probe skips /usr/lib) |
| 43 | Unix Shell Configuration Modification (`a94cdd87`) | T1546.004 | covered: `persistence_write_attempt` | ~/.bashrc, .bash_profile, .profile, .zshrc, /etc/profile.d/ ; /etc/profile, /etc/bash.bashrc, /etc/shells, /etc/zsh/* are not covered |
| 44 | Disable System Firewall (`53059bc0`) | T1686 | needs telemetry | SERVICE_STOP record for firewalld/iptables/ufw (systemd audit message). Missing: `SERVICE`. |
| 45 | Clear or Disable Kernel Ring Buffer Logs via Syslog Syscall (`eca5e022`) | T1685.006 | needs telemetry | syslog() syscall, a0 4/5/6. Missing: `SYSLOG`. |
| 46 | Creation Of An User Account (`759d0d51`) | T1136.001 | portable | exec path /useradd (the ADD_USER record itself is not collected) |
| 47 | Loading of Kernel Module via Insmod (`106d7cbd`) | T1547.006 | portable | process_exec comm 'insmod'; the audit rule keys on the syscall, the Sigma condition only needs comm/exe |
| 48 | Linux Network Service Scanning - Auditd (`3761e026`) | T1046 | portable | network_connect where comm is nmap/nc/ncat/netcat/telnet (exe vs comm: comm is 15 chars of the name); attack_tool_execution reports the exec of nmap, ncat, nc.traditional |
| 49 | Split A File Into Pieces - Linux (`2dad0cba`) | T1030 | portable | process_exec comm 'split'. Low value |
| 50 | System Info Discovery via Sysinfo Syscall (`b207d563`) | T1057, T1082 | needs telemetry | sysinfo() syscall. Missing: `SYSINFO`. |
| 51 | Program Executions in Suspicious Folders (`a39d7fa7`) | T1587, T1584 | portable | exec path under /var/www/, /srv/www/, /home/*/public_html/, apache dirs; temporary_executable_attempt covers /tmp/, /var/tmp/, /dev/shm/ only. The Sigma rule matches the exe of any syscall, not only exec |
| 52 | Special File Creation via Mknod Syscall (`710bdbce`) | T1543.003 | needs telemetry | mknod syscall. Missing: `MKNOD`. |
| 53 | Webshell Remote Command Execution (`c0d3734d`) | T1505.003 | portable | process_exec with uid 33 (www-data on Debian/Ubuntu; configure per host). LINxAI reports the real uid, Sigma uses euid |

### 2.6 Sigma: `builtin` log rules (22), not assessed

These match syslog, sshd, cron, vsftpd, ClamAV, Guacamole and shell-history log lines, a source LINxAI does not ingest. Only title, id, status and tags were read. Nothing is claimed about their verdicts beyond "needs log ingestion". Titles: Relevant ClamAV Message; Modifying Crontab; Guacamole Two Users Sharing Session Anomaly; Equation Group Indicators; Buffer Overflow Attempts; Commands to Clear or Remove the Syslog - Builtin; Remote File Copy; Code Injection by ld.so Preload; Potential Suspicious BPF Activity - Linux; Privileged User Has Been Created; Linux Command History Tampering; Suspicious Activity in Shell Commands; Suspicious Log Entries; Suspicious Reverse Shell Command Line; Shellshock Expression; Suspicious Use of /dev/tcp; JexBoss Command Sequence; Symlink Etc Passwd; Suspicious OpenSSH Daemon Error; Disabling Security Tools - Builtin; Suspicious Named Error; Suspicious VSFTPD Error Messages.

## 3. Totals and missing telemetry

### 3.1 Totals per source and verdict

| Source / set | Rules read | Covered | Portable | Needs telemetry | Excluded | Not assessed |
|---|---|---|---|---|---|---|
| Falco stable | 25 | 2 | 3 | 11 | 9 | 0 |
| Falco incubating | 32 | 3 | 4 | 12 | 13 | 0 |
| **Falco total** | 57 | 5 | 7 | 23 | 22 | 0 |
| Sigma process creation | 123 | 8 | 18 | 97 | 0 | 0 |
| Sigma file events | 8 | 2 | 1 | 5 | 0 | 0 |
| Sigma network connections | 5 | 1 | 1 | 3 | 0 | 0 |
| Sigma auditd | 53 | 3 | 12 | 38 | 0 | 0 |
| Sigma `builtin` (log rules) | 22 | 0 | 0 | 0 | 0 | 22 |
| **Sigma total** | 211 | 14 | 32 | 143 | 0 | 22 |
| **Both sources** | 268 | 19 | 39 | 166 | 22 | 22 |

13 of the portable or covered verdicts are marked partial (only some branches of the source rule fit today's events). Portable rules that are informational or extremely noisy (for example `curl` usage, file deletion, system information discovery) are portable in the technical sense only; section 6 does not recommend them.

### 3.2 Missing telemetry ranked by rules unlocked

Counted over the 166 rules with verdict *needs telemetry* (23 Falco, 143 Sigma). A rule that needs two items counts under both; "alone" counts rules for which this item is the only thing missing. The "what it takes" column is my reading of the code, not something I built or tested.

| Rank | Code | Missing item | Rules needing it | Falco | Sigma | Unlocked by this item alone | What it takes |
|---|---|---|---|---|---|---|---|
| 1 | `ARGV` | execve/execveat argument vector (command line) | 120 | 2 | 118 | 112 | New read in the execve/execveat probes (bounded copy of argv). A policy decision: `security/procfacts.py` states today that it never reads command lines, and command lines can hold secrets. |
| 2 | `FILEWIDE` | file opens, creates and writes outside today's admit() allow-list (plus raw open flags such as O_CREAT/O_TRUNC) | 20 | 7 | 13 | 17 | Mostly user space: widen the `admit()` allow-list in `security/events.py` and keep the raw open flags. The probe already emits most paths but skips `/proc`, `/sys`, `/usr/lib`, `/usr/share`, `/lib`, `/snap`, `/.cache/`, `/locale`. Volume risk: the allow-list exists because unfiltered opens starved capture on the VM (comment in `events.py`). |
| 3 | `PARENT` | parent (or ancestor) executable path / name / command line at exec time | 12 | 3 | 9 | 9 | Largely user space: the sensor already keeps pid to ppid from exec records; it could also keep pid to executed path and report the parent's. Parents started before the sensor, and the parent's command line (needs ARGV), stay unknown. |
| 4 | `HOSTNAME` | destination host name (DNS query or TLS SNI) for a connection | 3 | 0 | 3 | 3 | New: DNS answer or TLS SNI observation. The sensor only sees the connect address. IP lists for mining pools or tunnel services rot quickly. |
| 5 | `ENV` | process environment at exec time | 2 | 2 | 0 | 2 | New read of the process environment at exec time. Same secrets concern as ARGV. |
| 6 | `LINKS` | symlink/link system calls (target and link names) | 2 | 2 | 0 | 2 | New tracepoints `symlink(at)`/`link(at)`. |
| 7 | `PTRACE` | ptrace() system call (request type) | 2 | 2 | 0 | 2 | New tracepoint `sys_enter_ptrace`. |
| 8 | `MEMFD` | memfd_create() and exec of a memfd image | 2 | 1 | 1 | 1 | New: `memfd_create` and a marker that an exec image came from a memfd. |
| 9 | `CWD` | process current working directory at exec time | 2 | 0 | 2 | 0 | Procfs read at exec time for the monitored account only; or a probe read. |
| 10 | `BPF` | bpf() system call (command) | 1 | 1 | 0 | 1 | New tracepoint `sys_enter_bpf` (command argument). |
| 11 | `CHMOD` | chmod/fchmodat system calls with the mode bits | 1 | 1 | 0 | 1 | New tracepoints `chmod`/`fchmodat` (mode argument). |
| 12 | `MKNOD` | mknod system call | 1 | 0 | 1 | 1 | New tracepoints `mknod(at)`. |
| 13 | `SERVICE` | systemd service stop/start events | 1 | 0 | 1 | 1 | New: systemd unit state changes (journal or D-Bus), or auditd. |
| 14 | `SETNS` | setns() system call | 1 | 1 | 0 | 1 | New tracepoint `sys_enter_setns`. |
| 15 | `SETUID` | setuid()-family system calls | 1 | 1 | 0 | 1 | New tracepoints for the setuid family. |
| 16 | `SYSINFO` | sysinfo() system call | 1 | 0 | 1 | 1 | New tracepoint `sys_enter_sysinfo` (very noisy: used by many tools). |
| 17 | `SYSLOG` | syslog() (kernel ring buffer) system call | 1 | 0 | 1 | 1 | New tracepoint `sys_enter_syslog`. |
| 18 | `PERSONALITY` | personality() system call | 1 | 0 | 1 | 0 | New tracepoint `sys_enter_personality`. |
| 19 | `RENAME` | rename/unlink system calls | 1 | 1 | 0 | 0 | New tracepoints `rename(at)`/`unlink(at)`. |
| 20 | `TTYAUDIT` | terminal keystroke audit records (pam_tty_audit) | 1 | 0 | 1 | 0 | New: kernel TTY audit (pam_tty_audit); privacy-sensitive. |

## 4. Proposed internal rule format and attribution

Goals: keep the source facts with every rule, match only on typed fields of the normalized event (no regex or shell text taken from the source at run time), and never let rule text act as authority. A ported rule is LINxAI's own rule, written by hand from the source's idea; the source fields stay as provenance. Every ported rule starts in `shadow` state (records matches, raises no incident) until tested.

```yaml
# rules/ported/sigma-5cd16c8f-exec-from-dev-shm.yaml   (example; not shipped)
id: linxai.sigma.5cd16c8f.exec_from_shm      # stable internal id
version: 1
state: shadow                                # shadow | active | retired
title: Process execution from shared memory directory
severity: high
mitre: [T1027.011]                           # as stated by the source, if any
source:
  project: SigmaHQ/sigma                     # or falcosecurity/rules
  rule_id: 5cd16c8f-...                      # full original id (Sigma) or the exact rule name (Falco)
  title: Process Execution From Shared Memory Directory
  author: <author string exactly as in the source rule>
  licence: DRL-1.1                           # or Apache-2.0
  url: https://github.com/SigmaHQ/sigma/blob/<commit>/rules/linux/process_creation/<file>.yml
  commit: <full commit the rule was read at>
  retrieved: 2026-12-12
modified: true                               # true whenever the logic differs from the source in any way
modification: >-
  Matched on exec target.path only; the source's CommandLine branch is not ported.
match:                                       # typed predicates over normalized-event fields
  kind: process_exec
  all:
    - {field: target.path, op: startswith, value: /dev/shm/}
requires: []                                 # telemetry codes from section 3, e.g. [ARGV]; a rule with unmet needs cannot leave shadow
response: advisory                           # ported rules never select an automatic response
tests:
  positive: [fixtures/exec_dev_shm.json]
  negative: [fixtures/exec_usr_bin.json]
```

Rules for the format: `op` is one of `equals`, `in`, `startswith`, `endswith`, `contains` on declared event fields; no free-form expression language. `source.*` is a fixed record loaded from the rule file, never built from event content. A rule file with `modified: false` must match the source's logic exactly for the fields LINxAI has; anything narrower or wider sets `modified: true` with a one-line `modification`. The machine-readable table in `detection_rule_sources.json` already carries `source`, `rule_id`, `author`, `licence`, `source_url`, `modified` and the verdict, and can seed these files.

**How attribution appears in an alert.** The incident record gets a fixed `rule_source` object copied from the rule file (project, original id, original title, author, licence, URL, modified flag). The CLI `--explain` output and the desktop incident view print one line under the rule name, for example:

```
Rule: exec_from_shm (LINxAI ported rule, shadow)
Based on: Sigma rule "Process Execution From Shared Memory Directory" (id 5cd16c8f-...), author: <author as in source>,
          Detection Rule License 1.1, modified: yes (exec path only). https://github.com/SigmaHQ/sigma/blob/<commit>/...
```

Supporting points: (1) the author string is retained verbatim and is not shortened or reordered; it is data from an untrusted file, so it is length-limited and shown as text, never interpreted. (2) A `THIRD_PARTY_NOTICES` file in any distribution lists every ported rule with the same fields, carries the full licence texts, and for Falco carries the copyright line seen in the source file header. (3) Rules authored by LINxAI have `source: null` and are shown without a "Based on" line. (4) The JSON export of incidents includes `rule_source`, so attribution survives outside the UI.

## 5. Licence notes (as read; not legal advice)

**This is not legal advice.** It records what the repositories' own files say. A file-level check of every rule actually ported, and a decision by someone qualified, is needed before any distribution of LINxAI that contains a ported rule.

### 5.1 Falco rules (`falcosecurity/rules`)

* `LICENSE` is the full text of the **Apache License, Version 2.0** (202 lines; the appendix example shows "Copyright 2022 The Falco Authors").
* `README.md` says the project is "licensed to you under the Apache 2.0 Open Source License". `registry.yaml` lists `license: apache-2.0` for the three rule files. Both rule files start with `SPDX-License-Identifier: Apache-2.0` and `Copyright (C) 2025 The Falco Authors.`
* No `NOTICE` file exists at the repository root (checked in the clone).
* Attribution conditions in Apache-2.0 section 4, paraphrased from the `LICENSE` text: (a) recipients of the Work or a Derivative Work must be given a copy of the licence; (b) modified files must carry prominent notices that they were changed; (c) in the Source form of a Derivative Work, retain all copyright, patent, trademark and attribution notices from the Source form of the Work, except those that do not pertain to the derivative; (d) if the Work has a NOTICE file, include its attribution notices in a NOTICE file, in the source or documentation, or in a display generated by the work. A Derivative Work may carry its own copyright statement and licence terms for the modifications.
* Not verified: whether a rule re-written in LINxAI's format is a "Derivative Work" of the Falco file, which decides how far (c) and (d) reach. The conservative reading, used in section 4, is to keep the Falco copyright line and a pointer to the licence with every ported rule.

### 5.2 Sigma rules (`SigmaHQ/sigma`)

* The repository `LICENSE` file says the content is released under two licences: the Sigma specification and the Sigma logo are **public domain**; the rules in the SigmaHQ repository are released under the **Detection Rule License (DRL) 1.1**, with a link to `https://github.com/SigmaHQ/Detection-Rule-License`. The `README.md` "Licenses" section names DRL 1.1 for the repository content.
* **The DRL 1.1 text is not in the cloned repository and was not read.** The brief limited this task to the two named repositories, so the licence document at the linked address was not fetched. The attribution requirement of DRL 1.1 is therefore **unverified here**. The lead's brief states that it requires author attribution to be retained; I could not confirm that or find any further conditions (sub-licensing, notice wording, a rule-level exclusion).
* Rule-level facts that were checked: all 211 Linux rule files have an `author:` field (none lacks one) and none has a `license:` field, so the repository-level licence applies uniformly as far as the files show. Several rules cite third-party material in `references` (for example Atomic Red Team pages) and some embed names of other projects; whether a rule is itself derived from material under another licence was **not** checked.
* The sentence in this document that Sigma's licence requires author attribution is therefore carried as an assumption from the brief, and the format in section 4 keeps the author verbatim so that it can be honoured either way.

### 5.3 Things nobody has checked

* The DRL 1.1 text (above). * Whether each Sigma rule has a different effective author set than its `author:` line says (renames, merged contributions). * Whether rule *ideas* re-implemented from scratch in a different engine trigger either licence at all; the conservative course is to attribute. * Trademark or naming terms (use of "Sigma" or "Falco" names in product text). * Licences of the third-party tools and projects named inside rules. * The Falco `sandbox` rules and the rules in other SigmaHQ directories (not examined).

## 6. Recommended first batch (24 rules)

Chosen for a single server's owner: the behaviour should be rare on a healthy server, worth knowing about, and cheap to tune. Rules that are informational or fire on routine admin work (`curl`, `rm`, `uname`, `ss`, `find`, service stops, `crontab -l`) were left out even where portable. Ported rules stay advisory and start in shadow state (section 4). Everything is a recommendation, untested: false-alarm estimates below are judgements from the rule logic, not measurements.

### 6.1 Portable with today's events (12)

| # | Source rule | Why it fits | False-alarm risk and adaptation | Modified? |
|---|---|---|---|---|
| 1 | Sigma: Linux HackTool Execution | Exec of C2, scanner and cracking tools; extends `attack_tool_execution` with names it lacks. | Low. Tools are not normally installed on a server. | yes (list trimmed to what makes sense for the host) |
| 2 | Falco: Launch Suspicious Network Tool on Host | Network tools run on the host. | Medium for `dig`, `tcpdump`, `tshark`; drop those or give them info severity. Low for the rest. | yes (list trimmed) |
| 3 | Falco: Disallowed SSH Connection Non Standard Port | Reverse-SSH shells use web, DNS or backdoor ports. `network_connect` comm `ssh`, tcp, ports 80, 8080, 88, 443, 8443, 53, 4444. | Low. | no |
| 4 | Sigma: Webshell Remote Command Execution | A web worker account executing anything is the web-shell signature. | Medium: CGI/PHP legitimately exec. Restrict to shells and recon tools; make the web uid configurable (33 is Debian's www-data); real uid, not euid. | yes |
| 5 | Sigma: Program Executions in Suspicious Folders | Binaries run from web or per-user public directories. Extends `temporary_executable_attempt`. | Low for `/var/www`, `/srv/www`, `/usr/local/apache2`; drop `/home/*/public_html` if the host has none. | yes |
| 6 | Sigma: Persistence Via Sudoers Files | Root-level write to `/etc/sudoers` or `/etc/sudoers.d/`, which `sensitive_file_attempt` ignores for root. | Low with `visudo`, `dpkg` and `apt` comm exceptions. | yes (comm exceptions) |
| 7 | Sigma: Loading of Kernel Module via Insmod | `insmod` run: rootkit and driver loading. `process_exec` comm `insmod`. | Low; boot scripts use `modprobe`, not `insmod`. | yes (exec-based) |
| 8 | Falco: Remove Bulk Data from Disk | `shred`, `mkfs`, `mke2fs` run: data destruction or reprovisioning. | Low on a running server. Prefix-match `mkfs.*`. | yes |
| 9 | Falco: User mgmt binaries | Account created or changed (`useradd`, `usermod`, `chpasswd`...). | Medium (admin work). Info severity, no incident, until argv and parent exist for the cron/systemd exceptions. | yes |
| 10 | Sigma: Linux Doas Tool Execution | `doas` is not present on most servers; its use is unusual. | Low. | no |
| 11 | Sigma: Scheduled Task/Job At | `at`/`atd` run: one-shot scheduled execution, rarely used legitimately. | Low. | no |
| 12 | Sigma: Potentially Suspicious Malware Callback Communication - Linux | Outbound to ports used by known callbacks, public addresses only. | Medium: 2222, 4000, 51820 (WireGuard) and 8531 are common legitimate ports. Remove them; keep 888, 999, 6789, 50501. | yes (list trimmed) |

### 6.2 Needs the command line (`ARGV`), 12 rules, only if the owner accepts argument capture

These are the highest-value command-line rules with low expected false alarms. Capturing argv is a privacy and secrets decision (passwords on command lines); I did not assume it is acceptable. If it is not, section 6.1 alone is the batch.

| # | Source rule | Why it fits | False-alarm risk |
|---|---|---|---|
| 13 | Sigma: Suspicious Download and Execute Pattern via Curl/Wget | Download-and-execute from `/tmp` or `/dev/shm`. | Low |
| 14 | Sigma: Copy Passwd Or Shadow From TMP Path | Credential files copied to `/tmp`. | Low |
| 15 | Sigma: Linux Crypto Mining Indicators | Miner flags and pool URLs on a command line. | Low |
| 16 | Sigma: History File Deletion | Shell history removed. | Low |
| 17 | Sigma: Linux Logs Clearing Attempts | Logs under `/var/log` removed; the rule already filters two logrotate-style cases. | Low to medium |
| 18 | Sigma: UFW Disable Attempt | Firewall switched off or flushed. | Low |
| 19 | Falco: Search Private Keys or Passwords | `grep`/`find` hunting for keys and passwords. | Medium on an admin's own host |
| 20 | Sigma: Linux Base64 Encoded Pipe to Shell | `base64 ... \| sh` pipelines. | Low |
| 21 | Sigma: Download File To Potentially Suspicious Directory Via Wget | `wget -O` into `/tmp`. | Low to medium |
| 22 | Sigma: Potential Linux Process Code Injection Via DD Utility | `dd of=/proc/<pid>/mem`: process injection. | Very low |
| 23 | Sigma: Remove Immutable File Attribute | Immutable attribute removed (log or binary tampering). | Low |
| 24 | Sigma: Linux Setuid Capability Set on a Binary via Setcap Utility | `setcap cap_setuid`: privilege-escalation setup. | Very low |

Not in the batch although tempting: `Read sensitive file trusted after startup` and `System procs network activity` (need per-host process lists to be quiet), `Unexpected UDP Traffic` (high volume), all Sigma `curl`/`rm`/`find`/`uname` discovery rules (informational), the ESXi rules (a product LINxAI does not manage), and the reverse-shell rules already covered by `remote_shell_socket_stdio`.

## 7. Limits of this document

* LINxAI verdicts come from reading code at commit `49ed06f`; no sensor, monitor or rule was run for this task. The only runtime evidence cited is the 12 Dec VM README.
* Falco conditions depend on macros and lists defined elsewhere in the same files and on engine fields (`proc.is_exe_from_memfd`, `evt.is_open_write`); I read the macros that decided a verdict but did not trace every macro chain.
* A "portable" verdict says the fields exist. It does not say the rule is quiet, correct or fast: all exec events already pass through `detect()`, and adding rules adds cost per event on a 2-vCPU lab VM where capture loss has already been observed.
* Counts are of rule files, not of distinct detections: several rules overlap (for example four Sigma rules for `/tmp` execution and shell spawning).
* Licence text for DRL 1.1 was not read (section 5.2). Nothing here is legal advice.

## 8. Rules added on 13 Dec 2026 (original LINxAI logic, not adapted from Falco or Sigma)

`history_file_tampering`, `history_logging_disabled`, `memfd_executable_attempt`, `setuid_file_sweep` and `discovery_burst` were written
from the Atomic Red Team results (`docs/evidence/atomic-red-team-2026-12-13/`), not from an upstream rule, so they carry no upstream
attribution and are not listed in `docs/THIRD_PARTY_RULES.md` or in `detection_rule_sources.json` (that file is the research inventory of
12 Dec and is unchanged). Related upstream Sigma rules for history clearing exist; none was read or copied for this change, and no id or
author is claimed. Their behaviour and honest limits are in `docs/MONITORING.md` ("Detection gaps closed after the Atomic Red Team run").

