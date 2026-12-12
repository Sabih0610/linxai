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
`docs/THIRD_PARTY_RULES.md`. The Sigma licence text has not been read yet. The one owner setting so far is
`web_uids` in `~/.linxai/monitor.json` (accounts a web server runs as; default `[33]`).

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
