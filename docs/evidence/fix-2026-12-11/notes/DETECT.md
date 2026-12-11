# DETECT package: notes (11 December 2026)

Nothing was run on the VM or WSL. Every C change and both acceptance scripts are UNVERIFIED on a
kernel. All Python was tested on Windows (`.venv-windows`, no BCC).

Design decision that shapes everything below: the unprivileged monitor (new code) must work with
the root sensor that is installed today (old probes, old `daemon.py`) and with the new one.
- Monitor-side fixes (`security/events.py`, `procfacts.py`, `lineage.py`) take effect as soon as
  the monitor is restarted, no root needed.
- Sensor-side fixes (`ebpf/daemon.py`, probes) need the trusted bundle redeployed by the owner.
- Safety net for unverified C: every addition is inside `#ifndef LINXAI_BASELINE`. `daemon._build`
  compiles the current source; if compiling or attaching a mandatory hook fails it compiles again
  with `-DLINXAI_BASELINE=1`, which is the probe verified on 8 Dec (a test checks this by SHA-256
  of the pre-fix files). Optional hooks (execveat, datagram connect) attach one by one and a
  failure only loses that hook. So a bad new hook costs coverage, not the sensor.
  `eBPFDaemon.report()` says which variant and hooks loaded.

## Defects

| ID | Status | Files and functions | Proof (test_fix_detect.py unless stated) | Still open |
|---|---|---|---|---|
| CS-01 / RB-02 | FIXED, tested (user space); kernel `/proc` part FIXED, UNVERIFIED; needs sensor redeploy for file opens | `security/procfacts.py: resolve_path, _walk, _magic` (new); `ebpf/daemon.py: _path_fields, _exec_payload, _open_payload, _parents`; `security/events.py: file_target, resolution_of, watched, temp_executable, persistence_target, _watched_tail, _persistence_tail, admit, normalize, validate, detect`; `procfacts.facts` (`resolved_path` for old sensors); `openat.c` (`/proc/.../root/`, `/cwd/` forwarded; `dfd` field); `scripts/redteam_detect.py` (6 new cases, 2 controls) | `PathResolutionTests` (11 tests): every spelling of shadow, dirfd, parent guess, relative exec from /tmp, relative persistence writes, 127-byte cut names, old-sensor exec placed by the monitor, untrusted fields bounded | See "Limits of CS-01" below |
| CS-02 / RB-04 | FIXED, tested (user space works with old and new probes); C change UNVERIFIED | `security/lineage.py: clock_slack_ns, same_process, lineage`; `procfacts.facts`; `events.normalize` (`start_clock`); `daemon._start_clock`; all three probes send `leader->start_boottime` | `StartClockTests` (3 tests): identity, lineage and the sudo exemption after a one-hour suspend with old-probe events; strict match for boot-time probes | Never tried on a machine that suspends (audit step 18) |
| CS-03 | FIXED, UNVERIFIED (C) ; loader tested with a fake BCC | `execve.c: trace_execveat`; `openat.c: open_emit`, tracepoints `sys_enter_open`, `sys_enter_openat2`; `daemon._load_execve, _load_openat, _attach_optional` | `DaemonLoaderTests.test_current_probes_attach_the_added_entry_points`, `test_current_build_has_the_added_hooks...` | 32-bit compat entries (`int 0x80`) and `io_uring` opens are not hooked. execveat with a real directory fd is joined with the cwd (no dfd in the exec record). `name_to_handle_at/open_by_handle_at` not hooked |
| CS-04 | FIXED, tested; no root needed | `procfacts.py: SHELLS, shell_named, ToolCatalog.lookup (shells fingerprinted), facts (shell_exe, tool_identity for copied shells, stdio check by executable)`; `events.detect` rule 8 accepts `facts.shell_exe` | `ShellIdentityTests` (3 tests) | Facts need the process alive when the monitor reads /proc (poll is 0.5 s): the audit's one-line `~/kw -c 'exec 3<>...; exec 3>&-'` exits in milliseconds and is still missed; a shell that stays connected is caught. A statically different shell build under a new name (not byte-identical to a host shell) is not recognised. busybox is excluded on purpose |
| RB-03 / CS-12 | FIXED, tested for the installed sensor (rule layer) and for the new sensor (pairing); datagram hooks UNVERIFIED | `events.py: redundant_connect, detect (twin, tcp), normalize (syscall_only)`; `daemon.py: ConnectCoalescer, drain (flush), _load_connect`; `connect.c: trace_dgram_connect, trace_dgram_v6_connect`; `accept_detection.py` (count must be 1, UDP control) | `ConnectRecordTests` (6 tests) incl. the audit's `dup_incident.py` shape | With the installed sensor a v4-mapped IPv6 TCP connect still gives two TCP records (both TCP hooks fire); the new sensor drops the second. With the installed sensor a UDP connect to an "unusual" port raises nothing (it cannot be told from the system-call half of a TCP connect); the new sensor labels it `udp` and rule 9 fires |
| T-1 / RB-09 | FIXED, tested | `ebpf/daemon.py` imports without BCC (`BPF = None`, error raised only when a probe is loaded; `_init_state` split out); `test_security_monitor.py: test_ring_drop_counter_is_reported_once_as_a_delta` rewritten, no skip | That test (runs on Windows now) plus `DaemonLoaderTests` | Should be re-run once under system Python on the VM where BCC is present |
| RB-08 | FIXED, tested (logic); the measurement itself needs root on the VM | `scripts/bench_ebpf_kernel.py: missing_sensor_programs, settle, cost (programs_appeared, programs_gone, like_for_like), measure, main` | `KernelBenchmarkTests` (2 tests); `test_stability.KernelCostTests` still pass | The December idle figure must be re-measured; the old JSON stays not like-for-like |

Reproduction before the fix: `rb_tmp/relpath.py` (only `/etc/shadow` detected), `rb_tmp/dup_incident.py`
(`[(0,'unknown','shell_network_connection'),(6,'tcp','shell_network_connection')]`, UDP by nc fired)
were run before the change; after it: `shadow`, `./shadow`, `../etc/shadow` detected, one incident
per connect, UDP silent. Honest note: I was interrupted and wrote `test_fix_detect.py` after the
code, not before. Against the pre-fix snapshot the file cannot even be imported (`ebpf.daemon`
exits without BCC, which is T-1 itself).

### Limits of CS-01 (please read)

1. Resolution happens when the root sensor decodes the record, up to 50 ms after the syscall.
   If the process has exited, the cwd of its parent (remembered from its exec record, bound by
   start time) is used and marked `parent_cwd`; the typed name is judged as well, so a wrong guess
   cannot hide a match. If that fails too the record is `unresolved` and judged by its tail:
   `shadow`, `etc/shadow`, `sudoers.d/x`, `authorized_keys`, `cron.d/x` raise the incident whatever
   the directory was. So `cd /etc && cat shadow` is caught in every case.
2. NOT caught: a relative **exec** whose process and parent are both gone within 50 ms, e.g.
   `sh -c 'cd /tmp/x && ./true-copy'`. The directory is unknown and nothing in the name says
   "/tmp". The event is recorded with `resolution: unresolved`, no incident (an incident for every
   such exec would flood during builds). `redteam_detect.py` lists this as an expected gap.
   A payload that lives longer than the drain interval is caught.
3. NOT caught: symlinks (`ln -s /etc/shadow x; cat x`), write-then-rename, a bare file name inside
   a watched directory when unresolved (`x` in `/etc/sudoers.d`), `/proc/self/fd/N/...` for opens
   (kernel filter still drops it; handled for exec), kernel filter drops of `/.cache/` and
   `/locale` paths (`~/.cache/../.bashrc`, `/etc/cron.d/locale-x`), names over 127 bytes that are
   real long paths (only dot-padded ones are judged, conservatively).
   The proper fix for all of these is a BPF LSM `file_open` hook with `bpf_d_path` (the policy
   daemon already uses BPF LSM). Not attempted unverified.
4. With the installed (old) sensor: relative file opens never reach the monitor (old `admit`
   drops them in the root process), so the file half needs the redeploy. Relative exec is placed
   by the monitor from `/proc/<pid>/cwd` when the process is still alive at poll time.
5. `resolve_path` only does `readlink` on procfs links. It never stats or opens the named file,
   so the root sensor is not led onto attacker file systems.

### Behaviour changes other owners should know

- Normalized file/exec events may carry `target.typed` (name as typed) and `target.resolution`
  (`cwd, parent_cwd, dirfd, proc_link, exe, truncated, unresolved`); `target.path` is then the
  resolved path. Events may carry `start_clock: "boottime"` and `syscall_only: true`.
- For real-kernel events, a connect record with protocol `unknown` and no `syscall_only` raises
  no rule (`events.redundant_connect(event)` is True). Simulated sources are unchanged.
- `watched("shadow")` (relative) is now True (tail judgement). `security/exfil.py` and
  `monitor.py` call it with one argument; that keeps working.
- New fact keys: `shell_exe`, `resolved_path`. `facts()` takes an optional `readlink`.
- File-open records with a non-string filename are now admitted and counted invalid (before:
  silently filtered).

## Verify on the VM after the soak

No root needed (monitor only; restart the user monitor from the new tree first):
1. `/usr/bin/python3 -B -m unittest -v test_security_monitor test_fix_detect` : expect all OK,
   `test_ring_drop_counter_is_reported_once_as_a_delta ... ok` (not skipped, BCC present).
2. `LINXAI_TEST_REDTEAM=1 python3 -B scripts/redteam_detect.py --out /tmp/rt.json` with the OLD
   sensor: expect `renamed_shell_reverse_shell`, `script_reverse_shell`, `exec_relative_from_tmp`
   DETECTED, `repeated_incidents: []`, `benign_shell_udp` clean; expect MISSED for
   `read_shadow_relative`, `read_shadow_dotdot`, `read_shadow_proc_root` until the sensor is
   redeployed (that is the signal, not a script fault).
3. `LINXAI_TEST_KERNEL=1 python3 -B scripts/accept_detection.py --out /tmp/det.json` : PASS,
   every fixture `"incidents": 1`, `false_alarms: []`.

Owner step (root, redeploy trusted bundle with new `ebpf/` and `security/`):
4. `sudo systemctl restart linxai-sensor && sudo journalctl -u linxai-sensor -n 30` : no
   "using the baseline variant" line. If one appears the sensor still runs, on the old probe;
   report the line. To see the compile error: `sudo python3 -c "from bcc import BPF; BPF(text=open('/usr/lib/linxai-trusted/ebpf/probes/openat.c').read())"`
   (same for `execve.c`, `connect.c`; for kprobe functions add
   `b.load_func('trace_execveat', BPF.KPROBE)`, `'trace_dgram_connect'`, `'trace_dgram_v6_connect'`).
5. `sudo bpftool prog show | grep -E "trace_|tracepoint"` : expect `trace_execve`,
   `trace_execveat`, `trace_connect`, `trace_tcp_connect`, `trace_tcp_v6_co`, `trace_dgram_con`,
   `trace_dgram_v6_`, and three `tracepoint__sys` programs.
6. Repeat step 2: all three `read_shadow_*` DETECTED; the json shows `resolutions` such as
   `parent_cwd`, `unresolved`, `proc_link`. `cd /etc && cat shadow` by hand, then
   `linxai --timeline 20`: one `sensitive_file_attempt`.
7. UDP: `bash -c 'echo x > /dev/udp/127.0.0.1/4444'` : one `unusual_connection_attempt` with
   protocol udp, no `shell_network_connection`. `bash -c 'echo > /dev/tcp/127.0.0.1/4444'` with a
   listener: exactly one incident.
8. `sudo LINXAI_TEST_KERNEL=1 python3 -I -B scripts/bench_ebpf_kernel.py --out runs/ebpf-kernel-idle.json`
   : `like_for_like: true`, idle programs include a `tracepoint`; expect an idle figure above the
   0.0036 % of 8 Dec. Check the workload figure again too: three open tracepoints and two more
   contains-loops per open add cost (requirement 44, target 2 %).
9. CS-02 on a machine that suspends: `sudo systemctl suspend`, resume, run step 2: reverse-shell
   and renamed-tool cases DETECTED; `sudo -v` raises no `sensitive_file_attempt`.

## Needed from other owners

- PACKAGING (`deployment/linxai-sensor.service`, CP-8): the sensor now reads `/proc/<pid>/cwd`,
  `root`, `fd/<n>`, `exe` links of other users' processes. Do not drop `CAP_SYS_PTRACE` from its
  bounding set and do not add `ProtectProc=invisible`/`ProcSubset=pid`/`PrivatePIDs`. (No such
  directive is in the unit as of this writing. `ProtectHome` and `PrivateTmp` are fine: only
  readlink is used.)
- SENSOR (`security/sensor.py:_capture`, optional): after the three loaders, put
  `collector.report()` into `buffer.status` (e.g. `probes=collector.report()`) and set `hooks`
  from it, so `linxai --status` shows a baseline fallback. Today a fallback is only a log line.
- SENSOR (`security/monitor.py:172`, optional): pass the resolution,
  `watched(t.get("path"), t.get("resolution"), t.get("typed"))`, so the setuid exemption is also
  looked up for `truncated` and `parent_cwd` targets.
- SENSOR (`security/exfil.py`, `security/lake.py`, optional): skip events where
  `events.redundant_connect(event)` is True, or the old sensor's stream counts each TCP connect twice.
- Lead: register `test_fix_detect.py` in `scripts/test.py` (offline group).

## Documentation to update

- `docs/MONITORING.md` rule 8: "A shell or raw network tool, by task name or by its executable
  (a script run by a shell, a copied shell), makes a TCP connection. UDP and unclassified connects
  do not fire." Rule 9: "TCP or UDP." Rules 2/3: add "a copy of a host shell whose file is not
  named like a shell". Rule 1: "also when the executable is a shell under another name".
- Replace "Paths are canonicalized first, so ... cannot step around a rule" with: relative names
  and `/proc/<pid>/root|cwd` paths are resolved by the sensor from procfs when the record is
  decoded; unresolved names are judged by their tail; then the limits 2 and 3 above, verbatim.
- "One connection is one record: the sensor pairs the system-call record with the transport
  record. With a sensor older than 11 Dec the monitor ignores the unpaired system-call record."
- Evidence text: "group-leader start time on the boot-time clock (probes since 11 Dec; older
  probes send the monotonic clock and the monitor allows for time spent suspended)".
- Probes: openat, open, openat2; execve, execveat; connect syscall, TCP v4/v6, datagram v4/v6.
  State that the new probes are not yet verified on a kernel and that the loader falls back.
- `docs/REQUIREMENTS_TRACEABILITY.md` rows 36, 37, 39, 42, 44 and `docs/VERIFICATION.md`: the
  ring-drop test now runs everywhere; idle kernel figure pending re-measurement (RB-08).

## Last test commands

- `python.exe -B -m unittest test_fix_detect test_security_monitor test_fix_sensor test_lake test_response_policy test_stability test_security_warnings`
  : `Ran 147 tests ... OK (skipped=3)` (`test_fix_detect`: 32 tests, 0 skipped).
- `python.exe -B scripts/test.py offline` (run once):
  `SUMMARY group=offline run=431 skipped=25 failures=0 errors=0`

## Follow-up (11 Dec, after the VM deploy): `test_fix_detect2.py`

- connect.c did not compile: `sk->sk_protocol` in the datagram hooks needs the full `struct sock`
  (`#include <net/sock.h>`, added inside the last `#ifndef LINXAI_BASELINE`). Reproduced non-root on the VM
  (BCC 0.29.1, 6.8.0-155): "incomplete definition of type 'struct sock'"; after the fix only the root-only map
  creation error remains, as for the baseline. The loader now logs the compiler's error lines (bounded, one line).
  Root check: `sudo bash scripts/lab/vm/probe-compile-check.sh`.
- Monitor: a status row without `loss` is an older release; its `gaps` become `loss.inherited` (history). Loss
  recency is split into `last_events` (counters grew) and `last_restart`. The 70 added over two restarts equal the
  growth of `buffer_evicted` in the new epoch (275059 carried, 275129 now): events evicted unread at sensor start,
  a real loss, not a restart artefact. A restart itself is recorded separately and never counted as lost events.
- Exec: `/proc/<pid>/exe` is read first when its file name equals the typed name; then cwd, parent cwd (guess),
  unresolved. Not solvable in user space: a process that exited before the drain (then only the guess remains).
  Proper fix: capture the resolved path in-kernel (BPF LSM `bprm_check_security` with `bpf_d_path`).
