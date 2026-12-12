# Kernel-resolved observation, bypass list, attack coverage (12 December 2026)

Nothing here was loaded into a kernel. Verified: offline suite (947 run, 0 failures, the 3 expected
`SoakSummaryTests` errors) and a compile-only check on the lab VM as the ordinary user (BCC 0.29.1,
6.8.0-155): `lsm.c`, `lsm_rename.c`, `lsm_inode.c` compile in the current and the baseline variant and stop
only at the root-only map creation, like the existing probes. The verifier and the attach are UNVERIFIED.

## Probes (observation only, never deny; all inside `#ifndef LINXAI_BASELINE`; each its own optional program)
- `ebpf/probes/lsm.c`: `bprm_check_security` (exec; `bpf_d_path` of `bprm->file->f_path`), `file_open`
  (opened file; kernel name filter: shadow/gshadow/sudoers, `sudoers.d/*`, and WRITE opens of startup files,
  authorized_keys, ld.so.preload, cron/init/profile.d/autostart/systemd unit directories).
- `ebpf/probes/lsm_rename.c`: `path_rename`, reported as a write of the destination (`via: rename`).
- `ebpf/probes/lsm_inode.c`: `inode_permission` on the (device, inode) of /etc/shadow, gshadow, sudoers, kept
  in a map by the root sensor (refreshed every 10 s). Reason: a refused open (the ordinary-user case) ends in
  `may_open` before `security_file_open`, so `file_open` never sees the attempt; the inode hook does.
- Not hooked: `inode_symlink`/`path_symlink` (a link changes nothing until opened; the open is then reported
  with its real path), 32-bit and io_uring paths.
- Hooks return the previous decision (`if (ret) return ret; ... return 0;`): same as `security/enforce.c`.

## User space
- `ebpf/daemon.py`: `LSM_PROGRAMS`, `_load_lsm` (each program optional; compiler/verifier text logged and kept in
  `report()["notes"]`; `report()["kernel_paths"]`), `KernelPathPairer` (a typed-name record is held one drain and
  dropped when the kernel record of the same process arrives; no twin = sent unchanged), `refresh_watched_inodes`,
  `_keep_open` (see BP-010).
- `security/events.py`: resolution `kernel` (judged as it stands, preferred), `via: rename`.
- Found while reading (BP-010): the root sensor's noise filter judged the typed name and dropped every open by
  `cat`, `sh`, `bash`..., so `cd /etc && cat shadow` and `echo >> ~/.bashrc` never reached a rule. Fixed in the
  fallback path as well.

## Needs a root redeploy to confirm
`sudo bash scripts/lab/vm/lsm-observe-check.sh` (compile, attach, 12 PASS/FAIL cases, ring drops). Then restart the
sensor and read `journalctl -u linxai-sensor`: no "probe did not load" line. Cost of `inode_permission` (runs on
every path lookup, filtered on mask and regular file before the map lookup) must be measured with
`scripts/bench_ebpf_kernel.py` (requirement 44).

## Lists
- `tests/bypass_regressions.json` + `tests/bypass_regressions.py` (offline) + `scripts/lab/vm/bypass-run.sh` (lab).
  11 rows; open: BP-007 (short-lived renamed shell), BP-011 (memfd exec, no rule). Add a row for every new bypass.
- `scripts/lab/attack_coverage.py`: 49 techniques; run
  `LINXAI_TEST_COVERAGE=1 python3 -B scripts/lab/attack_coverage.py --out-dir runs/coverage` as the ordinary user.
  Not run yet; the report is the measurement.

## Addendum: VM findings of 12 Dec (sensor 30baa5f) and monitor loss state
Why the 11 Dec user-space fixes did not help (read from `ebpf/daemon.py`, `security/procfacts.py`; not run):
- `cd /etc && cat shadow` in a subshell: bash execs `cat` in place of the subshell, which exits in milliseconds, so
  `/proc/<pid>/cwd` is gone at decode (50 ms) and the only directory left is the PARENT's (`parent_cwd`), the outer
  shell's start directory. The rule fired on the typed tail, but the incident carried the guessed path. Now the
  incident names the typed name (`resolution: unresolved`, `guess` kept). With the LSM probes it is `/etc/shadow`.
- `./rt-x` after `cd /tmp`: same guess; `temporary_executable_attempt` needs a directory, so it cannot fire from a wrong
  guess and an incident for every unresolved relative exec would flood. Only the kernel exec path closes it (BP-002).
- renamed bash: comm is `kw` (not in SHELL_TOOLS) and `facts.shell_exe` needs the process alive at the 0.5 s poll;
  it lives ~5 ms and the file is removed at once, so no hash can be taken later. Now `lsm.c` sends the executable's
  size; the sensor marks a non-shell-named file with a host shell's size (`exe_shell: size`, a heuristic) and the
  connect from that process inherits it; rule 8 accepts it. Needs the LSM redeploy.
Monitor loss state: growth of loss within 30 s of first seeing a sensor process (`STARTUP_GRACE_S`) is start-up
history (`loss.startup_lost`, shown in the status line) and does not degrade; a restart is shown (count, time) but
is not by itself a loss; growth after the grace degrades for 15 min as before. `scripts/soak_integrated.py`:
`read_monitor` records `loss_total`; `component_up` counts a fresh `degraded` monitor as up when the sensor is up and
neither `gaps` nor `loss_total` grew since the previous cycle (rows without `loss_total` keep the old rule). The
pass rule and everything else are unchanged.

## Addendum 2: verifier rejection of lsm.c and lsm_rename.c (root run, bundle c2b855a)
`file_open` and `path_rename` were rejected (E2BIG, ~1036 insns): about thirty byte-wise name compares, each an
unrolled 24-step loop chained by `||`, exceeded the verifier's complexity budget. Changes: `bprm_check_security` is
alone in `lsm.c`; `file_open` is in `lsm_open.c`; names are matched by one straight-line 24-step FNV-1a hash per
name, looked up in a hash map (`watched_names`) the sensor fills from `WATCH_NAMES` (no loops over data, no
branches in the hash). Each program loads, attaches and is cleaned up on its own; a failure logs the compiler text
and the verifier's last lines (`exc.verifier_tail`). `lsm-observe-check.sh` loads each program alone first.
Not verified: the verifier's verdict on the new sources (only the compile step is possible without root).
