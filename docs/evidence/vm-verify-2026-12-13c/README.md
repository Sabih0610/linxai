# VM verification 13 Dec 2026 (third run): user build cf4f49d, root side still ccf475a

Ordinary user only: no sudo/PAM/network/VM change, no model request, no push. VM clock UTC. The VM had restarted cleanly at ~03:00; all five services came up on their own.

## Part A (offline, Windows), commit cf4f49d (+ a follow-up test/evidence commit)
* ebpf/probes/execve.c: ARG_LEN 96 -> 256 (6 slots kept), execve_events ring 128 -> 256 pages (records grow from ~0.9 KB to ~1.7 KB, same number of queued records). ebpf/daemon.py ARG_BYTES 256 (the only other place that knows the layout;
  security/cmdline.py MAX_ARG was already 256 characters per argument, so the sensor's slot now equals what the masker keeps). The record lives in a per-CPU array map (execve_scratch), not on the 512-byte stack; the copy is the same unrolled, constant-size
  bpf_probe_read_user_str calls with no loop. Chosen over "96-byte slots + one 512-byte buffer" because it is a one-constant change: no new pointer arithmetic, no data-dependent offset, nothing new for the verifier to prove. Cost: more bytes copied per exec and per ring record.
* Truncation stays truthful: the bit is set when the string fills the slot (>= 256 bytes incl. NUL); a test checks a 512-byte argument is still flagged. Masking is unchanged and tested on text past byte 96.
* The real Atomic T1059.004-9 script is 237 bytes (5 lines): fits (test_the_real_atomic_script...). With the 96-byte slot the pipe is at byte 216, so it was lost.
* scripts/lab/vm/root-final.sh (new): root-owned copy of linxai-trusted.tar, hash check, extract, `probe-compile-check.sh <dir>` with LINXAI_CHECK_LOAD=1 (new, also loads trace_execve and trace_execveat through the verifier, nothing attached); only then deploy.sh;
  any failure prints NOTHING DEPLOYED and exits 2 without touching a unit. probe-compile-check.sh already took a path argument; default unchanged.
* priority-run.sh / priority-probe.py rewritten for the load-safety rule (see docs/evidence/priority-load-2026-12-13/README.md).
* Offline suite Windows: 1262 run, 51 skipped, 0 failures, 0 errors (offline-windows.txt; the earlier 1256 + 6 new tests; skipped 51 as in the previous Windows run, not 49). After the follow-up test: one more test.
* Root-side files changed: ebpf/probes/execve.c and ebpf/daemon.py (both in linxai-trusted.tar). Everything else is user side.
* NOT VERIFIED (cannot compile BPF without root): that the 256-byte probe compiles, passes the verifier and is accepted by the loader; that ring 256 pages loads. root-final.sh's pre-check tests exactly that on the owner's deploy.

## Part B
* B1: tarball of cf4f49d extracted to ~/linxai-lab/cf4f49d-user/src, `cp -a` of the cleaned .venv, both unit files' WorkingDirectory/ExecStart repointed, daemon-reload, restart: active, NRestarts 0, /proc cwd = new src (units-switch.txt). Monitor was `degraded` (sensor boot loss hold) and became `ready` at ~03:17; status-before-switch.txt.
* B2: atomic-run-20261213-032900.{json,md}, atomic-before-after.md: 67 executed, **21 detected** (before 13), 0 unattributed incidents. Newly detected: T1690-1,-6,-7,-8,-10 (history_logging_disabled), T1070.003-2,-3 (history_file_tampering), T1070.003-6 (history_logging_disabled).
  Still not detected: T1690-5 (HISTCONTROL), T1070.003-8 (space before command), T1059.004-9. No test regressed.
  T1059.004-9 (expected, root probe): stored event seq 29104 in T1059.004-9-stored-event.txt: `/bin/sh -c "[ \"$(uname)\" = 'FreeBSD' ] && encodecmd=\"b64encode -r -\" && decodecmd=\"b64decode -r\" || encodec"`, `truncated: true`, `source: kernel`; children `base64 -d` and `/bin/bash` were seen as separate events,
  but the rule judges the sh -c text, which ends before the pipe. It should fire after the owner deploys cf4f49d.
* B3: NOT completed. See docs/evidence/priority-load-2026-12-13/README.md: the VM froze ~227 s (guest kernel RCU/timer stall) under one nice-19 CPUQuota=60% loop at load average < 1; the process then ignored SIGTERM/SIGKILL until the quota was removed. No load was run again. Idle: median 0.316 s, p95 0.605 s, max 0.617 s (20 of 20).
* B4: bundle for cf4f49d (dist/ not committed) staged at ~/linxai-lab/cf4f49d/ (mode 644 scripts, go-w, bash -n on all 13 scripts, sha256 of every file matches BUNDLE.json: bundle-staged.txt). Nothing run as root.
* B5: health-final.txt. All five active, NRestarts 0, load average 0.25, monitor ready; kernel_lost 24555 (boot) unchanged from before the run, queue_dropped 0, store_errors 0, clients_dropped 0; no leftover temp dirs, no `yes`, no prio unit, no policy file.
* False positives of the new rules (history_*, discovery_burst, memfd_*): the atomic run reports 0 unattributed incidents; I did not see any not caused by a test. Not separately re-queried over the idle periods.
