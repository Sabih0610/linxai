# Full Atomic Red Team rerun "d" on the cf4f49d build (13 December 2026)

What was measured: the 67-test ordinary-user allow-list (`scripts/lab/atomic_allowlist.json`, atomics commit a0e3f9bc) run once in full
by `bash ~/linxai-lab/cf4f49d-user/src/scripts/lab/vm/atomic-run.sh --out-dir ~/linxai-lab/cf4f49d-user/runs/atomic-run-d`,
12:38:47-12:46:04 UTC, as the ordinary user, after the root side was redeployed as cf4f49d (256-byte execve argument slots, deploy 12:02 UTC)
and the monitor was `ready`. Monitor and agent user units run from `~/linxai-lab/cf4f49d-user/src`. Kernel 6.8.0-155. No sudo, no load generators.

Result (`atomic-run-20261213-124604.json/.md`, console output `atomic-run-stdout.txt`): **67 executed, 23 detected, 44 not detected**;
unattributed incidents 1 (not counted; it was a manual `grep /etc/sudoers` over SSH during the run, see `misses-and-network-rules.txt`).
Earlier full run (c, `docs/evidence/vm-verify-2026-12-13c/`, 96-byte slots): 21 detected / 46 not / 0 unattributed.
Changed versus run c, exactly two tests, both not detected -> detected: **T1690-5** (history_logging_disabled) and **T1059.004-9** (base64_pipe_to_shell).
No test went the other way. Both newly detected tests have commands whose decisive text lies past byte 96 of the `-c` argument.

Remaining notable misses, explained: T1690-5 was a 96-byte slot effect (now fixed by cf4f49d); T1070.003-8 is by design, see `misses-and-network-rules.txt`
(the test runs `hostname` and `whoami` in `sh -c`; nothing about history is visible to a sensor). No rule or monitor code was changed for either.

Real files unchanged: SHA-256 of `~/.bashrc`, `~/.bash_history` and `~/.ssh/authorized_keys` taken before the run and compared after the run
(and after the extra `--only T1070.003-8` rerun): identical (`diff` empty). Hashes were taken only at the start; no hash was taken between tests.

`only-T1070.003-8-20261213-124648.json`: the single-test rerun used to read the stored events of that test (the store keeps only the newest 2000 events).
Not measured: the VM load, loss counters (the monitor reported 61721 events lost in total before and after, unchanged during the run), other users' shells.
