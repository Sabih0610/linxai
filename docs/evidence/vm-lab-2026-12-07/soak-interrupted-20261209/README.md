# Interrupted 24 h soak, 9 December 2026

`soak-20261209.jsonl` is copied unchanged from the lab VM (`runs/soak-20261209.jsonl`). It is
**not** a requirement-72 pass.

- Started 9 Dec 09:56 UTC by `scripts/soak_integrated.py --hours 24`. It stopped at 13:54 UTC,
  when the VM window was closed with "save the machine state". The saved state could not be
  restored (`VERR_CPUM_INVALID_XCR0`, VirtualBox on Hyper-V). It was discarded on 10 Dec with the
  owner's approval.
- On disk: 251 cycles covering 3.97 h. Minutes after the last flush were lost with the saved state.
- Every cycle reports `available: true`, with 0 failed typed operations and sensor `kernel_lost` 0.
- Detection probes: 11.1 s right after the VM had booted, while the monitor was catching up,
  then 2.0 s three times.
- Sensor RSS 200,500 KB → 202,352 KB. Monitor RSS 3,700 KB → 34,872 KB.

A second run started on 10 Dec at 00:50 UTC (`runs/soak-20261210.jsonl`); it was also interrupted, see `../soak-standby-20261210/`.
