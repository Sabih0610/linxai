# Integrated soak, 12 December 2026 (shortened run)

- Lab VM, root code `1e325d4`, user units from `~/linxai-lab/1e325d4/src`.
- Started 2026-12-12T02:02:21Z with `--hours 14`. The owner stopped it at 15:04Z (13.05 h).
  Requirement 72 asks for 24 h; the owner accepted a 12-16 h run. This is not a 24-hour result.
- `summary-13h.txt` is the output of `soak_integrated.py --hours 13 --summarize` on the run file
  (the `.jsonl` run file stays on the VM; it is git-ignored).

Result by the script's own pass rule: **FAIL**, on the pause rule only. Every other check in the rule
passed. The owner reviewed this on 12 December and accepts the run as showing the product stayed up;
the rule and the script's verdict are left unchanged.

- 1,555 cycles, 0 unavailable cycles, every component up in every cycle.
- Wall-time availability 99.33 %.
- 13 detection probes, 13 detected, median latency 2.0 s.
- No restarts; sensor kernel loss 0 during the run.
- Failed on: 2 pauses longer than 90 s between cycles (118.8 s after cycle 657 and
  251.7 s after cycle 1446). Cause not investigated; earlier stalls of this VM came from the
  Windows host being short of memory or CPU.

Not exercised: the local model, administrative dispatch, the audit ledger.
