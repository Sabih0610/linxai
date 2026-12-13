# Second interrupted 24 h soak, 10 December 2026 (host in standby)

`soak-20261210.jsonl` is copied unchanged from the lab VM (`runs/soak-20261210.jsonl`). It is
**not** a requirement-72 pass.

- Started 10 Dec 00:50 UTC by `scripts/soak_integrated.py --hours 24`. The Windows host had
  entered Modern Standby on idle timeout at 00:46 UTC (Kernel-Power event 506). It woke on the
  power button at 02:49 UTC (event 507). Seconds later the VM began saving its state, which
  stopped the run. The saved state was discarded with the owner's approval, as on 9 Dec (O-9).
- On disk: 239 cycles covering 1.98 h, exactly 30 s apart with no host-pause gaps. The VM kept
  running through standby.
- 0 failed typed operations. Sensor `kernel_lost` 0, `queue_dropped` 0, `store_errors` 0.
  Detection probes 2/2, both 2.0 s. Operation latency p95 0.553 s.
- **Availability 83.26 %: 40 of 239 cycles unavailable.** The 9 Dec run, with the host awake, had
  0 of 251.

  | Sensor / monitor state | Cycles |
  |---|---|
  | ready / unreadable | 18 |
  | degraded / ready | 11 |
  | degraded / unreadable | 9 |
  | degraded / degraded | 1 |
  | ready / degraded | 1 |

  - "unreadable": the soak's read of `security.sqlite` raised `OperationalError`, meaning it
    waited more than the 5 s lock timeout while the monitor was writing.
  - Sensor "degraded" with zero losses and zero store errors leaves one cause in
    `security/sensor.py`: the capture loop went more than 3 s (`STALE_AFTER`) without an
    iteration.
- **Attribution (not proven):** both symptoms fit a VM starved of CPU while the host was in
  Modern Standby. The soak did not record `capture_stale` separately, so the stale cause is
  inferred from the code, not observed.
- Sensor RSS 202,500 KB → 202,696 KB. Monitor RSS 26,448 KB → 35,840 KB.

A fresh 24 h run started on 10 Dec at 18:59:50 UTC (`runs/soak-20261210b.jsonl` on the VM). The
app holds the host awake, and its first 5 cycles were all available. Before this run, the VM's
early-boot stall lasted about 35 minutes (it was about 11 minutes earlier). After the stall, fsck
recovered the journal and the root services started and qualified by themselves.
