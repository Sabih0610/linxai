# Priority policy under load (13 Dec 2026): INCOMPLETE, only the idle baseline was measured

Design (scripts/lab/vm/priority-run.sh, scripts/lab/vm/priority-probe.py), ordinary user, no root, no model request:
probe = a copy of /bin/true started from a private /tmp directory; latency = the incident's `created` time (monitor clock)
minus `time.time()` taken just before the exec; 20 probes 3 s apart per condition. Conditions: idle_off; load_off (two `yes` processes in a
transient user unit, no terminal, RuntimeMaxSec=240, policy file absent); load_on (same load, ~/.linxai/priority_policy.json
`{"schema":1,"enabled":true,"window_s":20,"interval_s":5}`, mode 600, which the owner can write without root; probes start after the
policy lowered the `yes` processes, or after 60 s). The policy lowers the nice value of the owner's busy background processes
(docs/PRIORITY_POLICY.md); it never touches the monitor, so the model-request condition was not run (the policy is not about the model,
and a model request must stay off the VM during detection runs).

Result:
* idle_off: 20 of 20 detected, median 0.29 s, p95 0.49 s, max 0.62 s (raw list in idle_off.txt).
* load_off and load_on: NOT MEASURED. About 3 minutes into the run (load_off phase, load average 19.7 seen at 02:37 UTC) the VM stopped
  answering ssh ("Connection timed out during banner exchange", later "kex_exchange_identification: read: Connection reset"). VirtualBox
  still lists the VM as running and the forwarded port accepts TCP; sshd does not answer. Same symptom as 11 and 12 Dec when two
  `yes` processes ran on the 2 vCPUs. I stopped retrying after about 40 minutes. The VM could not be reached to read the load_off
  results, to confirm that the load unit ended (RuntimeMaxSec=240 should have stopped it) or that the policy file was never written / was removed.
* So nothing can be said about latency under load, policy on or off. The only fact: two ordinary-user busy loops at nice 0 on
  this 2 vCPU VM are enough to make the machine unreachable by ssh, for longer than the 240 s the load unit was allowed to run
  (or something else keeps it stalled); that stall happened with the policy file absent (load_off phase) as far as the output order shows.

To finish: owner console check of the VM (see the report); then rerun with a lighter load (one `yes`, or `nice -n 10` busy loops are not
representative of the policy, which only lowers nice 0 processes), or give the VM more than 2 vCPUs.


# Second attempt, 13 Dec 2026 03:12-03:22 UTC (build cf4f49d, load-safe design): STILL NOT MEASURED UNDER LOAD

`priority-run.sh` rewritten: ONE loop (`nice -n 19 yes`), transient user unit with `Nice=19 CPUQuota=60% RuntimeMaxSec=120`, a watchdog (load average over 6, or a 2 s tick that took over 8 s,
aborts), load only started when load average <= 2. 20 probes 2.5 s apart per condition.

What happened (run2-aborted/watchdog.txt, kernel-stall-journal.txt):
* idle_off phase ran (watchdog ticks every 2 s, load average 0.3-0.6) but the probe script crashed after its trials with `NameError: wait_s` (my edit of priority-probe.py was incomplete;
  fixed afterwards), so that run's idle numbers were lost.
* load_off phase: the load unit started 03:13:02. Load average 0.37-0.50 at 03:13:24 (one loop at 60% of one CPU = about 25-30% of two CPUs). The next watchdog tick came at **03:17:12, 228 s late**
  (load average then 0.99). The watchdog aborted by its own rule, but only after the fact.
* The guest kernel logged at 03:17:13: `rcu: rcu_preempt kthread timer wakeup didn't happen for 227599 jiffies ... Possible timer handling issue on cpu=1`, and systemd-journald was killed by its
  watchdog (ABRT) and restarted. So the whole VM was frozen for about 227 s (timers did not fire) while a single nice-19, 60%-quota loop was running at a load average under 1.
  The load unit, RuntimeMaxSec=120, was only stopped at 03:17:12 for the same reason.
* After that, the `yes` process (PID 12277, cgroup prio-load.service) could NOT be stopped: `systemctl --user stop` hung (stop-sigterm, then final-sigterm), `kill -TERM` had no effect;
  /proc/12277/status showed SIGTERM and SIGKILL pending, state R. cpu.stat of its cgroup: nr_periods 4584, nr_throttled 2224. It ended within 3 s after
  `systemctl --user set-property --runtime prio-load CPUQuota=` removed the quota. My reading (not proven): after the timer stall the cgroup's CFS-bandwidth throttle was stuck, so the process never ran
  to take its signals. I stopped only that unit/PID (named). Nothing else was started; no policy file was ever written in this run (the run aborted before load_on), none exists.
* I did NOT start another load. Three earlier hangs plus this stall under a light load mean a safe load measurement is not possible on this VM from my side; whether the cause is the load, the
  VirtualBox timer under nested virtualization, or the host cannot be separated from one occurrence (the first, unloaded boot period was normal).

Idle (policy off, no load, no policy file), fixed probe, 03:20 UTC, N=20, 20 of 20 detected (idle_off-run2.json):
total_s sorted = [0.069, 0.166, 0.167, 0.189, 0.22, 0.265, 0.276, 0.286, 0.292, 0.312, 0.32, 0.332, 0.38, 0.413, 0.444, 0.522, 0.549, 0.558, 0.605, 0.617]
median 0.316 s, p95 0.605 s (19th of 20, nearest rank), max 0.617 s. Earlier idle run (idle_off.txt): median 0.2945, p95 0.488, max 0.615.

Not measured: light load policy off, light load policy on, nice change by the policy. Conclusions that CAN'T be drawn: anything about latency under load or about the policy's effect.
Even if the load had run, the design could not show the policy acting: the loop is already at nice 19 (the policy's cap is at most 19 and it only raises nice of processes with room below it), and one loop at
60% of one CPU is about 30% system CPU, below the policy's lowest allowed pressure threshold (50%). Showing the policy needs a load at nice 0 above 50% system CPU for 20 s, which is what the safety rule forbids on this VM.
