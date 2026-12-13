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
