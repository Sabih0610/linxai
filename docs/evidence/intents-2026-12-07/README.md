# Per-label intent evaluation, 7 December 2026 (requirement 3)

`scripts/eval_intents.py --labels` classifies 99 requests: 3 phrasings for each of the 33
plan-schema intents. It runs the planner's classification stage only: the fast path first,
then the local model, then schema validation (`ai/plan_schema.validate_plan`). Nothing is
prepared or executed. Model: `qwen2.5:1.5b` through local Ollama on the Windows host. The host
was under heavy load from unrelated jobs during the first run.

| File | Run | Accuracy | Labels below 67 % |
|---|---|---|---|
| `labels-qwen2.5-1.5b.json` | before the fix | 77/99 = 77.8 % | directory_list, file_find, file_read, firewall_add, firewall_remove, service_start |
| `labels-qwen2.5-1.5b-after-fix.json` | after the fix | 83/99 = 83.8 % | directory_list, file_find, file_read, firewall_add |

## What the first run found

The new `firewall_list` fast-path rule (added this week for requirement 19) caught change
requests: "allow port 80 through the firewall", "open port 443 in ufw", "block port 23 in
the firewall", "remove the firewall rule for port 8080" and "deny port 21 in ufw" all became
the read-only `firewall_list`. Nothing would have changed, because `firewall.inspect` only reads.
Still, the preview answered a different question from the one asked. The rule now matches only
questions and explicit reads ("is…", "does…", "show…", "list…", "check…"). Change requests go to
the model. There is no executable firewall-change action (`firewall_add` and `firewall_remove`
are not in `operations/plans.py`), so the model's answer cannot run either. Regression test:
`test_firewall.FirewallPlanningTests`.

Two `service_start` misses in the first run were 30 s model timeouts while the host was
saturated. In the rerun they were correct.

## Remaining misses (after the fix)

- Service verbs collapse: "bounce the ssh service" → service_start, "start automatically on
  boot" → service_start, "stop … from starting on boot" → service_stop.
- "open port 443 in ufw" and "add a firewall rule allowing ssh" → service_start. The owner sees
  `Action: service.start` in the preview before anything can run. This is a wrong plan, not a
  bypass, but it is the most misleading miss in this set.
- File reads and searches often become chat, not_applicable or unknown.
- "list files in /var/log": the model answered with an intent that is not in the schema
  (`file_list`). The schema refused it, which shows as `error:ValueError`.

Model-route median latency in the rerun was 1.39 s (85 model calls, maximum 2.64 s); 13
requests were answered by the fast path. These are single runs on one host. They are not a
benchmark.
