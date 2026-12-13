# Owner run of the four rules an ordinary user cannot trigger alone (13 December 2026, 13:12 UTC)

The owner ran `sudo bash ~/linxai-lab/rules-owner/rules-owner-run.sh` (source: `scripts/lab/vm/rules-owner-run.sh`)
on the lab VM with root-side code cf4f49d. The script's own output is `result-20261213-131241.txt`.

| Rule | How it was triggered | Result |
|---|---|---|
| `web_account_command_execution` | `runuser -u www-data -- /bin/sh -c id` | incident raised (high), twice: for `sh` and for `id` |
| `sudoers_write` | root wrote one comment line to `/etc/sudoers.d/zz-linxai.rule-test`, then removed it | incident raised (high) |
| `malware_callback_port` | one TCP connect attempt to 203.0.113.7:6789, nothing sent | incident raised (warning) |
| `ssh_unusual_port` | `ssh -p 443` connect attempt to 203.0.113.7, no login | incident raised (warning) |

The script reported the test file removed. Limits: one run, one machine; the address is documentation space
(TEST-NET-3), so no connection was ever established; no other incident appeared in the listing during the run.
