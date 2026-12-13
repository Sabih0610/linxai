# VM verification, 12 December 2026 (commit 30baa5f), completing the 11 December run

Verification only; no product code changed. Run as `linxai` over SSH, no sudo. Root units untouched
(redeployed from bundle 30baa5f before this run; kprobe programs 7, policy qualified). Source:
`~/linxai-lab/30baa5f/src` with `.venv` copied by `cp -a` from a4208c8. Times are VM UTC.
`*.jsonl` files were not copied.

Step 7 (24-hour soak) was started and then **stopped on request** (see section 4); it is not a result.

## 1. Results

| # | Check | Command | Result | Evidence |
|---|---|---|---|---|
| 1 | Root redeploy log | read `runs/root-final.log` | Section 3 (sensor probes) is empty: no "baseline variant" fallback logged. Section 4: execve, connect, openat each compile OK in `current` and `baseline` variants (6/6 OK). | `root-final.log` |
| 2 | Start lab units | `systemd-run --user ...` monitor and agent; `operations.cli --status` | Both active. ebpf line: "degraded ... 30923 events have been lost before being checked (all-time total; latest loss in the last 15 minutes) ... last event loss 12 s ago, last sensor restart 12 s ago". Wording labels the 30923 as an all-time total, but the unit had just restarted so the loss was recent. Other lines ready (face not running, voice not installed). | `status-after-start.txt` |
| 3a | `(cd /etc && cat shadow)` | timeline 10 | Detected as `sensitive_file_attempt`, path still WRONG: `/home/linxai/linxai-lab/30baa5f/src/shadow` (expected `/etc/shadow`). | `t1-shadow.txt` |
| 3b | `./rt-x` from /tmp | timeline 10 | MISS: no `temporary_executable_attempt`; only learning anomaly `new behaviour /home/linxai/linxai-lab/30baa5f/src/rt-x` (path resolved against the shell's start directory, not /tmp). | `t2-tmpexec.txt` |
| 3c | Renamed bash with loopback socket on 8080 | listener confirmed with `ss -ltn`; `~/kw` removed; listener gone | MISS: only anomalies `new behaviour tcp/loopback/8080` and `/home/linxai/kw`; no incident. | `t3-renamed-shell.txt` |
| 3d | One connect to 127.0.0.1:31337 | timeline | PASS: exactly 1 new `unusual_connection_attempt` (the earlier one of 11 Dec is the only other in the last 100 rows). | `t4-port31337.txt` |
| 3e | One UDP datagram to 127.0.0.1:4444 | security rows in timeline 200 | PASS: 1 new `unusual_connection_attempt` on 127.0.0.1:4444 (27 -> 28 security rows). | `t5-udp4444.txt` |
| 3f | `--explain 34ef9f2f-804` (12-char id from timeline) | `operations.cli --explain` | PASS: explanation printed, rc 0 (11 Dec defect fixed). Deterministic rule text; no model request. | `t6-explain.txt` |
| 4 | Linux test group | `scripts/test.py linux` | PASS: 31 run, 0 skipped, 0 failures, 0 errors. `/tmp/tmp*/.linxai/agent.sock`: none left (11 Dec defect fixed). | `linux.log` |
| 5 | Firewall inspection | `operations.cli firewall.inspect` and agent `typed_preview` | Preview only: `authenticated_admin`, checks `linux_runtime`, `trusted_executable`, `authenticated_authorization`; direct call returns `authentication_authorization_required`. Not approved. App says nothing about the rules without admin approval. Ground truth (`root-final.log` section 6): ufw active, default deny incoming, 22/tcp and 23/tcp ALLOW IN (v4 and v6), nftables input policy drop. | `t7-firewall.txt`, `t7b-firewall-preview.txt` |
| 6 | Priority policy (req 48, 49) | config `window_s 20, interval_s 5, system_cpu_high 50, low 30`, mode 600; agent unit restarted; one `timeout 45 yes` in a user unit with `RuntimeMaxSec=60`, stdout null | INCONCLUSIVE. Ledger: `priority.config enabled` 00:24:25, then no `lower`, `skip` or `restore` records; ledger rows with module priority 8 before and after (nothing added by the load). Policy status: state `watching`, `records: []`, `pending_restorations: []`. No restore queued, so nothing to approve. Cleanup done: config deleted, agent restarted (`disabled_no_config` 00:27:06), no `yes` process. | `t8a`..`t8d` |
| 7 | 24 h soak | `LINXAI_TEST_SOAK=1 scripts/soak_integrated.py --hours 24 --out .../soak-20261212.jsonl` | Started 00:27:37Z, first 13 cycles all `available: false`; stopped 00:33:5xZ on request. Not a result. | `t10-soak-first-cycles.txt`, `t10b-soak-stopped.txt` |

## 2. Defects and findings

1. `(cd /etc && cat shadow)`: incident path is `<start dir>/shadow`, not `/etc/shadow`. Still present with the new sensor. Reproduce: step 3a.
2. `./rt-x` run from /tmp via relative path: no `temporary_executable_attempt`; path resolved against the wrong directory. Still present.
3. Renamed bash with a loopback socket: no incident, only anomalies. Still present with the current connect probe.
4. VM stall under one bounded load. A single `timeout 45 yes` (unit `RuntimeMaxSec=60`) stalled the SSH session for about 2 minutes: the unit ran 00:24:40 to 00:26:44 (journal: "reached runtime time limit", `timeout` status 124, 2 min 3 s CPU), i.e. neither the 45 s timeout nor the 60 s limit fired on time. The VM answered again afterwards (load 1.0, no reboot). This stall is also why the priority policy saw no sustained window. Reproduce: step 6.
5. Soak monitor availability: the soak counts the monitor as up only when its state is not `degraded`; the monitor stayed `degraded` (gaps 29666 all-time; sensor restart 12 min earlier) for all 13 cycles, so availability was 0 %. Yesterday's note says the status was degraded even with no loss in 15 minutes, so a soak started on this monitor database may fail availability regardless of host health. Not verified beyond 13 cycles (about 6 minutes).
6. `--timeline N` rejects N above 200 with `limit must be 1..200` (rc 2); documented behaviour, noted only because it breaks naive counting.
7. Resolved since 11 Dec: `--explain` accepts the short id; the linux group leaves no `agent.sock`.

## 3. Not run

* Exfiltration rule (needs a packet off the VM; see 11 Dec README).
* Priority policy decision, lowering and restore queue: no decision occurred (defect 4).
* Firewall rule contents through the app: needs administrator approval, which I did not attempt.
* Offline and desktop groups (not asked for today).
* Unattended-upgrades was not paused (needs sudo). `unattended-upgrades` is enabled; no apt timers were listed for the user.
* Model: no request reached the local model in this run (llama-server was loaded and idle).

## 4. Soak

Command (VM, as `linxai`, in `~/linxai-lab/30baa5f/src`):
`LINXAI_TEST_SOAK=1 nohup setsid .venv/bin/python -B scripts/soak_integrated.py --hours 24 --out ~/linxai-lab/30baa5f/runs/soak-20261212.jsonl > ~/linxai-lab/30baa5f/runs/soak-20261212.log 2>&1 &`

Started 2026-12-12T00:27:37Z (planned end would have been 2026-12-13T00:27:40Z). After the lead's change of plan
(owner wants more code changes first) I stopped only the soak runner (pid 7550, `kill`) at about 00:33:55Z. It is stopped on
request, not failed. A partial file of 13 cycles remains on the VM; do not summarize it as a soak result.

## 5. End state

Idle: no soak, no `yes`, no http.server, `~/kw` and `/tmp/rt-x` removed, `priority_policy.json` deleted. User units `linxai-monitor-lab` and
`linxai-agent-lab` active; root `linxai-broker`, `linxai-sensor`, `linxai-policy` active; load about 0.14.
