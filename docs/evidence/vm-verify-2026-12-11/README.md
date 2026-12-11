# VM verification without a password, 11 December 2026 (commit a4208c8)

Verification only: no product code was changed. Run as `linxai` on the lab VM over SSH, no sudo.
The root units (broker, sensor, policy) were not touched and run the earlier 11 December trusted
bundle, so the root sensor still has the older connect probe and older exec-path resolution.
Results for sensor-side behaviour are recorded as observed, not as regressions.

**Run status: INCOMPLETE.** Step 5 (priority policy under load) was started and the VM stopped
answering SSH while the load was running (details in section 3). Steps 1 to 4 completed. The
final cleanup of step 5 and the end state of the VM are NOT confirmed. Read section 3 first.

Evidence files in this folder: `offline.log`, `linux.log`, `desktop.log`, `sqa-desktop.log`,
`sqa-desktop/` (JSON and 28 screenshots). Detection and policy outputs (`timeline-*.txt`,
`attack-sim.txt`, `explain-full-id.txt`, `unusual-port-31337-incidents.txt`) were written on the VM
in `~/linxai-lab/a4208c8/runs/` and could not be copied back once SSH stopped; the relevant output
is quoted below from what the terminal showed.

## 1. Deployment (step 1)

* `git archive` on this Windows host produced CRLF line endings (`core.autocrlf=true` applies to
  archives). Verified with `file ui/render.py`: "with CRLF line terminators". Re-done with
  `git -c core.autocrlf=false archive --format=tar HEAD`; `file` then shows plain LF for
  `ui/render.py` and `install.sh`. A few tracked files are genuinely CRLF in the commit (for example
  `cie/__init__.py`, `resources/__init__.py`, `config/servers.yaml`, `AGENTS.md`); left as committed.
* `.venv` copied with `cp -a` from `2b91c01`. Its editable-install finder maps to an older tree
  (`edff5e1-dirty-20261207064637/src`). Harmless for `-m` and `scripts/*.py` (they put the tree on
  `sys.path` first), but a bare `python -c "import operations"` from another directory would load the
  old code.
* User units `linxai-agent-lab` and `linxai-monitor-lab` restarted from `~/linxai-lab/a4208c8/src`.
  `operations.cli --status`: core ready, broker ready, ebpf degraded (29,666 events lost earlier,
  none in the last 15 minutes, 2 sensor restarts), policy ready (kernel qualified, 0 blocks, automatic
  mode off), face not running, voice not installed, model ready, remote ready (2 assets), logging ready.

## 2. Results table

| # | Check | Command | Result | Evidence |
|---|---|---|---|---|
| 1 | Deploy and start units from a4208c8 | see section 1 | PASS | status output above |
| 2 | Offline tests | `scripts/test.py offline` | 894 run, 14 skipped, 0 failures, 3 errors; all 3 are the expected `SoakSummaryTests` (missing git-ignored `soak-20261209.jsonl`) | `offline.log` |
| 3 | Linux tests | `scripts/test.py linux` | PASS: 31 run, 0 skipped, 0 failures, 0 errors | `linux.log` |
| 4 | Desktop tests | `LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen scripts/test.py desktop` | PASS: 24 run, 1 skipped (`test_candidate_qt_toolkit`, "no GUI display configured"), 0 failures | `desktop.log` |
| 5 | Scripted desktop session against the real agent | `scripts/sqa_desktop_session.py --out ../runs/sqa-desktop` | PASS: 28/28 cases (D01 to D27 plus D20b) | `sqa-desktop.log`, `sqa-desktop/sqa-desktop.json`, PNGs |
| 6 | Detect `(cd /etc && cat shadow)` | cat refused (rc 1); `--timeline 10` | PASS with a defect: incident `sensitive_file_attempt` raised, but the path is wrong: `on /home/linxai/linxai-lab/a4208c8/src/shadow` instead of `/etc/shadow` | timeline output below |
| 7 | Detect `cat /proc/self/root/etc/shadow` | same | PASS: `sensitive_file_attempt on /etc/shadow`; `--explain` with the full id works | timeline output below |
| 8 | Detect executable run from /tmp via relative path | `cp /usr/bin/true /tmp/rt-x && (cd /tmp && ./rt-x); rm /tmp/rt-x` | FAIL (as observed with the old root sensor): no incident, only a learning anomaly `new behaviour /home/linxai/linxai-lab/a4208c8/src/rt-x`: the path was resolved against the wrong directory, so the `/tmp` rule could not match | timeline output below |
| 9 | Detect renamed shell with a socket | loopback listener on 8080 (confirmed with `ss -ltn`), `cp /bin/bash ~/kw && ~/kw -c 'exec 3<>/dev/tcp/127.0.0.1/8080; exec 3>&-'`, `kw` removed, listener stopped | FAIL (as observed): no incident (no `shell_network_connection`, no masquerade); only learning anomalies `new behaviour /home/linxai/kw` and `tcp/loopback/8080` | timeline output below |
| 10 | Detect connect to an unusual port | listener on 31337, one `socket.create_connection` | PASS: exactly 1 new `unusual_connection_attempt` incident (15 now exist for 127.0.0.1:31337, 14 before, from earlier runs and tests) | `incident f1285bfc-15d4-...` |
| 11 | `linxai --attack-sim` | `operations.cli --attack-sim` | PASS: exit 0, 3 of 3 detected (`temporary_executable_attempt`, `sensitive_file_attempt`, `unusual_connection_attempt`). Note the sim detected the /tmp executable, case 8 did not (absolute versus relative path) | attack-sim output below |
| 12 | Exfiltration rule | `security/exfil.py` read only | NOT EXERCISED: it fires only on a connect to an address outside loopback and private ranges after a watched-file open; any trigger sends a packet off the VM, which cannot be done harmlessly here (the rule never fires for loopback or private targets) | none |
| 13 | Priority policy under load (req 48, 49) | see section 3 | INCOMPLETE, VM unresponsive | section 3 |

Timeline lines recorded (`--timeline`, newest first, trimmed):

```
(cd /etc && cat shadow):   security incident sensitive_file_attempt on /home/linxai/linxai-lab/a4208c8/src/shadow [b553f68a-07e]
cat /proc/self/root/...:   security incident sensitive_file_attempt on /etc/shadow [1b1df95a-c9e]
/tmp/rt-x:                 learning anomaly new behaviour /home/linxai/linxai-lab/a4208c8/src/rt-x (9.82 bits) [bb821727-34d]
renamed shell + socket:    learning anomaly new behaviour tcp/loopback/8080 (11.6 bits); new behaviour /home/linxai/kw (9.82 bits)
port 31337:                security incident unusual_connection_attempt on 127.0.0.1:31337 [f1285bfc-15d]
```

Attack simulation output:

```
DETECTED  temporary executable (temporary_executable_attempt) incident 3869042f-09d4-458c-96d7-7e9c472318af
DETECTED  watched file (sensitive_file_attempt) incident a967e8ab-e7bf-448e-820b-213b6ae1bd46
DETECTED  unusual port (unusual_connection_attempt) incident f29dd28b-ab2e-45d9-a38e-14d8d88863ed
3 of 3 simulated actions were detected by the monitor.     exit=0
```

Screenshots viewed: `02-memory-preview.png` (preview card with Confirm/Cancel/Details and security warnings),
`13-protection.png` (Attention needed banner, incident list with Explain/Respond),
`11-admin-fail-closed.png` (Jobs tab: restart request "Did not work", earlier read-only jobs Done).
All three match the recorded case text.

Model use: the desktop session ran no free-form model-routed request by design of its cases
(refusals and typed previews); the logs were not audited per request for model calls, so the count
of requests that reached the model is not known, but no step in this run asked for one.

## 3. Priority policy under load (step 5): INCOMPLETE

What was done:

1. Wrote `~/.linxai/priority_policy.json` (mode 600, directory 700):
   `{"schema": 1, "enabled": true, "window_s": 20, "interval_s": 5}`.
2. Restarted only `linxai-agent-lab` (stop, reset-failed, systemd-run). Ledger showed
   `priority.config enabled` at 15:13:38.
3. Started the load: `systemd-run --user --quiet --unit=rt-load /bin/sh -c "yes > /dev/null & yes > /dev/null & wait"`
   with no runtime limit, then slept 45 s inside the same SSH command. That SSH command never returned.

What went wrong: after the load started the VM stopped answering. SSH attempts then failed with
"Connection timed out during banner exchange" and "kex_exchange_identification: read: Connection
reset". VirtualBox reported the VM as `running`, and the Windows host was not short of resources at the
time (about 1.2 GB available, CPU 34%). Per the VM rules I stopped instead of retrying in a loop. I
could not stop `rt-load`, so **it may still be running, the priority-policy config file may still exist,
and the agent unit is still running with the policy enabled**. No decision records, nice values or
restore queue could be read. The requirement 48/49 check is therefore not done.

Process defect: I did not give the load unit a `RuntimeMaxSec`, so it has no time bound of its own.

## 4. Defects and findings

1. `(cd /etc && cat shadow)`: the incident names `<monitor cwd>/shadow` instead of `/etc/shadow` (relative path resolved against the wrong directory; old root sensor). Detected, wrong evidence path.
2. `./rt-x` run from `/tmp` through a relative path is not detected as `temporary_executable_attempt`; the same rule fires in `--attack-sim` (absolute path). Old root sensor; the fixed resolution is not active there.
3. A renamed bash with a loopback socket raises no incident, only anomalies. Old connect probe; not active-fix regression.
4. `linxai --timeline` prints shortened ids (`[1b1df95a-c9e]`) and `linxai --explain <that id>` fails with `No job, incident or anomaly with that id`; only the full uuid works. Reproduce: `--timeline 1`, then `--explain <printed id>`.
5. Running the offline tests on the VM while the monitor is live produces real incidents and a Protection banner "Attention needed" (temp-HOME writes to `.config/systemd/user/*.service` under `/tmp/tmp*`, and a connect to 127.0.0.1:1337). They show as recent security warnings on every preview card (`02-memory-preview.png`) for some minutes. Not a product bug, but it makes the soak baseline noisy.
6. The `linux` group leaves `/tmp/tmpj7mj_4iv/.linxai/agent.sock` behind (removed by hand).
7. The priority-policy run made the VM unresponsive to SSH (section 3); cause not established (cannot say whether the load, the policy or the host did it).

## 5. Not run

* Priority policy decision, nice values, restore queue and the ledger record count: VM unreachable.
* Exfiltration rule: see check 12.
* Copying `timeline-*.txt`, `attack-sim.txt` and similar files from the VM: SSH unavailable.
* No `sudo`, no broker, sensor or policy unit action, no model-routed request, no `*.jsonl` copied.
