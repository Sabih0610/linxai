# SENSOR package notes (fix round 11 Dec 2026)

## Monitor status shape (for the UI agent and the lead)

Row `monitor/status` in `~/.linxai/security.sqlite`, written by `security/monitor.py` on every tick
(about every 0.5 s). The agent returns it as `security["status"]` and overrides `state` to `"stale"`
when `updated` is more than 5 s old, or gives `{"state": "unknown"}` when the row is absent.

| Key | Type | Meaning |
|---|---|---|
| `state` | str | `"ready"`, `"degraded"`, `"starting"`, `"unavailable"` (agent adds `"stale"`, `"unknown"`). Only `"ready"` is healthy. |
| `reason` | str | NEW. One plain sentence saying why the state is not ready; `""` when ready. Built from counters and fixed words only (never evidence text). Safe to show as is. |
| `updated` | float | Wall time of the last tick. |
| `events`, `invalid`, `anomalies`, `gaps` | int | Cumulative. `gaps` = events evicted from the sensor ring before the monitor read them. |
| `incidents` | int | Cumulative **detections**. In a flood fewer rows are stored: see `suppressed`. |
| `suppressed` | dict, optional | NEW. `{"total": int, "rules": {rule: int}, "last": float}`: detections counted but not stored one by one (more than 30 of one rule for one uid in 60 s). Absent until it first happens. |
| `health` | dict | The sensor's health. `kernel_lost`, `queue_dropped`, `buffer_evicted` (int) are now cumulative across sensor restarts and monitor restarts. Also `state`, `capture_stale` (bool), `recent_loss` (bool, 10 s window), `invalid`, `filtered`, `store_errors`, `clients_dropped` (NEW, idle clients cut off), `hooks`, `source`, `last_poll`, optional `error`. |
| `loss` | dict | NEW. `{"total": int, "last": float or absent, "recent": bool, "sensor_restarts": int}`. `total` = `health.kernel_lost + health.queue_dropped + gaps`. `recent` is true for 900 s after the last loss or sensor restart. |
| `carry` | dict | Internal (totals from earlier sensor epochs). Do not display. |
| `error`, `error_stage` | str, optional | Only while `state == "unavailable"` after a failed tick: exception class name, and `"sensor"` or `"store"`. |
| `write_errors` | int, optional | Failed writes of this row (CA-20). |
| `lake_error` | str, optional | Class name; present while baseline training is failing (CS-15), removed when a cycle succeeds. |
| `cursor`, `epoch`, `trusted_source` | | Unchanged. |

Degraded means: `state != "ready"`. The monitor itself sets `"degraded"` when the sensor says so
(stale capture, loss in the last 10 s), when an event was malformed, or when `loss.recent` is true.

Two things the UI should change (`ui/plain.py:_loss`, `status_strip`, `protection`):

1. Do not add `buffer_evicted` and `gaps` together: they are the same events seen from two sides.
   Use `status["loss"]["total"]` (fall back to `kernel_lost + queue_dropped + gaps` for old rows).
2. The counters never reset, so "loss is not zero" as the test for "degraded" / "Attention needed"
   makes the banner permanent after one lost event. Use `state == "degraded"` or `loss.recent` for the
   warning, show `reason`, and show the cumulative count as information.

`operations/status.py` now also returns the state word `"degraded"` (constant `DEGRADED`); the ebpf line
is `not running` when the monitor has never run and `unavailable` when it has stopped reporting (> 10 s).

## Defects

| ID | Status | Files and functions | Test (`test_fix_sensor.py`) | Still open |
|---|---|---|---|---|
| CS-05 | FIXED, tested | `sensor.Buffer._commit/poll` (`delivered`; eviction of unread events is a loss and degrades); `monitor.Monitor._within_budget`, `tick` (flood aggregation, `suppressed`) | `CaptureLossTests.test_flood_...`, `test_a_reader_that_keeps_up...`, `test_incident_flood_is_aggregated...` | Not tried under real load. Suppressed network incidents get no automatic response (it is off by default). 4,000 loopback connects can still evict block evidence in the root store (not changed). |
| CS-06 | FIXED, tested | `monitor._account_loss`, `describe`; `operations/status.py:ebpf_verdict`, `_loss_text` | `test_loss_stays_visible...`, `test_loss_counters_survive...`, `test_unread_gap...`, `StatusTests.test_status_line_shows...` | A sensor restart is recorded as a loss of unknown size (no count is possible). Hold time 900 s is my choice. |
| RC-6 | FIXED, tested (socket probe UNVERIFIED on Linux) | `status._answers`, `check_broker`, `check_ebpf`, `ebpf_verdict`, `collect` (timeout wording) | `StatusTests` (4 tests) | `_answers` connects and sends nothing; real sockets not exercised here. |
| CS-07 | PARTLY, tested with doubles, UNVERIFIED on Linux | `sensor.Connections`, `sensor.serve`, sensor `main`; `policy_daemon.serve`, `main` (thread per connection, 16 owner + 8 root slots, oldest idle one cut off; requests still run one at a time under a lock) | `ConnectionTests` (2), `PolicyDaemonTests.test_policy_requests_are_serialized...` | The monitor has the owner's uid, so a very fast flood can still delay it; it can no longer be stalled by idle connections. |
| CS-09 (warnings) | FIXED, tested | `warnings.clean`, `_target`, `preview_warnings` | `WarningTextTests` (2) | UI half is the UI agent's. |
| CS-08 | FIXED, tested | `response.block_request(max_duration)`, `Responses.propose(model=, max_duration=)`, `ResponseWorker.tick` (1 model call and 32 proposals per tick, expired evidence escalated at once); `policy_daemon.handle` status gains `max_duration` | `ResponseWorkTests` (5) | Automatic response stays off by default. The manual "Respond" path does not pass `max_duration`. One-line change to the double in `test_response_policy.py` (accepts keyword options). |
| CS-11 | FIXED, tested with doubles, UNVERIFIED on Linux | `policy.Authority.tick/_tick_one` (bad row marked `review_required`, counted); `policy_daemon.safe_tick`, `Requalifier` (retry at 60 s, doubling to 16 min), status gains `tick_errors`, `qualify_attempts` | `PolicyDaemonTests` (4), `StatusTests.test_policy_line...` | A retry runs in the daemon loop; if every probe times out it can hold the socket for tens of seconds while unqualified. `security/kernel.py` not changed. |
| CS-15 | FIXED, tested | `lake.fit`, `run_cycle` (model trimmed to 180,000 bytes, rarest keys first; status `full`, `trimmed_keys`, `model_bytes`); `monitor.refresh_baseline` (`lake_error` set and cleared); status line shows it | `LakeBoundTests` (3) | "Anomalous events are trained as normal next cycle" (second half of the audit row) not changed. |
| CA-20 | FIXED, tested | `monitor.Monitor.tick` (second write failure counted, not raised; store read errors retry the batch instead of counting events invalid); `main` guard | `MonitorRobustnessTests` (2) | |
| Req 38 | FIXED, tested (function level) | new `security/exfil.py` (`Correlator`), wired in `monitor.tick` | `ExfiltrationTests` (8) | Rule `possible_data_exfiltration`, severity warning, `response: "advisory"` (the response worker never acts on it). No byte counts. Not correlated: reads through sudo/root, private or loopback destinations. I added "same parent" (pipeline siblings) beyond the brief, because only exec events carry a parent PID; say if you want it removed. Never run against a real kernel. |
| Req 43 | FIXED, tested with doubles, UNVERIFIED on Linux | new `security/attack_sim.py` (`run`, `Case`, `matches`, three cases) | `AttackSimulationTests` (8) | Returns 2 also when started as root or not on Linux. The incidents it causes stay in the list (they are the evidence). |

Also: `test_stability.py` one stub answer changed, because PLANNER's new planner refuses an empty `{}` answer.

## Verify on the VM after the soak

1. `sudo systemctl restart linxai-sensor linxai-policy` then `systemctl --user restart linxai-monitor`; `linxai --status`:
   ebpf `ready ... no capture loss recorded` (or `degraded` for 15 min with "1 sensor restart" if the monitor was running across the restart); policy `ready`.
2. CS-05/06: `for i in $(seq 20000); do /bin/true; done; linxai --status` : ebpf `degraded`, "N events lost in total", and still listed an hour later as `ready ... N events lost in total`.
3. CS-07: as the owner run `python3 -c "import socket,time;s=[socket.socket(socket.AF_UNIX) for _ in range(40)];[x.connect('/run/linxai-sensor/events.sock') for x in s];time.sleep(30)"` while watching `linxai --status`: ebpf stays ready; repeat with `/run/linxai-policy/control.sock`.
4. RC-6: `sudo systemctl stop linxai-broker; linxai --status` : broker `not running`. `systemctl --user stop linxai-monitor`, wait 15 s: ebpf `unavailable ... last reported N s ago`.
5. CS-11: `journalctl -u linxai-policy` after a restart shows qualification passed; no "lifecycle pass failed" lines.
6. Req 43: `linxai --attack-sim` (needs CLI-AUDIT's flag) or `python3 -c "from security.attack_sim import run; raise SystemExit(run())"` as the owner: three `DETECTED` lines, exit 0, `ls /tmp | grep linxai-attack-sim` empty.
7. Req 38: `python3 -c "import socket;open('/etc/shadow') if 0 else None"` is not enough; use `python3 -c "import socket
try: open('/etc/shadow')
except OSError: pass
s=socket.socket(); s.settimeout(2)
try: s.connect(('203.0.113.9',443))
except OSError: pass"` : one `possible_data_exfiltration` incident besides `sensitive_file_attempt`. `sudo cat /etc/shadow` followed by `curl` must raise none.
8. `.venv/bin/python -B -m unittest test_fix_sensor test_security_monitor test_response_policy -v` on Linux.

## Needed from other owners

- `scripts/test.py` (lead): register `test_fix_sensor`.
- `ui/plain.py` (UI): the two changes above; add a sentence for rule `possible_data_exfiltration`; `"advisory"` response should not show a Respond-disabled state as an error.
- `operations/explain.py:explain_incident` (CLI-AUDIT): plain wording for `possible_data_exfiltration` using `incident["correlation"]` (`relation`, `read_path`, `seconds_between`) and for `response == "advisory"`.
- `operations/broker.py` (AUTH, CP-9): `status._answers` connects to the broker socket and closes without sending. Do not write an audit line for a connection that closes before any byte, or every `--status` and every UI refresh will add one.
- `operations/agent.py` (CLI-AUDIT): its 5 s "stale" limit is tighter than status.py's 10 s; a tick that waits 5 s for the sensor can flap. Consider 10 s. Passing `max_duration` on the manual respond path is optional.
- `scripts/soak_integrated.py` (DEVICES): `record["monitor"]` can also carry `loss` and `suppressed`.

## Documentation to update

- `docs/MONITORING.md`: loss is cumulative and lasting (`loss`, `reason`, 900 s hold); incident flood budget (30 per rule and uid per 60 s, rest in `suppressed`); new advisory rule `possible_data_exfiltration` with its limits (no byte counts, sudo/root reads and private destinations not covered, PID matching in a 60 s window); sensor and policy sockets serve clients concurrently.
- `docs/VERIFICATION.md` / requirements rows 38, 43, 67: evidence is unit-level only until the VM steps above are run.
- `docs/RESPONSE_POLICIES.md`: one model call and 32 proposals per worker tick; duration shortened to root's `max_duration`; evidence older than 120 s escalates without a proposal; qualification is retried; daemon status has `max_duration`, `tick_errors`, `qualify_attempts`.
- Manual: `linxai --status` words now include `degraded`; `linxai --attack-sim` exit codes 0/1/2.

## Last test commands

- `python.exe -B scripts/test.py offline` : `SUMMARY group=offline run=431 skipped=26 failures=1 errors=1`
  (run before `test_fix_sensor` is registered). The error was `test_stability...drops_oldest_history` (PLANNER's planner
  change; fixed in the test stub afterwards). The failure was `test_candidate...only_import_installed_local_code`
  (PACKAGING's, passed when rerun alone).
- `python.exe -B -m unittest test_fix_sensor test_security_monitor test_security_warnings test_response_policy test_lake test_stability test_audit_records` : 128 tests, OK after the stub fix (4 skipped).
