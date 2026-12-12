"""Integrated soak / availability run (original requirement 72).

Every interval: typed reads through an in-process OperationService, sensor health,
independent monitor status, and read-only checks that the running agent, the root broker
and the policy daemon answer; RSS of each long-running process. Every probe interval: a
harmless detection probe (owned /tmp script exec and an /etc/shadow open attempt without
reading) must produce monitor incidents. Writes one JSON line per cycle and a summary at
the end. Ordinary user only:
    setsid nohup python3 -B scripts/soak_integrated.py --hours 24 --out soak.jsonl &
    python3 -B scripts/soak_integrated.py --summarize soak.jsonl      (any existing file; writes nothing)

Result (audit RC-1 / T-2, 11 Dec 2026). Availability is measured over WALL time: each
available cycle vouches for one interval (less when the next cycle came sooner), and the
wall time runs from the first cycle to one interval after the last, so a host pause or a
stopped run lowers the figure instead of vanishing from it. The run PASSES only when it
covered the planned hours, wall-time availability is at least 99 %, no gap between cycles
exceeded three intervals, at least one detection probe ran and every probe was detected,
and the file holds a single run. Exit code 0 = pass, 1 = fail, 3 = not opted in.

Not exercised by this run: the local model, administrative dispatch through the broker
(only that the broker holds its socket), and the owner's audit ledger. The load is three
typed reads per interval; it is an availability soak, not a stress test.
"""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

ALL_COMPONENTS = ("ops", "sensor", "monitor", "agent", "broker", "policy")
PASS_AVAILABILITY_PCT = 99.0
LOSS_COUNTERS = ("kernel_lost", "queue_dropped", "buffer_evicted", "invalid", "store_errors")
SENSOR_KEYS = ("state", "kernel_lost", "queue_dropped", "buffer_evicted", "invalid", "store_errors", "filtered", "capture_stale")
SCOPE = ("typed reads, sensor, monitor, agent, broker socket and policy daemon; the local model, "
         "administrative dispatch and the audit ledger are not exercised")


def rss_kb(match, end=False):
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    for name in names:
        if name.isdigit():
            try:
                cmdline = Path(f"/proc/{name}/cmdline").read_bytes()
                if cmdline.endswith(match) if end else match in cmdline:
                    for line in Path(f"/proc/{name}/status").read_text().splitlines():
                        if line.startswith("VmRSS:"):
                            return int(line.split()[1])
            except OSError:
                continue
    return None


def probe(store_path, timeout=45):
    from operations.store import Store
    with tempfile.TemporaryDirectory(prefix="linxai-soak-probe-") as temp:
        script = Path(temp) / "probe"
        script.write_text("#!/bin/sh\nexit 0\n"); script.chmod(0o700)
        started = time.time()
        subprocess.run([str(script)], check=True, timeout=5)
        try: os.close(os.open("/etc/shadow", os.O_RDONLY))
        except PermissionError: pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            time.sleep(2)
            store = Store(store_path)
            try: rows = store.list("incident", 50)
            finally: store.close()
            rules = {r["rule"] for r in rows if r.get("created", 0) >= started - 1}
            if {"temporary_executable_attempt", "sensitive_file_attempt"} <= rules:
                return round(time.time() - started, 1)
    return None


class NoAudit:
    """The in-process typed reads are not written anywhere; the owner's ledger is not part of this run."""
    def append(self, record):
        pass


# Read-only checks. Each returns a small dict with "state"; an exception means unreachable.
def read_sensor():
    from security.sensor import SensorClient
    health = SensorClient().poll(0, None)["health"]
    return {k: health.get(k) for k in SENSOR_KEYS}


def read_monitor(state):
    from operations.store import Store
    store = Store(Path(state) / "security.sqlite")
    try: status = store.get("monitor", "status") or {}
    finally: store.close()
    record = {k: status.get(k) for k in ("state", "events", "incidents", "anomalies", "invalid", "gaps")}
    record["loss_total"] = (status.get("loss") or {}).get("total")      # lets component_up tell old loss from new
    record["age_s"] = round(time.time() - status.get("updated", 0), 1)
    return record


def check_agent(state):
    """The running agent answers its read-only status request (no job, no audit record)."""
    from operations.agent import AgentClient
    value = AgentClient(Path(state) / "agent.sock").call("status")
    return {"state": "degraded" if value.get("worker_degraded") else "ready", "queue": value.get("queue", 0)}


def check_broker(path="/run/linxai/broker.sock"):
    """A root process holds the broker's listening socket. Nothing is sent: no request, no
    authorization prompt and no operation; the broker drops the empty connection."""
    import socket, stat
    from operations import ipc
    info = Path(path).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
        raise PermissionError("Untrusted broker socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5); sock.connect(path)
        if ipc.credentials(sock)[1] != 0:
            raise PermissionError("Broker peer is not root")
    return {"state": "ready"}


def check_policy():
    """The policy daemon answers its read-only status request."""
    from security.policy_daemon import PolicyClient
    status = PolicyClient().call("status")
    return {"state": "ready", "qualified": bool(status.get("qualified")), "policies": len(status.get("policies") or [])}


def default_checks(state):
    return {"sensor": read_sensor, "monitor": lambda: read_monitor(state), "agent": lambda: check_agent(state),
            "broker": check_broker, "policy": check_policy}


def _grew(now, before, keys):
    return before is None or any((now.get(k) or 0) > (before.get(k) or 0) for k in keys)


def component_up(record, previous=None):
    """Which components this cycle saw working. Reads rows of every version of this script.

    Sensor and monitor count as up when "ready". "degraded" (capture loss, which newer
    sensors keep showing after the loss) counts as up only when the capture loop is running
    and no loss counter grew since the previous cycle, so a loss costs the cycle it happened
    in and not the rest of the run."""
    sensor = record.get("sensor") if isinstance(record.get("sensor"), dict) else {}
    monitor = record.get("monitor") if isinstance(record.get("monitor"), dict) else {}
    before = previous or {}
    old_sensor = before.get("sensor") if isinstance(before.get("sensor"), dict) and "kernel_lost" in before["sensor"] else None
    old_monitor = before.get("monitor") if isinstance(before.get("monitor"), dict) and "gaps" in before["monitor"] else None
    sensor_up = sensor.get("state") == "ready" or (sensor.get("state") == "degraded" and sensor.get("capture_stale") is False
                                                    and not _grew(sensor, old_sensor, LOSS_COUNTERS))
    age = monitor.get("age_s")
    fresh = isinstance(age, (int, float)) and age < 120
    # The monitor mirrors the sensor's health: its "degraded" is excused only by the same lasting, loss-free sensor state.
    # A monitor that is running and current but still reports OLD loss (its state holds "degraded" for 15 minutes
    # after one) is up when the sensor is up and no loss total grew since the previous cycle; rows without
    # `loss_total` (earlier runs) keep the original rule.
    old_loss = monitor.get("state") == "degraded" and sensor_up and "loss_total" in monitor and not _grew(monitor, old_monitor, ("gaps", "loss_total"))
    monitor_up = fresh and (monitor.get("state") == "ready" or old_loss or (monitor.get("state") == "degraded" and sensor_up
                                                                 and sensor.get("state") == "degraded"
                                                                 and not _grew(monitor, old_monitor, ("gaps",))))
    up = {"ops": bool(record.get("ops")) and all(o.get("ok") for o in record["ops"].values()),
          "sensor": bool(sensor_up), "monitor": bool(monitor_up)}
    for name in ("agent", "broker", "policy"):
        if isinstance(record.get(name), dict):
            up[name] = record[name].get("state") == "ready"
    return up


def observe(cycle, service, required, interval, checks, previous=None):
    """One cycle: the typed reads and every read-only check. Never raises for a failed component."""
    record = {"cycle": cycle, "time": time.time(), "interval": interval, "required": sorted(required), "ops": {}}
    actions = ["memory.usage", "disk.usage", "process.list"] + (["resource.forecast"] if cycle % 10 == 0 else [])
    for action in actions:
        t = time.monotonic()
        try:
            params = {"samples": 5} if action == "resource.forecast" else {}
            r = service.run({"action": action, "parameters": params})
            record["ops"][action] = {"ok": r.status == "succeeded" and bool(r.verified), "s": round(time.monotonic() - t, 3)}
        except Exception as exc:
            record["ops"][action] = {"ok": False, "error": type(exc).__name__}
    for name in ("sensor", "monitor", "agent", "broker", "policy"):
        try:
            record[name] = checks[name]()
        except Exception as exc:
            record[name] = {"state": "unreadable" if name == "monitor" else "unreachable", "error": type(exc).__name__}
    record["rss_kb"] = {"sensor": rss_kb(b"broker_entry.py\x00sensor"), "monitor": rss_kb(b"security.monitor") or rss_kb(b"linxai-monitor"),
                        "agent": rss_kb(b"linxai-agent") or rss_kb(b"operations.agent"),
                        "broker": rss_kb(b"broker_entry.py\x00", end=True), "policy": rss_kb(b"broker_entry.py\x00policy")}
    record["up"] = component_up(record, previous)
    record["available"] = all(record["up"].get(c, False) for c in required)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hours", type=float, default=24.0)
    parser.add_argument("--interval", type=float, default=30.0)
    parser.add_argument("--probe-every", type=float, default=3600.0)
    parser.add_argument("--state", default=str(Path.home() / ".linxai"))
    parser.add_argument("--out", default="soak.jsonl")
    parser.add_argument("--components", default=None,
                        help="components that must be up for a cycle to count as available (default: "
                             + ",".join(ALL_COMPONENTS) + "); a run without 'monitor' has no detection probe and cannot pass")
    parser.add_argument("--summarize", metavar="FILE",
                        help="recompute the result of an existing run file and exit 0 (pass) or 1 (fail); writes nothing")
    parser.add_argument("--summary-out", metavar="FILE", help="with --summarize: also write the summary JSON here")
    parser.add_argument("--summarize-only", action="store_true",
                        help="older form: summarize --out and write <out>.summary.json beside it")
    args = parser.parse_args(argv)
    named = [c for c in args.components.split(",") if c] if args.components else None
    if named and set(named) - set(ALL_COMPONENTS):
        parser.error("unknown component; choose from " + ",".join(ALL_COMPONENTS))
    if args.summarize or args.summarize_only:
        summary = summarize(Path(args.summarize or args.out), args.interval, named, args.hours,
                            write=not args.summarize, summary_out=args.summary_out)
        return 0 if summary["passed"] else 1
    if os.environ.get("LINXAI_TEST_SOAK") != "1":   # hours of load and hourly attack probes
        print("PENDING: opt in with LINXAI_TEST_SOAK=1 on the prepared isolated target"); return 3
    from operations.registry import ActionRegistry
    from operations.service import LocalPolicy, OperationService
    from operations.workflows import WorkflowSystem
    required = set(named or ALL_COMPONENTS)
    uid, state, out = os.getuid(), Path(args.state), Path(args.out)
    service = OperationService(ActionRegistry(actor_uid=uid), WorkflowSystem(), LocalPolicy(uid), NoAudit())
    checks = default_checks(state)
    end, next_probe, cycle, previous = time.monotonic() + args.hours * 3600, time.monotonic(), 0, None
    with out.open("a") as log:
        while time.monotonic() < end:
            started = time.monotonic()
            record = observe(cycle, service, required, args.interval, checks, previous)
            if "monitor" in required and time.monotonic() >= next_probe:
                try: record["probe_s"] = probe(state / "security.sqlite")
                except Exception: record["probe_s"] = None          # a probe that could not run was not detected
                next_probe = time.monotonic() + args.probe_every
            log.write(json.dumps(record) + "\n"); log.flush()
            cycle, previous = cycle + 1, record
            time.sleep(max(0.0, args.interval - (time.monotonic() - started)))
    summary = summarize(out, args.interval, sorted(required), args.hours)
    return 0 if summary["passed"] else 1


def load(path):
    """Rows of a run file. A torn line (file copied while the run was writing) is counted, never guessed at."""
    rows, torn = [], 0
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            torn += 1; continue
        if isinstance(row, dict) and isinstance(row.get("time"), (int, float)) and "available" in row:
            rows.append(row)
        else:
            torn += 1
    return rows, torn


def summarize(out, interval=30.0, components=None, planned_hours=None, write=True, summary_out=None):
    """Result of a run file in any format this script has written; see the module text for the rule."""
    rows, torn = load(out)
    planned = 24.0 if planned_hours is None else float(planned_hours)
    if not rows:
        summary = {"cycles": 0, "planned_hours": planned, "unreadable_lines": torn, "passed": False, "failed": ["no cycles recorded"]}
        return _finish(summary, out, write, summary_out)
    interval = float(rows[-1].get("interval") or interval)
    times = [r["time"] for r in rows]
    steps = [b - a for a, b in zip(times, times[1:])]
    covered = [min(interval, max(0.0, step)) for step in steps] + [interval]
    wall = times[-1] - times[0] + interval
    availability = 100 * sum(c for r, c in zip(rows, covered) if r["available"]) / wall
    pauses = [{"after_cycle": rows[i].get("cycle"), "seconds": round(step, 1)} for i, step in enumerate(steps) if step > 3 * interval]
    restarts = sum(1 for a, b in zip(rows, rows[1:]) if not isinstance(b.get("cycle"), int) or not isinstance(a.get("cycle"), int)
                   or b["cycle"] <= a["cycle"] or b["time"] < a["time"])
    probes = [r["probe_s"] for r in rows if "probe_s" in r]
    missed = sum(p is None for p in probes)
    latencies = sorted(o["s"] for r in rows for o in (r.get("ops") or {}).values() if "s" in o)
    rss = {name: [r["rss_kb"][name] for r in rows if isinstance(r.get("rss_kb"), dict) and r["rss_kb"].get(name)]
           for name in ("sensor", "monitor", "agent", "broker", "policy")}
    span = lambda values: [values[0], values[-1], max(values)] if values else None
    lost = [r["sensor"].get("kernel_lost") or 0 for r in rows if isinstance(r.get("sensor"), dict)]
    gaps = [r["monitor"]["gaps"] for r in rows if isinstance(r.get("monitor"), dict) and isinstance(r["monitor"].get("gaps"), int)]
    down, previous = {}, None
    for row in rows:
        for name, ok in (row["up"] if isinstance(row.get("up"), dict) else component_up(row, previous)).items():
            down[name] = down.get(name, 0) + (not ok)
        previous = row
    recorded = rows[-1].get("required") if isinstance(rows[-1].get("required"), list) else None
    failed = []
    if wall < planned * 3600 - 2 * interval:
        failed.append(f"ran {wall / 3600:.2f} h of the planned {planned:g} h")
    if availability < PASS_AVAILABILITY_PCT:
        failed.append(f"availability {availability:.2f} % of wall time is below the {PASS_AVAILABILITY_PCT:g} % required")
    if pauses:
        failed.append(f"{len(pauses)} pause(s) longer than {3 * interval:g} s between cycles, longest {max(p['seconds'] for p in pauses)} s")
    if not probes:
        failed.append("no detection probe ran")
    elif missed:
        failed.append(f"{missed} of {len(probes)} detection probes were not detected")
    if restarts:
        failed.append(f"the file holds more than one run ({restarts} restart(s) of the cycle counter)")
    summary = {"components": recorded or components, "planned_hours": planned, "cycles": len(rows),
               "hours": round((times[-1] - times[0]) / 3600, 2), "wall_hours": round(wall / 3600, 2),
               "observed_hours": round(sum(covered) / 3600, 2), "interval_s": interval,
               "median_cycle_s": round(statistics.median(steps), 2) if steps else None,
               "unavailable_cycles": sum(not r["available"] for r in rows),
               "availability_pct": round(availability, 2), "availability_basis": "wall time",
               "availability_cycles_pct": round(100 * sum(bool(r["available"]) for r in rows) / len(rows), 2),
               "component_down_cycles": down,
               "not_checked": [c for c in ("agent", "broker", "policy") if not any(isinstance(r.get(c), dict) for r in rows)],
               "host_pauses": len(pauses), "host_pause_seconds": round(sum(p["seconds"] for p in pauses), 1),
               "longest_gap_s": round(max(steps), 1) if steps else 0.0, "pauses": pauses[:20],
               "restarts": restarts, "unreadable_lines": torn,
               "detection_probes": len(probes), "detection_success": len(probes) - missed,
               "detection_latency_median_s": statistics.median([p for p in probes if p]) if any(probes) else None,
               "op_latency_p95_s": latencies[int(len(latencies) * 0.95) - 1] if latencies else None,
               "sensor_rss_kb_first_last_max": span(rss["sensor"]), "monitor_rss_kb_first_last_max": span(rss["monitor"]),
               "agent_rss_kb_first_last_max": span(rss["agent"]), "broker_rss_kb_first_last_max": span(rss["broker"]),
               "policy_rss_kb_first_last_max": span(rss["policy"]),
               "sensor_kernel_lost_max": max(lost) if lost else None,
               "monitor_gaps_first_last": [gaps[0], gaps[-1]] if gaps else None,
               "sensor_loss_final": rows[-1].get("sensor"), "scope": SCOPE,
               "pass_rule": f"planned hours covered, availability >= {PASS_AVAILABILITY_PCT:g} % of wall time, no pause, "
                            "at least one detection probe and every probe detected, one run in the file",
               "passed": not failed, "failed": failed}
    return _finish(summary, out, write, summary_out)


def _finish(summary, out, write, summary_out):
    text = json.dumps(summary, indent=2) + "\n"
    if write:
        Path(str(out) + ".summary.json").write_text(text)
    if summary_out:
        Path(summary_out).write_text(text)
    print(json.dumps(summary))
    if summary.get("not_checked"):
        print("NOTE: this file has no " + ", ".join(summary["not_checked"]) + " checks (written by the earlier runner); "
              "the result covers the typed reads, the sensor and the monitor only")
    print("PASS" if summary["passed"] else "FAIL: " + "; ".join(summary["failed"]))
    return summary


if __name__ == "__main__":
    raise SystemExit(main())
