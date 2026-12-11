"""Log viewer and plain-English explain mode (original requirements 61 and 62).

Explanations are deterministic templates over recorded facts (job rows, the
correlated operation audit ledger, incidents and anomalies). No model is used, so
an explanation cannot invent an outcome that was not recorded.
"""
import json
import os
from pathlib import Path

TAIL_BYTES = 262144
MAX_RECORDS = 200


def tail_jsonl(path, limit=50, operation_id=None):
    """Last `limit` parseable records of a JSONL ledger, newest last."""
    path = Path(path)
    if not path.exists():
        return []
    with path.open("rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - TAIL_BYTES))
        lines = stream.read().splitlines()
    if size > TAIL_BYTES:
        lines = lines[1:]                      # first line may be partial
    records = []
    for line in lines:
        try:
            record = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(record, dict) and (operation_id is None or record.get("operation_id") == operation_id):
            records.append(record)
    return records[-max(1, min(int(limit), MAX_RECORDS)):]


def _target(parameters):
    for key in ("service", "path", "asset", "policy_id"):
        if key in parameters:
            return f"{key} {parameters[key]}"
    if "pid" in parameters:
        return f"process {parameters['pid']} (start {parameters.get('start_ticks')})"
    if "port" in parameters and parameters["port"] is not None:
        return f"port {parameters['port']}"
    return "this machine"


def explain_job(row, audit=()):
    request = row.get("request", {})
    action, parameters = request.get("action", "unknown"), request.get("parameters", {})
    lines = []
    if row.get("text"):
        lines.append(f"You asked: \"{row['text'][:200]}\".")
    lines.append(f"LINxAI interpreted this as the typed action {action} on {_target(parameters)}.")
    lines.append("It required your administrator authorization through the protected broker."
                 if row.get("privilege") == "authenticated_admin" else "It ran with your ordinary account permissions.")
    warnings = row.get("security_warnings") or []
    if warnings:
        lines.append(f"The preview carried {len(warnings)} recent security warning(s), first: {warnings[0].get('rule')} on {warnings[0].get('target')}.")
    failed = [r for r in audit if r.get("status") == "failed"]
    passed = [r for r in audit if r.get("phase") == "validation" and r.get("status") == "passed"]
    if passed:
        lines.append(f"{len(passed)} mandatory pre-execution check(s) passed.")
    for record in failed[:3]:
        detail = record.get("details", {})
        lines.append(f"The {record.get('phase')} step failed on {detail.get('requirement', 'a requirement')}: {str(detail.get('reason', ''))[:160]}.")
    state = row.get("state", "unknown")
    result = row.get("result") or {}
    if state == "succeeded":
        lines.append("The operation finished and its postconditions were verified." if result.get("verified")
                     else "The operation finished but verification was not recorded.")
    elif state in {"preview", "queued", "validating", "approved", "dispatching"}:
        lines.append(f"The job is still {state}; nothing final has been recorded yet.")
    elif state == "unknown":
        lines.append("The agent restarted while this operation may have been running; LINxAI does not retry it automatically. Check the current state before acting.")
    else:
        lines.append(f"The job ended as {state}" + (f": {str(result.get('reason'))[:200]}." if result.get("reason") else "."))
    if result.get("restoration"):
        lines.append(f"A validated restoration ({result['restoration'].get('action')}) is available for review; it needs its own preview and confirmation.")
    return lines


def explain_incident(incident):
    evidence = incident.get("evidence", {})
    target = evidence.get("target", {})
    what = target.get("path") or f"{target.get('address')}:{target.get('port')}"
    lines = [f"The independent monitor raised {incident.get('rule')} ({incident.get('severity')}) for account {evidence.get('uid')}, "
             f"process {evidence.get('process') or evidence.get('pid')} touching {what}.",
             "This came from a deterministic rule on kernel evidence. It shows an attempt, not proof of harm: the syscall outcome is unknown."]
    lineage = incident.get("lineage") or {}
    chain = [hop.get("comm") or "?" for hop in lineage.get("chain", [])]
    if chain:
        lines.append(f"Process ancestry ({lineage.get('identity')}): " + " <- ".join(chain[:9]) + ".")
    elif lineage:
        lines.append(f"Process ancestry not available ({lineage.get('identity')}).")
    response = incident.get("response", "none")
    lines.append("No response has been taken." if response == "none" else f"Response state: {response}.")
    return lines


def explain_anomaly(anomaly):
    return [f"The learned baseline marked {anomaly.get('key')} as new behaviour for account {anomaly.get('uid')} "
            f"({anomaly.get('score_bits')} bits over {anomaly.get('baseline_events')} trained events).",
            "This is advisory: it is not an incident and cannot trigger any response or approval."]


def timeline(jobs=(), audit=(), incidents=(), anomalies=(), policies=(), limit=50):
    """Cross-module activity timeline (requirement 60): commands, audited operation
    phases, security incidents, advisory anomalies and kernel response policies merged
    by time, newest first. Read-only facts; nothing here carries authority."""
    from datetime import datetime
    rows = []
    for job in jobs:
        request = job.get("request") or {}
        rows.append({"time": job.get("updated") or job.get("created"), "module": "operations", "kind": "job",
                     "id": job.get("id"), "summary": f"{request.get('action')} — {job.get('state')}"})
    for record in audit:
        try:
            stamp = datetime.fromisoformat(record["timestamp"]).timestamp()
        except (KeyError, TypeError, ValueError):
            continue
        rows.append({"time": stamp, "module": "audit", "kind": record.get("phase"), "id": record.get("operation_id"),
                     "summary": f"{record.get('phase')}: {record.get('status')}"})
    for incident in incidents:
        target = (incident.get("evidence") or {}).get("target") or {}
        what = target.get("path") or f"{target.get('address')}:{target.get('port')}"
        rows.append({"time": incident.get("created"), "module": "security", "kind": "incident", "id": incident.get("id"),
                     "summary": f"{incident.get('rule')} on {what}"})
    for anomaly in anomalies:
        rows.append({"time": anomaly.get("created"), "module": "learning", "kind": "anomaly", "id": anomaly.get("id"),
                     "summary": f"new behaviour {anomaly.get('key')} ({anomaly.get('score_bits')} bits)"})
    for policy in policies:
        stamp = policy.get("created") or (policy.get("installed_ns") or 0) / 1e9 or None
        rows.append({"time": stamp, "module": "response", "kind": "policy", "id": policy.get("id"),
                     "summary": f"{policy.get('state')} block {policy.get('address')}:{policy.get('port')}"})
    rows = [r for r in rows if isinstance(r["time"], (int, float))]
    rows.sort(key=lambda r: r["time"], reverse=True)
    return rows[:max(1, min(int(limit), MAX_RECORDS))]


# ---- Command-line log viewer (requirement 61, SRS FR-31): summaries, recent records,
# module-specific events and a followed ledger. Read-only over the owner's own JSONL ledger.

LEVELS = ("info", "warning", "error")


def record_module(record):
    """Records written before the standard fields existed came from the operations ledger."""
    return str(record.get("module") or "operations")


def record_level(record):
    if record.get("level") in LEVELS:
        return record["level"]
    from .audit import severity
    return severity(record.get("status"))


def select_records(records, module=None, level=None):
    """Keep records of one module (or one event type, e.g. voice) at or above a level."""
    floor = LEVELS.index(level) if level else 0
    chosen = []
    for record in records:
        if module and module not in (record_module(record), record.get("event_type"), record.get("phase")):
            continue
        if LEVELS.index(record_level(record)) < floor:
            continue
        chosen.append(record)
    return chosen


def summarize_records(records):
    from collections import Counter
    stamps = sorted(str(r["timestamp"]) for r in records if r.get("timestamp"))
    return {
        "records": len(records),
        "first": stamps[0] if stamps else None,
        "last": stamps[-1] if stamps else None,
        "by_module": dict(Counter(record_module(r) for r in records)),
        "by_level": dict(Counter(record_level(r) for r in records)),
        "by_event": dict(Counter(str(r.get("event_type") or r.get("phase") or "event") for r in records)),
        "operations": len({r["operation_id"] for r in records if r.get("operation_id")}),
        "operations_with_errors": sorted({r["operation_id"] for r in records
                                          if r.get("operation_id") and record_level(r) == "error"})[:20],
    }


def format_record(record):
    stamp = str(record.get("timestamp") or "")[:19].replace("T", " ") or "-" * 19
    event = str(record.get("event_type") or record.get("phase") or "event")
    details = record.get("details") if isinstance(record.get("details"), dict) else {}
    extra = " ".join(f"{k}={str(v)[:40]}" for k, v in list(details.items())[:4])
    return (f"{stamp}  {record_level(record):<7} {record_module(record):<10} {event:<14} "
            f"{str(record.get('status', ''))[:24]:<24} {str(record.get('operation_id') or '')[:8]:<8} {extra}").rstrip()


def format_summary(summary):
    lines = [f"{summary['records']} records from {summary['first'] or '-'} to {summary['last'] or '-'}; "
             f"{summary['operations']} operations"]
    for title, key in (("module", "by_module"), ("level", "by_level"), ("event", "by_event")):
        counts = ", ".join(f"{name} {count}" for name, count in sorted(summary[key].items(), key=lambda kv: -kv[1]))
        lines.append(f"  by {title}: {counts or '-'}")
    if summary["operations_with_errors"]:
        lines.append("  operations with errors: " + ", ".join(op[:8] for op in summary["operations_with_errors"]))
    return lines


def follow_jsonl(path, emit, stop, *, interval=0.5, from_start=False):
    """Call emit(record) for every complete record appended to the ledger until stop() is true.
    Survives the ledger's rotation (a new file under the same name) and never reads a torn line."""
    import time
    path = Path(path)
    identity, offset, partial = None, 0, b""
    while not stop():
        try:
            info = path.stat()
        except FileNotFoundError:
            time.sleep(interval)
            continue
        if identity != (info.st_dev, info.st_ino) or info.st_size < offset:
            rotated = identity is not None
            identity, partial = (info.st_dev, info.st_ino), b""
            offset = 0 if (rotated or from_start) else info.st_size
        if info.st_size > offset:
            with path.open("rb") as stream:
                stream.seek(offset)
                chunk = stream.read(min(info.st_size - offset, TAIL_BYTES))
            offset += len(chunk)
            lines = (partial + chunk).split(b"\n")
            partial = lines.pop()
            for line in lines:
                try:
                    record = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(record, dict):
                    emit(record)
            continue
        time.sleep(interval)
