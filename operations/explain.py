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
GENERATIONS = 3                     # rotated files the ledger writer keeps (operations/audit.py)
ID_MIN = 8                          # shortest id prefix accepted by a search


def ledger_files(path):
    """The current ledger file, then its rotated generations, newest first."""
    path = Path(path)
    return [path] + [path.with_name(f"{path.name}.{index}") for index in range(1, GENERATIONS + 1)]


def iter_ledger_lines(path, chunk=65536):
    """Every complete raw line of the retained ledger, newest first.

    Audit 11 Dec 2026 (H-4, RC-5): readers looked at the last 256 KiB only, which was 3.6
    minutes on the lab VM, so a job's trail disappeared from --logs, --timeline and --explain
    long before the ledger dropped it. Reading backwards costs nothing for the common case
    (the newest records) and still reaches the oldest retained record when asked."""
    seen = set()
    for candidate in ledger_files(path):
        try:
            stream = candidate.open("rb")
        except OSError:
            continue
        with stream:
            try:
                info = os.fstat(stream.fileno())
                identity = (info.st_dev, info.st_ino)
            except OSError:
                identity = None
            if identity is not None and identity != (0, 0):
                if identity in seen:           # rotated while being read: do not read it twice
                    continue
                seen.add(identity)
            position, rest = stream.seek(0, os.SEEK_END), b""
            while position > 0:
                size = min(chunk, position)
                position -= size
                stream.seek(position)
                lines = (stream.read(size) + rest).split(b"\n")
                rest = lines.pop(0) if position > 0 else b""    # may be the tail of an earlier line
                for line in reversed(lines):
                    if line.strip():
                        yield line


def _parse(line):
    try:
        record = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        return None
    return record if isinstance(record, dict) else None


def tail_jsonl(path, limit=50, operation_id=None):
    """Last `limit` parseable records of the retained ledger, newest last. With operation_id,
    that operation's records wherever they are in the retained files."""
    limit = max(1, min(int(limit), MAX_RECORDS))
    needle = json.dumps(str(operation_id)).encode() if operation_id is not None else None
    records = []
    for line in iter_ledger_lines(path):
        if needle is not None and needle not in line:
            continue
        record = _parse(line)
        if record is None or (operation_id is not None and record.get("operation_id") != operation_id):
            continue
        records.append(record)
        # "received" (operation service) and "dispatch" (broker job) open a trail: nothing older.
        if len(records) >= limit or (operation_id is not None and record.get("phase") in {"received", "dispatch"}):
            break
    return records[::-1]


def find_records(path, limit=50, *, module=None, level=None, ident=None):
    """The last `limit` records that match the filter, newest last, over the whole retained
    ledger (so `--logs N --module health` is N health records, not the health records among
    the last N). `ident` is a job id or an operation id, or a prefix of at least 8 characters;
    a job's records are found through the link record the job worker writes."""
    limit = max(1, min(int(limit), MAX_RECORDS))
    ident = str(ident) if ident else None
    if ident is not None and len(ident) < ID_MIN:
        raise ValueError(f"An id or id prefix of at least {ID_MIN} characters is required")
    needle, linked, found = (ident.encode() if ident else None), set(), []
    for line in iter_ledger_lines(path):
        if needle is not None and needle not in line and not any(link in line for link in linked):
            continue
        record = _parse(line)
        if record is None:
            continue
        if ident is not None:
            operation = str(record.get("operation_id") or "")
            details = record.get("details") if isinstance(record.get("details"), dict) else {}
            job = str(details.get("job_id") or "")
            if job.startswith(ident) and operation:
                linked.add(operation.encode())            # written last, so it is met first
            if not (operation.startswith(ident) or job.startswith(ident) or (operation and operation.encode() in linked)):
                continue
        if (module or level) and not select_records([record], module, level):
            continue
        found.append(record)
        if len(found) >= limit:
            break
    return found[::-1]


def recent_activity(path, groups=50, *, skip_operations=(), max_lines=20000):
    """Records covering the newest `groups` timeline entries, newest last. One operation is
    one entry however many phase records it has; a record without an operation id is its own."""
    groups = max(1, min(int(groups), MAX_RECORDS))
    skip, known, records, extra = set(skip_operations), set(), [], 0
    for count, line in enumerate(iter_ledger_lines(path)):
        if count >= max_lines or extra >= 64:
            break
        record = _parse(line)
        if record is None:
            continue
        operation = record.get("operation_id") or None
        if operation in skip:
            continue
        key = operation or ("record", len(records))
        if key not in known:
            if len(known) >= groups:
                extra += 1                 # a little further, only to complete entries already kept
                continue
            known.add(key)
        records.append(record)
    return records[::-1]


def _safe(value, size=200):
    """Recorded output is evidence, not trusted text: one line, no control characters."""
    text = " ".join(str(value).split())
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)[:size]


one_line = _safe                    # public name: the CLI prints agent text through it


def _size(count):
    value = float(count)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def _percent(part, whole):
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


PSEUDO_FILESYSTEMS = ("tmpfs", "devtmpfs", "udev", "none", "efivarfs", "overlay", "squashfs")


def _memory_lines(text):
    lines = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] in {"Mem:", "Swap:"} and all(f.isdigit() for f in fields[1:]):
            total, used = int(fields[1]), int(fields[2])
            if fields[0] == "Mem:":
                available = int(fields[6]) if len(fields) >= 7 else total - used
                lines.append(f"Memory: {_size(total - available)} in use of {_size(total)} ({_percent(total - available, total)}); "
                             f"{_size(available)} available.")
            elif total:
                lines.append(f"Swap: {_size(used)} in use of {_size(total)} ({_percent(used, total)}).")
            else:
                lines.append("Swap: none configured.")
    return lines


def _disk_lines(text):
    rows, hidden = [], 0
    for line in text.splitlines()[1:129]:
        fields = line.split()
        if len(fields) < 6 or not (fields[1].isdigit() and fields[2].isdigit() and fields[3].isdigit()):
            continue
        if fields[0] in PSEUDO_FILESYSTEMS:
            hidden += 1
            continue
        total, used, free = int(fields[1]), int(fields[2]), int(fields[3])
        rows.append(f"{_safe(' '.join(fields[5:]), 60)}: {_size(used)} used of {_size(total)} ({_safe(fields[4], 5)}), {_size(free)} free.")
    lines = ["Disk usage by filesystem:"] + ["  " + row for row in rows[:16]] if rows else []
    if len(rows) > 16:
        lines.append(f"  and {len(rows) - 16} more.")
    if rows and hidden:
        lines.append(f"  ({hidden} temporary or virtual filesystem(s) not listed.)")
    return lines


def _service_line(fields, fallback=""):
    name = _safe(fields.get("Id") or fallback or "The service", 80)
    load, active, sub = (str(fields.get(key) or "") for key in ("LoadState", "ActiveState", "SubState"))
    if load and load != "loaded":
        return [f"{name} is not installed or cannot be loaded (load state: {_safe(load, 32)})."]
    if not active:
        return []
    running = active.lower() in {"active", "running"}
    detail = f" ({_safe(sub, 32)})" if sub and sub.lower() != active.lower() else ""
    return [f"{name} is {'running' if running else 'not running'}: state {_safe(active, 32)}{detail}."]


def _port_lines(text, port=None):
    places = []
    for line in text.splitlines()[:512]:
        fields = line.split()
        local = next((f for f in fields[3:5] if ":" in f), None) if len(fields) >= 4 else None
        if local and local not in places:
            places.append(local)
    where = f" on port {port}" if port else ""
    if not places:
        return [f"Nothing is listening{where}."]
    shown = ", ".join(_safe(place, 60) for place in places[:24])
    return [f"{len(places)} listening address(es){where}: {shown}" + (f" and {len(places) - 24} more." if len(places) > 24 else ".")]


def _compact(value):
    if isinstance(value, dict):
        return ", ".join(f"{_safe(k, 32)} {_compact(v)}" for k, v in list(value.items())[:8]
                         if not isinstance(v, (dict, list)))[:200]
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return "none"
    return _safe(value, 120)


def _json_lines(value, limit=24):
    """Plain `name: value` lines for a JSON result; never the raw JSON."""
    if not isinstance(value, dict):
        return [_compact(value)] if value not in (None, "", [], {}) else []
    lines = []
    for key, item in value.items():
        name = _safe(str(key).replace("_", " "), 40).capitalize()
        if isinstance(item, list):
            if not item:
                lines.append(f"{name}: none")
            elif all(not isinstance(entry, (dict, list)) for entry in item):
                lines.append(f"{name}: " + ", ".join(_compact(entry) for entry in item[:8])
                             + (f" and {len(item) - 8} more" if len(item) > 8 else ""))
            else:
                lines.append(f"{name}: {len(item)} item(s)")
                lines += ["  " + _compact(entry) for entry in item[:5]]
        elif isinstance(item, dict):
            lines.append(f"{name}: {_compact(item) or 'no details'}")
        else:
            lines.append(f"{name}: {_compact(item)}")
        if len(lines) >= limit:
            lines.append("(more was recorded than is shown here.)")
            break
    return lines


def _process_lines(value):
    lines = []
    memory = value.get("memory") if isinstance(value.get("memory"), dict) else {}
    head = []
    if isinstance(value.get("cpu_percent"), (int, float)):
        head.append(f"CPU {value['cpu_percent']:g}% busy across {_compact(value.get('cpus'))} processor(s)")
    if isinstance(value.get("load"), list) and value["load"]:
        head.append("load average " + " ".join(_compact(v) for v in value["load"][:3]))
    if isinstance(memory.get("MemTotal"), int) and isinstance(memory.get("MemAvailable"), int):
        head.append(f"{_size(memory['MemAvailable'])} of {_size(memory['MemTotal'])} memory available")
    if head:
        lines.append("; ".join(head) + ".")
    processes = [p for p in value.get("processes") or [] if isinstance(p, dict)]
    if processes:
        lines.append("Busiest processes:")
        for proc in processes[:10]:
            lines.append(f"  {_safe(proc.get('comm'), 40)} (process {_compact(proc.get('pid'))}): "
                         f"{_compact(proc.get('cpu_percent'))}% CPU, priority (nice) {_compact(proc.get('nice'))}")
    return lines


def _agentless_lines(action, data, service=""):
    if action == "memory.usage" and isinstance(data.get("total_kb"), int) and isinstance(data.get("available_kb"), int):
        total, available = data["total_kb"] * 1024, data["available_kb"] * 1024
        return [f"Memory: {_size(total - available)} in use of {_size(total)} ({_percent(total - available, total)}); "
                f"{_size(available)} available."]
    if action == "disk.usage" and isinstance(data.get("filesystems"), list):
        rows = [f"  {_safe(row.get('mount'), 60)}: {_compact(row.get('use_pct'))}% used"
                + (f", {_size(row['avail_kb'] * 1024)} free of {_size(row['size_kb'] * 1024)}."
                   if isinstance(row.get("avail_kb"), int) and isinstance(row.get("size_kb"), int) else ".")
                for row in data["filesystems"][:16] if isinstance(row, dict)]
        return ["Disk usage by filesystem:"] + rows if rows else []
    if action.startswith("service.") and data.get("ActiveState") is not None:
        return _service_line(data, service)
    return _json_lines(data)


def result_text(row):
    """The recorded result of a finished job as plain lines (audit 11 Dec 2026, H-2: the CLI
    said only "postconditions were verified" and never the memory figures). Built from the
    stored output alone; [] when the job has not succeeded or recorded no output."""
    result = row.get("result") if isinstance(row.get("result"), dict) else {}
    request = row.get("request") if isinstance(row.get("request"), dict) else {}
    stdout = result.get("stdout")
    action = str(request.get("action") or "")
    parameters = request.get("parameters") if isinstance(request.get("parameters"), dict) else {}
    if result.get("status") != "succeeded" or not isinstance(stdout, str):
        return []
    if not stdout.strip():                 # an empty listing is itself the answer for a port query
        return _port_lines("", parameters.get("port")) if action == "ports.listen" else []
    prefix, lines = "", None
    try:
        if action == "remote.operation":
            nested = parameters.get("parameters") if isinstance(parameters.get("parameters"), dict) else {}
            prefix = f"On {_safe(parameters.get('asset'), 40)}: "
            action = str(parameters.get("action") or "")
            inner = json.loads(stdout).get("result")
            if isinstance(inner, dict) and isinstance(inner.get("stdout"), str) and "operation_id" in inner:
                stdout, parameters = inner["stdout"], nested      # a LINxAI peer ran the same typed action
            elif isinstance(inner, dict):
                lines = _agentless_lines(action, inner, str(nested.get("service") or ""))
            else:
                lines = _json_lines(inner)
        if lines is None:
            if action == "memory.usage":
                lines = _memory_lines(stdout)
            elif action == "disk.usage":
                lines = _disk_lines(stdout)
            elif action.startswith("service."):
                lines = _service_line(dict(line.split("=", 1) for line in stdout.splitlines() if "=" in line),
                                      str(parameters.get("service") or ""))
            elif action == "ports.listen":
                lines = _port_lines(stdout, parameters.get("port"))
            elif action == "process.list":
                lines = _process_lines(json.loads(stdout))
    except (AttributeError, KeyError, TypeError, ValueError):
        lines = None
    if not lines:
        try:
            value = json.loads(stdout)
        except ValueError:
            value = None
        lines = (_json_lines(value) if isinstance(value, (dict, list)) and value else
                 [_safe(line) for line in stdout.splitlines()[:20] if line.strip()])
    return [(prefix + line if index == 0 else line)[:240] for index, line in enumerate(lines[:40])]


IN_PROGRESS = frozenset({"queued", "validating", "approved", "dispatching", "cancelling"})


def outcome(row, now=None):
    """One plain sentence about where a job stands. No class names, no internal ids."""
    state = row.get("state", "unknown")
    result = row.get("result") if isinstance(row.get("result"), dict) else {}
    reason = _safe(result.get("reason") or "", 200)
    if state == "preview":
        expired = now is not None and row.get("expires", 0) <= now
        return ("This preview has expired; ask again to get a new one." if expired
                else "Waiting for your confirmation; nothing has been done yet.")
    if state in IN_PROGRESS:
        return {"queued": "Confirmed and waiting to start.",
                "dispatching": ("Waiting for your administrator authorization, or running."
                                if row.get("privilege") == "authenticated_admin" else "Running now."),
                "cancelling": "Being cancelled."}.get(state, "Being checked before it runs.")
    if state == "succeeded":
        return ("Done, and the result was checked." if result.get("verified")
                else "Done, but the result could not be checked.")
    if state == "cancelled":
        return "Cancelled; nothing further was done."
    if state == "interrupted_before_dispatch":
        return "LINxAI restarted before this started; nothing was done. Ask again if you still want it."
    if state == "unknown":
        return "It is not known whether this ran. LINxAI will not retry it; check the current state before acting."
    if state == "review_required":
        return "It ran, but the result could not be confirmed. Check the current state before acting." + (f" ({reason})" if reason else "")
    return "It did not run to completion" + (f": {reason}" if reason else "") + ("" if reason.endswith(".") else ".")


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
        # Checks run at preparation and again just before dispatch; count each one once.
        names = [(r.get("details") or {}).get("requirement") for r in passed if isinstance(r.get("details") or {}, dict)]
        count = len(set(names)) if names and all(names) and len(names) == len(passed) else len(passed)
        lines.append(f"{count} mandatory pre-execution check(s) passed.")
    for record in audit:
        if record.get("phase") == "dispatch":
            lines.append("The request was sent to the protected broker, which decides and records it as root.")
            break
    for record in failed[:3]:
        detail = record.get("details", {})
        lines.append(f"The {record.get('phase')} step failed on {detail.get('requirement', 'a requirement')}: {str(detail.get('reason', ''))[:160]}.")
    state = row.get("state", "unknown")
    result = row.get("result") or {}
    if state == "succeeded":
        lines.append("The operation finished and its postconditions were verified." if result.get("verified")
                     else "The operation finished but verification was not recorded.")
        found = result_text(row)
        if found:
            lines.append("Result:")
            lines += ["  " + line for line in found]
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
    if isinstance(incident.get("rule_source"), dict):
        # An adapted public rule: say whose it is. Fixed data from the rule file, printed as bounded text.
        try:
            from security.rules import attribution_lines
            lines += attribution_lines(incident["rule_source"])
        except Exception:
            lines.append("This rule is adapted from a public rule set; its attribution could not be read.")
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
    """Cross-module activity timeline (requirement 60): commands, audited operations,
    security incidents, advisory anomalies and kernel response policies merged by time,
    newest first. Read-only facts; nothing here carries authority.

    Each row names the module that wrote it (audit 11 Dec 2026, RC-8: every ledger row said
    "audit"); `source` says where the row was read from. An operation is one row, not one row
    per audited phase, and a run of identical rows is folded into one with a `count` (H-4:
    200 phase rows or 100 identical anomaly rows pushed every incident out of the view)."""
    from datetime import datetime
    rows = []
    for job in jobs:
        request = job.get("request") or {}
        rows.append({"time": job.get("updated") or job.get("created"), "module": "operations", "kind": "job",
                     "source": "job", "id": job.get("id"), "summary": f"{request.get('action')} — {job.get('state')}"})
    operations = {}
    for record in audit:
        try:
            stamp = datetime.fromisoformat(record["timestamp"]).timestamp()
        except (KeyError, TypeError, ValueError):
            continue
        details = record.get("details") if isinstance(record.get("details"), dict) else {}
        operation = record.get("operation_id") or None
        if operation is None:
            subject = next((details[key] for key in ("asset", "action", "pid") if details.get(key) is not None), None)
            rows.append({"time": stamp, "module": record_module(record), "kind": record.get("phase"), "source": "audit",
                         "id": "", "summary": f"{record.get('phase')}: {record.get('status')}"
                                              + (f" ({_safe(subject, 60)})" if subject is not None else "")})
            continue
        row = operations.get(operation)
        if row is None:
            row = operations[operation] = {"time": stamp, "module": record_module(record), "kind": "operation",
                                           "source": "audit", "id": operation, "action": None, "status": None, "final": False}
            rows.append(row)
        row["time"] = max(row["time"], stamp)
        if details.get("action") and not row["action"]:
            row["action"] = _safe(details["action"], 60)
        if record.get("phase") == "result" or not row["final"]:
            row["status"], row["final"] = record.get("status"), record.get("phase") == "result"
    for row in operations.values():
        action, status, final = row.pop("action"), row.pop("status"), row.pop("final")
        row["summary"] = f"{action or 'operation'} — {status}" + ("" if final else " (no result recorded yet)")
    for incident in incidents:
        target = (incident.get("evidence") or {}).get("target") or {}
        what = target.get("path") or f"{target.get('address')}:{target.get('port')}"
        rows.append({"time": incident.get("created"), "module": "security", "kind": "incident", "source": "security",
                     "id": incident.get("id"), "summary": f"{incident.get('rule')} on {_safe(what, 160)}"})
    for anomaly in anomalies:
        rows.append({"time": anomaly.get("created"), "module": "learning", "kind": "anomaly", "source": "learning",
                     "id": anomaly.get("id"),
                     "summary": f"new behaviour {_safe(anomaly.get('key'), 120)} ({anomaly.get('score_bits')} bits)"})
    for policy in policies:
        stamp = policy.get("created") or (policy.get("installed_ns") or 0) / 1e9 or None
        rows.append({"time": stamp, "module": "response", "kind": "policy", "source": "response", "id": policy.get("id"),
                     "summary": f"{policy.get('state')} block {policy.get('address')}:{policy.get('port')}"})
    rows = [r for r in rows if isinstance(r["time"], (int, float)) and not isinstance(r["time"], bool)]
    rows.sort(key=lambda r: r["time"], reverse=True)
    folded = []
    for row in rows:
        last = folded[-1] if folded else None
        if (last and row["kind"] not in {"job", "operation"}     # each command keeps its own row and id
                and (last["module"], last["kind"], last["summary"]) == (row["module"], row["kind"], row["summary"])):
            last["count"] += 1                 # the newest of the run is kept; older repeats are counted
            continue
        folded.append(dict(row, count=1))
    return folded[:max(1, min(int(limit), MAX_RECORDS))]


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
