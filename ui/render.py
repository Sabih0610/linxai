"""Plain-text views for the desktop client (original requirement 41).

The window used to show previews, security state and activity as raw JSON. These
functions turn the same agent responses into short readable text. They take only
data, so they are tested offline without Qt. Everything is advisory display: the
preview's full JSON is still shown underneath, because Confirm binds to the whole
preview and the owner must be able to read all of it.
"""
import json
import time

LIMIT = 65536


def _escape(char):
    code = ord(char)
    return {"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(char) or (f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")


def clean(value, size=160):
    """Untrusted evidence (a path, command output, a device reply) as one bounded line.

    CS-09 (11 Dec 2026): a file name containing newlines put attacker-chosen lines into the
    owner's preview. Every control, format (bidirectional override, zero width) and line
    separator character is shown as a visible escape, so evidence can never start a new line,
    hide text or reorder it."""
    text = str(value)
    if not text.isprintable():
        text = "".join(char if char.isprintable() else _escape(char) for char in text[:size * 4])
    return text if len(text) <= size else text[:size - 1] + "…"


def clean_lines(value, limit=40, width=200):
    """Multi-line command output: real line breaks stay, everything else is escaped per line."""
    text = str(value)[:16384].replace("\r\n", "\n").rstrip("\n")       # only a real line feed ends a line
    return [clean(line, width) for line in text.split("\n")[:limit]] if text else []


_clip = clean


def _age(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds}s ago"
    if seconds < 5400:
        return f"{seconds // 60} min ago"
    if seconds < 172800:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def _target(evidence):
    """Short description of what an incident's event touched."""
    if not isinstance(evidence, dict):
        return ""
    target = evidence.get("target")
    if not isinstance(target, dict):
        return ""
    if "path" in target:
        return _clip(target["path"], 120)
    if "address" in target:
        return f"{_clip(target['address'], 64)}:{_clip(target.get('port', '?'), 8)}"
    return ""


def _parameters(parameters):
    if not isinstance(parameters, dict) or not parameters:
        return "none"
    return ", ".join(f"{key}={_clip(json.dumps(value) if not isinstance(value, str) else value, 80)}"
                     for key, value in parameters.items())


def warning_lines(warnings):
    """Preview security warnings as one readable line each (newest first, as given)."""
    lines = []
    for warning in warnings or ():
        if not isinstance(warning, dict):
            continue
        where = f" on {_clip(warning['target'], 120)}" if warning.get("target") else ""
        who = f" by uid {warning['uid']}" if type(warning.get("uid")) is int else ""
        age = f", {_age(warning['age_s'])}" if isinstance(warning.get("age_s"), int) else ""
        lines.append(f"  ! [{_clip(warning.get('severity', 'warning'), 16)}] {_clip(warning.get('rule', 'incident'), 64)}"
                     f"{where}{who}{age}")
        if warning.get("related_to_action"):
            lines.append("    This operation is related to that incident.")
        if warning.get("message"):
            lines.append("    " + _clip(warning["message"], 200))
    return lines


def format_preview(row):
    """Readable summary of a preview, followed by the full preview JSON."""
    full = json.dumps(row, indent=2)
    if not isinstance(row, dict):
        return full
    if row.get("answer") is True:
        return "Answer (information only; nothing to confirm)\n\n" + full
    lines = []
    request = row.get("request") if isinstance(row.get("request"), dict) else {}
    if request:
        lines.append(f"Action: {_clip(request.get('action', '?'), 64)}")
        lines.append(f"Parameters: {_parameters(request.get('parameters'))}")
    if row.get("privilege"):
        privilege = row["privilege"]
        lines.append(f"Privilege: {_clip(privilege, 40)}" + (" (your password or face authorization is asked at dispatch)"
                                                 if privilege == "authenticated_admin" else ""))
    target = row.get("target") if isinstance(row.get("target"), dict) else {}
    if target.get("asset"):
        lines.append(f"Device: {_clip(target['asset'], 64)} ({_clip(target.get('platform', '?'), 32)})")
    if row.get("mandatory_checks"):
        lines.append("Checked again at dispatch: " + ", ".join(_clip(item, 48) for item in row["mandatory_checks"][:32]))
    if row.get("postconditions"):
        lines.append("Verified afterwards: " + ", ".join(_clip(item, 48) for item in row["postconditions"][:32]))
    if isinstance(row.get("expires"), (int, float)) and isinstance(row.get("created"), (int, float)):
        lines.append(f"Preview valid for {int(row['expires'] - row['created'])}s")
    context = row.get("security_context")
    warnings = row.get("security_warnings") or []
    if warnings:
        lines.append("")
        lines.append(f"Security warnings ({len(warnings)}):")
        lines.extend(warning_lines(warnings))
        lines.append("  Advisory evidence only; it does not block or authorize this preview.")
    elif context:
        lines.append({"checked": "Security: no recent incidents on this host",
                      "monitor_not_connected": "Security: the monitor has not recorded state; no warnings could be checked",
                      "unavailable": "Security: incident state could not be read; no warnings could be checked",
                      "not_configured": "Security: no monitor configured"}.get(context, f"Security: {_clip(context, 64)}"))
    conflicts = row.get("conflicts")
    if isinstance(conflicts, dict) and (conflicts.get("findings") or conflicts.get("alternatives")):
        lines.append("")
        lines.append(f"Conflict analysis: {_clip(conflicts.get('decision', '?'), 32)}")
        for finding in conflicts.get("findings") or ():
            if isinstance(finding, dict):
                lines.append(f"  - [{_clip(finding.get('level', '?'), 16)}] {_clip(finding.get('detail', finding.get('code', '')), 200)}")
        for alternative in conflicts.get("alternatives") or ():
            if isinstance(alternative, dict) and isinstance(alternative.get("request"), dict):
                alt = alternative["request"]
                lines.append(f"  alternative: {_clip(alt.get('action', '?'), 64)} ({_parameters(alt.get('parameters'))})"
                             f" — {_clip(alternative.get('reason', ''), 120)}")
    return "\n".join(lines) + "\n\nFull preview (what Confirm binds to):\n" + full


def format_security(security, now=None):
    """The Security tab: monitor state, recent incidents, anomalies and response policies."""
    now = time.time() if now is None else now
    if not isinstance(security, dict):
        return json.dumps(security, indent=2)[:LIMIT]
    lines = []
    status = security.get("status")
    if isinstance(status, dict):
        state = status.get("state", "unknown")
        counts = ", ".join(f"{key} {status[key]}" for key in ("events", "incidents", "anomalies", "gaps", "invalid")
                           if isinstance(status.get(key), int))
        updated = f", updated {_age(now - status['updated'])}" if isinstance(status.get("updated"), (int, float)) else ""
        lines.append(f"Monitor: {_clip(state, 32)}{updated}")
        if counts:
            lines.append(f"  Totals: {counts}")
    else:
        lines.append(f"Monitor: {_clip(status or 'unknown', 64)}")
        if security.get("reason"):
            lines.append(f"  {_clip(security['reason'], 200)}")
    incidents = [i for i in security.get("incidents") or () if isinstance(i, dict)]
    lines.append("")
    lines.append(f"Incidents ({len(incidents)} recent)" if incidents else "Incidents: none recorded")
    for incident in incidents:
        evidence = incident.get("evidence") if isinstance(incident.get("evidence"), dict) else {}
        when = f"{_age(now - incident['created'])}  " if isinstance(incident.get("created"), (int, float)) else ""
        where = _target(evidence)
        who = f" uid {evidence['uid']}" if type(evidence.get("uid")) is int else ""
        process = f" ({_clip(evidence['process'], 32)})" if evidence.get("process") else ""
        lines.append(f"  {when}[{_clip(incident.get('severity', '?'), 16)}] {_clip(incident.get('rule', '?'), 64)}"
                     f"{' on ' + where if where else ''}{who}{process}")
        response = incident.get("response")
        lines.append(f"    id {_clip(incident.get('id', '?'), 64)}; state {_clip(incident.get('state', '?'), 32)}"
                     + (f"; response {_clip(response, 32)}" if response and response != "none" else ""))
    anomalies = [a for a in security.get("anomalies") or () if isinstance(a, dict)]
    if anomalies:
        lines.append("")
        lines.append(f"Learned anomalies ({len(anomalies)}; advisory only, never a response trigger)")
        for anomaly in anomalies:
            when = f"{_age(now - anomaly['created'])}  " if isinstance(anomaly.get("created"), (int, float)) else ""
            lines.append(f"  {when}{_clip(anomaly.get('kind', '?'), 32)} uid {_clip(anomaly.get('uid', '?'), 12)}: "
                         f"{_clip(anomaly.get('key', ''), 120)} ({_clip(anomaly.get('score_bits', '?'), 12)} bits)")
    policies = security.get("policies")
    if policies is not None:
        lines.append("")
        if isinstance(policies, dict) and "policies" in policies:
            qualified = policies.get("qualified")
            lines.append("Response policies: kernel hook " + ("qualified this boot" if qualified else "not qualified")
                         + "; automatic reuse " + ("on" if policies.get("auto_enabled") else "off"))
            rows = [p for p in policies.get("policies") or () if isinstance(p, dict)]
            if not rows:
                lines.append("  none")
            for policy in rows:
                left = ""
                if isinstance(policy.get("expires_wall"), (int, float)):
                    remaining = int(policy["expires_wall"] - now)
                    left = f", {remaining}s left" if remaining > 0 else ", expired"
                lines.append(f"  {_clip(policy.get('state', '?'), 32)}: block uid {_clip(policy.get('uid', '?'), 12)} -> "
                             f"{_clip(policy.get('address', '?'), 64)}:{_clip(policy.get('port', '?'), 8)}{left} "
                             f"(v{_clip(policy.get('version', '?'), 8)}, {_clip(policy.get('id', '?'), 64)})")
        elif isinstance(policies, dict) and policies.get("state"):
            lines.append(f"Response policies: {_clip(policies['state'], 120)}")
    if security.get("enforcement"):
        lines.append("")
        lines.append(_clip(security["enforcement"], 200))
    return "\n".join(lines)[:LIMIT]


def format_jobs(jobs, now=None):
    """The Activity tab: one line per job, newest first as the agent lists them."""
    now = time.time() if now is None else now
    rows = [row for row in (jobs or {}).get("jobs") or () if isinstance(row, dict)] if isinstance(jobs, dict) else []
    if not rows:
        return "No jobs yet."
    lines = [f"{len(rows)} job(s)"]
    for row in rows:
        when = f"{_age(now - row['updated'])}  " if isinstance(row.get("updated"), (int, float)) else ""
        operation = f"  operation {_clip(row['operation_id'], 64)}" if row.get("operation_id") else ""
        lines.append(f"  {when}{_clip(row.get('state', '?'), 24):<12} {_clip(row.get('action', '?'), 48)}"
                     f"  job {_clip(row.get('id', '?'), 64)}{operation}")
    return "\n".join(lines)[:LIMIT]


def format_detail(row):
    """A job detail or reconciliation result: headline fields, then the full record."""
    full = json.dumps(row, indent=2)
    if not isinstance(row, dict):
        return full[:LIMIT]
    request = row.get("request") if isinstance(row.get("request"), dict) else {}
    lines = []
    if row.get("id"):
        lines.append(f"Job {_clip(row['id'], 64)}: {_clip(row.get('state', '?'), 32)}")
    if request:
        lines.append(f"Action: {_clip(request.get('action', '?'), 64)} ({_parameters(request.get('parameters'))})")
    result = row.get("result") if isinstance(row.get("result"), dict) else {}
    if result:
        verified = {True: "verified", False: "not verified"}.get(result.get("verified"), "verification unknown")
        lines.append(f"Result: {_clip(result.get('status', '?'), 32)}, {verified}"
                     + (f" — {_clip(result['reason'], 200)}" if result.get("reason") else ""))
        if result.get("stdout"):
            lines.append("Output:\n" + "\n".join("  " + line for line in clean_lines(str(result["stdout"])[:4096])))
    if row.get("error"):
        lines.append(f"Error: {_clip(row['error'], 300)}")
    progress = row.get("progress")
    if isinstance(progress, dict) and progress.get("tail"):
        lines.append(f"Latest {_clip(progress.get('stream', 'output'), 16)}: {_clip(progress['tail'], 300)}")
    head = "\n".join(lines)
    return ((head + "\n\nFull record:\n") if head else "") + full[:LIMIT]


# ---- health and assets views (requirement 56 and D6 "readable desktop views") -----------------
def _check_summary(check):
    if not isinstance(check, dict):
        return "?"
    if not check.get("ok"):
        return f"{_clip(check.get('check', '?'), 40)} failed: {_clip(check.get('reason', ''), 80)}"
    summary = check.get("summary") if isinstance(check.get("summary"), dict) else {}
    if "memory_used_percent" in summary:
        return f"memory {summary['memory_used_percent']:g}%"
    if "disk_max_percent" in summary:
        return f"disk {_clip(summary.get('disk_max_mount', '?'), 32)} {summary['disk_max_percent']}%"
    if "active" in summary:
        return f"{_clip(summary.get('service', '?'), 40)} {_clip(summary['active'], 16)}"
    if summary.get("reachable"):
        return "reachable"
    return f"{_clip(check.get('check', '?'), 40)} ok"


def health_rows(health, now=None):
    """Table rows (asset, platform, state, last check, summary) for the Health tab."""
    now = time.time() if now is None else now
    rows = []
    assets = health.get("assets") if isinstance(health, dict) else None
    for row in assets if isinstance(assets, list) else ():
        if not isinstance(row, dict):
            continue
        state = _clip(row.get("state", "?"), 24) + (" (stale)" if row.get("stale") else "")
        when = _age(now - row["checked_at"]) if isinstance(row.get("checked_at"), (int, float)) else "never"
        checks = row.get("checks") if isinstance(row.get("checks"), list) else []
        summary = ", ".join(_check_summary(c) for c in checks) or _clip(row.get("note", ""), 120)
        rows.append((_clip(row.get("id", "?"), 32), _clip(row.get("platform") or "?", 24), state, when, _clip(summary, 300)))
    return rows


def format_health(health, now=None):
    """Header and per-asset warnings below the Health table."""
    if not isinstance(health, dict):
        return "Health status unavailable."
    lines = []
    if health.get("enabled"):
        thresholds = health.get("thresholds") or {}
        lines.append(f"Polling every {_clip(health.get('interval_s'), 8)} s; warning at memory {_clip(thresholds.get('memory_warn_percent'), 8)}%"
                     f" and disk {_clip(thresholds.get('disk_warn_percent'), 8)}%. Checks are read-only.")
    else:
        detail = f" ({_clip(health.get('detail'), 120)})" if health.get("detail") else ""
        lines.append(f"Automatic polling is off: {_clip(health.get('config') or 'starting', 40)}{detail}. "
                     "Turn it on in ~/.linxai/health_policy.json; Check now works either way.")
    worker = health.get("worker") if isinstance(health.get("worker"), dict) else {}
    if worker.get("state") == "degraded":
        lines.append(f"Poller degraded: {_clip(worker.get('error', ''), 80)}")
    for row in health.get("assets") or ():
        if isinstance(row, dict) and (row.get("warnings") or row.get("state") in {"failed", "degraded"}):
            items = [str(w) for w in row.get("warnings") or ()]
            items += [_check_summary(c) for c in row.get("checks") or () if isinstance(c, dict) and not c.get("ok")]
            if row.get("note"):
                items.append(str(row["note"]))
            lines.append(f"{_clip(row.get('id', '?'), 32)}: " + "; ".join(_clip(i, 160) for i in items[:8]))
    return "\n".join(lines)[:LIMIT]


def format_status(status):
    """The Assets tab's agent status as short lines instead of raw JSON."""
    if not isinstance(status, dict):
        return json.dumps(status, indent=2)[:LIMIT]
    lines = [f"Workspace: {_clip(status.get('workspace') or 'none (file and project actions are off)', 200)}",
             f"Queued jobs: {_clip(status.get('queue', '?'), 8)}" + ("; worker degraded" if status.get("worker_degraded") else "")]
    assets = status.get("assets") if isinstance(status.get("assets"), dict) else {}
    if assets:
        lines.append(f"Configured assets ({len(assets)}):")
        for name in sorted(assets):
            platform = assets[name].get("platform", "?") if isinstance(assets[name], dict) else "?"
            lines.append(f"  {_clip(name, 32):<16} {_clip(platform, 24)}")
    else:
        lines.append("No configured assets (~/.linxai/assets.json).")
    face = status.get("face") if isinstance(status.get("face"), dict) else {}
    if face:
        lines.append(f"Face: {_clip(face.get('state', '?'), 80)}")
    response = status.get("response") if isinstance(status.get("response"), dict) else {}
    if response:
        lines.append(f"Automatic response worker: {_clip(response.get('state', '?'), 60)}")
    for key in ("broker", "model"):
        if status.get(key):
            lines.append(f"{key.capitalize()}: {_clip(status[key], 120)}")
    return "\n".join(lines)[:LIMIT]


def format_inspection(row):
    """A device or IoT inspection: headline, then the device output."""
    if not isinstance(row, dict):
        return json.dumps(row, indent=2)[:LIMIT]
    verified = {True: "verified", False: "not verified"}.get(row.get("verified"), "verification unknown")
    lines = [f"Inspection: {_clip(row.get('status', '?'), 32)}, {verified}"]
    if row.get("reason"):
        lines.append(f"Reason: {_clip(row['reason'], 200)}")
    try:
        output = json.loads(row.get("stdout") or "null")
    except ValueError:
        output = row.get("stdout")
    if output is not None:
        lines.append(json.dumps(output, indent=2) if not isinstance(output, str) else "\n".join(clean_lines(output, 200)))
    return "\n".join(lines)[:LIMIT]

# ---- Logs tab and priority policy (desktop coverage, 10 Dec 2026) ----------------------
# The typed CLI had --logs, --explain, --timeline and --status, and the agent served the
# automatic priority policy, but the window showed none of them. Display only.

def format_log_records(value):
    """The agent's `logs` answer: the owner's ledger records, newest last, one per line."""
    from operations.explain import format_record
    records = value.get("records") if isinstance(value, dict) else None
    if not isinstance(records, list):
        return json.dumps(value, indent=2)[:LIMIT]
    lines = [f"Last {len(records)} records of your audit ledger (~/.linxai/operations.jsonl):"]
    lines += [_clip(format_record(record), 300) for record in records if isinstance(record, dict)] or ["  (no records yet)"]
    incidents = value.get("incidents") or []
    if incidents:
        lines.append("")
        lines.append(f"Recent security incidents ({len(incidents)}); use Explain with an id:")
        for incident in incidents[:10]:
            if isinstance(incident, dict):
                lines.append(f"  {_clip(incident.get('id', '?'), 36):<36}  {_clip(incident.get('rule', '?'), 40)}")
    return "\n".join(lines)[:LIMIT]


def format_timeline(value):
    """The agent's `timeline` answer: one line per event, newest first."""
    rows = value.get("timeline") if isinstance(value, dict) else None
    if not isinstance(rows, list):
        return json.dumps(value, indent=2)[:LIMIT]
    lines = [f"Timeline: last {len(rows)} events across operations, audit, security, learning and response"]
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("time"), (int, float)):
            continue
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["time"]))
        lines.append(f"{when}  {_clip(row.get('module', '?'), 10):<10} {_clip(row.get('kind', '?'), 16):<16} "
                     f"{_clip(row.get('summary', ''), 90)}  [{_clip(str(row.get('id') or '')[:12], 12)}]")
    if len(lines) == 1:
        lines.append("  (nothing recorded yet)")
    return "\n".join(lines)[:LIMIT]


def format_explanation(value):
    if isinstance(value, dict) and isinstance(value.get("explanation"), list):
        head = f"{_clip(value.get('kind', 'item'), 16).capitalize()} {_clip(value.get('id', ''), 64)}"
        return "\n".join([head, ""] + [_clip(line, 600) for line in value["explanation"][:64]])[:LIMIT]
    return json.dumps(value, indent=2)[:LIMIT]


def format_readiness(report):
    """`linxai --status` as shown in the window: one line per module."""
    from operations.status import format_report
    if not isinstance(report, dict):
        return json.dumps(report, indent=2)[:LIMIT]
    ready = sum(1 for row in report.values() if isinstance(row, dict) and row.get("state") == "ready")
    return "\n".join([f"Module readiness: {ready} of {len(report)} ready (same checks as linxai --status)", ""]
                     + [_clip(line, 300) for line in format_report(report)])[:LIMIT]


def format_priority(status, now=None):
    """The automatic priority policy: state, what it lowered and what waits for the owner."""
    if not isinstance(status, dict) or not status:
        return "Automatic priority policy: not reported by this agent."
    if not status.get("enabled"):
        return ("Automatic priority policy: off (" + _clip(status.get("config", "not configured"), 80) +
                "). It lowers CPU priority only after the owner enables it in ~/.linxai.")
    now = time.time() if now is None else now
    health = status.get("health") if isinstance(status.get("health"), dict) else {}
    cpu = status.get("system_cpu_percent")
    lines = [f"Automatic priority policy: {_clip(health.get('state', '?'), 40)}"
             + (f", system CPU {cpu:.0f}%" if isinstance(cpu, (int, float)) else "")]
    records = [row for row in status.get("records") or [] if isinstance(row, dict)]
    for row in records[-10:]:
        when = row.get("lowered_at")
        age = f", {_age(now - when)}" if isinstance(when, (int, float)) else ""
        lines.append(f"  {_clip(row.get('comm', '?'), 20):<20} pid {_clip(row.get('pid', '?'), 8):<7} "
                     f"nice {_clip(row.get('original_nice', '?'), 4)} -> {_clip(row.get('applied_nice', '?'), 4)}  {_clip(row.get('state', '?'), 24)}{age}")
    pending = [row for row in status.get("pending_restorations") or [] if isinstance(row, dict)]
    if pending:
        lines.append("Waiting for you to restore (paste an id below, then Preview priority restoration):")
        for row in pending:
            lines.append(f"  {_clip(row.get('id', '?'), 64)}  {_clip(row.get('comm', '?'), 20)} pid {_clip(row.get('pid', '?'), 8)}")
    elif not records:
        lines.append("  Nothing lowered.")
    return "\n".join(lines)[:LIMIT]


def parse_point_value(text):
    """An IoT set-point value typed by the owner: true/false, an integer, or text. The
    registry still checks it against the configured point; this only keeps its JSON type.
    Text inside double quotes stays text ("1" is the word 1, not the number): CA-12."""
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return text[1:-1]
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    try:
        return int(text)
    except ValueError:
        return text


def parse_settings(text):
    """Device feature settings typed as a JSON object."""
    try:
        value = json.loads(text or "{}")
    except ValueError as exc:
        raise ValueError(f"Settings must be a JSON object: {exc}") from None
    if not isinstance(value, dict):
        raise ValueError("Settings must be a JSON object, for example {\"enabled\": true}")
    return value
