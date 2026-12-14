"""Plain words for the desktop (owner instruction, 11 Dec 2026).

The window is meant for someone who is not a system administrator. These functions turn the
agent's replies into what such a person reads: one sentence for what a request will do, the
result of a job as figures and tables, one sentence for a refusal, and whether the machine is
being watched. They take only data and return text or small dicts, so they are tested offline
without Qt.

Everything that comes back from the agent can contain evidence chosen by someone else (a file
name, command output, a device reply). It all passes through ui.render.clean, and none of it is
ever interpreted: these functions only describe; they decide nothing and authorize nothing.
"""
import json
import os
from pathlib import Path
import re
import time

from ui.render import _age, clean, clean_lines, format_preview

# Suggestion buttons for an empty conversation. A typed action (never free text) where one exists,
# so a suggestion works even while the local model is loading; each still ends in a preview.
SUGGESTIONS = (("Show disk usage", {"action": "disk.usage", "parameters": {}}),
               ("Check system health", {"action": "resource.forecast", "parameters": {}}),
               ("Any threats?", "threats"),
               ("What is using the CPU?", {"action": "process.list", "parameters": {"limit": 10}}))
HELP_LINES = ("You can ask in your own words. For example:",
              "  • show disk usage   • show memory usage   • what is using the CPU",
              "  • is ssh running   • restart nginx   • what is listening on port 22",
              "  • create file notes.txt   • any threats?",
              "LINxAI first shows what it would do. Nothing runs until you press Confirm on that card, "
              "and anything that changes the system asks for your password in the computer's own window.")
_THREAT_QUESTION = re.compile(
    r"^(?:(?:are there |is there |do i have |any |show (?:me )?(?:the )?|list (?:the )?|what (?:are|were) the )?"
    r"(?:any )?(?:recent |new |current |security )*(?:threats?|incidents?|alerts?|attacks?|intrusions?)(?: today| now| right now| recently)?"
    r"|(?:am i|is (?:my|this) (?:computer|machine|pc|system|laptop)) (?:safe|protected|secure|being attacked|under attack|hacked))[\s?.!]*$", re.I)
_HELP_QUESTION = re.compile(r"^(?:help|what can (?:you|i|linxai) (?:do|ask|say)|what do you do|how does this work)[\s?.!]*$", re.I)


def local_answer(text):
    """Questions about LINxAI itself that the window answers from what it already shows:
    "threats" (the Protection summary) or "help". Anything else goes to the agent. Display
    only: no request is made and nothing here can start an action."""
    text = " ".join(str(text).split())
    if _THREAT_QUESTION.match(text):
        return "threats"
    if _HELP_QUESTION.match(text):
        return "help"
    return None


def _n(count, noun):
    return f"{count:,} {noun}" + ("" if count == 1 else "s")
# Reachable through the generic "advanced action" control; each still ends in an ordinary preview.
ADVANCED_ACTIONS = ("device.discover", "device.config.probe", "device.config.batch", "process.priority.lower")
ADVANCED_EXAMPLES = {
    "device.discover": '{"asset": "srl1"}',
    "device.config.probe": '{"asset": "srl1", "feature": "system.hostname", "settings": {"hostname": "lab-1"}, "expected_revision": "<from an inspection>"}',
    "device.config.batch": '{"changes": [{"asset": "srl1", "feature": "system.hostname", "settings": {"hostname": "lab-1"}}], "transaction_id": "$uuid"}',
    "process.priority.lower": '{"pid": 1234, "start_ticks": 567890, "nice": 10}',
}
VOICE_MODEL_ENV = "LINXAI_VOICE_MODEL"
VOICE_MODEL_DIR = "voice-model"            # under ~/.linxai

_READS = frozenset({"disk.usage", "memory.usage", "ports.listen", "service.status", "process.list", "resource.forecast",
                    "path.inspect", "user.lookup", "iot.inspect", "device.config.read", "device.discover",
                    "device.inspect", "firewall.inspect", "device.config.probe", "response.autopolicy.status"})
_WORKSPACE = ("file.create", "directory.create", "environment.python", "project.")
_DEVICE_CHANGES = ("device.", "iot.")
_PROJECTS = {"project.scaffold": "a Python project", "project.node": "a Node.js project", "project.go": "a Go project",
             "project.cpp": "a C++ project", "project.docker": "a Docker project", "project.mern": "a MERN web project",
             "project.repository": "a Git repository", "environment.python": "a Python environment"}
_CLASS_PREFIX = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Action|Parameters|Timeout|Refused|Warning|Interrupt)|"
                           r"socket\.timeout|timeout|Busy): ")


# ---- small helpers -----------------------------------------------------------------------------
def _size(count):
    try:
        count = float(count)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(count) < 1024 or unit == "TB":
            return f"{count:.0f} {unit}" if unit in ("B", "KB") else f"{count:.1f} {unit}"
        count /= 1024


def _duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def _service(parameters):
    name = clean(parameters.get("service") or "the", 64)
    return name[:-len(".service")] if name.endswith(".service") else name


def _dict(value):
    return value if isinstance(value, dict) else {}


def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def fill_tokens(value):
    """Advanced action parameters: the text "$uuid" becomes a fresh transaction id."""
    from uuid import uuid4
    if value == "$uuid":
        return str(uuid4())
    if isinstance(value, dict):
        return {key: fill_tokens(item) for key, item in value.items()}
    if isinstance(value, list):
        return [fill_tokens(item) for item in value]
    return value


def default_voice_model(state=None, environ=None):
    """CS-16: the launcher starts the window without --voice-model, so Voice was always off.
    Look in LINXAI_VOICE_MODEL, then ~/.linxai/voice-model. Nothing is ever downloaded."""
    environ = os.environ if environ is None else environ
    candidates = [environ.get(VOICE_MODEL_ENV), Path(state or Path.home() / ".linxai") / VOICE_MODEL_DIR]
    for candidate in candidates:
        if candidate:
            path = Path(candidate)
            try:
                if path.is_absolute() and path.is_dir() and any(path.iterdir()):
                    return path
            except OSError:
                continue
    return None


def voice_hint(model):
    if model is not None:
        return ("Speak one short request. It is typed into the box for you and shown as a preview; "
                "nothing runs until you press Confirm. The speech model runs on this computer.")
    return ("Voice input is off: no speech model was found. Put a faster-whisper model folder at "
            f"~/.linxai/{VOICE_MODEL_DIR} (or start linxai-desktop with --voice-model FOLDER), then reopen "
            "this window. LINxAI never downloads a model by itself.")


# ---- failures (CA-06) --------------------------------------------------------------------------
def _split_failure(reason):
    """("ValueError", "UnsupportedAction"), "message" from "ValueError: UnsupportedAction: message"."""
    text, kinds = str(reason or "").strip(), []
    while True:
        match = _CLASS_PREFIX.match(text)
        if not match:
            return kinds, text
        kinds.append(match.group(0)[:-2])
        text = text[match.end():]


_AGENT_DOWN = {"FileNotFoundError", "ConnectionRefusedError", "ConnectionResetError", "ConnectionError", "BrokenPipeError"}
_TRY_SIMPLE = 'Try a simple request such as "show disk usage" or "is ssh running".'


def plain_failure(reason, context="request"):
    """One plain sentence for a refusal or failure, then what to try next. No exception class
    names, no internal ids, no traceback. `context` says what was being attempted: "request"
    (a typed request that may have gone to the local model), "device", "job" or "view"."""
    kinds, message = _split_failure(reason)
    outer, low = (kinds[0] if kinds else ""), message.lower()
    if "traceback (most recent call last)" in low:
        return "Something went wrong inside LINxAI while doing this. Nothing else was changed. Try again; if it keeps happening, look at Activity for the record."
    message = clean(message, 300).rstrip(". ")
    if outer in _AGENT_DOWN or "untrusted application socket" in low or (outer == "OSError" and not kinds[1:]):
        return ("LINxAI's background service is not answering, so nothing can be done from this window yet. "
                "Start it (run linxai-agent, or: systemctl --user start linxai-agent) and try again.")
    if "Busy" in kinds and message:            # the agent's own "busy, try again in a few seconds" sentence
        return message + "."
    if "database is locked" in low or "busy, try again" in low:
        return "LINxAI is busy saving data right now. Wait a few seconds and try again."
    if any(kind in ("TimeoutError", "socket.timeout", "timeout") for kind in kinds) or low in ("timed out", "the read operation timed out"):
        if context == "request":
            return ("That took too long, so LINxAI stopped waiting. The local AI model may still be loading: "
                    "try again in a minute. " + _TRY_SIMPLE)
        return "That took too long, so LINxAI stopped waiting. The other side may be slow or unreachable; try again."
    if any(kind in _AGENT_DOWN or kind == "URLError" for kind in kinds[1:]) or "connection refused" in low:
        if context == "request":
            return ("The local AI model is not running, so only simple requests can be understood right now. "
                    + _TRY_SIMPLE + " To use free wording, start Ollama on this computer.")
        return "Could not connect: the other side refused the connection. Check that it is switched on and reachable, then try again."
    if "unsupported plan intent" in low or "no supported action" in low:
        return ("LINxAI cannot do that yet. Nothing was run. It can show memory, disks, open ports and running programs, "
                "check or restart a service, create files in your workspace and manage configured devices.")
    if "preview expired" in low:
        return "That preview is no longer valid (a preview lasts one minute and can be used once). Ask again to get a new one."
    if "changed; preview again" in low or "differs from confirmed preview" in low:
        return "Something changed between the preview and your confirmation, so LINxAI did not run it. Ask again to see a fresh preview."
    if "unsupported api request" in low:
        return "This window and the LINxAI background service are different versions. Restart linxai-agent, then reopen this window."
    if "worker unavailable" in low or "queue is full" in low:
        return "LINxAI is not accepting new jobs right now (its job queue is full or stopped). Wait a moment and try again."
    if "cannot be safely cancelled" in low:
        return "This job is past the point where it can be stopped safely. Wait for it to finish; the result will be shown."
    if "only uncertain jobs" in low:
        return "This job has a definite result already, so there is nothing to check."
    if "no captured validated restoration" in low:
        return "This job has no recorded undo. Only some changes (device settings, priorities) can be undone from here."
    if "no job, incident or anomaly" in low or low in ("unknown job", "unknown incident"):
        return "LINxAI has no record with that id. It may be too old and no longer kept."
    if "wrong api peer" in low or "ordinary linux" in low:
        return "LINxAI only works for your own ordinary user account, not as root or for another user."
    if not message:
        return "That did not work, and no reason was given. Nothing was run. Try again."
    refused = any(kind in ("UnsupportedAction", "InvalidParameters", "PermissionError") for kind in kinds)
    lead = "LINxAI will not do that" if refused else "That did not work"
    return f"{lead}: {message}." + (" Nothing was run." if context in ("request", "device") else "")


# ---- what a request will do --------------------------------------------------------------------
def describe_request(request):
    """One plain sentence for a typed request. The action id is used only when nothing better is known."""
    request = _dict(request)
    action, p = str(request.get("action") or ""), _dict(request.get("parameters"))
    asset = clean(p.get("asset") or "the device", 48)
    path = clean(p.get("path") or p.get("relative_path") or "", 120)
    if action == "memory.usage":
        return "Show how much memory is in use"
    if action == "disk.usage":
        return "Show how full the disks are"
    if action == "ports.listen":
        which = f"port {clean(p['port'], 8)}" if p.get("port") is not None else "network ports"
        return f"List which programs are listening on {which}" + (" (UDP)" if p.get("protocol") == "udp" else "")
    if action == "service.status":
        return f"Check whether the {_service(p)} service is running"
    if action in ("service.start", "service.stop", "service.restart"):
        sentence = f"{action.split('.')[1].capitalize()} the {_service(p)} service"
        if p.get("port_free") is not None:
            sentence += f", only if port {clean(p['port_free'], 8)} is free"
        if p.get("port_occupied") is not None:
            sentence += f", only if port {clean(p['port_occupied'], 8)} is in use"
        return sentence
    if action == "file.create":
        return f"Create the file {path or '?'} in your workspace"
    if action == "directory.create":
        return f"Create the folder {path or '?'} in your workspace"
    if action in _PROJECTS:
        return f"Set up {_PROJECTS[action]} in the workspace folder {path or '?'}"
    if action == "project.deploy":
        return f"Build and start the project in the workspace folder {path or '?'}"
    if action == "process.list":
        return "List the programs using the most processor time"
    if action == "resource.forecast":
        return "Measure processor and memory use for a short time and estimate where they are heading"
    if action == "path.inspect":
        return f"Look at {path or 'a path'} and report who can use it"
    if action == "user.lookup":
        return f"Look up the user account {clean(p.get('user') or '?', 48)}"
    if action == "firewall.inspect":
        return f"Read the firewall rules for port {clean(p.get('port', '?'), 8)} (nothing is changed)"
    if action == "process.priority.lower":
        return f"Give process {clean(p.get('pid', '?'), 12)} a lower processor priority so other programs run first"
    if action == "process.priority.restore":
        return f"Give process {clean(p.get('pid', '?'), 12)} its earlier processor priority back"
    if action == "remote.operation":
        inner = describe_request({"action": p.get("action"), "parameters": p.get("parameters")})
        return f"{inner} on the remote computer {asset}"
    if action == "device.inspect":
        return f"Read the current state of the device {asset}"
    if action == "device.initialize":
        return f"Create the practice device file for {asset}"
    if action == "device.discover":
        return f"Find out what the device {asset} supports (read-only)"
    if action == "device.interface.set":
        return f"Turn the interface {clean(p.get('interface') or '?', 48)} on {asset} {'on' if p.get('enabled') else 'off'}"
    if action in ("device.interface.restore", "device.config.restore", "iot.point.restore"):
        return f"Undo an earlier change on {asset}"
    if action == "device.config.read":
        return f"Read the {clean(p.get('feature') or '?', 48)} setting of the device {asset}"
    if action == "device.config.probe":
        return f"Test whether the device {asset} would accept a {clean(p.get('feature') or '?', 48)} change (nothing is kept)"
    if action == "device.config.set":
        settings = _dict(p.get("settings"))
        detail = ", ".join(f"{clean(key, 32)} = {clean(value, 48)}" for key, value in list(settings.items())[:4])
        return f"Change {clean(p.get('feature') or '?', 48)} on the device {asset}" + (f" ({detail})" if detail else "")
    if action == "device.config.batch":
        changes = p.get("changes") if isinstance(p.get("changes"), list) else []
        names = ", ".join(clean(_dict(change).get("asset", "?"), 32) for change in changes[:4])
        return f"Apply configuration changes to {_n(len(changes), 'device')}" + (f": {names}" if names else "")
    if action == "iot.inspect":
        return f"Read the current values of the device {asset}"
    if action == "iot.point.set":
        return f"Set {clean(p.get('point') or '?', 48)} on the device {asset} to {clean(json.dumps(p.get('value')), 48)}"
    if action == "response.network.block":
        return (f"Block network connections to {clean(p.get('address', '?'), 64)} port {clean(p.get('port', '?'), 8)} "
                f"for {_duration(p.get('duration', 0)) if isinstance(p.get('duration'), (int, float)) else 'a limited time'}")
    if action == "response.policy.revoke":
        return "Remove the network block " + (f"(policy {clean(str(p['policy_id'])[:8], 12)}…) " if p.get("policy_id") else "") + "that LINxAI installed"
    if action == "response.autopolicy.set":
        if not p.get("enabled"):
            return "Switch automatic blocking of repeated failed SSH sign-ins off"
        return (f"Switch automatic blocking of repeated failed SSH sign-ins on: a computer that fails {clean(p.get('threshold', '?'), 4)} "
                f"times within {_duration(p.get('window_s', 0)) if isinstance(p.get('window_s'), int) else '?'} is blocked from "
                f"connecting for {_duration(p.get('block_s', 0)) if isinstance(p.get('block_s'), int) else '?'}; "
                f"this permission ends by itself after {clean(p.get('days', '?'), 3)} day(s)")
    if action == "response.autopolicy.unblock":
        return f"Remove the automatic SSH block on {clean(p.get('address', '?'), 64)} now"
    if action == "response.autopolicy.status":
        return "Show whether automatic SSH blocking is on and which addresses are blocked (nothing is changed)"
    if action == "auth.face.enroll":
        return "Record your face so it can approve administrator actions instead of typing the password"
    if action == "auth.face.revoke":
        return "Delete your recorded face; the password is used again"
    return f"Run the action {clean(action or 'unknown', 64)}"


LOCAL_ONLY = ("auth.face.enroll", "auth.face.revoke")


def local_only(row):
    """A sentence when this administrator action cannot be approved from a remote console, else None.
    Face enrollment needs the server's own camera and a local password prompt, and the remote-approval
    rule deliberately leaves its polkit action out, so offering a button for it would only end in a refusal."""
    action = str(_dict(_dict(row).get("request")).get("action") or "")
    if action in LOCAL_ONLY:
        return ("Face sign-in is set up and removed at the server itself (it needs the camera and a password prompt there). "
                "This window cannot do it for you.")
    return None


def _where(row):
    target, request = _dict(row.get("target")), _dict(row.get("request"))
    if target.get("asset"):
        kind = {"linux_ssh": "remote Linux computer", "linux_agentless": "remote Linux computer",
                "windows_agentless": "remote Windows computer", "netconf": "network device", "modbus": "industrial device",
                "mqtt": "smart device", "development_file": "practice device (a file)"}.get(target.get("platform"), "device")
        host = f" at {clean(target['host'], 64)}" if target.get("host") else ""
        return f"The {kind} {clean(target['asset'], 48)}{host}"
    if str(request.get("action", "")).startswith(_WORKSPACE) and target.get("workspace"):
        return f"This computer, inside your workspace folder {clean(target['workspace'], 120)}"
    return "This computer"


def _risk(row):
    request = _dict(row.get("request"))
    action, p = str(request.get("action") or ""), _dict(request.get("parameters"))
    nested = str(p.get("action") or "") if action == "remote.operation" else action
    if nested in _READS:
        return "none", "None. It only reads information; nothing is changed."
    if row.get("privilege") == "authenticated_admin":
        if action == "response.policy.revoke":
            return "high", ("High. It lifts a network block early, so connections to that address and port are allowed again. "
                            "Nothing else is changed.")
        if action == "response.autopolicy.set":
            return "high", ("High. While it is on, LINxAI blocks other computers from connecting to this one by itself, without asking, "
                            "within the limits shown. It never blocks this computer, its gateway, an address you listed, or a computer "
                            "that signed in recently. It ends by itself; you can switch it off at any time.")
        if action == "response.autopolicy.unblock":
            return "high", "High. It lets a blocked computer try to connect again. Nothing else is changed."
        if action.startswith("response."):
            return "high", "High. It changes what this computer may connect to. The block ends by itself and can be removed."
        if action == "process.priority.restore":
            return "high", ("High. It raises one program's processor priority back to what it was; this needs administrator rights. "
                            "Nothing else is changed.")
        if action.startswith("auth."):
            return "high", "High. It changes how administrator actions are approved on this computer."
        return "high", "High. It changes a system service on this computer. Other programs that depend on it may be interrupted."
    if action.startswith(_WORKSPACE):
        return "low", "Low. It only adds files inside your workspace folder; nothing outside it is touched."
    if action.startswith(_DEVICE_CHANGES) or action == "remote.operation":
        undo = " LINxAI records how to undo it." if "restore" not in action else ""
        return "medium", "Medium. It changes a setting on another device. The device is checked again afterwards." + undo
    return "low", "Low. It changes something for your own account only."


def _warning_sentence(warning):
    age = f", {_age(warning['age_s'])}" if isinstance(warning.get("age_s"), (int, float)) else ""
    related = " This request is related to it." if warning.get("related_to_action") else ""
    target, where = {}, str(warning.get("target") or "")
    address, _, port = where.rpartition(":")
    if where.startswith("/") or not (address and port.isdigit()):
        target = {"path": where} if where else {}
    else:
        target = {"address": address, "port": port}
    what = incident_sentence({"rule": warning.get("rule"), "evidence": {"target": target, "uid": warning.get("uid")}})
    return f"{what}{age}.{related}"


def preview_card(row):
    """What the Assistant shows for one agent reply: a card to confirm, or an answer to read."""
    if not isinstance(row, dict):
        return {"kind": "answer", "title": "LINxAI answered", "lines": clean_lines(json.dumps(row, indent=2), 40),
                "details": json.dumps(row, indent=2), "confirmable": False}
    details = format_preview(row)
    if row.get("answer") is True and row.get("kind") == "suggestions":
        return suggestion_card(row, details)
    if row.get("answer") is True and row.get("kind") == "conversation":
        return conversation_card(row)
    if row.get("answer") is True:
        return {"kind": "answer", "title": _answer_title(row), "lines": _answer_lines(row), "details": details, "confirmable": False}
    level, risk = _risk(row)
    admin = row.get("privilege") == "authenticated_admin"
    warnings = [_warning_sentence(w) for w in (row.get("security_warnings") or [])[:5] if isinstance(w, dict)]
    conflicts, notes, blocked = _dict(row.get("conflicts")), [], None
    for finding in (conflicts.get("findings") or [])[:6]:
        if isinstance(finding, dict):
            notes.append(clean(finding.get("detail") or finding.get("code") or "", 200))
    for alternative in (conflicts.get("alternatives") or [])[:3]:
        if isinstance(alternative, dict) and isinstance(alternative.get("request"), dict):
            notes.append("Another way: " + describe_request(alternative["request"]).lower()
                         + (f" ({clean(alternative['reason'], 120)})" if alternative.get("reason") else ""))
    if conflicts.get("decision") == "block":
        blocked = "LINxAI checked and this would certainly fail, so it cannot be confirmed. See the notes on this card."
    elif len(details) > 65536:        # never confirm what the owner cannot fully read (QA 13 Nov 2026)
        blocked = "This request is too large to show in full, so it cannot be confirmed. Make the request smaller."
    elif not row.get("id") or not row.get("digest"):
        blocked = "The reply was incomplete, so it cannot be confirmed. Ask again."
    valid = None
    if isinstance(row.get("expires"), (int, float)) and isinstance(row.get("created"), (int, float)):
        valid = max(0, int(row["expires"] - row["created"]))
    monitor = {"monitor_not_connected": "Security monitoring has not recorded anything yet, so recent threats could not be checked.",
               "unavailable": "The security records could not be read, so recent threats could not be checked."}.get(row.get("security_context"))
    return {"kind": "preview", "title": describe_request(row.get("request")), "where": _where(row), "risk_level": level,
            "risk": risk, "admin": admin,
            "password": ("Yes. Your computer will ask for your password (or enrolled face) before it runs."
                         if admin else "No."),
            "warnings": warnings, "monitor_note": monitor, "notes": [note for note in notes if note], "blocked": blocked,
            "confirmable": blocked is None, "valid_s": valid, "details": details[:65536]}


def suggestion_card(row, details):
    """The reply that asks "did you mean ...?" (ai.phrases). Never more than three choices. A choice with a
    `request` becomes a button that sends that text as a new request, which gets its own preview; one without
    (it needs a name or number first) is a sentence saying how to ask."""
    choices, lines = [], [clean(row.get("message") or "I am not sure what you meant. Nothing has run.", 200)]
    for item in (row.get("suggestions") if isinstance(row.get("suggestions"), list) else [])[:3]:
        if not isinstance(item, dict):
            continue
        label, request = clean(item.get("label") or "", 60), item.get("request")
        if isinstance(request, str) and request.strip():
            choices.append({"label": label, "request": clean(request, 200)})
        else:
            lines.append(f"{label}: say which one, for example “{clean(item.get('example') or '', 80)}”.")
    return {"kind": "answer", "title": "Which did you mean?", "lines": lines, "details": details, "confirmable": False,
            "suggestions": choices}


MODEL_LABEL = "From the local model on this computer. It is an explanation only: LINxAI ran nothing."


def conversation_card(row):
    """A chat reply (ai.conversation): neutral, plain text, no risk line, nothing to confirm, no job. Text written
    by the local model is labelled as such. Every line passes through clean(); suggestions become buttons that
    send an ordinary new request (which gets its own preview), at most three."""
    choices = []
    for item in (row.get("suggestions") if isinstance(row.get("suggestions"), list) else [])[:3]:
        if isinstance(item, dict) and isinstance(item.get("request"), str) and item["request"].strip():
            choices.append({"label": clean(item.get("label") or item["request"], 60), "request": clean(item["request"], 200)})
    model = row.get("source") == "local_model"
    return {"kind": "answer", "conversation": True, "source": "local_model" if model else "built_in", "title": "",
            "label": MODEL_LABEL if model else "", "lines": clean_lines(row.get("message") or "", 12, 400),
            "suggestions": choices, "details": "", "confirmable": False}


def _answer_title(row):
    return f"What the device {clean(row['device'], 48)} can do" if row.get("device") else "Answer (information only)"


def _answer_lines(row):
    lines = []
    identity = _dict(row.get("identity"))
    described = " ".join(clean(identity[key], 40) for key in ("vendor", "model", "os", "version") if identity.get(key))
    if described:
        lines.append(f"It is a {described}.")
    for key, label in (("proven", "Tested and working"), ("supported", "Supported"), ("ports", "Ports")):
        items = row.get(key) if isinstance(row.get(key), list) else []
        if items:
            lines.append(f"{label}: " + ", ".join(clean(item, 48) for item in items[:24]) + (" …" if len(items) > 24 else ""))
    for key, label in (("not_offered", "Not offered"), ("unsupported", "Not supported")):
        items = _dict(row.get(key))
        if items:
            lines.append(f"{label}: " + ", ".join(clean(item, 48) for item in list(items)[:24]))
    for note in (row.get("security_notes") if isinstance(row.get("security_notes"), list) else [])[:4]:
        lines.append("Note: " + clean(note, 200))
    if not lines:
        skip = {"answer", "device"}
        lines = [f"{clean(key, 40)}: {clean(value if isinstance(value, str) else json.dumps(value), 200)}"
                 for key, value in list(row.items())[:16] if key not in skip]
    lines.append("This is information only; there is nothing to confirm.")
    return lines


# ---- what a job did ----------------------------------------------------------------------------
_WAITING = {"queued": "Waiting to start…", "validating": "Checking that it is safe to run…", "approved": "Starting…",
            "dispatching": "Working…", "cancelling": "Stopping…", "preview": "Waiting for your confirmation."}
STATE_WORDS = {"succeeded": "Done", "failed": "Did not work", "cancelled": "Cancelled", "unknown": "Unclear: needs a check",
               "review_required": "Needs your review", "interrupted_before_dispatch": "Not run (LINxAI restarted)",
               "preview": "Not confirmed", "queued": "Waiting", "validating": "Checking", "approved": "Starting",
               "dispatching": "Running", "cancelling": "Stopping"}
FINAL_STATES = frozenset({"succeeded", "failed", "cancelled", "unknown", "review_required", "interrupted_before_dispatch"})


def state_words(state):
    return STATE_WORDS.get(state, clean(str(state or "?").replace("_", " "), 32))


def _table(header, rows):
    widths = [max(len(str(row[i])) for row in [header] + rows) for i in range(len(header))]
    return ["  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in [header] + rows]


def _memory(stdout):
    rows = {line.split(":")[0].strip().lower(): line.split()[1:] for line in stdout.splitlines() if ":" in line}
    mem = [int(value) for value in rows.get("mem", []) if value.isdigit()]
    if len(mem) < 3 or not mem[0]:
        return None
    available = mem[5] if len(mem) > 5 else mem[2]
    used = mem[0] - available
    lines = [f"{_size(available)} is free for programs to use."]
    swap = [int(value) for value in rows.get("swap", []) if value.isdigit()]
    if len(swap) >= 2:
        lines.append(f"Swap (overflow space on disk): {_size(swap[1])} of {_size(swap[0])} in use." if swap[0]
                     else "No swap space is set up.")
    percent = round(100 * used / mem[0])
    if percent >= 90:
        lines.append("Memory is nearly full; closing programs you do not need will help.")
    return f"Memory: {_size(used)} of {_size(mem[0])} in use ({percent}%).", lines, False


_PSEUDO = ("tmpfs", "devtmpfs", "udev", "none", "efivarfs", "overlay", "shm", "run")


def _disk(stdout):
    rows = []
    for line in stdout.splitlines()[1:]:
        parts = line.split(None, 5)
        if len(parts) == 6 and parts[1].isdigit() and parts[2].isdigit() and parts[3].isdigit():
            rows.append((parts[0], int(parts[1]), int(parts[2]), int(parts[3]), parts[4], parts[5]))
    real = [row for row in rows if row[0] not in _PSEUDO and not row[5].startswith(("/snap/", "/sys", "/proc", "/dev", "/run"))] or rows
    if not real:
        return None
    def percent(row):
        return int(row[4].rstrip("%")) if row[4].rstrip("%").isdigit() else 0
    fullest = max(real, key=percent)
    table = _table(("Location", "Size", "Used", "Free", "Full"),
                   [(clean(row[5], 40), _size(row[1]), _size(row[2]), _size(row[3]), clean(row[4], 6)) for row in real[:16]])
    headline = f"Disks: the fullest is {clean(fullest[5], 40)} at {percent(fullest)}%, with {_size(fullest[3])} free."
    if percent(fullest) >= 90:
        table.append("")
        table.append(f"{clean(fullest[5], 40)} is nearly full. Deleting files you no longer need will help.")
    return headline, table, True


def _service_state(stdout, parameters):
    facts = dict(line.split("=", 1) for line in stdout.splitlines() if "=" in line)
    name = clean(facts.get("Id") or parameters.get("service") or "The service", 64)
    load, active, sub = (clean(facts.get(key, "?"), 24) for key in ("LoadState", "ActiveState", "SubState"))
    if load == "not-found":
        return f"{name} is not installed on this computer.", [], False
    if load == "masked":
        return f"{name} is switched off permanently (masked) and cannot be started.", [], False
    words = {"active": "is running", "inactive": "is not running", "failed": "has failed (it stopped with an error)",
             "activating": "is starting", "deactivating": "is stopping"}.get(active, f"is in the state {active}")
    return f"{name} {words}.", [f"Detail from the system: {active} ({sub})."], False


def _ports(stdout, parameters):
    rows, seen = [], set()
    for line in stdout.splitlines():
        parts = line.split()
        local = next((part for part in parts[3:5] if ":" in part), None) if len(parts) >= 5 else None
        if not local:
            continue
        address, _, port = local.rpartition(":")
        everyone = address in ("0.0.0.0", "*", "[::]", "::")
        local_only = address.startswith(("127.", "[::1]")) or "%lo" in address
        reach = "any computer on the network" if everyone else "this computer only" if local_only else clean(address, 48)
        if (port, reach) not in seen:
            seen.add((port, reach))
            rows.append((clean(port, 8), reach))
    kind = "UDP" if parameters.get("protocol") == "udp" else "TCP"
    if parameters.get("port") is not None:
        port = clean(parameters["port"], 8)
        if not rows:
            return f"Nothing is listening on {kind} port {port}.", [], False
        return f"A program is listening on {kind} port {port} (reachable from {rows[0][1]}).", [], False
    if not rows:
        return f"No program is listening for {kind} connections.", [], False
    rows.sort(key=lambda row: int(row[0]) if row[0].isdigit() else 0)
    return (f"{_n(len(rows), kind + ' port')} {'is' if len(rows) == 1 else 'are'} open for incoming connections.",
            _table(("Port", "Reachable from"), rows[:40]), True)


def _processes(data):
    procs = [row for row in data.get("processes") or [] if isinstance(row, dict)]
    headline = f"The processor is {clean(data.get('cpu_percent', '?'), 8)}% busy"
    busiest = [row for row in procs if isinstance(row.get("cpu_percent"), (int, float)) and row["cpu_percent"] >= 1]
    if busiest:
        headline += f"; the busiest program is {clean(busiest[0].get('comm', '?'), 24)} ({busiest[0]['cpu_percent']:g}%)."
    else:
        headline += "; no single program is using much of it."
    memory = _dict(data.get("memory"))
    lines = []
    if memory.get("MemTotal") and memory.get("MemAvailable") is not None:
        lines.append(f"Memory: {_size(memory['MemTotal'] - memory['MemAvailable'])} of {_size(memory['MemTotal'])} in use.")
        lines.append("")
    if procs:
        lines += _table(("Program", "Processor", "Process id", "Owner"),
                        [(clean(row.get("comm", "?"), 24), f"{clean(row.get('cpu_percent', '?'), 8)}%", clean(row.get("pid", "?"), 10),
                          "you" if row.get("class") in ("background", "interactive", "own") else f"user {clean(row.get('uid', '?'), 10)}")
                         for row in procs[:12]])
    return headline, lines, True


def _forecast(data):
    cpu, memory = _dict(data.get("cpu")), _dict(data.get("memory"))
    risks = [clean(risk if isinstance(risk, str) else json.dumps(risk), 200) for risk in (data.get("risks") or [])[:6]]
    headline = ("No problem expected: processor and memory use look steady." if not risks
                else f"{_n(len(risks), 'possible problem')} ahead.")
    lines = [f"Processor: about {clean(cpu.get('level', '?'), 8)}% now, about {clean(cpu.get('predicted', '?'), 8)}% expected soon.",
             f"Memory: about {clean(memory.get('level', '?'), 8)}% now, about {clean(memory.get('predicted', '?'), 8)}% expected soon."]
    if isinstance(memory.get("seconds_to_exhaustion"), (int, float)):
        lines.append(f"At this rate memory would run out in about {_duration(memory['seconds_to_exhaustion'])}.")
    lines += ["Possible problem: " + risk for risk in risks]
    for row in (data.get("recommendations") or [])[:5]:
        if isinstance(row, dict):
            lines.append(f"A background program you could slow down: {clean(row.get('comm', '?'), 24)} (process {clean(row.get('pid', '?'), 10)}).")
    return headline, lines, False


def _generic(value, depth=0):
    """Any other JSON a helper printed, as "name: value" lines instead of braces and quotes."""
    lines = []
    if isinstance(value, dict):
        for key, item in list(value.items())[:24]:
            label = clean(str(key).replace("_", " "), 40).capitalize()
            if isinstance(item, (dict, list)) and item and depth < 2:
                inner = _generic(item, depth + 1)
                if len(inner) == 1 and len(inner[0]) < 100:
                    lines.append(f"{label}: {inner[0].strip()}")
                else:
                    lines.append(f"{label}:")
                    lines += ["  " + line for line in inner]
            else:
                lines.append(f"{label}: {_scalar(item)}")
    elif isinstance(value, list):
        if all(not isinstance(item, (dict, list)) for item in value):
            lines.append(", ".join(_scalar(item) for item in value[:24]) + (" …" if len(value) > 24 else ""))
        else:
            for item in value[:16]:
                lines.append("- " + ("; ".join(f"{clean(str(k).replace('_', ' '), 32)} {_scalar(v)}" for k, v in list(item.items())[:8])
                                     if isinstance(item, dict) else _scalar(item)))
    else:
        lines.append(_scalar(value))
    return lines[:60]


def _scalar(value):
    if value is True: return "yes"
    if value is False: return "no"
    if value is None or value == "" or value == [] or value == {}: return "none"
    return clean(value if isinstance(value, (str, int, float)) else json.dumps(value), 160)


_DONE = {"service.start": "The {service} service was started.", "service.stop": "The {service} service was stopped.",
         "service.restart": "The {service} service was restarted.", "file.create": "The file {path} was created.",
         "directory.create": "The folder {path} was created.", "response.network.block": "The block is in place.",
         "response.policy.revoke": "The block was removed.", "response.autopolicy.set": "The automatic blocking setting was saved.",
         "response.autopolicy.unblock": "The automatic block was removed.", "auth.face.enroll": "Your face was recorded.",
         "auth.face.revoke": "Your recorded face was deleted.", "process.priority.lower": "The program now has a lower priority.",
         "process.priority.restore": "The program has its earlier priority back."}


def _readable_extra(row, result):
    """The agent's own readable result (`result_text`, a list of safe lines, added for H-2).
    Used when this module has no better-laid-out form for the action; an older agent has none."""
    for holder in (row, result):
        for key in ("readable", "result_text", "summary_text"):
            value = holder.get(key)
            if isinstance(value, str) and value.strip():
                return clean_lines(value, 40)
            if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
                return [clean(item, 200) for item in value[:40]]
    return None


def remote_not_approved(row):
    """The one plain sentence for a job the owner did not approve (cancelled, wrong or no password,
    dismissed prompt) when nothing ran; None for every other outcome. Used by the remote approval flow."""
    row = _dict(row)
    result = _dict(row.get("result"))
    state = row.get("state")
    if state == "cancelled" and not result:
        return "Not approved. Nothing was changed."
    if state == "failed" and result.get("executed") is False and str(result.get("status") or "").startswith("authentication_"):
        return "Not approved. Nothing was changed."
    return None


def job_result(row):
    """A job as the Assistant shows it: {"final", "ok", "headline", "lines", "mono", "state"}.
    Readable figures for the common requests; never "postconditions verified", never raw JSON."""
    row = _dict(row)
    state, request, result = row.get("state"), _dict(row.get("request")), _dict(row.get("result"))
    action, p = str(request.get("action") or ""), _dict(request.get("parameters"))
    out = {"final": state in FINAL_STATES, "ok": None, "headline": "", "lines": [], "mono": False, "state": state_words(state)}
    if state not in FINAL_STATES:
        waiting = _WAITING.get(state, "Working…")
        if state == "dispatching" and row.get("privilege") == "authenticated_admin":
            waiting = "Waiting for your approval: your computer is asking for your password in its own window."
        return {**out, "headline": waiting}
    if state == "cancelled":
        return {**out, "headline": "Cancelled. Nothing was run."}
    if state == "interrupted_before_dispatch":
        return {**out, "ok": False, "headline": "LINxAI was restarted before this could run. Nothing was done; ask again."}
    if state == "unknown":
        return {**out, "ok": False, "headline": "LINxAI cannot tell whether this finished, because it was interrupted part-way.",
                "lines": ["It will not run it again by itself. Open the Jobs tab, select this job and press “Check what happened”."]}
    reason = plain_failure(result["reason"], "job") if result.get("reason") and state != "succeeded" else ""
    if state == "review_required":
        return {**out, "ok": False, "headline": "This ran, but the check afterwards did not pass, so it may be only partly done.",
                "lines": ([reason] if reason else []) + ["Open the Jobs tab, select this job and press “Check what happened”."]}
    if state == "failed":
        if not result and row.get("error"):
            reason = {"PermissionError": "It was refused: something changed between the preview and your confirmation, or it is not allowed for your account.",
                      "TimeoutError": "It took too long and was stopped."}.get(row["error"], "LINxAI hit an internal problem before it could start.")
        outcome = clean(row["outcome"], 300) if isinstance(row.get("outcome"), str) and row["outcome"].strip() else ""
        lines = [reason or outcome or "No reason was recorded."]
        if result.get("executed") is False or not result:
            lines.append("Nothing was changed.")
        return {**out, "ok": False, "headline": "This did not work.", "lines": lines}
    out["ok"] = True
    stdout = str(result.get("stdout") or "")
    nested = str(p.get("action") or "") if action == "remote.operation" else action
    nested_p = _dict(p.get("parameters")) if action == "remote.operation" else p
    extra = _readable_extra(row, result)
    parsed = None
    try:
        if nested == "memory.usage": parsed = _memory(stdout)
        elif nested == "disk.usage": parsed = _disk(stdout)
        elif nested == "service.status": parsed = _service_state(stdout, nested_p)
        elif nested == "ports.listen": parsed = _ports(stdout, nested_p)
        else:
            data = _json(stdout)
            if nested == "process.list" and isinstance(data, dict): parsed = _processes(data)
            elif nested == "resource.forecast" and isinstance(data, dict): parsed = _forecast(data)
            elif nested == "firewall.inspect" and isinstance(data, dict) and data.get("verdict"):
                parsed = ("Firewall: " + clean(data["verdict"], 200) + ".", _generic({k: v for k, v in data.items() if k != "verdict"}), False)
            elif nested in _DONE:
                parsed = (_DONE[nested].format(service=_service(nested_p), path=clean(nested_p.get("path") or "", 120)),
                          ["LINxAI checked afterwards that it took effect."] if result.get("verified") else
                          ["LINxAI could not confirm afterwards that it took effect; check it yourself."], False)
            elif isinstance(data, (dict, list)):
                parsed = ("Done. Here is what came back:", _generic(data), False)
    except (ValueError, TypeError, IndexError, KeyError, AttributeError):
        parsed = None                      # unexpected output shape: fall back to the text itself
    if extra and parsed is None:
        parsed = ("Done.", extra, False)
    if parsed is None:
        text = clean_lines(stdout, 40)
        parsed = (("Done. Here is what came back:", text, True) if text else
                  ("Done." + (" LINxAI checked afterwards that it took effect." if result.get("verified") else ""), [], False))
    out["headline"], out["lines"], out["mono"] = parsed
    if action == "remote.operation":
        out["lines"] = [f"(from the remote computer {clean(p.get('asset', '?'), 48)})"] + list(out["lines"])
    if result.get("restoration"):
        out["lines"] = list(out["lines"]) + ["This change can be undone: open the Jobs tab, select the job and press “Undo”."]
    seconds = next((result[key] for key in ("duration_s", "duration", "elapsed_s") if isinstance(result.get(key), (int, float))), None)
    if seconds is not None:
        out["took"] = f"Took {seconds:.1f} s"
    return out


def job_rows(jobs, now=None):
    """Jobs tab rows: (when, what, state, id)."""
    now = time.time() if now is None else now
    rows = []
    for row in (jobs.get("jobs") if isinstance(jobs, dict) else None) or ():
        if isinstance(row, dict):
            when = _age(now - row["updated"]) if isinstance(row.get("updated"), (int, float)) else ""
            request = row.get("request") if isinstance(row.get("request"), dict) else {"action": row.get("action"), "parameters": {}}
            what = describe_request(request) if isinstance(row.get("request"), dict) else _ACTION_NAMES.get(
                str(row.get("action")), describe_request(request))
            if isinstance(row.get("text"), str) and row["text"].strip():        # the owner's own words (agent key `text`)
                what = f"“{clean(row['text'], 80)}”  ({what[0].lower() + what[1:]})"
            rows.append((when, what, state_words(row.get("state")), clean(row.get("id", ""), 64)))
    return rows


# The job list carries the action name only (no parameters), so services and paths are not named there.
_ACTION_NAMES = {"service.status": "Check a service", "service.start": "Start a service", "service.stop": "Stop a service",
                 "service.restart": "Restart a service", "file.create": "Create a file", "directory.create": "Create a folder",
                 "remote.operation": "Something on a remote computer", "device.config.set": "Change a device setting",
                 "device.interface.set": "Turn a device interface on or off", "iot.point.set": "Set a device value",
                 "device.inspect": "Read a device's state", "iot.inspect": "Read a device's values",
                 "device.config.read": "Read a device setting", "device.discover": "Find out what a device supports",
                 "path.inspect": "Look at a file or folder", "user.lookup": "Look up a user account",
                 "firewall.inspect": "Read the firewall rules", "process.priority.lower": "Lower a program's priority",
                 "process.priority.restore": "Restore a program's priority", "device.config.batch": "Change several devices",
                 "device.config.probe": "Test a device change", "ports.listen": "List open network ports",
                 "project.deploy": "Build and start a project", "device.initialize": "Create a practice device",
                 "device.interface.restore": "Undo a device change", "device.config.restore": "Undo a device change",
                 "iot.point.restore": "Undo a device change", "response.network.block": "Block a network connection",
                 "response.autopolicy.set": "Change automatic SSH blocking", "response.autopolicy.unblock": "Remove an automatic SSH block",
                 "response.autopolicy.status": "Show automatic SSH blocking",
                 **{action: f"Set up {what}" for action, what in _PROJECTS.items()}}


# ---- protection --------------------------------------------------------------------------------
_RULES = {
    "sensitive_file_attempt": "{who} tried to open the protected file {path}",
    "temporary_executable_attempt": "{who} started a program from a temporary folder: {path}",
    "attack_tool_execution": "{who} started a known attack tool: {path}",
    "shell_network_connection": "A command shell{named} opened a network connection to {where}",
    "unusual_connection_attempt": "{who} connected to an unusual port: {where}",
    "remote_shell_socket_stdio": "A command shell was started with its input and output wired to a network connection (a possible remote-control shell): {path}",
    "masqueraded_tool_execution": "{who} started a renamed copy of a known tool: {path}",
    "masqueraded_tool_connection": "A renamed copy of a known tool{named} opened a network connection to {where}",
    "possible_data_exfiltration": "{who} read a protected file and then connected to {where} (data may have been sent out; LINxAI cannot see how much)",
    "persistence_write_attempt": "{who} tried to change a start-up file: {path} (a way to keep running after a restart)",
}
_SEVERITY = {"critical": ("Critical", "bad"), "high": ("High", "bad"), "warning": ("Warning", "warn"),
             "medium": ("Warning", "warn"), "low": ("Low", "muted"), "info": ("Info", "muted"), "advisory": ("Advisory", "muted")}
RECENT_S = 3600            # an incident this recent makes the banner say "Attention needed"
SERIOUS_S = 86400          # a critical or high one keeps it there for a day


def incident_sentence(incident):
    """One plain sentence for an incident. Evidence is quoted, escaped, and never interpreted."""
    incident = _dict(incident)
    evidence = _dict(incident.get("evidence"))
    target = _dict(evidence.get("target"))
    process = clean(evidence.get("process") or "", 32)
    who = f"A program ({process})" if process else "A program"
    if type(evidence.get("uid")) is int:
        who += " of the root account" if evidence["uid"] == 0 else f" run by user {evidence['uid']}"
    path = clean(target["path"], 120) if target.get("path") else "an unnamed file"
    where = f"{clean(target.get('address', '?'), 64)} port {clean(target.get('port', '?'), 8)}" if target.get("address") else "another computer"
    rule = str(incident.get("rule") or "")
    template = _RULES.get(rule)
    if template is None:
        subject = path if target.get("path") else where if target.get("address") else ""
        named = clean(rule.replace("_", " "), 64).capitalize() or "Suspicious activity"
        return f"{named}" + (f": {subject}" if subject else "") + (f" ({process})" if process else "")
    return template.format(who=who, path=path, where=where, named=f" ({process})" if process else "")


def _loss(status):
    """(sentence or None, recent) for the monitor's cumulative capture loss (CS-06).

    The counters never reset, so a count above zero is information, not an alarm: only
    `loss.recent` (or a degraded state) asks for attention. `loss.total` is the figure;
    buffer_evicted and gaps are the same events seen from two sides and are never added."""
    status = _dict(status)
    health, loss = _dict(status.get("health")), _dict(status.get("loss"))
    count = lambda holder, key: holder[key] if type(holder.get(key)) is int and holder[key] > 0 else 0
    kernel, queue, gaps = count(health, "kernel_lost"), count(health, "queue_dropped"), count(status, "gaps")
    total = loss["total"] if type(loss.get("total")) is int and loss["total"] >= 0 else kernel + queue + gaps
    restarts = count(loss, "sensor_restarts")
    recent = loss.get("recent") is True or health.get("recent_loss") is True
    if not total and not restarts:
        return None, recent
    parts = [f"{value:,} {label}" for value, label in ((kernel, "lost in the kernel"), (queue, "dropped from the queue"),
                                                      (gaps, "not read in time by the monitor")) if value]
    text = f"Some activity could not be recorded: {_n(total, 'event')} since monitoring was installed" if total else \
        "The sensor was restarted while monitoring was running"
    if total and parts:
        text += f" ({'; '.join(parts)})"
    if total and restarts:
        text += f", and the sensor was restarted {_n(restarts, 'time')}"
    return text + ". Anything that happened in those moments was not checked." + (
        "" if recent else " Nothing has been missed recently."), recent


_AUTOBLOCK_WHY = {
    "cap_simultaneous": "the limit on blocks in place at the same time was reached",
    "cap_hourly": "the limit on new blocks per hour was reached",
    "ingress_unavailable": "the kernel blocker is not available, so LINxAI can only watch",
    "allow_list": "it is on your list of addresses that are never blocked",
    "default_gateway": "it is this computer's network gateway",
    "local_address": "it is an address of this computer",
    "loopback_or_special": "it is this computer itself or a special address",
    "open_session": "it has a sign-in open right now",
    "recent_login": "it signed in successfully in the last 24 hours",
    "host_state_unreadable": "this computer's own network state could not be read, so LINxAI did not risk it",
    "off_switch": "the off switch file was put in place", "policy_disabled": "automatic blocking was switched off",
    "policy_expired": "the permission for automatic blocking ended", "policy_invalid": "the settings file was not valid",
    "daemon_stopped": "the blocking service was stopped",
}


def _clock(wall):
    return time.strftime("%H:%M", time.localtime(wall)) if isinstance(wall, (int, float)) else "?"


def autoblock(status, now=None):
    """Automatic SSH blocking as data for the Protection tab and `linxai --autoblock`.

    `status` is the policy daemon's "autopolicy" answer. Returns the state in words, the blocks in place
    with time left, and plain-words cards for what just happened. Addresses and numbers only: the daemon
    never holds a journal line or a user name, and everything shown is cleaned anyway."""
    now = time.time() if now is None else now
    status = _dict(status)
    state, policy = str(status.get("state") or "unavailable"), _dict(status.get("policy"))
    ingress = _dict(status.get("ingress"))
    view = {"state": state, "headline": "", "detail": "", "blocks": [], "cards": [], "available": state != "unavailable"}
    window = _duration(policy["window_s"]) if isinstance(policy.get("window_s"), int) else "?"
    block = _duration(policy["block_s"]) if isinstance(policy.get("block_s"), int) else "?"
    if state == "unavailable":
        view["headline"] = "Automatic SSH blocking: not available (the blocking service is not running)."
    elif state == "active":
        left = policy.get("expires_wall") - now if isinstance(policy.get("expires_wall"), (int, float)) else None
        view["headline"] = (f"Automatic SSH blocking is on: a computer that fails to sign in {clean(policy.get('threshold', '?'), 4)} times "
                            f"within {window} is blocked from connecting for {block}.")
        view["detail"] = (f"This permission ends in {_duration(left)}. " if left is not None else "")
        if ingress.get("state") == "ready":
            view["detail"] += "The kernel blocker is ready."
        elif ingress.get("state") == "unavailable":
            view["detail"] += ("The kernel blocker could not be loaded, so LINxAI can only watch and warn right now"
                               + (f" ({clean(ingress.get('reason'), 120)})." if ingress.get("reason") else "."))
        else:
            view["detail"] += "The kernel blocker is starting."
        if policy.get("allow"):
            view["detail"] += f" {_n(len(policy['allow']), 'address')} on your list are never blocked."
    elif state == "off_switch":
        view["headline"] = ("Automatic SSH blocking is stopped by the off switch file (/etc/linxai/autopolicy.off). "
                            "Nothing is counted or blocked.")
    elif state == "invalid":
        view["headline"] = "Automatic SSH blocking is off because its settings file is not valid. Nothing is blocked."
    elif state == "expired":
        view["headline"] = "Automatic SSH blocking is off: the permission you gave it has ended. Switching it on again needs your password."
    else:
        view["headline"] = "Automatic SSH blocking is off. LINxAI will not block anything by itself."
    for row in (status.get("blocks") or ())[:32]:
        row = _dict(row)
        left = row.get("expires_wall") - now if isinstance(row.get("expires_wall"), (int, float)) else None
        if left is not None and left <= 0:
            continue
        address = clean(row.get("address", "?"), 40)
        view["blocks"].append({
            "id": address, "address": address,
            "sentence": (f"{address} is blocked from connecting over SSH: it failed to sign in "
                         f"{clean(row.get('failures', '?'), 4)} times within {_duration(row['window_s']) if isinstance(row.get('window_s'), int) else '?'}"),
            "left": f"{_duration(left)} left" if left is not None else "time left unknown"})
    for row in reversed(list(status.get("recent") or ())[-12:]):
        row = _dict(row)
        kind, address = str(row.get("kind")), clean(row.get("address", ""), 40)
        wall = row.get("wall") if isinstance(row.get("wall"), (int, float)) else None
        why = _AUTOBLOCK_WHY.get(str(row.get("reason")), "")
        if kind == "blocked":
            ends = _clock(row.get("expires_wall"))
            sentence = (f"LINxAI blocked {address} from connecting over SSH for {_duration(row['block_s']) if isinstance(row.get('block_s'), int) else 'a limited time'}. "
                        f"It failed to sign in {clean(row.get('failures', '?'), 4)} times within "
                        f"{_duration(row['window_s']) if isinstance(row.get('window_s'), int) else '?'}. The block ends by itself at {ends}; "
                        f"you can remove it earlier.")
            tone = "warn"
        elif kind == "refused":
            sentence = f"LINxAI did not block {address}, although it kept failing to sign in: {why or 'a limit was reached'}."
            tone = "bad"
        elif kind == "skipped":
            sentence = f"LINxAI left {address} alone, although it failed to sign in repeatedly: {why or 'it must never be blocked'}."
            tone = "muted"
        elif kind == "expired":
            sentence = f"The block on {address} ended by itself."
            tone = "muted"
        elif kind == "cleared":
            sentence = f"The block on {address} was removed because {why or 'automatic blocking stopped'}."
            tone = "muted"
        elif kind == "unblocked":
            sentence = f"You removed the block on {address}."
            tone = "muted"
        elif kind == "failed":
            sentence = f"LINxAI tried to block {address} but the kernel blocker did not accept it. Nothing is blocked."
            tone = "bad"
        else:
            continue
        view["cards"].append({"id": f"{kind}-{address}-{int(wall) if wall is not None else 0}", "kind": kind, "tone": tone,
                              "sentence": sentence, "when": _age(now - wall) if wall is not None else ""})
    return view


def autoblock_lines(status, now=None):
    """`linxai --autoblock`: the same facts as plain text lines."""
    view = autoblock(status, now)
    lines = [view["headline"]] + ([view["detail"]] if view["detail"] else [])
    for row in view["blocks"]:
        lines.append(f"  blocked: {row['sentence']} ({row['left']})")
    if not view["blocks"] and view["state"] == "active":
        lines.append("  No address is blocked right now.")
    for card in view["cards"][:5]:
        lines.append(f"  {card['when']}: {card['sentence']}")
    return lines


def protection(security, now=None):
    """The Protection tab as data: banner, incidents (newest first), blocks and advisory items."""
    now = time.time() if now is None else now
    security = _dict(security)
    status = security.get("status")
    incidents = sorted((row for row in security.get("incidents") or () if isinstance(row, dict)),
                       key=lambda row: row.get("created") if isinstance(row.get("created"), (int, float)) else 0, reverse=True)
    view = {"level": "off", "title": "Monitoring is not running", "reason": "", "loss": None, "loss_recent": False, "facts": "",
            "incidents": [], "anomalies": [], "blocks": [], "policy_note": "", "autoblock": None}
    for row in incidents[:50]:
        label, tone = _SEVERITY.get(str(row.get("severity")).lower(), (clean(row.get("severity", "?"), 12).capitalize(), "warn"))
        created = row.get("created") if isinstance(row.get("created"), (int, float)) else None
        response = row.get("response")
        view["incidents"].append({
            "id": clean(row.get("id", ""), 64), "severity": label, "tone": tone, "sentence": incident_sentence(row) + ".",
            "when": _age(now - created) if created is not None else "time unknown", "age_s": (now - created) if created is not None else None,
            "response": "" if response in (None, "none", "advisory") else f"Response: {clean(str(response).replace('_', ' '), 40)}",
            "respondable": bool(_dict(_dict(row.get("evidence")).get("target")).get("address")) and response in (None, "none")})
    for row in (security.get("anomalies") or ())[:20]:
        if isinstance(row, dict):
            created = row.get("created") if isinstance(row.get("created"), (int, float)) else None
            view["anomalies"].append({"id": clean(row.get("id", ""), 64),
                                      "sentence": f"New behaviour for user {clean(row.get('uid', '?'), 10)}: {clean(row.get('key', '?'), 120)}",
                                      "when": _age(now - created) if created is not None else ""})
    policies = security.get("policies")
    view["autoblock"] = autoblock(policies.get("autopolicy") if isinstance(policies, dict) else None, now)
    if isinstance(policies, dict) and isinstance(policies.get("policies"), list):
        for policy in policies["policies"][:32]:
            if not isinstance(policy, dict) or policy.get("state") not in ("installed", "active"):
                continue
            left = int(policy["expires_wall"] - now) if isinstance(policy.get("expires_wall"), (int, float)) else None
            if left is not None and left <= 0:
                continue
            view["blocks"].append({"id": clean(policy.get("id", ""), 64),
                                   "sentence": f"Connections from user {clean(policy.get('uid', '?'), 10)} to "
                                               f"{clean(policy.get('address', '?'), 64)} port {clean(policy.get('port', '?'), 8)} are blocked",
                                   "left": f"{_duration(left)} left" if left is not None else "time left unknown"})
        view["policy_note"] = ("Blocking is available on this computer. " if policies.get("qualified") else
                               "Blocking is not available right now (the kernel check has not passed since the last restart), so LINxAI can only warn. ")
        view["policy_note"] += ("LINxAI may repeat a block you approved before by itself." if policies.get("auto_enabled") else
                                "LINxAI never blocks anything by itself: it tells you, and you decide.")
    else:
        view["policy_note"] = "The blocking service is not running, so LINxAI can only warn; it cannot block anything."
    if not isinstance(status, dict):
        if status == "busy":
            view.update(level="attention", title="Checking…", reason="The monitor is catching up on a backlog (for example after a "
                        "restart). This page fills in by itself when it finishes.")
        else:
            view["reason"] = ("Nothing on this computer is being watched for threats. Start the LINxAI monitor "
                              "(systemctl --user start linxai-monitor) and the sensor service; Settings shows what is missing.")
        return view
    state = status.get("state", "unknown")
    counts = [f"{status[key]:,} {label}" for key, label in (("events", "events checked"), ("incidents", "incidents in total"))
              if type(status.get(key)) is int]
    updated = f"last update {_age(now - status['updated'])}" if isinstance(status.get("updated"), (int, float)) else ""
    view["facts"] = " · ".join([part for part in [updated] + counts if part])
    view["loss"], losing = _loss(status)
    view["loss_recent"] = losing
    suppressed = _dict(status.get("suppressed")).get("total")
    if type(suppressed) is int and suppressed > 0:
        view["facts"] += f" · {suppressed:,} repeated detections counted but not listed one by one"
    if state in ("stale", "unknown", "unavailable", "starting"):
        view["reason"] = {"stale": "The monitor has stopped reporting, so new threats would not be noticed. Start it again "
                                   "(systemctl --user start linxai-monitor).",
                          "starting": "The sensor is still starting. This should change within a few seconds.",
                          "unavailable": "The kernel sensor is not delivering events, so nothing is being checked. "
                                         "Settings shows what is missing."}.get(state, "The monitor has not reported its state yet.")
        if state == "starting":
            view.update(level="attention", title="Starting…")
        return view
    recent = [row for row in view["incidents"] if row["age_s"] is not None and row["age_s"] <= RECENT_S]
    serious = [row for row in view["incidents"] if row["tone"] == "bad" and row["age_s"] is not None and row["age_s"] <= SERIOUS_S]
    reasons = []
    if serious:
        reasons.append(f"{_n(len(serious), 'serious incident')} in the last 24 hours")
    others = [row for row in recent if row["tone"] != "bad"]
    if others:
        reasons.append(f"{_n(len(others), 'incident')} in the last hour")
    if state == "degraded" or losing:
        said = clean(status.get("reason") or "", 240).rstrip(". ")
        reasons.append(said[0].lower() + said[1:] if said else "the sensor has missed some activity in the last few minutes")
    if reasons:
        view.update(level="attention", title="Attention needed",
                    reason=(reasons[0][0].upper() + reasons[0][1:] + "".join("; " + more for more in reasons[1:])
                            + ". Look at the list below; “Explain” says what each one means."))
    else:
        older = len(view["incidents"])
        view.update(level="protected", title="Protected",
                    reason="This computer is being watched and nothing suspicious has happened in the last hour."
                           + (f" {_n(older, 'earlier incident')} {'is' if older == 1 else 'are'} listed below." if older else ""))
    return view


def threat_summary(view):
    """The answer to "Any threats?" in the conversation, from protection()."""
    lines = [view["reason"]] if view.get("reason") else []
    for row in view.get("incidents", [])[:3]:
        lines.append(f"• {row['severity']}, {row['when']}: {row['sentence']}")
    more = len(view.get("incidents", [])) - 3
    if more > 0:
        lines.append(f"…and {_n(more, 'more incident')}.")
    if view.get("blocks"):
        lines.append(f"{_n(len(view['blocks']), 'block')} active.")
    auto = view.get("autoblock") or {}
    if auto.get("blocks"):
        lines.append(f"{_n(len(auto['blocks']), 'address')} blocked from connecting over SSH for repeated failed sign-ins.")
    if view.get("loss"):
        lines.append(view["loss"])
    lines.append("The Protection tab has the full list, with Explain and Respond for each one.")
    return view.get("title", "Protection"), lines


# ---- status strip ------------------------------------------------------------------------------
STRIP = (("core", "Core"), ("broker", "Admin helper"), ("ebpf", "Sensor"), ("policy", "Blocking"), ("model", "AI model"))
_STRIP_HELP = {
    "core": ("LINxAI's background service. Everything in this window goes through it.",
             "Start it: run linxai-agent, or systemctl --user start linxai-agent."),
    "broker": ("The protected helper that carries out administrator actions after you type your password.",
               "Without it, starting, stopping or restarting services and blocking are refused; everything else still works. "
               "It is installed by the system installer and started with: sudo systemctl start linxai-broker."),
    "ebpf": ("The kernel sensor and monitor that watch this computer for threats.",
             "Without them nothing is detected. Start them: sudo systemctl start linxai-sensor, then "
             "systemctl --user start linxai-monitor."),
    "policy": ("The service that can block a network connection after you approve it.",
               "Without it LINxAI can still warn you, but it cannot block. Start it: sudo systemctl start linxai-policy."),
    "model": ("The local AI model (Ollama) that understands free wording. It runs on this computer only.",
              "Without it, simple requests such as “show disk usage” still work. Start it: systemctl start ollama."),
}
_WORDS = {"ready": ("ready", "ok"), "unavailable": ("degraded", "warn"), "degraded": ("degraded", "warn"),
          "not running": ("not running", "bad"), "not installed": ("not running", "bad")}


def status_strip(report, connected=None, security=None):
    """The strip above every tab: (key, label, word, tone, tooltip) for the five core modules.
    `report` is operations.status.collect(); `connected` is whether this window's own last
    refresh reached the agent; `security` is the agent's security answer (loss makes the
    sensor "degraded" even when its socket is present)."""
    report = _dict(report)
    rows = []
    for key, label in STRIP:
        row = _dict(report.get(key))
        word, tone = _WORDS.get(row.get("state"), ("checking…" if not report else "unknown", "muted"))
        detail = clean(row.get("detail") or "", 200)
        if key == "core" and connected is not None:
            word, tone = ("ready", "ok") if connected else ("not running", "bad")
            detail = detail if connected else "This window cannot reach it."
        if key == "ebpf" and tone == "ok" and isinstance(security, dict):
            status = security.get("status")
            if not isinstance(status, dict) or status.get("state") in ("stale", "unknown", "unavailable"):
                word, tone, detail = "not running", "bad", "The sensor is there, but the monitor that reads it is not reporting."
            elif status.get("state") == "degraded" or _loss(status)[1]:
                word, tone = "degraded", "warn"
                detail = clean(status.get("reason") or "", 240) or _loss(status)[0] or "The sensor reports that it is missing some activity."
        what, fix = _STRIP_HELP[key]
        tip = what + (f"\nNow: {detail}" if detail and _CLASS_PREFIX.match(detail) is None else "") + ("" if tone in ("ok", "muted") else "\n" + fix)
        rows.append((key, label, word, tone, tip))
    return rows


def readiness_lines(report):
    """Settings: every module in words, with the module's own detail line."""
    names = {"core": "Background service", "broker": "Administrator helper", "ebpf": "Threat sensor", "policy": "Blocking service",
             "face": "Face sign-in", "voice": "Voice input", "model": "Local AI model", "remote": "Remote computers and devices",
             "logging": "Activity record"}
    lines = []
    for key, row in _dict(report).items():
        row = _dict(row)
        word = _WORDS.get(row.get("state"), (clean(row.get("state", "?"), 24), ""))[0]
        if row.get("state") == "not installed":
            word = "not set up"
        kinds, detail = _split_failure(row.get("detail") or "")
        lines.append(f"{names.get(key, clean(key, 24)):<30} {word:<12} {clean(detail, 200)}")
    return lines


# ---- typed values (CA-12) ----------------------------------------------------------------------
def point_value_candidates(text):
    """Values to try, in order, for an IoT set-point typed by the owner.

    CA-12: "1" was always sent as the number 1 and "true" as a boolean, so a point whose
    configured values are the words "0", "1" or "true" could never be set. A value typed inside
    double quotes is always sent as that text. Otherwise the typed form is tried first and, only
    when the registry refuses it as not one of the configured values, the same text as a word."""
    from ui.render import parse_point_value
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return [text[1:-1]]
    first = parse_point_value(text)
    return [first] if isinstance(first, str) else [first, text]
