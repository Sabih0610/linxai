"""`linxai --status`: readiness of every module (requirement 67, SRS §3.1).

Each check runs on its own with a short deadline, so one broken component cannot hide the
others. Nothing here starts, installs or authorizes anything; a check only looks at a
socket, a root daemon's own status answer, an installed package or the owner's ledger.

"ready" means the component answered (audit RC-6): a root daemon's socket is connected to and
its peer checked, and threat detection is ready only when the monitor is running and reports
it. "degraded" means it works with a stated limit (for example recent capture loss).
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import time

READY, NOT_RUNNING, NOT_INSTALLED, UNAVAILABLE = "ready", "not running", "not installed", "unavailable"
DEGRADED = "degraded"
STATE = Path.home() / ".linxai"
MONITOR_STALE_S = 10       # the monitor rewrites its status at least every few seconds while it runs


def _root_socket(path):
    """A root-owned Unix socket present at the daemon's fixed path (not proof it answers)."""
    info = Path(path).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
        raise PermissionError(f"{path} is not a root-owned socket")
    return True


def check_core(state):
    from .agent import AgentClient
    path = Path(state) / "agent.sock"
    if not path.exists():
        return NOT_RUNNING, "agent socket absent; start linxai-agent"
    value = AgentClient(path).call("status")
    worker = "worker degraded" if value.get("worker_degraded") else "worker ok"
    return READY, f"agent answering for uid {value.get('uid')}; {worker}; queue {value.get('queue', 0)}"


def _answers(path, timeout=2):
    """A root process is accepting connections on the socket. Nothing is sent: a socket file left
    behind by a dead daemon refuses the connection, which collect() reports as not running."""
    from . import ipc
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        if ipc.credentials(sock)[1] != 0:
            raise PermissionError(f"{path} is not served by root")
    return True


def check_broker(state):
    _root_socket("/run/linxai/broker.sock")
    _answers("/run/linxai/broker.sock")
    return READY, "root broker answering; administrative actions need OS authorization"


def _monitor_status(state):
    """The monitor's own status row, or None when the monitor has never written one."""
    database = Path(state) / "security.sqlite"
    if not database.exists():
        return None
    from .store import Store
    store = Store(database)
    try:
        return store.get("monitor", "status")
    finally:
        store.close()


def _count(value):
    return value if type(value) is int and value >= 0 else 0


def _ago(seconds):
    seconds = max(0, int(seconds))
    return f"{seconds} s ago" if seconds < 120 else f"{seconds // 60} min ago" if seconds < 7200 else f"{seconds // 3600} h ago"


def _line(value, limit=200):
    from security.warnings import clean      # the row lives in the owner's database: shown as data
    return clean(value, limit)


def _loss_text(monitor, now):
    """Cumulative capture loss in words (audit CS-06), or "" when none was ever recorded."""
    health = monitor.get("health") if isinstance(monitor.get("health"), dict) else {}
    loss = monitor.get("loss") if isinstance(monitor.get("loss"), dict) else {}
    kernel, queue, unread = _count(health.get("kernel_lost")), _count(health.get("queue_dropped")), _count(monitor.get("gaps"))
    total, restarts = kernel + queue + unread, _count(loss.get("sensor_restarts"))
    if not total and not restarts:
        return ""
    text = f"{total} event{'' if total == 1 else 's'} lost in total (kernel {kernel}, queue {queue}, unread {unread}"
    text += f"; {restarts} sensor restart{'' if restarts == 1 else 's'})" if restarts else ")"
    inherited = min(_count(loss.get("inherited")), unread)
    if inherited:
        text += f", of which {inherited} came from an earlier release and are history"
    startup = min(_count(loss.get("startup_lost")), total)
    if startup:
        text += f", of which {startup} were lost while the sensor was starting (history, not an ongoing loss)"
    last_events = loss.get("last_events", loss.get("last") if "last_restart" not in loss else None)
    if isinstance(last_events, (int, float)):
        text += f", last event loss {_ago(now - last_events)}"
    if isinstance(loss.get("last_restart"), (int, float)):
        text += f", last sensor restart {_ago(now - loss['last_restart'])}"
    return text


def ebpf_verdict(monitor, now):
    """State and detail for threat detection, from the monitor's status row (sensor already answering)."""
    if not isinstance(monitor, dict) or not monitor:
        return NOT_RUNNING, "sensor answering, but the monitor has never run, so nothing is being checked; start linxai-monitor"
    updated = monitor.get("updated") if isinstance(monitor.get("updated"), (int, float)) else 0
    age, state = now - updated, monitor.get("state")
    loss = _loss_text(monitor, now)
    if age > MONITOR_STALE_S:
        return UNAVAILABLE, (f"sensor answering, but the monitor last reported {int(age)} s ago, so nothing is being checked "
                             "(is linxai-monitor running?)" + (f"; before that: {loss}" if loss else ""))
    reason = _line(monitor.get("reason") or "")
    if state not in {"ready", "degraded"}:
        return UNAVAILABLE, f"monitor {_line(state or 'unknown', 24)}" + (f": {reason}" if reason else "") + (f"; {loss}" if loss else "")
    detail = f"sensor answering; monitor {state}, updated {_ago(age)}"
    if state == "degraded" and reason:
        detail += f": {reason}"
    detail += f"; {loss}" if loss else "; no capture loss recorded"
    suppressed = monitor.get("suppressed") if isinstance(monitor.get("suppressed"), dict) else {}
    if _count(suppressed.get("total")):
        detail += f"; {suppressed['total']} repeated incident(s) counted but not listed one by one"
    if monitor.get("lake_error"):
        detail += f"; baseline training is failing ({_line(monitor['lake_error'], 40)})"
    return (READY if state == "ready" else DEGRADED), detail


def check_ebpf(state):
    _root_socket("/run/linxai-sensor/events.sock")
    _answers("/run/linxai-sensor/events.sock")
    try:
        monitor = _monitor_status(state)
    except sqlite3.OperationalError as exc:
        if "locked" not in str(exc): raise
        return DEGRADED, "sensor answering; the monitor's records are busy (it is writing a large batch); try again in a few seconds"
    return ebpf_verdict(monitor, time.time())


def check_policy(state):
    _root_socket("/run/linxai-policy/control.sock")
    from security.policy_daemon import PolicyClient
    status = PolicyClient().call("status")
    active = sum(1 for p in status.get("policies", []) if p.get("state") in {"installed", "active"})
    if not status.get("qualified"):
        attempts = _count(status.get("qualify_attempts"))
        return UNAVAILABLE, ("policy daemon running but this boot's kernel qualification has not passed; blocks are refused"
                             + (f" ({attempts} automatic retr{'y' if attempts == 1 else 'ies'} so far)" if attempts else ""))
    detail = f"kernel qualified; {active} active block(s); automatic mode {'on' if status.get('auto_enabled') else 'off'}"
    auto = status.get("autopolicy") if isinstance(status.get("autopolicy"), dict) else {}
    if auto.get("state") == "active":
        detail += f"; automatic SSH blocking on ({len(auto.get('blocks') or [])} block(s), inbound blocker {str(auto.get('ingress', {}).get('state', '?'))[:12]})"
    elif auto.get("state"):
        detail += f"; automatic SSH blocking {str(auto['state'])[:12]}"
    errors = _count(status.get("tick_errors"))
    if errors:
        return DEGRADED, detail + f"; {errors} lifecycle error(s) contained since it started (see the linxai-policy journal)"
    return READY, detail


def check_face(state):
    if not Path("/run/linxai-face/control.sock").exists():
        return NOT_RUNNING, "face service absent; the OS password is used"
    from security.face import FaceClient
    status = FaceClient().call("status")       # only the flags are shown; the profile stays private
    flags = f"enrolled {bool(status.get('enrolled'))}, qualified {bool(status.get('qualified'))}, primary {bool(status.get('primary_enabled'))}"
    if status.get("qualified") and status.get("primary_enabled"):
        return READY, flags + "; OS password remains the fallback"
    return UNAVAILABLE, flags + "; the OS password is used"


def check_voice(state):
    missing = [name for name in ("faster_whisper", "sounddevice", "webrtcvad") if importlib.util.find_spec(name) is None]
    if missing:
        return NOT_INSTALLED, "missing " + ", ".join(missing) + " (install the 'voice' extra)"
    return READY, "voice packages installed; the desktop needs --voice-model with a local Whisper model"


def check_model(state):
    with socket.create_connection(("127.0.0.1", 11434), timeout=1) as conn:
        conn.settimeout(2)
        conn.sendall(b"GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nConnection: close\r\n\r\n")
        head = conn.recv(256)
    if not head.startswith(b"HTTP/1.") or b" 200 " not in head.split(b"\r\n", 1)[0]:
        return UNAVAILABLE, "local model server answered with an error"
    return READY, "local Ollama answering on 127.0.0.1:11434"


def check_remote(state):
    path = Path(state) / "assets.json"
    if not path.exists():
        return NOT_INSTALLED, "no assets.json; no remote hosts or devices configured"
    assets = json.loads(path.read_text())
    kinds = {}
    for asset in assets.values():
        kinds[asset.get("platform", "unknown")] = kinds.get(asset.get("platform", "unknown"), 0) + 1
    return READY, f"{len(assets)} asset(s): " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items()))


def check_logging(state):
    path = Path(state) / "operations.jsonl"
    if not path.exists():
        return NOT_RUNNING, f"no ledger yet at {path}"
    info = path.stat()
    if info.st_mode & 0o077:
        return UNAVAILABLE, f"{path} is readable by others; audit writes will be refused"
    from .explain import tail_jsonl
    last = tail_jsonl(path, 1)
    when = last[0].get("timestamp", "unknown time") if last else "no records"
    generations = sum(1 for i in range(1, 4) if path.with_name(path.name + f".{i}").exists())
    return READY, f"{info.st_size // 1024} KiB, last record {str(when)[:19]}, {generations} rotated file(s)"


CHECKS = (("core", check_core), ("broker", check_broker), ("ebpf", check_ebpf), ("policy", check_policy),
          ("face", check_face), ("voice", check_voice), ("model", check_model), ("remote", check_remote),
          ("logging", check_logging))


def collect(state=STATE, checks=CHECKS):
    report = {}
    for name, check in checks:
        try:
            state_word, detail = check(state)
        except FileNotFoundError:
            state_word, detail = NOT_RUNNING, "not running (socket or file absent)"
        except ConnectionRefusedError:
            state_word, detail = NOT_RUNNING, "not running (connection refused)"
        except TimeoutError:
            state_word, detail = UNAVAILABLE, "did not answer in time"
        except Exception as exc:
            state_word, detail = UNAVAILABLE, f"{type(exc).__name__}: {str(exc)[:160]}"
        report[name] = {"state": state_word, "detail": detail}
    return report


def format_report(report):
    return [f"{name:<8} {row['state']:<13} {row['detail']}" for name, row in report.items()]


def main_status(state=STATE, out=print):
    report = collect(state)
    for line in format_report(report):
        out(line)
    return 0 if report.get("core", {}).get("state") == READY else 1
