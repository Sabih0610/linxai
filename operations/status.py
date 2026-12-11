"""`linxai --status`: readiness of every module (requirement 67, SRS §3.1).

Each check runs on its own with a short deadline, so one broken component cannot hide the
others. Nothing here starts, installs or authorizes anything; a check only looks at a
socket, a root daemon's own status answer, an installed package or the owner's ledger.
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import time

READY, NOT_RUNNING, NOT_INSTALLED, UNAVAILABLE = "ready", "not running", "not installed", "unavailable"
STATE = Path.home() / ".linxai"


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


def check_broker(state):
    _root_socket("/run/linxai/broker.sock")
    return READY, "root broker listening; administrative actions need OS authorization"


def check_ebpf(state):
    _root_socket("/run/linxai-sensor/events.sock")
    detail = "sensor socket present"
    database = Path(state) / "security.sqlite"
    if database.exists():
        from .store import Store
        store = Store(database)
        try:
            monitor = store.get("monitor", "status") or {}
        finally:
            store.close()
        age = time.time() - monitor.get("updated", 0)
        detail += f"; monitor {monitor.get('state', 'unknown')}" + (f", last update {int(age)} s ago" if monitor else "")
        if monitor and age > 5:
            return UNAVAILABLE, detail + " (stale: is linxai-monitor running?)"
    return READY, detail


def check_policy(state):
    _root_socket("/run/linxai-policy/control.sock")
    from security.policy_daemon import PolicyClient
    status = PolicyClient().call("status")
    active = sum(1 for p in status.get("policies", []) if p.get("state") in {"installed", "active"})
    if not status.get("qualified"):
        return UNAVAILABLE, "policy daemon running but this boot's kernel qualification has not passed; blocks are refused"
    return READY, f"kernel qualified; {active} active block(s); automatic mode {'on' if status.get('auto_enabled') else 'off'}"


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
