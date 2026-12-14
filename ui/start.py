"""Start LINxAI from the application menu: make sure the user's agent is running, then open the window.

This is what the menu entry (`<prefix>/bin/linxai-start`) runs. It is an ordinary-user program: it starts the
same `operations.agent` the user could start by hand, as a detached process of this account, and never
asks for administrator rights, installs anything or enables a service. The agent keeps running after the
window closes (it is what detection and jobs live in); stop it with `pkill -u "$USER" -f operations.agent`.
The window itself is ui.desktop, unchanged.
"""
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

AGENT_WAIT_SECONDS = 20
SEEN_FILE = "first-run-seen"
LOG_FILE = "agent.log"


def state_dir(home=None):
    return Path(home or Path.home()) / ".linxai"


def agent_answering(state):
    """True when something owned by this user accepts connections on the agent socket."""
    path = Path(state) / "agent.sock"
    try:
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(str(path))
        return True
    except OSError:
        return False


def spawn_agent(state):
    """Start operations.agent detached from this process, logging to <state>/agent.log (private)."""
    state = Path(state)
    state.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(state / LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        return subprocess.Popen([sys.executable, "-I", "-B", "-m", "operations.agent", "--state", str(state)],
                                stdin=subprocess.DEVNULL, stdout=fd, stderr=fd, start_new_session=True, close_fds=True)
    finally:
        os.close(fd)


def ensure_agent(state, *, answering=agent_answering, spawn=spawn_agent, wait=AGENT_WAIT_SECONDS,
                 sleep=time.sleep, clock=time.monotonic):
    """(running, started_by_us, problem). Starts the agent only when nothing answers."""
    if answering(state):
        return True, False, ""
    process = spawn(state)
    deadline = clock() + wait
    while clock() < deadline:
        if answering(state):
            return True, True, ""
        if process.poll() is not None:
            # A second agent exits because the first holds the lock; if that one answers now, that is fine.
            if answering(state):
                return True, False, ""
            return False, True, (f"The LINxAI agent stopped right after starting (exit {process.returncode}). "
                                 f"See {Path(state) / LOG_FILE}.")
        sleep(0.25)
    return False, True, f"The LINxAI agent did not answer within {wait} seconds. See {Path(state) / LOG_FILE}."


def first_run_notes(report):
    """Plain-language lines for what is missing, from operations.status.collect()'s report (a dict)."""
    notes = []
    model = report.get("model") if isinstance(report, dict) else None
    if isinstance(model, dict) and model.get("state") != "ready":
        notes.append("The local AI model (Ollama) is not running. Simple requests such as \"show disk usage\" still "
                     "work; free wording needs Ollama on this computer. LINxAI never downloads a model by itself.")
    protected = [label for key, label in (("broker", "broker"), ("ebpf", "sensor"), ("policy", "policy"))
                 if isinstance(report, dict) and isinstance(report.get(key), dict)
                 and report[key].get("state") != "ready"]
    if protected:
        notes.append("The protected components (" + ", ".join(protected) + ") are not installed or not running. "
                     "Reading and previews work; administrator actions and live protection need them. "
                     "They are a separate step for the computer's owner (docs/INSTALLATION.md, root components).")
    return notes


def show_first_run(state, collect=None):
    """Print the notes once per account (marker file), and show them in a message box when Qt is available."""
    marker = Path(state) / SEEN_FILE
    if marker.exists():
        return []
    try:
        if collect is None:
            from operations.status import collect
        notes = first_run_notes(collect(Path(state)))
    except Exception:                                       # a report only: never a reason not to open the window
        return []
    if notes:
        text = "Welcome to LINxAI. Some optional parts are not set up on this computer:\n\n- " + "\n- ".join(notes)
        print(text, file=sys.stderr)
        try:
            from PySide6.QtWidgets import QApplication, QMessageBox
            holder = QApplication.instance() or QApplication(sys.argv[:1])
            QMessageBox.information(None, "LINxAI first start", text)
            del holder
        except Exception:
            pass
    try:
        marker.write_text("shown\n", encoding="utf-8")
        marker.chmod(0o600)
    except OSError:
        pass
    return notes


def main(argv=None):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        print("LINxAI requires an ordinary user; sudo/set-ID startup is refused.", file=sys.stderr)
        return 2
    state = state_dir()
    running, started, problem = ensure_agent(state)
    if not running:
        print(problem, file=sys.stderr)
        try:
            from PySide6.QtWidgets import QApplication, QMessageBox
            holder = QApplication.instance() or QApplication(sys.argv[:1])
            QMessageBox.critical(None, "LINxAI could not start", problem)
            del holder
        except Exception:
            pass
        return 1
    show_first_run(state)
    from ui import desktop
    return desktop.main(["--socket", str(state / "agent.sock")] + list(argv if argv is not None else sys.argv[1:]))


if __name__ == "__main__":
    raise SystemExit(main())
