"""Harmless attack simulation (original requirement 43): `linxai --attack-sim`.

Three things an attacker's first steps look like are done once, as the ordinary user, and the
running monitor's own records are then read to see which of them it detected:

1. a new executable is run from /tmp (a script that only exits);
2. a watched credential file (/etc/shadow) is opened for reading: the open is expected to be
   refused, and nothing is read if it is not;
3. a TCP connection is made to a port on the unusual-ports list, on 127.0.0.1, to a listener
   this program opened itself and closes again.

Nothing is installed, changed or sent off the host, no privilege is used or requested, and the
temporary directory and the listener are removed whatever happens. What stays behind is what
the simulation is for: the incidents the monitor recorded (they are real records of simulated
activity, and are listed with their ids). If root enabled automatic response and listed
127.0.0.1 with the chosen port as a target, the policy daemon may block that port for the
configured time, exactly as it would for a real connection.

Exit status: 0 every case detected, 1 at least one not detected or not run, 2 the simulation
was not started (monitor not running, not Linux, or started as root).
"""
from collections import namedtuple
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

from .events import UNUSUAL_PORTS
from .warnings import clean

Case = namedtuple("Case", "name what act")     # act() does the harmless action and returns what to look for
MONITOR_FRESH_S = 10
WAIT_S = 15.0
WATCHED = "/etc/shadow"


def temporary_executable(base="/tmp", runner=None):
    """Run a script that only exits from a new private directory under /tmp, then remove it."""
    runner = runner or (lambda argv: subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                                    stderr=subprocess.DEVNULL, timeout=5, check=False))
    folder = tempfile.mkdtemp(prefix="linxai-attack-sim-", dir=base)
    try:
        path = os.path.join(folder, "run")
        with open(path, "w", newline="\n") as stream:
            stream.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, stat.S_IRWXU)
        try:
            runner([path])
        except (OSError, subprocess.SubprocessError):
            pass                              # e.g. /tmp mounted noexec: the attempt is what the kernel reports
        return {"kind": "process_exec", "path": path}
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def watched_file(path=WATCHED):
    """Open a credential file for reading as the ordinary user. Nothing is read."""
    try:
        os.close(os.open(path, os.O_RDONLY))
    except OSError:
        pass                                  # refused, as it should be; the attempt is the evidence
    return {"kind": "file_open", "pid": os.getpid()}


def unusual_port():
    """Connect to an unusual port on 127.0.0.1 where this program itself is the only listener."""
    for port in sorted(UNUSUAL_PORTS):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            try:
                listener.bind(("127.0.0.1", port))
            except OSError:
                continue                      # in use by something else: never touch another program's port
            listener.listen(1)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.connect(("127.0.0.1", port))
            return {"kind": "network_connect", "pid": os.getpid(), "address": "127.0.0.1", "port": port}
        finally:
            listener.close()
    raise OSError("every port on the unusual-ports list is in use on 127.0.0.1")


CASES = (Case("temporary executable", "run a new script from /tmp", temporary_executable),
         Case("watched file", f"try to open {WATCHED} as an ordinary user", watched_file),
         Case("unusual port", "connect to an unusual port on 127.0.0.1", unusual_port))


def matches(incident, expect, since):
    """True when a stored incident is evidence of this run's action (not an older or foreign one)."""
    if not isinstance(incident, dict) or not isinstance(incident.get("evidence"), dict):
        return False
    created, evidence = incident.get("created"), incident["evidence"]
    if not isinstance(created, (int, float)) or created < since:
        return False
    target = evidence.get("target") if isinstance(evidence.get("target"), dict) else {}
    if "kind" in expect and evidence.get("kind") != expect["kind"]:
        return False
    if "pid" in expect and evidence.get("pid") != expect["pid"]:
        return False
    if "path" in expect and str(target.get("path", "")).replace("\\", "/").rstrip("/") != str(expect["path"]).replace("\\", "/"):
        return False
    if "port" in expect and (target.get("address"), target.get("port")) != (expect.get("address"), expect["port"]):
        return False
    return True


def _monitor_running(store_factory, now):
    """(True, "") or (False, plain reason). Reads the monitor's own status row only."""
    try:
        store = store_factory()
        try:
            status = store.get("monitor", "status")
        finally:
            store.close()
    except Exception:
        return False, "its records could not be read"
    if not isinstance(status, dict):
        return False, "it has never recorded anything"
    updated = status.get("updated") if isinstance(status.get("updated"), (int, float)) else 0
    if now - updated > MONITOR_FRESH_S:
        return False, f"it last reported {int(now - updated)} s ago"
    if status.get("state") not in {"ready", "degraded"}:
        return False, "it cannot read the kernel sensor"
    return True, ""


def run(out=print, *, state=None, store_factory=None, cases=None, clock=time.time, sleep=time.sleep,
        platform=None, euid=None, wait_s=WAIT_S):
    platform = sys.platform if platform is None else platform
    if not platform.startswith("linux"):
        out("Attack simulation not started: it needs Linux with the LINxAI sensor and monitor running.")
        return 2
    euid = os.geteuid() if euid is None else euid
    if euid == 0:
        out("Attack simulation not started: run it as your ordinary user, not as root (root's own reads are not incidents).")
        return 2
    if store_factory is None:
        database = Path(state or Path.home() / ".linxai") / "security.sqlite"
        if not database.exists():
            out("Attack simulation not started: the monitor is not running (it has never recorded anything). "
                "Start it with: systemctl --user start linxai-monitor")
            return 2
        from operations.store import Store
        store_factory = lambda: Store(database)
    running, why = _monitor_running(store_factory, clock())
    if not running:
        out(f"Attack simulation not started: the monitor is not running ({why}). `linxai --status` shows what is missing.")
        return 2
    cases = CASES if cases is None else cases
    since = clock() - 1
    out("Attack simulation: harmless actions as your own user; nothing is installed, changed or sent off this computer.")
    pending, results = {}, {}
    for case in cases:
        out(f"  doing: {case.what}")
        try:
            pending[case.name] = case.act()
        except Exception as exc:
            results[case.name] = ("NOT RUN", f"could not be done here ({type(exc).__name__})")
    deadline = clock() + wait_s
    while pending:
        try:
            store = store_factory()
            try:
                incidents = store.list("incident", 200)
            finally:
                store.close()
        except Exception:
            incidents = []                    # busy database: look again
        for name, expect in list(pending.items()):
            found = [row for row in incidents if matches(row, expect, since)]
            if found:
                rules = ", ".join(sorted({clean(row.get("rule", "?"), 64) for row in found}))
                results[name] = ("DETECTED", f"({rules}) incident {clean(found[0].get('id', '?'), 64)}")
                del pending[name]
        if not pending or clock() >= deadline:
            break
        sleep(0.5)
    for name in pending:
        results[name] = ("NOT DETECTED", f"no incident within {int(wait_s)} s")
    detected = sum(word == "DETECTED" for word, _ in results.values())
    for case in cases:
        word, detail = results[case.name]
        out(f"{word:<13} {case.name} {detail}")
    out(f"{detected} of {len(cases)} simulated actions were detected by the monitor.")
    if detected:
        out("The incidents above are records of this simulation; they stay in the incident list like any other.")
    return 0 if detected == len(cases) else 1
