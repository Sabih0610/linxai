"""Discovery burst (13 Dec 2026, Atomic Red Team: 40+ plain discovery commands were not detected).

A single `whoami`, `id` or `ps` is ordinary and never an incident. What an intruder's first minute looks like is
a handful of DIFFERENT discovery tools started from the same parent process by an ordinary account, one after the
other. When DISCOVERY_TOOLS_NEEDED distinct tools (from the list below) are started by one non-root parent process
inside WINDOW_S seconds, ONE advisory incident is raised (rule `discovery_burst`, severity `low`, response
"advisory": the automatic response worker never acts on it). Counting repeats of one tool does not count.

Bounds: at most MAX_PARENTS parents are remembered (oldest dropped), at most MAX_TOOLS tool names each, entries
older than WINDOW_S are replaced on the next sight, one alert per parent per window. Memory does not grow with
the event rate.

Limits, stated because they bound what the incident means:
* Only executed programs are seen; shell built-ins (`echo $USER`, `cd`, `type`) and file reads (`cat /etc/passwd`)
  are not, so a discovery done with built-ins and `cat` never counts.
* The key is (boot, uid, parent pid). A script that runs six of these tools (a login banner, a sysinfo script, an
  installer) raises the advisory too: it is low severity because it is only a pattern, and root is never counted.
* A process tree that spreads the tools over several parents, or waits longer than the window, is not seen.
* Parent pids can be reused inside the window. Evidence stays untrusted; nothing here changes authority.
"""
from collections import OrderedDict
import time
from uuid import NAMESPACE_OID, uuid5

from .events import setuid_sweep

RULE = "discovery_burst"
WINDOW_S = 60.0
DISCOVERY_TOOLS_NEEDED = 6
MAX_PARENTS = 512
MAX_TOOLS = 16
DISCOVERY_TOOLS = frozenset({
    "whoami", "id", "groups", "w", "who", "last", "lastlog", "uname", "hostname", "hostnamectl", "uptime", "ps", "pstree",
    "lsmod", "lscpu", "lsblk", "lsusb", "lspci", "lshw", "df", "mount", "findmnt", "ss", "netstat", "ifconfig", "ip", "route",
    "arp", "getent", "env", "printenv", "locale", "localectl", "lsb_release", "dmidecode", "systemd-detect-virt",
    "lsof", "nmcli", "iwconfig", "timedatectl", "crontab", "sudo", "docker", "dpkg", "rpm"})
# `sudo -l`, `docker ps` and the package queries are discovery only in a particular form; counting the program name alone would
# make them noisy, so they are left to the tools above unless the arguments say so (see _tool).
_CONDITIONAL = {"sudo": ("-l", "-ll"), "crontab": ("-l",), "docker": ("ps", "images", "info"), "dpkg": ("-l", "--list"), "rpm": ("-qa",)}
INTERPRETATION = ("Advisory pattern: several different discovery programs were started by one parent process within a short "
                  "time. Ordinary scripts do this too; it is a hint to look, not evidence of an intrusion.")


def _tool(event):
    path = (event.get("target") or {}).get("path")
    name = path.rsplit("/", 1)[-1] if isinstance(path, str) else ""
    line = event.get("cmdline") if isinstance(event.get("cmdline"), dict) else {}
    args = line.get("args") if isinstance(line.get("args"), list) else None
    if name == "find" and setuid_sweep(name, args):
        return "find -perm (set-uid sweep)"
    if name in _CONDITIONAL:
        return name if args and any(a in _CONDITIONAL[name] for a in args[1:]) else None
    return name if name in DISCOVERY_TOOLS else None


def _seconds(event, clock):
    stamp = event.get("received_ns")
    return stamp / 1_000_000_000 if type(stamp) is int and stamp > 0 else clock()


class DiscoveryBurst:
    def __init__(self, *, window=WINDOW_S, needed=DISCOVERY_TOOLS_NEEDED, clock=time.monotonic):
        self.window, self.needed, self.clock = window, needed, clock
        self.parents = OrderedDict()     # (boot, uid, ppid) -> {"first", "tools": {name: event id}, "alerted"}

    def snapshot(self):
        return OrderedDict((key, {"first": v["first"], "tools": dict(v["tools"]), "alerted": v["alerted"]}) for key, v in self.parents.items())

    def restore(self, mark):
        self.parents = OrderedDict(mark or ())

    def observe(self, event):
        """Feed one validated event. Returns an advisory incident when the burst threshold is reached, else None."""
        if event.get("kind") != "process_exec" or event.get("uid") == 0 or event.get("source") == "simulated":
            return None
        ppid, uid = event.get("ppid"), event.get("uid")
        if type(ppid) is not int or ppid <= 1 or type(uid) is not int:
            return None
        tool = _tool(event)
        if tool is None:
            return None
        now, key = _seconds(event, self.clock), (event.get("boot"), uid, ppid)
        entry = self.parents.pop(key, None)
        if entry is None or not 0 <= now - entry["first"] <= self.window:
            entry = {"first": now, "tools": {}, "alerted": False}
        self.parents[key] = entry                                    # most recent last
        while len(self.parents) > MAX_PARENTS:
            self.parents.popitem(last=False)
        if tool not in entry["tools"] and len(entry["tools"]) < MAX_TOOLS:
            entry["tools"][tool] = event["id"]
        if entry["alerted"] or len(entry["tools"]) < self.needed:
            return None
        entry["alerted"] = True
        return {"schema": 1, "id": str(uuid5(NAMESPACE_OID, f"linxai:{RULE}:{event['id']}")), "event_id": event["id"],
                "state": "observed", "rule": RULE, "severity": "low", "evidence": event,
                "correlation": {"parent_pid": ppid, "uid": uid, "tools": sorted(entry["tools"]), "window_s": self.window,
                                "needed": self.needed, "event_ids": list(entry["tools"].values())},
                "interpretation": INTERPRETATION, "response": "advisory", "created": time.time()}
