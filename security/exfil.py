"""Possible data exfiltration (original requirement 38): a bounded, deterministic correlation.

A process that opens a watched credential file (/etc/shadow, /etc/gshadow, sudoers) and then,
within WINDOW_S, connects to an address outside this host and outside private networks raises
one advisory incident. "The process" also covers:

* its descendants, followed through the exec events the monitor receives (every exec carries
  the parent PID) and, for real-kernel events, through the procfs ancestry the monitor already
  collects (security.lineage);
* a process started by the same parent, which is how a shell pipeline or script looks
  (`cat /etc/shadow | nc host port`: the reader and the sender are siblings), and that parent.

Limits, stated because they bound what the incident means:

* No byte counts are available: the sensor sees a file open and a connect at entry, not what
  was read or sent, so this shows the pattern, never that data left the host.
* The readers the file rule exempts are exempt here too: root, and set-uid programs that read
  these files as part of their job (sudo, su, passwd, sshd helpers). A read through `sudo` is
  therefore not correlated.
* Processes are matched by PID within one boot and a 60 s window; PID reuse inside that window
  could link two unrelated processes.
* Private, loopback and link-local destinations never fire, so exfiltration to a host on the
  local network is not reported by this rule.

The incident is advisory: its response field is "advisory", which the automatic response
worker never acts on, and nothing here grants or changes authority. Evidence stays untrusted.
"""
from collections import OrderedDict
import ipaddress
import time
from uuid import NAMESPACE_OID, uuid5

from .events import watched

RULE = "possible_data_exfiltration"
WINDOW_S = 60.0          # seconds between the read and the connection
MAX_READS = 256          # credential-file reads remembered
MAX_PROCESSES = 4096     # child -> parent links remembered from exec events
MAX_ALERTS = 1024        # (read, process, destination) already reported
MAX_HOPS = 8             # ancestors followed
INTERPRETATION = ("Advisory correlation: a process that opened a credential file, or a related process, then connected "
                  "to an outside address. No byte counts are available, so this does not show that data left the host.")


# Destinations that are this host, a private network or not a unicast destination at all. An
# explicit list, because ipaddress.is_private changed between Python versions and also covers
# the documentation ranges the lab uses as "outside" addresses.
_INSIDE = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/127", "fc00::/7", "fe80::/10", "ff00::/8"))


def external(address):
    """True for a destination outside this host and outside private or special-purpose networks."""
    try:
        value = ipaddress.ip_address(address)
    except (ValueError, TypeError):
        return False
    if value.version == 6 and value.ipv4_mapped:
        value = value.ipv4_mapped
    return not any(value.version == net.version and value in net for net in _INSIDE)


def _seconds(event, clock):
    stamp = event.get("received_ns")
    return stamp / 1_000_000_000 if type(stamp) is int and stamp > 0 else clock()


class Correlator:
    def __init__(self, *, window=WINDOW_S, clock=time.monotonic):
        self.window, self.clock = window, clock
        self.reads = OrderedDict()       # reader pid -> read record
        self.parents = OrderedDict()     # pid -> parent pid, from exec events
        self.alerts = OrderedDict()      # (read event id, pid, address, port) -> True

    def snapshot(self):
        """State to give back to restore() when the monitor's batch has to be retried."""
        if not (self.reads or self.parents or self.alerts):
            return None
        return OrderedDict(self.reads), OrderedDict(self.parents), OrderedDict(self.alerts)

    def restore(self, mark):
        if mark is None:
            self.reads.clear(); self.parents.clear(); self.alerts.clear()
        else:
            self.reads, self.parents, self.alerts = OrderedDict(mark[0]), OrderedDict(mark[1]), OrderedDict(mark[2])

    @staticmethod
    def _remember(table, key, value, limit):
        table.pop(key, None)
        table[key] = value
        while len(table) > limit:
            table.popitem(last=False)

    def _credential_read(self, event, incident):
        if event.get("kind") != "file_open" or event.get("uid") == 0:
            return False
        facts = event.get("facts") if isinstance(event.get("facts"), dict) else {}
        if facts.get("privileged"):
            return False
        if isinstance(incident, dict) and incident.get("rule") == "sensitive_file_attempt":
            return True                  # whatever the file rule itself judged to be such a read
        return watched((event.get("target") or {}).get("path"))

    def _ancestors(self, pid, chain=()):
        """Parent PIDs of pid, nearest first: exec links first, then the procfs chain if given."""
        found, current = [], pid
        for _ in range(MAX_HOPS):
            current = self.parents.get(current)
            if type(current) is not int or current <= 1 or current in found:
                break
            found.append(current)
        for hop in chain[1:MAX_HOPS + 1]:
            hop_pid = hop.get("pid") if isinstance(hop, dict) else None
            if type(hop_pid) is int and hop_pid > 1 and hop_pid not in found:
                found.append(hop_pid)
        return found

    def _related(self, event, now, lineage):
        """(read record, relation) for the newest read this connecting process is tied to."""
        pid, boot = event["pid"], event.get("boot")
        live = {key: read for key, read in self.reads.items()
                if read["boot"] == boot and 0 <= now - read["at"] <= self.window}
        if not live:
            return None
        if pid in live:
            return live[pid], "same_process"
        chain = ()
        if lineage is not None:
            try:
                chain = tuple((lineage(event) or {}).get("chain") or ())
            except Exception:
                chain = ()               # ancestry is optional evidence
        ancestors = self._ancestors(pid, chain)
        for ancestor in ancestors:
            if ancestor in live:
                return live[ancestor], "descendant"
        for read in reversed(list(live.values())):
            parent = read.get("parent")
            if parent and parent == pid:
                return read, "parent"
            if parent and ancestors[:1] == [parent]:
                return read, "same_parent"
        return None

    def observe(self, event, incident=None, *, lineage=None):
        """Feed one validated event (with the incident the rules raised for it, if any).

        Returns an advisory incident for a correlated outbound connection, otherwise None."""
        kind, pid = event.get("kind"), event.get("pid")
        if type(pid) is not int:
            return None
        now = _seconds(event, self.clock)
        if kind == "process_exec":
            parent = event.get("ppid")
            if type(parent) is int and parent > 1 and parent != pid:
                self._remember(self.parents, pid, parent, MAX_PROCESSES)
            return None
        if kind == "file_open":
            if self._credential_read(event, incident):
                parent = self.parents.get(pid)
                if parent is None and isinstance(incident, dict):     # ancestry the monitor already collected
                    chain = (incident.get("lineage") or {}).get("chain") or ()
                    hop = chain[1] if len(chain) > 1 and isinstance(chain[1], dict) else {}
                    parent = hop.get("pid") if type(hop.get("pid")) is int and hop.get("pid") > 1 else None
                self._remember(self.reads, pid, {"event_id": event["id"], "pid": pid, "uid": event.get("uid"),
                                                 "path": str((event.get("target") or {}).get("path", ""))[:256],
                                                 "process": str(event.get("process", ""))[:64], "at": now,
                                                 "boot": event.get("boot"), "parent": parent}, MAX_READS)
            return None
        if kind != "network_connect":
            return None
        while self.reads and now - next(iter(self.reads.values()))["at"] > self.window:
            self.reads.popitem(last=False)                            # nothing to correlate once the window has passed
        if not self.reads:
            return None
        target = event.get("target") or {}
        if event.get("uid") == 0 or not external(target.get("address")):
            return None
        chain_source = lineage
        if isinstance(incident, dict) and isinstance(incident.get("lineage"), dict):
            chain_source = lambda _event: incident["lineage"]         # already walked for this event
        related = self._related(event, now, chain_source)
        if related is None:
            return None
        read, relation = related
        key = (read["event_id"], pid, target.get("address"), target.get("port"))
        if key in self.alerts:
            return None                  # one incident per read, process and destination
        self._remember(self.alerts, key, True, MAX_ALERTS)
        return {"schema": 1, "id": str(uuid5(NAMESPACE_OID, f"linxai:{RULE}:{read['event_id']}:{event['id']}")),
                "event_id": event["id"], "state": "observed", "rule": RULE, "severity": "warning", "evidence": event,
                "correlation": {"relation": relation, "read_event_id": read["event_id"], "read_path": read["path"],
                                "read_pid": read["pid"], "read_process": read["process"],
                                "seconds_between": round(now - read["at"], 1), "window_s": self.window,
                                "bytes": "not measured"},
                "interpretation": INTERPRETATION, "response": "advisory", "created": time.time()}
