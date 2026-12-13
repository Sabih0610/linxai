"""Independent ordinary-user deterministic incident daemon; never invokes AI."""
import argparse
import os
from pathlib import Path
import signal
import stat
import threading
import time

from operations.store import Store
from operations.supervised import SupervisedLinuxAdapter
from .events import SHELL_TOOLS, detect, validate, watched
from .discovery import DiscoveryBurst
from .exfil import Correlator
from .sensor import SensorClient


BATCH = 32          # sensor serves at most 32 events per poll
DRAIN_POLLS = 16    # polls per wake while the sensor still has a full batch
EVENT_LIMIT, INCIDENT_LIMIT = 2000, 1000
LAKE_INTERVAL_S = 600   # medallion refresh cadence
# Capture loss (audit CS-05, CS-06). The sensor's own health returns to "ready" 10 s after a
# loss; the monitor keeps the state "degraded" for LOSS_HOLD_S so the owner can see it, and
# keeps the cumulative counts for good (they survive sensor and monitor restarts).
LOSS_COUNTERS = ("kernel_lost", "queue_dropped", "buffer_evicted")
LOSS_HOLD_S = 900.0
# Events a sensor evicted or lost while it was starting (and before this monitor had read from it)
# are start-up history: counted in the totals and shown, but not an ongoing loss, so they do not
# hold the state at "degraded" (12 Dec 2026). Growth after this grace is a real loss.
STARTUP_GRACE_S = 30.0
# Incident flood (CS-05): at most INCIDENT_BURST incidents of one rule for one account are
# stored per INCIDENT_WINDOW_S; the rest are counted in status["suppressed"] and their events
# are kept and labelled, so a loop of cheap detections cannot push other incidents out.
INCIDENT_BURST, INCIDENT_WINDOW_S, BURST_KEYS = 30, 60.0, 512
# BP-007 (cross-batch): a connect whose exec record (the one that marks a copied shell) arrives in a LATER batch is
# remembered for PENDING_S seconds (at most PENDING_LIMIT, oldest dropped) and judged again when the mark arrives.
PENDING_S, PENDING_LIMIT = 10.0, 256
_NOT_RUNNING = frozenset({"FileNotFoundError", "ConnectionRefusedError", "ConnectionResetError", "BrokenPipeError"})


def _count(value):
    return value if type(value) is int and value >= 0 else 0


def _plural(number, word):
    return f"{number} {word}" + ("" if number == 1 else "s")


def describe(status):
    """One plain sentence saying why the state is not "ready" ("" when it is).

    Built only from counters and fixed words, never from evidence text."""
    state, health, loss = status.get("state"), status.get("health") or {}, status.get("loss") or {}
    if state == "ready":
        return ""
    if state == "unavailable" and status.get("error"):
        if status.get("error_stage") == "store":
            return "The monitor could not write its own records; it keeps retrying"
        if status["error"] in _NOT_RUNNING:
            return "The kernel sensor is not running, so nothing is being checked"
        if status["error"] in {"TimeoutError", "timeout"}:
            return "The kernel sensor did not answer in time; events are waiting in its buffer"
        return "The monitor could not read the kernel sensor"
    if state == "unavailable":
        return "The kernel sensor is running but could not attach its probes"
    if state == "starting":
        return "The kernel sensor is still starting"
    if health.get("capture_stale"):
        return "The kernel sensor has stopped delivering events"
    if loss.get("recent"):
        parts = []
        lost_now = isinstance(loss.get("last_events"), (int, float)) and 0 <= status.get("updated", 0) - loss["last_events"] < LOSS_HOLD_S
        if lost_now and loss.get("total"):
            parts.append(_plural(loss["total"], "event") + (" has" if loss["total"] == 1 else " have")
                         + f" been lost before being checked (all-time total; latest loss in the last {int(LOSS_HOLD_S // 60)} minutes)")
        elif loss.get("total"):
            parts.append(f"{loss['total']} events were lost earlier (all-time total, none in the last {int(LOSS_HOLD_S // 60)} minutes)")
        if loss.get("sensor_restarts") and isinstance(loss.get("last_restart"), (int, float)) and status.get("updated", 0) - loss["last_restart"] < LOSS_HOLD_S:
            parts.append("the kernel sensor restarted " + _plural(loss["sensor_restarts"], "time")
                         + ", and events from just before a restart may be missing")
        text = "; ".join(parts)
        return text[:1].upper() + text[1:] if text else "Capture loss was recorded recently"
    if health.get("recent_loss"):
        return "The kernel sensor reported a capture or evidence-storage problem in the last few seconds"
    if status.get("invalid"):
        return "Some events were malformed and could not be checked"
    return "Capture is degraded"


class Monitor:
    def __init__(self, store, source, baseline=None, lineage=None, facts=None, *, clock=time.time, monotonic=time.monotonic,
                 capture_args=True):
        self.store, self.source = store, source
        self.capture_args = capture_args                     # owner switch (~/.linxai/monitor.json): keep captured command lines
        self.clock, self.monotonic = clock, monotonic       # wall time for records, monotonic for windows
        # Requirement 42: procfs ancestry for real-kernel incidents only (evidence, not authority).
        if lineage is None and source.trusted:
            from .lineage import lineage
        self.lineage = lineage
        # Widened detection: procfs facts (socket-bound shells, renamed tools) for real-kernel events.
        if facts is None and source.trusted:
            from .procfacts import ToolCatalog, facts as procfs_facts
            tools = ToolCatalog()
            facts = lambda event: procfs_facts(event, tools=tools)
        self.facts = facts
        self.status = self.store.get("monitor", "status") or {"cursor": 0, "epoch": None, "events": 0, "incidents": 0, "invalid": 0, "gaps": 0}
        self.last_batch = 0
        # Optional learned gold baseline (security.lake); advisory anomalies only.
        self.baseline = baseline
        self.exfil = Correlator()                            # requirement 38, advisory only
        self.bursts = {}                                     # (rule, uid) -> [window start, stored]
        self.discovery = DiscoveryBurst()                    # advisory pattern of several discovery programs, bounded
        self.pending = {}                                    # event id -> (connect event, monotonic time): no incident yet, shell mark may follow
        self.shell_images = {}                               # subject -> "size": kernel exec records that marked a copied shell

    def _within_budget(self, bursts, incident):
        """True while this rule and account may still store an incident in the current window."""
        key, now = (incident["rule"], incident["evidence"].get("uid")), self.monotonic()
        window = bursts.get(key)
        if window is None or now - window[0] >= INCIDENT_WINDOW_S:
            if window is None and len(bursts) >= BURST_KEYS:
                bursts.pop(next(iter(bursts)))
            window = bursts[key] = [now, 0]
        window[1] += 1
        return window[1] <= INCIDENT_BURST

    def _account_loss(self, pending, batch, now):
        """Fold the sensor's counters into lasting totals and decide the reported state."""
        previous = self.status.get("health") if isinstance(self.status.get("health"), dict) else {}
        carry = self.status.get("carry") if isinstance(self.status.get("carry"), dict) else {}
        loss = dict(self.status.get("loss") or {})
        restarted = bool(batch.get("reset")) and self.status.get("epoch") is not None
        if restarted:
            # A restarted sensor counts from zero and cannot say what it had not delivered, so
            # the old totals are carried forward and the restart itself is recorded as a loss.
            carry = {name: _count(previous.get(name)) for name in LOSS_COUNTERS}
        health = dict(batch["health"])
        for name in LOSS_COUNTERS:
            health[name] = _count(carry.get(name)) + _count(health.get(name))
        first_sight = "loss" not in self.status and self.status.get("epoch") is not None
        if first_sight:
            # A status row written before loss accounting existed: its gap total is history from
            # an earlier release, not a loss seen now, and its health counters are the baseline.
            loss["inherited"] = _count(pending["gaps"]) - batch["gap"]
            previous = {name: health[name] for name in LOSS_COUNTERS}
        grown = any(health[name] > _count(previous.get(name)) for name in LOSS_COUNTERS) or batch["gap"] > 0
        loss["sensor_restarts"] = _count(loss.get("sensor_restarts")) + int(restarted)
        if pending["epoch"] != self.status.get("epoch"):
            loss["epoch_started"] = now                   # first sight of this sensor process (monitor or sensor just started)
        started = loss.get("epoch_started")
        in_startup = isinstance(started, (int, float)) and 0 <= now - started < STARTUP_GRACE_S
        if grown and in_startup:
            loss["last_startup"] = now                    # history of the start, shown, never degrading
        elif grown:
            loss["last_events"] = now
            loss["last"] = now
        if restarted:
            loss["last_restart"] = now                    # a restart is visible (count, time) but is not by itself a loss
        # Events the monitor never saw: lost in the kernel ring, dropped at the sensor queue, or
        # evicted before the monitor read them (gaps). buffer_evicted is the sensor's view of
        # that last kind and is not added again.
        total = health["kernel_lost"] + health["queue_dropped"] + pending["gaps"]
        if grown and in_startup and total > _count(loss.get("total")):
            loss["startup_lost"] = _count(loss.get("startup_lost")) + total - _count(loss.get("total"))
        loss["total"] = total
        last = loss.get("last")
        loss["recent"] = isinstance(last, (int, float)) and 0 <= now - last < LOSS_HOLD_S
        pending.update(health=health, carry={name: _count(carry.get(name)) for name in LOSS_COUNTERS}, loss=loss)
        if pending["state"] == "ready" and loss["recent"]:
            pending["state"] = "degraded"

    def tick(self):
        self.last_batch = 0
        mark, found_mark, stage = self.exfil.snapshot(), self.discovery.snapshot(), "sensor"
        try:
            batch = self.source.poll(self.status["cursor"], self.status["epoch"])
            if batch.get("schema") != 1 or not isinstance(batch.get("events"), list) or len(batch["events"]) > BATCH:
                raise ValueError("Malformed sensor batch")
            if type(batch.get("cursor")) is not int or batch["cursor"] < 0 or type(batch.get("gap")) is not int or batch["gap"] < 0:
                raise ValueError("Invalid batch cursor/loss")
            if not isinstance(batch.get("health"), dict) or batch["health"].get("state") not in {"starting", "ready", "degraded", "unavailable"}:
                raise ValueError("Invalid capture health")
            now, stage = self.clock(), "store"
            pending = dict(self.status)
            pending.update(state=batch["health"]["state"], trusted_source=bool(self.source.trusted),
                           epoch=batch["epoch"], updated=now)
            pending["gaps"] += batch["gap"]
            self._account_loss(pending, batch, now)
            bursts = {key: list(window) for key, window in self.bursts.items()}
            suppressed = dict(pending.get("suppressed") or {})
            suppressed_rules, dropped = dict(suppressed.get("rules") or {}), 0
            events, incidents, anomalies, seen = [], [], [], set()
            # The kernel's exec record marks a process whose executable has a host shell's size under another
            # name (exe_shell). The connect of that process may be read before its exec record (separate probes),
            # so the marking is collected from the whole batch first and remembered across batches.
            marked = set()
            if self.source.trusted:
                for event in batch["events"]:
                    if (isinstance(event, dict) and event.get("kind") == "process_exec" and event.get("source") == "kernel"
                            and event.get("exe_shell") == "size" and isinstance(event.get("subject"), str)):
                        if len(self.shell_images) >= 4096 and event["subject"] not in self.shell_images:
                            self.shell_images.pop(next(iter(self.shell_images)))
                        self.shell_images[event["subject"]] = "size"
                        marked.add(event["subject"])
            # BP-007: connects of an earlier batch that had no incident, whose process is now known to run a copy of a shell.
            now_m = self.monotonic()
            resolved = {}
            for key, (old, seen_at) in list(self.pending.items()):
                if now_m - seen_at > PENDING_S:
                    resolved[key] = None                          # too old: forgotten
                elif old.get("subject") in marked:
                    resolved[key] = None
                    late = dict(old, exe_shell="size")
                    try:
                        incident = detect(late)
                        if incident and self.lineage:
                            try:
                                incident["lineage"] = self.lineage(late)
                            except Exception:
                                incident["lineage"] = {"identity": "unavailable", "chain": []}
                        if incident and self._within_budget(bursts, incident):
                            incident["late_mark"] = True           # judged again when the shell mark arrived in a later batch
                            incidents.append(incident)
                        elif incident:
                            dropped += 1
                            suppressed_rules[incident["rule"]] = _count(suppressed_rules.get(incident["rule"])) + 1
                    except Exception:
                        pass
            remember = {}
            for event in batch["events"]:
                try:
                    validate(event)
                except Exception:
                    pending["invalid"] += 1
                    pending["state"] = "degraded"
                    continue
                # Outside the per-event guard: a store that cannot be read fails the whole batch,
                # which is retried, instead of counting good events as invalid and skipping them.
                if event["id"] in seen or self.store.get("event", event["id"]): continue
                seen.add(event["id"])
                try:
                    if not self.capture_args: event.pop("cmdline", None)       # switched off: never stored, never judged
                    if not self.source.trusted: event["source"] = "simulated"
                    elif event["kind"] == "network_connect" and event.get("source") == "kernel" and self.shell_images.get(event.get("subject")) == "size":
                        event["exe_shell"] = "size"       # the connecting process runs a copy of a host shell
                    if self.facts and (event["kind"] in {"process_exec", "network_connect"}
                                       or event["kind"] == "file_open" and watched(event["target"].get("path"))):
                        try:
                            found = self.facts(event)
                            if found: event["facts"] = found
                        except Exception:
                            pass                          # facts are optional evidence; rules still run
                    events.append(event)
                    incident = detect(event)
                    if incident and self.lineage:
                        try:
                            incident["lineage"] = self.lineage(event)
                        except Exception:
                            incident["lineage"] = {"identity": "unavailable", "chain": []}
                    found = [incident] if incident else []
                    if (not incident and self.source.trusted and event["kind"] == "network_connect" and event.get("source") == "kernel"
                            and event.get("protocol") == "tcp" and event.get("exe_shell") != "size" and isinstance(event.get("subject"), str)
                            and event.get("process") not in SHELL_TOOLS):
                        remember[event["id"]] = (event, now_m)
                    try:
                        burst = self.discovery.observe(event)
                        if burst: found.append(burst)
                    except Exception:
                        pass                              # advisory pattern; the rules above stand
                    try:
                        related = self.exfil.observe(event, incident, lineage=self.lineage)
                        if related: found.append(related)
                    except Exception:
                        pass                              # the correlation is advisory; the rules above stand
                    for item in found:
                        if self._within_budget(bursts, item):
                            incidents.append(item)
                        else:
                            dropped += 1
                            suppressed_rules[item["rule"]] = _count(suppressed_rules.get(item["rule"])) + 1
                            event.setdefault("suppressed_rule", item["rule"])     # security.lake never trains on it
                    if not incident and self.baseline and self.source.trusted:
                        from .lake import score
                        anomaly = score(event, self.baseline)
                        if anomaly: anomalies.append(anomaly)
                except Exception:
                    pending["invalid"] += 1
                    pending["state"] = "degraded"
            pending["events"] += len(events)
            pending["incidents"] += len(incidents) + dropped       # every detection; stored ones are fewer in a flood
            if dropped:
                suppressed.update(total=_count(suppressed.get("total")) + dropped, rules=suppressed_rules, last=now)
                pending["suppressed"] = suppressed
            pending["cursor"] = batch["cursor"]
            pending.pop("error", None)
            pending.pop("error_stage", None)
            pending["anomalies"] = pending.get("anomalies", 0) + len(anomalies)
            pending["reason"] = describe(pending)
            records = ([("event", e["id"], e, False, EVENT_LIMIT) for e in events]
                       + [("incident", i["id"], i, False, INCIDENT_LIMIT) for i in incidents]
                       + [("anomaly", a["id"], a, False, INCIDENT_LIMIT) for a in anomalies]
                       + [("monitor", "status", pending, True, 1000)])
            prune = {}
            if anomalies: prune["anomaly"] = max(0, INCIDENT_LIMIT - len(anomalies))
            if events: prune["event"] = max(0, EVENT_LIMIT - len(events))
            if incidents: prune["incident"] = max(0, INCIDENT_LIMIT - len(incidents))
            # One durable transaction per batch: events, incidents and the advanced
            # cursor commit together, so a failure retries the whole batch.
            self.store.write_batch(records, prune=prune)
            self.status, self.bursts = pending, bursts
            for key in resolved: self.pending.pop(key, None)
            self.pending.update(remember)
            while len(self.pending) > PENDING_LIMIT: self.pending.pop(next(iter(self.pending)))
            self.last_batch = len(batch["events"])
        except Exception as exc:
            self.exfil.restore(mark)                      # the batch is retried: correlate it once
            self.discovery.restore(found_mark)
            self.status.update(state="unavailable", error=type(exc).__name__, error_stage=stage, updated=self.clock())
            self.status["reason"] = describe(self.status)
            try:
                self.store.put("monitor", "status", self.status)
            except Exception:
                # Audit CA-20: a second failed write (locked database, full disk) used to leave
                # tick() and end the process. The row on disk goes stale, which readers report,
                # and the next tick writes again.
                self.status["write_errors"] = _count(self.status.get("write_errors")) + 1
        return self.status

    def drain(self, stop=None):
        """Poll until the sensor has no full batch left (bounded per wake)."""
        for _ in range(DRAIN_POLLS):
            self.tick()
            if self.last_batch < BATCH or (stop is not None and stop.is_set()):
                break
        return self.status


def refresh_baseline(monitor, lake):
    """Medallion refresh: bronze -> silver -> gold, then reload the baseline.

    A failure is carried in the monitor status as lake_error (class name only) until a later
    cycle succeeds, so a baseline that stopped training is visible (audit CS-15)."""
    try:
        lake.run_cycle()
        monitor.baseline = lake.model()
        monitor.status.pop("lake_error", None)
        return True
    except Exception as exc:
        monitor.status["lake_error"] = type(exc).__name__
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", default=str(Path.home() / ".linxai"))
    args = parser.parse_args(argv)
    identity = SupervisedLinuxAdapter().resolve_identity()
    if not identity.ordinary(): raise PermissionError("Monitor requires ordinary account")
    store = Store(Path(args.state) / "security.sqlite")
    import fcntl
    lock = os.open(Path(args.state) / "monitor.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    info = os.fstat(lock)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != identity.uid or info.st_nlink != 1 or info.st_mode & 0o077:
        raise PermissionError("Unsafe monitor lock")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    from .lake import Lake
    lake_store = Store(Path(args.state) / "lake.sqlite")
    lake = Lake(lake_store, store)
    from . import rules, settings
    owner = settings.load(args.state)                                        # owner settings (~/.linxai/monitor.json)
    rules.configure({"web_uids": owner["web_uids"]})
    monitor = Monitor(store, SensorClient(), baseline=lake.model(), capture_args=owner["capture_command_lines"])
    next_cycle = time.monotonic() + LAKE_INTERVAL_S
    try:
        while not stop.is_set():
            try:
                monitor.drain(stop)
            except Exception as exc:
                # tick() contains its own failures; this is the last line that keeps detection
                # alive if something unforeseen escapes it.
                monitor.status.update(state="unavailable", error=type(exc).__name__, updated=time.time())
            if time.monotonic() >= next_cycle:
                refresh_baseline(monitor, lake)
                next_cycle = time.monotonic() + LAKE_INTERVAL_S
            stop.wait(0.5)
    finally:
        lake_store.close()
        store.close()
        os.close(lock)


if __name__ == "__main__":
    raise SystemExit(main())
