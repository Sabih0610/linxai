"""Protected root sensor transport. BCC is imported only in explicit sensor startup."""
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import socket
import stat
import threading
import time
from uuid import uuid4

from operations import ipc
from operations.broker import Peer
from operations.store import Store
from operations.supervised import SupervisedLinuxAdapter
from .events import admit, normalize

EVIDENCE_LIMIT = 2000   # root event evidence rows (exec, file and other kinds)
# Response policies accept only network_connect evidence received in the last 120 s. Kept
# apart from the much busier exec/file rows, so a build or compile burst cannot evict the
# connection a manual or automatic block must cite (analysis 6 Dec 2026).
NETWORK_EVIDENCE_LIMIT = 4000
EVIDENCE_KINDS = {"event": EVIDENCE_LIMIT, "network_event": NETWORK_EVIDENCE_LIMIT}


def evidence_kind(event):
    return "network_event" if event.get("kind") == "network_connect" else "event"


def stored_event(store, key):
    """The root evidence row for an event id, wherever it is kept."""
    return store.get("network_event", key) or store.get("event", key)


def capture_stopped(thread, stop):
    """True when the capture thread died while the sensor is meant to keep running.

    The socket server keeps the process alive, so without this check systemd never saw a
    failure and never restarted a sensor whose probes had stopped."""
    return not stop.is_set() and not thread.is_alive()
STALE_AFTER = 3.0       # seconds without a capture-loop iteration
LOSS_WINDOW = 10.0      # seconds a capture loss keeps the sensor's own health degraded; the monitor
                        # keeps the loss visible for much longer (security.monitor.LOSS_HOLD_S)
CLIENT_DEADLINE = 2.0   # seconds one client has for its whole request
CLIENT_LIMITS = {"root": 8, "owner": 16}     # concurrent connections per kind of peer


class Buffer:
    def __init__(self, host, boot, store=None, *, capacity=2048, source="simulated", clock=time.monotonic):
        self.host, self.boot, self.store, self.source, self.clock = host, boot, store, source, clock
        self.events, self.lock = deque(maxlen=capacity), threading.RLock()
        self.epoch, self.sequence = str(uuid4()), 0
        self.last_loss = None
        self.delivered = 0      # highest sequence a reader of this epoch has been given
        # status["state"] is the capture lifecycle (starting/ready/unavailable);
        # poll() derives the reported health from it plus staleness and recent loss.
        self.status = {"state": "starting", "kernel_lost": 0, "queue_dropped": 0, "buffer_evicted": 0,
                       "invalid": 0, "filtered": 0, "store_errors": 0, "clients_dropped": 0, "hooks": [],
                       "source": source, "last_poll": None}

    def loss(self, counter, amount=1):
        """Count a capture loss (kernel/queue/invalid/storage) and mark it recent."""
        with self.lock:
            self.status[counter] += int(amount)
            self.last_loss = self.clock()

    def filtered(self, amount=1):
        with self.lock: self.status["filtered"] += int(amount)

    def count(self, counter, amount=1):
        """Count something that is not a capture loss (for example a cut-off idle client)."""
        with self.lock: self.status[counter] += int(amount)

    def publish(self, record):
        """Normalize and publish one record; raises on invalid input (counted)."""
        try:
            event = normalize(record, self.host, self.boot, source=self.source)
        except Exception:
            self.loss("invalid")
            raise
        self._commit([event])
        return event

    def publish_many(self, records):
        """Normalize a batch, persist it in one transaction and publish it.
        Invalid records are counted individually without dropping the rest."""
        events = []
        for record in records:
            try:
                events.append(normalize(record, self.host, self.boot, source=self.source))
            except Exception:
                self.loss("invalid")
        self._commit(events)
        return events

    def _commit(self, events):
        if not events:
            return
        if self.store:
            try:
                kinds = [evidence_kind(e) for e in events]
                self.store.write_batch([(kind, e["id"], e, False, EVIDENCE_KINDS[kind]) for kind, e in zip(kinds, events)],
                                       prune={kind: max(0, EVIDENCE_KINDS[kind] - kinds.count(kind)) for kind in set(kinds)})
            except Exception:
                # Root evidence persistence failed; live transport still delivers
                # the events so detection continues, and health reports the loss.
                self.loss("store_errors")
        with self.lock:
            unread = 0
            for event in events:
                # The ring is full from then on, so every append evicts. It is a loss only when
                # no reader was ever given the evicted event (audit CS-05: 952 unread events were
                # evicted while the state stayed "ready", and a reader that kept up was counted too).
                if len(self.events) == self.events.maxlen and self.events[0]["sequence"] > self.delivered: unread += 1
                self.sequence += 1
                event["sequence"] = self.sequence
                self.events.append(event)
            if unread: self.loss("buffer_evicted", unread)

    def health(self):
        with self.lock:
            health, now = dict(self.status), self.clock()
            stale = health["last_poll"] is not None and now - health["last_poll"] > STALE_AFTER
            recent_loss = self.last_loss is not None and now - self.last_loss < LOSS_WINDOW
            if health["state"] == "ready" and (stale or recent_loss):
                health["state"] = "degraded"
            health["capture_stale"], health["recent_loss"] = stale, recent_loss
            return health

    def poll(self, cursor, epoch):
        if type(cursor) is not int or cursor < 0 or (epoch is not None and not isinstance(epoch, str)):
            raise ValueError("Invalid sensor cursor")
        with self.lock:
            reset = epoch != self.epoch
            if reset: cursor = 0
            oldest = self.events[0]["sequence"] if self.events else self.sequence + 1
            gap = max(0, oldest - cursor - 1)
            events = [dict(event) for event in self.events if event["sequence"] > cursor][:32]
            # A reader following this epoch acknowledges what it holds and takes the next batch.
            # A poll with a foreign or missing epoch (a health check, a first contact) is not
            # counted, so a side reader cannot hide events the monitor has not seen.
            if not reset: self.delivered = max(self.delivered, min(cursor, self.sequence), events[-1]["sequence"] if events else 0)
            return {"schema": 1, "epoch": self.epoch, "cursor": events[-1]["sequence"] if events else max(cursor, self.sequence),
                    "reset": reset, "gap": gap, "events": events, "health": self.health()}


class SensorClient:
    trusted = True
    def __init__(self, path="/run/linxai-sensor/events.sock"):
        self.path = Path(path)
    def call(self, method, **fields):
        SupervisedLinuxAdapter()._directories(self.path.parent, 0)
        info = self.path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
            raise PermissionError("Untrusted sensor socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(str(self.path))
            if ipc.credentials(sock)[1] != 0: raise PermissionError("Sensor is not root")
            ipc.send(sock, {"version": 1, "method": method, **fields})
            return ipc.receive(sock)
    def poll(self, cursor, epoch):
        return self.call("poll", cursor=cursor, epoch=epoch)


class Connections:
    """Serve each accepted connection on its own short-lived thread (audit CS-07).

    The sensor and policy sockets used to serve one connection at a time, so a process of the
    monitored account that connected and sent nothing held the socket for the whole read
    deadline and the monitor's poll queued behind it. Connections are bounded per kind of peer
    (root has its own slots, so owner connections can never use them up). When a kind is full
    the longest-waiting connection is cut off and the new one is served: a real client finishes
    in milliseconds, an idle one loses nothing. The monitor shares the owner's uid, so this
    limits the stall; it cannot tell the monitor from other owner processes."""
    def __init__(self, handler, *, limits=None, on_drop=None):
        self.handler, self.limits, self.on_drop = handler, dict(limits or CLIENT_LIMITS), on_drop
        self.open = {kind: {} for kind in self.limits}          # insertion order = oldest first
        self.lock, self.dropped, self.serial = threading.Lock(), 0, 0

    def active(self):
        with self.lock: return sum(len(group) for group in self.open.values())

    def submit(self, conn, uid):
        kind, oldest = ("root" if uid == 0 else "owner"), None
        with self.lock:
            group = self.open[kind]
            if len(group) >= self.limits[kind]:
                oldest = group.pop(next(iter(group)))
                self.dropped += 1
            self.serial += 1
            key = self.serial
            group[key] = conn
        if oldest is not None:
            try: oldest.shutdown(socket.SHUT_RDWR)             # wakes its thread, which closes it
            except Exception: pass
            if self.on_drop:
                try: self.on_drop()
                except Exception: pass
        threading.Thread(target=self._serve, args=(kind, key, conn, uid), daemon=True, name="linxai-client").start()
        return True

    def _serve(self, kind, key, conn, uid):
        try:
            with conn: self.handler(conn, uid)
        except Exception:
            pass                                                # malformed and disconnected peers end here
        finally:
            with self.lock: self.open[kind].pop(key, None)


def serve(conn, uid, buffer, state):
    """One sensor request. The peer's uid was checked by the accept loop before a thread was spent."""
    conn.settimeout(CLIENT_DEADLINE)
    if uid != 0: Peer.read(conn)
    request = ipc.receive(conn, timeout=CLIENT_DEADLINE)
    if request.get("version") != 1 or type(request.get("version")) is not int: raise ValueError("Version required")
    if request.get("method") == "poll" and set(request) == {"version", "method", "cursor", "epoch"}:
        result = buffer.poll(request["cursor"], request["epoch"])
    elif request.get("method") == "event" and set(request) == {"version", "method", "id"}:
        result = {"event": stored_event(state, ipc.request_id(request["id"]))}
    else: raise ValueError("Unsupported sensor request")
    conn.settimeout(CLIENT_DEADLINE)                            # ipc.receive leaves what was left of its own deadline
    ipc.send(conn, result)


def capture(buffer, stop, capture_args=True):
    try:
        _capture(buffer, stop, capture_args)
    except BaseException as exc:
        buffer.status.update(state="unavailable", error=type(exc).__name__)


def _capture(buffer, stop, capture_args=True):
    # Reuse existing probes/callback decoding; bypass the legacy unbounded log writer.
    from ebpf.daemon import DRAIN_INTERVAL_S, INODE_REFRESH_S, drain, eBPFDaemon
    # The rings are drained every 50 ms, so one drain can deliver a burst; room for 8192 admitted events.
    incoming = queue.Queue(maxsize=8192)
    class Collector(eBPFDaemon):
        def _write_event(self, event_type, payload):
            record = {"event_type": event_type, "payload": payload}
            if not admit(record):
                buffer.filtered()
                return
            try:
                incoming.put_nowait(record)
            except queue.Full:
                buffer.loss("queue_dropped")
        def _on_lost(self, lost):
            buffer.loss("kernel_lost", lost)
    collector = Collector("/var/lib/linxai-sensor/unused.jsonl", filter_noise=False)
    collector.capture_args = capture_args is True        # set before any probe loads; anything but True reads nothing
    probes = []
    try:
        for loader in (collector._load_execve, collector._load_connect, collector._load_openat):
            probes.append(loader())
        # The observation-only BPF LSM programs (kernel-resolved paths, refused attempts by inode). The
        # 12 Dec 2026 VM run showed this service loaded only the three kprobe programs above: the
        # lsm programs were loaded only by the legacy daemon and by the lab check, so the running
        # sensor never produced a kernel record. Optional: a program that does not load costs only
        # itself (_load_lsm records why) and the typed records are forwarded as before.
        lsm = []
        try:
            load_lsm = getattr(collector, "_load_lsm", None)
            if load_lsm: load_lsm()
            lsm = list(getattr(collector, "_lsm", {}).values())
        except Exception:
            lsm = []
        probes += lsm
        hooks = ["execve", "connect", "openat"] + (["execve_args"] if getattr(collector, "hooks", {}).get("execve_args") else []) + [name for name in getattr(collector, "hooks", {}) if name.startswith(("lsm", "inode"))]
        buffer.status.update(state="ready", hooks=hooks, delivery="ringbuf-timed")
        last_drops = last_inodes = 0.0
        pairer = getattr(collector, "_pairer", None)
        # Drain order: the exec probe first (its typed record carries the command line the kernel record
        # needs), then the LSM programs (the kernel exec record marks a copied shell by size), then the
        # connect and open probes: a connect read in the same drain as its process's exec record then
        # finds the marking in place (VM 12 Dec 2026, BP-007).
        order = probes[:1] + lsm + probes[1:3]
        while not stop.is_set():
            drain(order)
            if pairer is not None: pairer.flush()           # holds a typed record one drain for its kernel twin
            if lsm and time.monotonic() - last_inodes >= INODE_REFRESH_S:
                last_inodes = time.monotonic()
                try: collector.refresh_watched_inodes()      # a replaced file has a new inode
                except Exception: pass
            while True:
                batch = []
                for _ in range(256):
                    try: batch.append(incoming.get_nowait())
                    except queue.Empty: break
                if not batch: break
                try:
                    buffer.publish_many(batch)
                except Exception:
                    buffer.loss("invalid", len(batch))
                finally:
                    for _ in batch: incoming.task_done()
            if time.monotonic() - last_drops >= 1.0:
                collector.account_drops(probes)
                last_drops = time.monotonic()
            with buffer.lock: buffer.status["last_poll"] = buffer.clock()
            stop.wait(DRAIN_INTERVAL_S)
        if pairer is not None: pairer.flush()
        collector.account_drops(probes)          # drops in the final second are reported too
    except BaseException as exc:
        buffer.status.update(state="unavailable", error=type(exc).__name__)
    finally:
        for probe in probes:
            try: probe.cleanup()
            except Exception: pass


def main():
    from broker_entry import verify_bundle
    verify_bundle(Path(__file__).absolute().parent.parent)
    config_path = Path("/etc/linxai/broker.json")
    system = SupervisedLinuxAdapter()
    system._directories(config_path.parent, 0)
    info = config_path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("Unsafe owner configuration")
    config = json.loads(config_path.read_text())
    owner_uid = config["owner_uid"]
    if type(owner_uid) is not int or owner_uid <= 0: raise ValueError("Ordinary owner required")
    # Root-side default for command-line capture (13 Dec 2026): on, unless the root-owned configuration says
    # `"capture_command_lines": false`. Anything but a true boolean turns it off (fail closed).
    capture_args = config.get("capture_command_lines", True) is True
    state = Store("/var/lib/linxai-sensor/events.sqlite", uid=0)
    host = hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    buffer = Buffer(host, boot, state, source="kernel")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    path = Path("/run/linxai-sensor/events.sock")
    system._directories(path.parent, 0)
    import fcntl
    lock = os.open(path.parent / "collector.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if os.path.lexists(path):
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0: raise PermissionError("Unknown sensor socket entry")
        path.unlink()
    thread = threading.Thread(target=capture, args=(buffer, stop, capture_args), daemon=True)
    thread.start()
    clients = Connections(lambda conn, uid: serve(conn, uid, buffer, state), on_drop=lambda: buffer.count("clients_dropped"))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        path.chmod(0o666)
        server.listen(16)
        server.settimeout(0.25)
        try:
            while not stop.is_set():
                if capture_stopped(thread, stop):
                    raise RuntimeError("Capture thread stopped: " + str(buffer.status.get("error", "unknown")))
                try: conn, _ = server.accept()
                except socket.timeout: continue
                try:
                    peer_uid = ipc.credentials(conn)[1]          # a socket option: never waits for the peer
                    if peer_uid not in {0, owner_uid}: raise PermissionError("Wrong sensor peer")
                    clients.submit(conn, peer_uid)
                except Exception:
                    conn.close()
        finally:
            stop.set()
            thread.join(timeout=2)
            path.unlink(missing_ok=True)
            os.close(lock)
