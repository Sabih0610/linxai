# ebpf/daemon.py
# LINxAI eBPF Kernel Monitoring Daemon.
#
# Loads three BPF programs into the kernel:
#   - execve kprobe  → every process launch
#   - connect kprobe → every outbound network connection
#   - openat tracepoint → every file access
#
# Events flow: kernel → BPF ring buffer (no per-event wakeup) → timed drain → audit log
# Requires: root, kernel 5.15+, BCC installed
#
# Run: sudo python3 ebpf/daemon.py
# As service: sudo systemctl start linxai-ebpf

import os
import sys
import json
import time
import signal
import ipaddress
import socket
import struct
import logging
import threading
import ctypes
from datetime import datetime, timezone

# BCC is needed to load a probe, not to import this module: the decoding, pairing and
# accounting below are plain Python and are tested without it (T-1, 11 Dec 2026).
try:
    from bcc import BPF
except ImportError:
    BPF = None

try:
    from security.procfacts import NAME_LIMIT, resolve_path
except ImportError:                                   # started as a bare script: python3 ebpf/daemon.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from security.procfacts import NAME_LIMIT, resolve_path

logger = logging.getLogger(__name__)

# Path to probe C source files
PROBE_DIR = os.path.join(os.path.dirname(__file__), "probes")


# ebpf/daemon.py (Line ~28)

# Update this line to match Phase 11 logging:
DEFAULT_LOG_PATH = os.environ.get(
    "LINXAI_LOG_PATH", 
    "/var/log/linxai/audit.jsonl"
)

# Security-relevant paths — openat events for these are always logged
# regardless of filtering. Everything else is sampled.
SENSITIVE_PATHS = {
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/etc/ssh", "/root", "/proc/keys",
}

# Processes to filter OUT of openat events — too noisy, no security value
NOISE_PROCESSES = {
    "python3", "python", "ollama", "bash", "sh",
    "systemd", "journald", "snapd", "sudo", "tail",
    "grep", "wc", "cat", "ls", "systemd-journal",
    "multipathd", "systemd-resolve", "snapd",
}

# Extensions to always skip in openat — shared libraries, not interesting
NOISE_EXTENSIONS = (".so", ".so.1", ".so.2", ".cache", ".conf")

# Events reach user space through BPF ring buffers submitted without a per-event wakeup
# (SQA 7 Dec 2026, requirement 44: perf-buffer wakeups cost ~147 us per event in the lab VM;
# a no-wakeup ring-buffer submit cost 308 ns). The reader drains every ring on this timer,
# so detection waits at most one interval longer.
DRAIN_INTERVAL_S = 0.05


# A probe source that does not load on this kernel is compiled again with this define, which
# selects the probes exactly as they were verified on the lab VM on 8 Dec 2026. A newer hook
# can therefore cost its own coverage, never the whole sensor.
BASELINE_CFLAGS = ["-DLINXAI_BASELINE=1"]
PARENT_LIMIT = 8192     # pid -> parent remembered from exec records, for names of exited processes


def drain(probes):
    """Consume every pending event from each loaded probe's ring buffer, without blocking."""
    for bpf in probes:
        bpf.ring_buffer_consume()
        flush = getattr(bpf, "linxai_flush", None)
        if flush:
            flush()


class ConnectCoalescer:
    """One record per connect() (RB-03 / CS-12, 11 Dec 2026).

    The probes report a connection at the system call (protocol unknown there) and again in
    the transport hook (TCP, and datagram where that hook is attached). Sent on as they came,
    every TCP connection was two records and two incidents, and a UDP connect was only ever
    "unknown". A system-call record is held until its transport twin arrives, which replaces
    it; one that is still alone a drain later is sent marked `syscall_only`. A second transport
    record for the same connection (a v4-mapped destination passes both TCP hooks) is dropped."""
    DUPLICATE_NS = 1_000_000

    def __init__(self, emit, limit=4096):
        self.emit, self.limit = emit, limit
        self.pending, self.recent = {}, {}
        self.generation, self.held = 0, 0

    @staticmethod
    def key(payload):
        address = payload.get("dest_ip") or ""
        if address.startswith("::ffff:"):
            try:
                mapped = ipaddress.IPv6Address(address).ipv4_mapped
                address = str(mapped) if mapped else address
            except ValueError:
                pass
        return payload.get("pid"), address, payload.get("dest_port")

    def _release(self, key):
        waiting = self.pending[key]
        _, payload = waiting.pop(0)
        self.held -= 1
        if not waiting:
            del self.pending[key]
        payload["syscall_only"] = True
        self.emit(payload)

    def add(self, payload):
        key = self.key(payload)
        if not payload.get("protocol"):
            if self.held >= self.limit:
                self._release(next(iter(self.pending)))     # never held back without bound
            self.pending.setdefault(key, []).append((self.generation, payload))
            self.held += 1
            return
        waiting = self.pending.get(key)
        if waiting:
            waiting.pop(0)
            self.held -= 1
            if not waiting:
                del self.pending[key]
        stamp, last = payload.get("monotonic_ns") or 0, self.recent.pop(key, None)
        if len(self.recent) >= self.limit:
            self.recent.pop(next(iter(self.recent)))
        self.recent[key] = (payload["protocol"], stamp)
        if last and last[0] == payload["protocol"] and 0 <= stamp - last[1] <= self.DUPLICATE_NS:
            return
        self.emit(payload)

    def flush(self):
        """After a drain: send the system-call records that an earlier drain left without a twin."""
        for key in [key for key, waiting in self.pending.items() if waiting[0][0] < self.generation]:
            while key in self.pending and self.pending[key][0][0] < self.generation:
                self._release(key)
        self.generation += 1


def dropped_count(bpf) -> int:
    """Events the probe could not submit because its ring was full (summed over CPUs)."""
    counts = bpf[bpf.linxai_drop_table]
    return int(counts.sum(counts.Key(0)).value)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ip_to_str(ip_int: int) -> str:
    """Convert packed uint32 IP (network byte order) to dotted decimal."""
    try:
        return socket.inet_ntoa(struct.pack("<I", ip_int))
    except Exception:
        return str(ip_int)


MAX_COMPILER_TEXT = 1500


def compiler_errors(text, limit=MAX_COMPILER_TEXT):
    """The error lines of a compiler transcript, on one bounded line for the journal."""
    lines = [ln.strip() for ln in str(text).splitlines() if ln.strip()]
    keep = [ln for ln in lines if "error" in ln.lower() or "undefined" in ln.lower()] or lines
    return " | ".join(keep)[:limit]


def _bpf_load_silent(src: str, cflags=()):
    """Load a BPF program while suppressing BCC compiler warnings.
    Redirects fd 2 at OS level — BCC's C compiler cannot bypass this."""
    if BPF is None:
        raise RuntimeError("BCC not installed. Run: sudo apt install python3-bpfcc")
    import tempfile
    capture = tempfile.TemporaryFile()
    old_stderr_fd = os.dup(2)
    os.dup2(capture.fileno(), 2)
    try:
        bpf = BPF(text=src, cflags=list(cflags))
    except Exception as exc:
        os.dup2(old_stderr_fd, 2)
        capture.seek(0)
        text = capture.read(MAX_COMPILER_TEXT * 4).decode("utf-8", "replace")
        exc.compiler_text = compiler_errors(text)
        raise
    finally:
        os.dup2(old_stderr_fd, 2)
        os.close(old_stderr_fd)
        capture.close()
    return bpf


class eBPFDaemon:
    """
    Loads and manages all three eBPF monitoring programs.

    Usage:
        daemon = eBPFDaemon(log_path="~/.linxai/audit.jsonl")
        daemon.start()          # blocks — runs until SIGTERM
        daemon.start_async()    # non-blocking background thread
        daemon.stop()           # clean shutdown
    """

    def __init__(self,
                 log_path: str = DEFAULT_LOG_PATH,
                 event_callback=None,
                 filter_noise: bool = True):
        """
        Args:
            log_path:       where to write JSON Lines audit records
            event_callback: optional function called with each event dict
                           (used by main.py to feed events into AI context)
            filter_noise:   if True, suppress high-volume low-value events
        """
        self._init_state(log_path, event_callback, filter_noise)

        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

        if os.geteuid() != 0:
            raise PermissionError(
                "eBPF daemon requires root. Run with sudo."
            )

    def _init_state(self, log_path=DEFAULT_LOG_PATH, event_callback=None, filter_noise=True):
        self.log_path       = os.path.expanduser(log_path)
        self.event_callback = event_callback
        self.filter_noise   = filter_noise
        self.running        = False
        self._thread        = None
        self._bpf_execve    = None
        self._bpf_connect   = None
        self._bpf_openat    = None
        self._lock          = threading.Lock()
        self._event_count   = {"execve": 0, "connect": 0, "openat": 0}
        self._lost_samples  = 0
        self._dropped_seen  = 0
        self.variants       = {}      # probe -> "current" | "baseline" (what actually loaded)
        self.hooks          = {}      # optional hook -> kernel symbols it is attached to
        self.notes          = []      # why a probe fell back
        self._parents       = {}      # pid -> (start_ns, ppid) from exec records
        self._proc_root     = "/proc"
        self._readlink      = os.readlink

    def report(self):
        """What loaded: probe variants, optional hooks, fall-back reasons (for status and logs)."""
        return {"variants": dict(self.variants), "hooks": {k: list(v) for k, v in self.hooks.items()},
                "notes": list(self.notes)}

    def _build(self, name, attach):
        """Compile ebpf/probes/<name>.c and attach its mandatory hooks; on any failure do the
        same with the baseline variant. Only a failure of the baseline stops the sensor."""
        with open(os.path.join(PROBE_DIR, name + ".c"), "r") as f:
            src = f.read()
        for cflags, variant in (((), "current"), (BASELINE_CFLAGS, "baseline")):
            bpf = None
            try:
                bpf = _bpf_load_silent(src, cflags)
                attach(bpf)
                self.variants[name] = variant
                return bpf
            except Exception as exc:
                if bpf is not None:
                    try: bpf.cleanup()
                    except Exception: pass
                if variant == "baseline" or BPF is None:
                    raise
                detail = getattr(exc, "compiler_text", "")
                self.notes.append(f"{name}: current probe did not load ({type(exc).__name__}: {str(exc)[:200]}); baseline used")
                logger.warning("eBPF %s probe: current source did not load (%s)%s; using the baseline variant",
                               name, exc, f" compiler: {detail}" if detail else "")

    def _attach_optional(self, bpf, probe, hook, symbols, fn_name):
        """Attach an extra kprobe wherever the kernel has the symbol. Never fatal."""
        attached = []
        if self.variants.get(probe) == "current":
            for symbol in symbols:
                try:
                    bpf.attach_kprobe(event=symbol, fn_name=fn_name)
                    attached.append(symbol)
                except Exception:
                    pass
        self.hooks[hook] = attached
        return attached

    def _start_clock(self, probe):
        return "boottime" if self.variants.get(probe) == "current" else "monotonic"

    # ── Record decoding (no BCC needed) ──────────────────────────────────────

    def _path_fields(self, raw, pid, start, *, dfd=None, exe=False):
        """The name as typed plus, where it is not a plain absolute path, where it points
        (CS-01). A lookup that fails is reported as unresolved, never left out."""
        name = raw.decode("utf-8", errors="replace")
        fields = {"filename": name}
        known = self._parents.get(pid)
        try:
            path, how = resolve_path(name, pid, dfd=dfd, parent=known[1] if known and known[0] == start else None,
                                     exe=exe, cut=len(raw) >= NAME_LIMIT, proc_root=self._proc_root, readlink=self._readlink)
        except Exception:
            path, how = None, "unresolved"
        if how:
            fields["path_how"] = how
            if path: fields["path"] = path
        return fields

    def _exec_payload(self, event):
        pid, start = event.pid, int(event.start_ns)
        if len(self._parents) >= PARENT_LIMIT and pid not in self._parents:
            self._parents.pop(next(iter(self._parents)))
        self._parents[pid] = (start, event.ppid)
        return {"pid": pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": start,
                "start_clock": self._start_clock("execve"), "ppid": event.ppid, "uid": event.uid,
                "process": event.comm.decode("utf-8", errors="replace"),
                **self._path_fields(event.filename, pid, start, exe=True)}

    def _open_payload(self, event):
        pid, start = event.pid, int(event.start_ns)
        dfd = getattr(event, "dfd", None)                   # baseline probes do not send it
        return {"pid": pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": start,
                "start_clock": self._start_clock("openat"), "uid": event.uid,
                "process": event.comm.decode("utf-8", errors="replace"),
                **self._path_fields(event.filename, pid, start, dfd=dfd), "flags": event.flags}

    def _connect_payload(self, event):
        if event.family == 10:             # AF_INET6
            try:
                dest_ip = str(ipaddress.IPv6Address(bytes(event.dest_ip6)))
            except ValueError:
                dest_ip = "::"
        else:
            dest_ip = _ip_to_str(event.dest_ip)
        return {"pid": event.pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": int(event.start_ns),
                "start_clock": self._start_clock("connect"), "uid": event.uid,
                "process": event.comm.decode("utf-8", errors="replace"),
                "dest_ip": dest_ip, "dest_port": event.dest_port, "family": event.family,
                "protocol": int(event.protocol)}

    # ── Log writer ────────────────────────────────────────────────────────────

    def _write_event(self, event_type: str, payload: dict):
        """Write one event to the JSON Lines audit log."""
        if payload.get("filename", "").endswith("audit.jsonl"):
            return

        record = {
            "timestamp":  _now(),
            "module":     "ebpf",
            "event_type": event_type,
            "payload":    payload,
        }
        line = json.dumps(record, default=str) + "\n"
        try:
            with self._lock:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(line)
        except OSError as e:
            logger.error(f"eBPF log write failed: {e}")

        if self.event_callback:
            try:
                self.event_callback(record)
            except Exception as e:
                logger.error(f"eBPF callback error: {e}")

    # ── BPF program loaders ───────────────────────────────────────────────────

    def _on_lost(self, lost: int):
        self._lost_samples += int(lost)

    def account_drops(self, probes):
        """Report ring-full drops since the last call as kernel loss (never silently)."""
        total = sum(dropped_count(bpf) for bpf in probes)
        delta, self._dropped_seen = total - self._dropped_seen, total
        if delta > 0:
            self._on_lost(delta)
        return delta

    def _load_execve(self):
        """Load execve kprobe BPF program."""
        bpf = self._build("execve", lambda b: b.attach_kprobe(event="__x64_sys_execve", fn_name="trace_execve"))
        # CS-03: execveat (fexecve, AT_EMPTY_PATH) reaches the same exec path.
        self._attach_optional(bpf, "execve", "execveat", ["__x64_sys_execveat"], "trace_execveat")

        def handle_execve(cpu, data, size):
            payload = self._exec_payload(bpf["execve_events"].event(data))
            self._event_count["execve"] += 1
            self._write_event("process_exec", payload)

        bpf["execve_events"].open_ring_buffer(handle_execve)
        bpf.linxai_drop_table = "execve_dropped"
        logger.info("eBPF execve kprobe loaded")
        return bpf

    def _load_connect(self):
        """Load connect kprobe BPF program."""
        def attach(bpf):
            bpf.attach_kprobe(event="__x64_sys_connect", fn_name="trace_connect")
            bpf.attach_kprobe(event="tcp_v4_connect", fn_name="trace_tcp_connect")
        bpf = self._build("connect", attach)
        try:
            bpf.attach_kprobe(event="tcp_v6_connect", fn_name="trace_tcp_v6_connect")
        except Exception:
            logger.warning("tcp_v6_connect not attachable; IPv6 connects keep syscall-level evidence only")
        # RB-03 / CS-12: protocol provenance for datagram connects. Kernels differ in which of the
        # two symbols the UDP path calls; both may fire, and the coalescer keeps one record.
        self._attach_optional(bpf, "connect", "datagram4", ["ip4_datagram_connect", "__ip4_datagram_connect"], "trace_dgram_connect")
        self._attach_optional(bpf, "connect", "datagram6", ["ip6_datagram_connect", "__ip6_datagram_connect"], "trace_dgram_v6_connect")

        def emit(payload):
            self._event_count["connect"] += 1
            self._write_event("network_connect", payload)

        coalescer = ConnectCoalescer(emit)

        def handle_connect(cpu, data, size):
            payload = self._connect_payload(bpf["connect_events"].event(data))
            dest_ip = payload["dest_ip"]
            if self.filter_noise and (dest_ip.startswith("127.") or dest_ip == "0.0.0.0"):
                return
            coalescer.add(payload)

        bpf["connect_events"].open_ring_buffer(handle_connect)
        bpf.linxai_drop_table = "connect_dropped"
        bpf.linxai_flush = coalescer.flush
        logger.info("eBPF connect kprobe loaded")
        return bpf

    def _load_openat(self):
        """Load the open tracepoints (openat; open and openat2 too in the current variant, CS-03)."""
        bpf = self._build("openat", lambda b: None)         # tracepoints attach when the source loads
        self.hooks["open_syscalls"] = ["openat", "open", "openat2"] if self.variants["openat"] == "current" else ["openat"]

        def handle_openat(cpu, data, size):
            payload = self._open_payload(bpf["openat_events"].event(data))
            filename, process = payload["filename"], payload["process"]

            if self.filter_noise:
                is_sensitive = any(
                    filename.startswith(p) for p in SENSITIVE_PATHS
                )
                if process in NOISE_PROCESSES and not is_sensitive:
                    return
                if any(filename.endswith(ext) for ext in NOISE_EXTENSIONS):
                    return
                if filename.startswith(("/proc/", "/sys/", "/dev/")):
                    return
                if not filename or filename == "/":
                    return

            self._event_count["openat"] += 1
            self._write_event("file_open", payload)

        bpf["openat_events"].open_ring_buffer(handle_openat)
        bpf.linxai_drop_table = "openat_dropped"
        logger.info("eBPF openat tracepoint loaded")
        return bpf

    # ── Main loop ─────────────────────────────────────────────────────────────

    def _run(self):
        """Main loop: drains every ring buffer on a fixed timer."""
        logger.info("eBPF daemon running — execve, connect, openat")
        logger.info(f"eBPF writing to: {self.log_path}")

        last_stats = time.time()

        while self.running:
            try:
                probes = [b for b in (self._bpf_execve, self._bpf_connect, self._bpf_openat) if b]
                drain(probes)
                self.account_drops(probes)

                now = time.time()
                if now - last_stats >= 30:
                    total = sum(self._event_count.values())
                    logger.info(
                        f"eBPF Events — "
                        f"execve:{self._event_count['execve']} "
                        f"connect:{self._event_count['connect']} "
                        f"openat:{self._event_count['openat']} "
                        f"total:{total}"
                    )
                    last_stats = now

                time.sleep(DRAIN_INTERVAL_S)

            except Exception as e:
                if self.running:
                    logger.error(f"eBPF poll error: {e}")
                    time.sleep(0.1)

        logger.info("eBPF daemon polling loop stopped")

    def start(self):
        """Load all BPF programs and start polling."""
        self.running = True
        try:
            self._bpf_execve  = self._load_execve()
            self._bpf_connect = self._load_connect()
            self._bpf_openat  = self._load_openat()
        except Exception as e:
            self.running = False
            raise RuntimeError(f"Failed to load eBPF programs: {e}")
        self._run()

    def start_async(self):
        """Start daemon in a background thread. Returns immediately."""
        self._thread = threading.Thread(
            target=self.start,
            daemon=True,
            name="linxai-ebpf"
        )
        self._thread.start()
        time.sleep(2)
        return self._thread

    def stop(self):
        """Signal the daemon to stop cleanly."""
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def get_stats(self) -> dict:
        """Return event counts since daemon started."""
        return dict(self._event_count)

    def lost_sample_count(self) -> int:
        return self._lost_samples


# ── Standalone run ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s [%(name)s] %(message)s"
    )

    if BPF is None:
        print("ERROR: BCC not installed. Run: sudo apt install python3-bpfcc")
        sys.exit(1)

    print("=" * 55)
    print("  LINxAI eBPF Daemon — Standalone")
    print("  Kernel:", os.popen("uname -r").read().strip())
    print("  Watching: execve, connect, openat")
    print("  Press Ctrl+C to stop")
    print("=" * 55)
    print()

    daemon = eBPFDaemon(
        log_path=os.path.expanduser("~/.linxai/audit.jsonl"),
        filter_noise=True
    )

    signal.signal(signal.SIGTERM, lambda s, f: daemon.stop())
    signal.signal(signal.SIGINT,  lambda s, f: daemon.stop())

    daemon.start()
