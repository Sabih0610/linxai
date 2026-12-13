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
    from security import cmdline
    from security.events import admit
    from security.procfacts import NAME_LIMIT, SHELLS, resolve_path, shell_named
except ImportError:                                   # started as a bare script: python3 ebpf/daemon.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from security import cmdline
    from security.events import admit
    from security.procfacts import NAME_LIMIT, SHELLS, resolve_path, shell_named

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
# Optional observation-only BPF LSM programs (12 Dec 2026), each its own source so a kernel that
# lacks one hook loses only that one. `kind` selects how a record is decoded (_kernel_record).
LSM_PROGRAMS = {
    "lsm": {"table": "lsm_events", "drops": "lsm_dropped", "kind": "lsm", "hook": "lsm_exec",
            "functions": ("bprm_check_security",), "lost": "kernel-resolved exec paths unavailable"},
    "lsm_open": {"table": "open_events", "drops": "open_dropped", "kind": "lsm", "hook": "lsm_open", "names": True,
                 "functions": ("file_open",), "lost": "kernel-resolved paths of watched opens unavailable"},
    "lsm_rename": {"table": "rename_events", "drops": "rename_dropped", "kind": "rename", "hook": "lsm_rename",
                   "functions": ("path_rename",), "names": True, "lost": "renames into watched places are not seen"},
    "lsm_inode": {"table": "inode_events", "drops": "inode_dropped", "kind": "inode", "hook": "lsm_inode",
                  "functions": ("inode_permission",), "lost": "permitted attempts on watched files are not seen by inode"},
    # A kprobe, not an LSM hook: the kernel's DAC check refuses an unprivileged read of /etc/shadow
    # before any LSM hook runs, but the entry of inode_permission is reached first. The first
    # function that attaches is used (generic_permission is the fallback if inode_permission cannot be probed).
    "inode_attempt": {"table": "attempt_events", "drops": "attempt_dropped", "kind": "inode", "hook": "inode_attempt",
                      "functions": ("inode_permission", "generic_permission"), "kprobe": "trace_inode_attempt",
                      "lost": "refused attempts on watched files (DAC) are not seen by inode"},
}
# Names the kernel filter of lsm_open.c and lsm_rename.c lets through, as flags (the F_* values of
# those sources). The kernel looks a name up by the FNV-1a hash of its first 24 bytes, so no string is
# compared in the kernel (the first version, with byte compares, was rejected by the verifier).
F_ANY, F_WRITE, F_DIR, F_DIRW, F_UNIT, F_GRAND = 1, 2, 4, 8, 32, 64
WATCH_NAMES = {"shadow": F_ANY, "gshadow": F_ANY, "sudoers": F_ANY, "sudoers.d": F_DIR,
               **dict.fromkeys(("authorized_keys", "authorized_keys2", ".bashrc", ".bash_profile", ".bash_login", ".profile",
                                ".zshrc", ".zprofile", "ld.so.preload", "rc.local", "environment"), F_WRITE),
               **dict.fromkeys(("cron.d", "cron.daily", "cron.hourly", "cron.weekly", "cron.monthly", "crontabs", "init.d",
                                "profile.d", "update-motd.d", "autostart"), F_DIRW),
               "system": F_UNIT, "user": F_UNIT, "systemd": F_GRAND}
NAME_BYTES = 24
# Command-line capture (13 Dec 2026): the current execve probe copies ARG_SLOTS arguments of ARG_BYTES bytes
# (ebpf/probes/execve.c, same numbers). The text is masked (security.cmdline) before it leaves this module.
ARG_SLOTS, ARG_BYTES = 6, 256
ARG_MORE = 0x80000000           # argflags: more arguments than ARG_SLOTS
PROC_READS_PER_SECOND = 100     # bound on the /proc/<pid>/cmdline supplement


def name_hash(name):
    """The hash the kernel computes: FNV-1a over 24 bytes, the name cut to 23 bytes and zero padded."""
    raw = name.encode("utf-8", "replace")[:NAME_BYTES - 1].ljust(NAME_BYTES, b"\0")
    value = 14695981039346656037
    for byte in raw:
        value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value


# What lsm_inode.c reports, by id: the files whose inode the sensor keeps in its map.
WATCHED_OBJECTS = {1: "/etc/shadow", 2: "/etc/gshadow", 3: "/etc/sudoers"}
INODE_REFRESH_S = 10
# Host shells looked up by size: a copy of bash under another name ("kw") has the size of bash, and
# unlike a hash taken later it is known the moment the kernel resolves the exec, even if the copy is
# deleted a millisecond after it ran. A heuristic, labelled "size": a different file of the same size would match.
SHELL_DIRS = ("/bin", "/usr/bin", "/usr/local/bin")
SHELL_IMAGE_LIMIT = 4096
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


class KernelPathPairer:
    """Prefer the kernel-resolved record to the reconstructed one (LSM observation, 12 Dec 2026).

    With the LSM probes loaded, an exec or a watched open is reported twice: by the kprobe or
    tracepoint with the name the process typed (path rebuilt in user space, racy) and by the LSM
    hook with the object the kernel resolved. Sent on as they came that is two incidents for one
    action. A record of the fallback path is held for one drain; each kernel record then
    supersedes the LATEST earlier fallback record of the same process, kind and start time within
    WINDOW_NS (the latest, because a shell trying PATH leaves failed execs before the real one;
    those have no kernel twin and are sent as before). A fallback with no twin is sent unchanged,
    so a hook that does not see an event, or is not loaded, costs nothing."""
    WINDOW_NS = 100_000_000

    def __init__(self, emit, active=False, limit=4096):
        self.emit, self.active, self.limit = emit, active, limit
        self.waiting, self.kernel, self.generation = [], [], 0
        self.holding = []
        self.superseded = 0
        self.sent = {}

    def fallback(self, event_type, payload):
        if not self.active:
            self.emit(event_type, payload)
            return
        if len(self.waiting) >= self.limit:
            self.emit(*self.waiting.pop(0)[1:3])             # never held back without bound
        self.waiting.append((self.generation, event_type, payload))

    ARG_FIELDS = ("args", "args_truncated", "args_source")

    def _twin(self, payload):
        """The latest waiting typed exec record of the same process within WINDOW before `payload`, or None.
        A twin already claimed by another kernel record is not offered again."""
        claimed = {id(entry[4]) for entry in self.kernel if len(entry) > 4 and entry[4] is not None}
        best = None
        for _, wkind, wrecord in self.waiting:
            if wkind != "process_exec" or id(wrecord) in claimed or not self._same(wrecord, payload):
                continue
            gap = (payload.get("monotonic_ns") or 0) - (wrecord.get("monotonic_ns") or 0)
            if 0 <= gap <= self.WINDOW_NS and (best is None or wrecord["monotonic_ns"] >= best["monotonic_ns"]):
                best = wrecord
        return best

    @classmethod
    def _carry_args(cls, payload, twin):
        """Copy the masked command line of the typed twin (the argv the kernel executed) onto the
        kernel-resolved exec record. The typed twin was masked in the sensor; nothing raw exists here."""
        if twin is not None and "args" in twin and "args" not in payload:
            for name in cls.ARG_FIELDS:
                if name in twin:
                    payload[name] = twin[name]

    def observed(self, event_type, payload):
        """A kernel-resolved record: sent at once, and remembered to cancel its twin. The same
        object reported by two hooks (an open of /etc/shadow passes inode_permission and file_open)
        is sent once.

        The kernel-resolved exec record is the one that stands for the program that ran, but it has
        no argv (bprm_check_security is not given the user's argument vector); the typed twin has it.
        The twin's masked command line is carried over (12 Dec 2026 VM run: 1687 of 1863 exec events
        had none because the twin that held it was discarded). When the twin has not been read yet,
        the record waits for one drain, then goes without."""
        if len(self.kernel) >= self.limit:
            self.kernel.pop(0)
        entry = [self.generation, event_type, payload, False, None]
        self.kernel.append(entry)
        ident = (event_type, payload.get("pid"), payload.get("start_ns"), payload.get("path"))
        stamp = payload.get("monotonic_ns") or 0
        last = self.sent.get(ident)
        if len(self.sent) >= self.limit:
            self.sent.pop(next(iter(self.sent)))
        self.sent[ident] = stamp
        if last is not None and 0 <= stamp - last <= self.WINDOW_NS:
            return
        if event_type == "process_exec":
            twin = self._twin(payload)
            if twin is not None:
                entry[4] = twin
                self._carry_args(payload, twin)
            else:
                self.holding.append(entry)
                if len(self.holding) > self.limit:
                    self.emit(*self.holding.pop(0)[1:3])
                return
        self.emit(event_type, payload)

    @staticmethod
    def _same(a, b):
        return (a.get("pid"), a.get("start_ns")) == (b.get("pid"), b.get("start_ns"))

    def flush(self):
        """After a drain: pair, then send what a drain ago had no kernel twin."""
        if self.waiting:
            taken = set()
            for entry in self.kernel:                        # twins already claimed when the kernel record arrived
                if entry[4] is not None and not entry[3]:
                    for index, item in enumerate(self.waiting):
                        if item[2] is entry[4]:
                            taken.add(index)
                            entry[3] = True
                            break
            for entry in sorted((e for e in self.kernel if not e[3]), key=lambda item: item[2].get("monotonic_ns") or 0):
                _, kind, record, _, _ = entry
                best = None
                for index, (_, wkind, wrecord) in enumerate(self.waiting):
                    if index in taken or wkind != kind or not self._same(wrecord, record):
                        continue
                    gap = (record.get("monotonic_ns") or 0) - (wrecord.get("monotonic_ns") or 0)
                    if 0 <= gap <= self.WINDOW_NS and (best is None or wrecord["monotonic_ns"] >= self.waiting[best][2]["monotonic_ns"]):
                        best = index
                if best is not None:
                    taken.add(best)
                    entry[3] = True                          # one kernel record supersedes one twin
                    if kind == "process_exec":
                        entry[4] = self.waiting[best][2]
                        self._carry_args(record, entry[4])
            self.superseded += len(taken)
            keep = []
            for index, item in enumerate(self.waiting):
                if index in taken:
                    continue
                if item[0] < self.generation:
                    if item[1] == "process_exec" and self._failed_attempt(item[2]):
                        for name in self.ARG_FIELDS:        # the program that ran carries the command line
                            item[2].pop(name, None)
                    self.emit(item[1], item[2])
                else:
                    keep.append(item)
            self.waiting = keep
        still = []
        for entry in self.holding:                           # kernel exec records that waited for a twin
            if entry[4] is not None or entry[0] < self.generation:
                self.emit(entry[1], entry[2])
            else:
                still.append(entry)
        self.holding = still
        self.generation += 1
        self.kernel = [item for item in self.kernel if item[0] >= self.generation - 3]

    def _failed_attempt(self, payload):
        """True for a typed exec record that has a later kernel-resolved exec of the same process
        within WINDOW and was not its twin: a PATH-search candidate whose execve failed (ENOENT)."""
        for _, kind, record, _, _ in self.kernel:
            if kind != "process_exec" or not self._same(record, payload):
                continue
            if 0 <= (record.get("monotonic_ns") or 0) - (payload.get("monotonic_ns") or 0) <= self.WINDOW_NS:
                return True
        return False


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
        size = capture.seek(0, 2)                          # the verifier's log is long and its verdict is at the end
        capture.seek(max(0, size - 4000))
        exc.verifier_tail = " | ".join(ln.strip() for ln in capture.read().decode("utf-8", "replace").splitlines()[-8:] if ln.strip())[-700:]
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
                 filter_noise: bool = True,
                 capture_args: bool = True):
        """
        Args:
            log_path:       where to write JSON Lines audit records
            event_callback: optional function called with each event dict
                           (used by main.py to feed events into AI context)
            filter_noise:   if True, suppress high-volume low-value events
        """
        self._init_state(log_path, event_callback, filter_noise)
        self.capture_args = bool(capture_args)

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
        self._bpf_lsm       = None    # kernel-resolved observation (lsm.c); optional
        self._lsm           = {}      # program name -> loaded BPF object (LSM_PROGRAMS)
        self._pairer        = KernelPathPairer(self._emit_record)
        self._lock          = threading.Lock()
        self._event_count   = {"execve": 0, "connect": 0, "openat": 0}
        self._lsm_seen      = 0       # kernel-resolved records (also counted as execve/openat when sent)
        self._lost_samples  = 0
        self._dropped_seen  = 0
        self.variants       = {}      # probe -> "current" | "baseline" (what actually loaded)
        self.hooks          = {}      # optional hook -> kernel symbols it is attached to
        self.notes          = []      # why a probe fell back
        self._parents       = {}      # pid -> (start_ns, ppid) from exec records
        self._shell_images  = {}      # (pid, start_ns) -> "size": executable has a host shell's size under a non-shell name
        self._shell_sizes   = set()
        self._proc_root     = "/proc"
        self._readlink      = os.readlink
        self.capture_args   = True    # owner switch: command lines are read and kept only while True
        self._proc_budget   = [0, PROC_READS_PER_SECOND]    # [second, reads left]

    def report(self):
        """What loaded: probe variants, optional hooks, fall-back reasons (for status and logs)."""
        return {"variants": dict(self.variants), "hooks": {k: list(v) for k, v in self.hooks.items()},
                "notes": list(self.notes), "kernel_paths": self._pairer.active,
                "superseded": self._pairer.superseded}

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

    def _proc_allowed(self):
        """True while the per-second budget of /proc cmdline reads lasts."""
        now = int(time.monotonic())
        if self._proc_budget[0] != now:
            self._proc_budget[:] = [now, PROC_READS_PER_SECOND]
        if self._proc_budget[1] <= 0:
            return False
        self._proc_budget[1] -= 1
        return True

    def _exec_args(self, event, payload):
        """The masked command line of an exec record as payload fields ({} when capture is off or
        nothing was read). The kernel copy is the source; for a process that is still alive,
        /proc/<pid>/cmdline read as root supplements it when the copy is missing (the probe is the
        baseline variant, or it read nothing) or was cut, and is marked "proc". Raw text exists only in
        local variables here; whatever is returned has been masked, and any failure returns {}."""
        if not self.capture_args:
            return {}
        try:
            raw, source, cut = [], "kernel", False
            argc = getattr(event, "argc", None)
            if argc is not None:
                flags, buffer = int(event.argflags), bytes(event.args)
                raw = [buffer[i * ARG_BYTES:(i + 1) * ARG_BYTES].split(b"\0", 1)[0].decode("utf-8", "replace")
                       for i in range(min(int(argc), ARG_SLOTS))]
                cut = bool(flags)
            if (not raw or cut) and self._proc_allowed():
                found = cmdline.proc_cmdline(payload["pid"], payload, proc_root=self._proc_root)
                if found:
                    raw, source, cut = found, "proc", len(found) > cmdline.MAX_ARGS
            if not raw:
                return {}
            masked, clipped = cmdline.mask_argv(raw, exe=payload.get("path") or payload.get("filename"))
            return {"args": masked, "args_truncated": bool(cut or clipped), "args_source": source}
        except Exception:
            return {}                                       # fail closed: no command line rather than a raw one

    def _exec_payload(self, event):
        pid, start = event.pid, int(event.start_ns)
        if len(self._parents) >= PARENT_LIMIT and pid not in self._parents:
            self._parents.pop(next(iter(self._parents)))
        self._parents[pid] = (start, event.ppid)
        payload = {"pid": pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": start,
                   "start_clock": self._start_clock("execve"), "ppid": event.ppid, "uid": event.uid,
                   "process": event.comm.decode("utf-8", errors="replace"),
                   **self._path_fields(event.filename, pid, start, exe=True)}
        payload.update(self._exec_args(event, payload))
        return payload

    def _open_payload(self, event):
        pid, start = event.pid, int(event.start_ns)
        dfd = getattr(event, "dfd", None)                   # baseline probes do not send it
        return {"pid": pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": start,
                "start_clock": self._start_clock("openat"), "uid": event.uid,
                "process": event.comm.decode("utf-8", errors="replace"),
                **self._path_fields(event.filename, pid, start, dfd=dfd), "flags": event.flags}

    def _emit_record(self, event_type, payload):
        """Count and write one record that left the pairer."""
        if event_type == "process_exec":
            self._event_count["execve"] += 1
        elif event_type == "file_open":
            self._event_count["openat"] += 1
        self._write_event(event_type, payload)

    def _kernel_record(self, event, kind):
        """(event type, payload) from an LSM record. The path is the kernel's own (`path_how`
        "kernel"), so no user-space resolution happens and the rules judge it as it stands."""
        if kind == "inode":
            path = WATCHED_OBJECTS.get(int(event.id))
            if path is None:
                path = "/unknown-watched-object"
        else:
            raw = event.dir if kind == "rename" else event.path
            path = raw.decode("utf-8", errors="replace")
            if kind == "rename":
                path = path.rstrip("/") + "/" + event.leaf.decode("utf-8", errors="replace")
            if path.endswith(" (deleted)"):
                path = path[:-len(" (deleted)")]
        pid, start = event.pid, int(event.start_ns)
        payload = {"pid": pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": start,
                   "start_clock": "boottime", "uid": event.uid,
                   "process": event.comm.decode("utf-8", errors="replace"),
                   "filename": path, "path": path, "path_how": "kernel"}
        if kind == "lsm" and int(event.kind) == 1:
            if self._shell_sizes and int(getattr(event, "size", 0)) in self._shell_sizes and not shell_named(os.path.basename(path)):
                if len(self._shell_images) >= SHELL_IMAGE_LIMIT:
                    self._shell_images.pop(next(iter(self._shell_images)))
                self._shell_images[(pid, start)] = "size"
                payload["exe_shell"] = "size"
            if len(self._parents) >= PARENT_LIMIT and pid not in self._parents:
                self._parents.pop(next(iter(self._parents)))
            self._parents[pid] = (start, event.ppid)
            payload["ppid"] = event.ppid
            return "process_exec", payload
        if kind == "lsm":
            payload["flags"] = int(event.flags)
        elif kind == "inode":
            payload["flags"] = 0o1 if int(event.mask) & 0x2 else 0
        else:
            payload["flags"] = 0o101                       # a file arriving by rename is a creation
            payload["via"] = "rename"
        return "file_open", payload

    def _connect_payload(self, event):
        if event.family == 10:             # AF_INET6
            try:
                dest_ip = str(ipaddress.IPv6Address(bytes(event.dest_ip6)))
            except ValueError:
                dest_ip = "::"
        else:
            dest_ip = _ip_to_str(event.dest_ip)
        payload = {"pid": event.pid, "monotonic_ns": int(event.monotonic_ns), "start_ns": int(event.start_ns),
                   "start_clock": self._start_clock("connect"), "uid": event.uid,
                   "process": event.comm.decode("utf-8", errors="replace"),
                   "dest_ip": dest_ip, "dest_port": event.dest_port, "family": event.family,
                   "protocol": int(event.protocol)}
        if (event.pid, int(event.start_ns)) in self._shell_images:
            payload["exe_shell"] = "size"                  # its executable is a copy of a host shell
        return payload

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
            self._pairer.fallback("process_exec", self._exec_payload(bpf["execve_events"].event(data)))

        bpf["execve_events"].open_ring_buffer(handle_execve)
        bpf.linxai_drop_table = "execve_dropped"
        self._enable_args(bpf)
        logger.info("eBPF execve kprobe loaded")
        return bpf

    def _enable_args(self, bpf):
        """Tell the current execve probe to copy arguments (or not). The baseline probe has no such
        switch and never copies any. Never fatal: without the flag the probe reads no argument."""
        if self.variants.get("execve") != "current":
            return                         # "variants" already says baseline: no kernel copy, /proc supplement only
        try:
            bpf["execve_args_on"][0] = ctypes.c_uint32(1 if self.capture_args else 0)
            if self.capture_args:
                self.hooks["execve_args"] = [f"{ARG_SLOTS}x{ARG_BYTES}"]
        except Exception as exc:
            self.notes.append(f"execve: command-line capture flag not set ({type(exc).__name__}: {str(exc)[:120]})")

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

    def _keep_open(self, payload):
        """The noise filter of the open path. A record the detection rules can use is never noise,
        whatever process opened it (12 Dec 2026: the filter judged the name as typed, so `cat
        shadow` after `cd /etc` and `echo >> ~/.bashrc` from a shell, both on the noise list, were
        dropped here before any rule saw them)."""
        filename, process = payload["filename"], payload["process"]
        if not self.filter_noise:
            return True
        is_sensitive = (any(filename.startswith(p) for p in SENSITIVE_PATHS)
                        or admit({"event_type": "file_open", "payload": payload}))
        if process in NOISE_PROCESSES and not is_sensitive:
            return False
        if not is_sensitive and any(filename.endswith(ext) for ext in NOISE_EXTENSIONS):
            return False
        if not is_sensitive and filename.startswith(("/proc/", "/sys/", "/dev/")):
            return False
        if not filename or filename == "/":
            return False
        return True

    def _load_openat(self):
        """Load the open tracepoints (openat; open and openat2 too in the current variant, CS-03)."""
        bpf = self._build("openat", lambda b: None)         # tracepoints attach when the source loads
        self.hooks["open_syscalls"] = ["openat", "open", "openat2"] if self.variants["openat"] == "current" else ["openat"]

        def handle_openat(cpu, data, size):
            payload = self._open_payload(bpf["openat_events"].event(data))
            if self._keep_open(payload):
                self._pairer.fallback("file_open", payload)

        bpf["openat_events"].open_ring_buffer(handle_openat)
        bpf.linxai_drop_table = "openat_dropped"
        logger.info("eBPF openat tracepoint loaded")
        return bpf

    def _load_lsm(self):
        """Load the observation-only LSM programs: lsm.c (exec and open, resolved by the kernel),
        lsm_rename.c (rename into watched places) and lsm_inode.c (attempts on watched files by
        inode, which file_open never sees because a refused open ends before it). Each is optional
        and independent: a failure to compile, pass the verifier or attach is recorded in `notes`
        and the sensor goes on with the kprobe paths exactly as before. Nothing here can deny."""
        for name, spec in LSM_PROGRAMS.items():
            bpf = None
            try:
                with open(os.path.join(PROBE_DIR, name + ".c"), "r") as f:
                    src = f.read()
                bpf = _bpf_load_silent(src)               # the LSM programs attach when loaded
                if spec.get("names"):
                    self.fill_watch_names(bpf)
                if spec.get("kprobe"):
                    spec = dict(spec, functions=(self._attach_first_kprobe(bpf, spec),))
            except Exception as exc:
                detail = getattr(exc, "compiler_text", "")
                tail = getattr(exc, "verifier_tail", "")
                self.notes.append(f"{name}: not loaded ({type(exc).__name__}: {str(exc)[:200]}); {spec['lost']}")
                logger.warning("eBPF %s probe did not load (%s)%s%s; continuing without it", name, exc,
                               f" compiler: {detail}" if detail else "", f" verifier: {tail}" if tail else "")
                if bpf is not None:
                    try:
                        bpf.cleanup()                   # detach whatever did attach; the other programs are separate objects
                    except Exception:
                        pass
                continue
            self.hooks[spec["hook"]] = list(spec["functions"])
            self.variants[name] = "current"

            def handle(cpu, data, size, bpf=bpf, name=name, spec=spec):
                event = bpf[spec["table"]].event(data)
                self._lsm_seen += 1
                self._pairer.observed(*self._kernel_record(event, spec["kind"]))

            bpf[spec["table"]].open_ring_buffer(handle)
            bpf.linxai_drop_table = spec["drops"]
            self._lsm[name] = bpf
            logger.info("eBPF %s hooks attached (observation only): %s", name, ", ".join(spec["functions"]))
        self._bpf_lsm = self._lsm.get("lsm")
        self._pairer.active = bool(self._lsm)
        self.refresh_watched_inodes()
        self.refresh_shell_sizes()
        if not self._lsm:
            self.notes.append("lsm: kernel-resolved path observation is off; paths are reconstructed in user space")

    @staticmethod
    def _attach_first_kprobe(bpf, spec):
        """Attach spec["kprobe"] to the first of spec["functions"] that can be probed; the others
        are alternatives, not additions (inode_permission calls generic_permission, so attaching
        both would report every check twice). Returns the function attached, or raises."""
        errors = []
        for function in spec["functions"]:
            try:
                bpf.attach_kprobe(event=function, fn_name=spec["kprobe"])
                return function
            except Exception as exc:
                errors.append(f"{function}: {str(exc)[:120]}")
        raise RuntimeError("no kprobe attached (" + "; ".join(errors) + ")")

    @staticmethod
    def fill_watch_names(bpf):
        """Load the names the kernel filter lets through (hash -> flags). Without them a program
        would pass nothing, so a failure here counts as the program not loading."""
        table = bpf["watched_names"]
        for name, flags in WATCH_NAMES.items():
            table[table.Key(name_hash(name))] = table.Leaf(flags)

    def refresh_shell_sizes(self):
        """Sizes of the host's shells (stat follows links, so /bin/sh is dash's size)."""
        sizes = set()
        for name in SHELLS:
            for directory in SHELL_DIRS:
                try:
                    size = os.stat(f"{directory}/{name}").st_size
                except OSError:
                    continue
                if size > 0:
                    sizes.add(size)
        self._shell_sizes = sizes
        return len(sizes)

    def refresh_watched_inodes(self):
        """Tell lsm_inode.c which (device, inode) pairs are the watched files. Only fixed absolute
        paths are stat()ed, never anything a process named. Called at start and on a timer,
        because passwd and visudo replace the file by rename, which gives it a new inode."""
        loaded = [self._lsm[n] for n in ("lsm_inode", "inode_attempt") if n in self._lsm]
        if not loaded:
            return 0
        wanted = {}
        for ident, path in WATCHED_OBJECTS.items():
            try:
                info = os.stat(path)
            except OSError:
                continue
            wanted[(info.st_ino, (os.major(info.st_dev) << 20) | os.minor(info.st_dev))] = ident
        for bpf in loaded:
            try:
                table = bpf["watched_inodes"]
                current = {(int(k.ino), int(k.dev)): int(v.value) for k, v in table.items()}
                for key in set(current) - set(wanted):
                    try:
                        del table[table.Key(key[0], key[1], 0)]
                    except KeyError:
                        pass
                for (ino, dev), ident in wanted.items():
                    if current.get((ino, dev)) != ident:
                        table[table.Key(ino, dev, 0)] = table.Leaf(ident)
            except Exception as exc:
                logger.warning("watched inode refresh failed: %s", exc)
        return len(wanted)

    # ── Main loop ─────────────────────────────────────────────────────────────

    def _run(self):
        """Main loop: drains every ring buffer on a fixed timer."""
        logger.info("eBPF daemon running — execve, connect, openat")
        logger.info(f"eBPF writing to: {self.log_path}")

        last_stats = last_inodes = time.time()

        while self.running:
            try:
                probes = [b for b in (self._bpf_execve, self._bpf_connect, self._bpf_openat) if b]
                probes += list(self._lsm.values())
                drain(probes)
                self._pairer.flush()
                self.account_drops(probes)

                now = time.time()
                if ("lsm_inode" in self._lsm or "inode_attempt" in self._lsm) and now - last_inodes >= INODE_REFRESH_S:
                    self.refresh_watched_inodes()
                    last_inodes = now
                if now - last_stats >= 30:
                    total = sum(self._event_count.values())
                    logger.info(
                        f"eBPF Events — "
                        f"execve:{self._event_count['execve']} "
                        f"connect:{self._event_count['connect']} "
                        f"openat:{self._event_count['openat']} "
                        f"kernel-resolved:{self._lsm_seen} "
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
        self._load_lsm()                    # optional; never stops the sensor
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
