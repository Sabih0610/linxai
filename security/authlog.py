"""SSH sign-in evidence from the journal: a strict parser, a sliding-window counter and a reader.

Everything here treats journal text as UNTRUSTED evidence. The user name in an sshd line is chosen
by the remote party and may contain anything, including a fake "from 1.2.3.4 port 22 ssh2".
The source address is therefore taken from the END of the line, where sshd itself appends it, with
a pattern anchored at both ends; nothing earlier in the line can supply it. Only IPv4 sources are
understood; every other line (IPv6, host names, unknown wording, control characters, over-long
lines) is ignored, never guessed at.

The reader follows the journal for the sshd unit only, using the journal's own trusted fields
(_SYSTEMD_UNIT, _COMM) so that an unprivileged local user cannot forge sign-in lines with
`logger -t sshd`. It is run by the root policy daemon, never by the desktop or the agent. The
model takes no part.
"""
from collections import deque
import ipaddress
import json
import re
import subprocess
import threading
import time

MAX_LINE = 2048            # a longer sshd message is not one sshd wrote; ignored
FAILED, INVALID, CLOSED, MAXTRIES, ACCEPTED = "failed", "invalid", "closed_preauth", "max_attempts", "accepted"
FAILURE_KINDS = frozenset({FAILED, INVALID, CLOSED, MAXTRIES})

_IPV4 = r"(?P<ip>(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
_PORT = r"(?P<port>[0-9]{1,5})"
# Each pattern is anchored at BOTH ends. The attacker-controlled user name sits in ".*" and the
# remote address is whatever the line ENDS with, so a name that contains "from 9.9.9.9 port 1 ssh2"
# cannot change the address that is read.
_PATTERNS = (
    (FAILED, re.compile(r"^Failed [A-Za-z0-9/_-]{1,40} for .* from " + _IPV4 + r" port " + _PORT + r" ssh2$")),
    (INVALID, re.compile(r"^Invalid user .* from " + _IPV4 + r" port " + _PORT + r"$")),
    (CLOSED, re.compile(r"^Connection closed by (?:authenticating|invalid) user .* " + _IPV4 + r" port " + _PORT + r" \[preauth\]$")),
    (MAXTRIES, re.compile(r"^maximum authentication attempts exceeded for .* from " + _IPV4 + r" port " + _PORT + r" ssh2(?: \[preauth\])?$")),
    (ACCEPTED, re.compile(r"^Accepted [A-Za-z0-9/_-]{1,40} for .* from " + _IPV4 + r" port " + _PORT
                          + r" ssh2(?:: [A-Za-z0-9-]{1,30} (?:SHA256|MD5):[A-Za-z0-9+/=:]{1,100})?(?: \[[A-Za-z0-9._-]{1,40}\])?$")),
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def parse(message):
    """One sshd message -> (kind, address, port) or None. Never raises; never returns a user name."""
    if not isinstance(message, str) or not message or len(message) > MAX_LINE or _CONTROL.search(message):
        return None
    for kind, pattern in _PATTERNS:
        found = pattern.match(message)
        if found:
            port = int(found.group("port"))
            if not 0 <= port <= 65535:
                return None
            try:
                address = str(ipaddress.IPv4Address(found.group("ip")))
            except ValueError:
                return None
            if address != found.group("ip"):          # leading zeros and other non-canonical forms
                return None
            return kind, address, port
    return None


class FailureWindow:
    """Failures per source inside a sliding window of `window_s` seconds (monotonic time).

    Kinds other than a plain failed sign-in (an invalid-user note, a pre-authentication close, the
    "maximum attempts" line) are counted once per connection, so that one connection that sshd
    describes with three lines does not count three times. The tables are bounded: an attacker
    cannot grow them by using many source addresses."""
    MAX_SOURCES = 4096
    MAX_SEEN = 8192

    def __init__(self, window_s):
        if type(window_s) is not int or window_s <= 0:
            raise ValueError("window must be a positive number of seconds")
        self.window_s = window_s
        self.times = {}                 # address -> deque of monotonic times
        self.seen = {}                  # (address, port, kind) -> monotonic time (once-per-connection kinds)

    def set_window(self, window_s):
        if window_s != self.window_s:
            self.window_s = window_s

    def add(self, address, port, kind, now):
        """Record one failure; returns the source's failure count inside the window (0 if not counted)."""
        if kind not in FAILURE_KINDS:
            return 0
        if kind != FAILED:
            marker = (address, port, kind)
            if marker in self.seen and now - self.seen[marker] < self.window_s:
                return self.count(address, now)
            if len(self.seen) >= self.MAX_SEEN:
                self._trim_seen(now)
            self.seen[marker] = now
        queue = self.times.get(address)
        if queue is None:
            if len(self.times) >= self.MAX_SOURCES:
                self._trim_sources(now)
            queue = self.times[address] = deque()
        queue.append(now)
        self._expire(queue, now)
        return len(queue)

    def count(self, address, now):
        queue = self.times.get(address)
        if not queue:
            return 0
        self._expire(queue, now)
        if not queue:
            del self.times[address]
            return 0
        return len(queue)

    def clear(self, address=None):
        if address is None:
            self.times.clear()
            self.seen.clear()
        else:
            self.times.pop(address, None)
            for marker in [m for m in self.seen if m[0] == address]:
                del self.seen[marker]

    def _expire(self, queue, now):
        while queue and now - queue[0] >= self.window_s:
            queue.popleft()

    def _trim_seen(self, now):
        for marker in [m for m, t in self.seen.items() if now - t >= self.window_s]:
            del self.seen[marker]
        while len(self.seen) >= self.MAX_SEEN:
            del self.seen[next(iter(self.seen))]

    def _trim_sources(self, now):
        for address in [a for a, q in self.times.items() if not q or now - q[-1] >= self.window_s]:
            del self.times[address]
        while len(self.times) >= self.MAX_SOURCES:
            del self.times[next(iter(self.times))]


# ---- the journal reader ---------------------------------------------------------------------
JOURNALCTL = "/usr/bin/journalctl"
SSH_UNITS = ("ssh.service", "sshd.service")
SSH_COMMANDS = frozenset({"sshd", "sshd-session"})
_UNIT = re.compile(r"^sshd?(?:@[A-Za-z0-9:._-]{1,200})?\.service$")


def journal_argv(*, follow, since=None):
    """Fixed argv; the units are journal matches on the trusted _SYSTEMD_UNIT field (an
    unprivileged process cannot choose it), not on SYSLOG_IDENTIFIER, which any user can set."""
    argv = [JOURNALCTL, "--no-pager", "-o", "json"]
    argv += ["-f", "-n", "0"] if follow else ["--since", since or "-24h"]
    for unit in SSH_UNITS:
        argv.append("_SYSTEMD_UNIT=" + unit)
    return argv


def entry_message(line):
    """The sshd MESSAGE of one journal JSON line, or None when it is not from sshd or is malformed.

    Returns (message, realtime_seconds_or_None). The trusted journal fields must name the sshd unit and
    command; a MESSAGE that journald stored as bytes (a list) is ignored."""
    try:
        entry = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(entry, dict):
        return None
    unit, command, message = entry.get("_SYSTEMD_UNIT"), entry.get("_COMM"), entry.get("MESSAGE")
    if not isinstance(unit, str) or not _UNIT.match(unit) or command not in SSH_COMMANDS or not isinstance(message, str):
        return None
    stamp = entry.get("__REALTIME_TIMESTAMP")
    try:
        seconds = int(stamp) / 1_000_000 if isinstance(stamp, str) and stamp.isdigit() else None
    except ValueError:
        seconds = None
    return message, seconds


class JournalReader:
    """Follows the sshd journal on its own thread and hands parsed events to `sink`.

    `sink(kind, address, port, realtime)` must be quick and thread-safe. Bootstrapping reads the
    last 24 hours once, only to learn which addresses have signed in successfully. When the child
    ends it is started again after a pause. `stop()` ends it; closing is idempotent."""
    LINE_LIMIT = 65536
    HISTORY_LINES = 200000

    def __init__(self, sink, *, spawn=subprocess.Popen, clock=time.monotonic, pause=5.0):
        self.sink, self.spawn, self.clock, self.pause = sink, spawn, clock, pause
        self.stop_event = threading.Event()
        self.thread = None
        self.proc = None
        self.lines = self.parsed = self.rejected = self.restarts = 0
        self.running = False
        self.error = ""

    def start(self):
        if self.thread is not None and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._main, name="linxai-authlog", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        proc = self.proc
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
        thread = self.thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        self.running = False

    def _open(self, argv):
        return self.spawn(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          shell=False, close_fds=True, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})

    def _consume(self, proc, *, history):
        budget = self.HISTORY_LINES if history else None
        while not self.stop_event.is_set():
            raw = proc.stdout.readline(self.LINE_LIMIT + 1)
            if not raw:
                return
            if len(raw) > self.LINE_LIMIT:
                self.rejected += 1
                while raw and not raw.endswith(b"\n"):       # drop the rest of an over-long line
                    raw = proc.stdout.readline(self.LINE_LIMIT)
                continue
            self.lines += 1
            if budget is not None:
                budget -= 1
                if budget < 0:
                    return
            try:
                found = entry_message(raw.decode("utf-8", errors="replace"))
            except Exception:
                found = None
            parsed = parse(found[0]) if found else None
            if parsed is None:
                self.rejected += 1
                continue
            if history and parsed[0] != ACCEPTED:
                continue
            self.parsed += 1
            self.sink(parsed[0], parsed[1], parsed[2], found[1])

    def _main(self):
        self.running = True
        try:
            try:
                proc = self.proc = self._open(journal_argv(follow=False))
                try:
                    self._consume(proc, history=True)
                finally:
                    self._close(proc)
            except Exception as exc:
                self.error = type(exc).__name__
            while not self.stop_event.is_set():
                try:
                    proc = self.proc = self._open(journal_argv(follow=True))
                    self.error = ""
                    try:
                        self._consume(proc, history=False)
                    finally:
                        self._close(proc)
                except Exception as exc:
                    self.error = type(exc).__name__
                if self.stop_event.wait(self.pause):
                    break
                self.restarts += 1
        finally:
            self.running = False

    @staticmethod
    def _close(proc):
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
