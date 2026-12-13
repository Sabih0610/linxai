"""Reach a LINxAI agent on a Linux server through the system OpenSSH client.

How it works (docs/WINDOWS_CONSOLE.md has the long form). The console starts one `ssh` process per
server:  ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes ... user@host python3 -I -B -c <loader>
The loader runs BRIDGE_SOURCE (below) on the server, as that user, from the command line alone:
nothing is installed and no port is opened. The bridge reads length-prefixed JSON frames from its
stdin, makes ONE ordinary connection to ~/.linxai/agent.sock for each request exactly as the local
client does (private socket, same uid, SO_PEERCRED checked) and writes the agent's reply back. The
agent therefore still authenticates its caller by Unix peer credentials, still validates every
request and still decides everything; the bridge adds no authority and no route to root.

This module never asks for, stores, logs or forwards a password. ssh runs with BatchMode, password
and keyboard-interactive methods switched off and a private key chosen by the owner. Everything the
server sends is untrusted data: sizes are bounded, JSON is strict, and a reply that is not shaped as
expected is refused.

Nothing here imports Qt or any Linux-only module, so the tests run on any platform.
"""
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib

from ui import servers as store

MAX_FRAME = 262144
FRAME_SLACK = 4096                        # the wrapper around an agent reply
HELLO_TIMEOUT = 30
DEFAULT_TIMEOUT = 40
# Same figures as operations.agent.CALL_TIMEOUTS (that module is Linux-only and cannot be imported here).
CALL_TIMEOUTS = {"preview": 150, "device_config_preview": 150, "reconcile": 150, "device_inspect": 90,
                 "device_preview": 90, "iot_inspect": 90, "iot_preview": 90, "health_check": 90, "typed_preview": 90}
CONNECTED, CONNECTING, DISCONNECTED = "connected", "connecting", "disconnected"
HOST_KEY_UNKNOWN, HOST_KEY_CHANGED, AUTH_FAILED, UNREACHABLE, FAILED = "host_key_unknown", "host_key_changed", "auth_failed", "unreachable", "failed"

ADMIN_NOTE = ("This needs administrator approval on the server. LINxAI on this PC never asks for or sees a server "
              "password. The server's own authentication has to approve it, and it only does so for someone signed in at the "
              "server itself, not through this remote connection.")

# ---- the program that runs on the server ---------------------------------------------------------
BRIDGE_SOURCE = r'''
import json, os, socket, stat, struct, sys, threading, time
MAX = 262144
BRIDGE = 1

def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            if not data:
                return None
            raise EOFError("short frame")
        data.extend(chunk)
    return bytes(data)

def read_frame(stream):
    head = read_exact(stream, 4)
    if head is None:
        return None
    size, = struct.unpack("!I", head)
    if not 1 <= size <= MAX:
        raise ValueError("frame size")
    body = read_exact(stream, size)
    if body is None:
        raise EOFError("short frame")
    value = json.loads(body.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("object required")
    return value

def write_frame(stream, lock, value):
    data = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
    if len(data) > MAX + 2048:
        data = json.dumps({"id": value.get("id"), "bridge_error": "ValueError: reply too large"}).encode()
    with lock:
        stream.write(struct.pack("!I", len(data)) + data)
        stream.flush()

def recv_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("agent did not answer in time")
        sock.settimeout(left)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("agent closed the connection")
        data.extend(chunk)
    return bytes(data)

def agent_call(request, timeout, home, uid):
    """The local client's own checks, then one request and one reply. Nothing is cached or kept."""
    folder = os.path.join(home, ".linxai")
    path = os.path.join(folder, "agent.sock")
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise PermissionError("Untrusted application folder")
    info = os.lstat(path)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise PermissionError("Untrusted application socket")
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path)
        if struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1] != uid:
            raise PermissionError("Wrong application peer")
        data = json.dumps(request, allow_nan=False, separators=(",", ":")).encode()
        if len(data) > MAX:
            raise ValueError("request too large")
        sock.sendall(struct.pack("!I", len(data)) + data)
        size, = struct.unpack("!I", recv_exact(sock, 4, deadline))
        if not 1 <= size <= MAX:
            raise ValueError("reply size")
        value = json.loads(recv_exact(sock, size, deadline).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("object required")
    return value

def readiness(source, home, uid):
    """The installed LINxAI's own read-only readiness report (what `linxai --status` prints), if the
    owner named where LINxAI is installed. Not configured: None, and the console shows what it can."""
    if not source:
        return None
    info = os.lstat(source)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o002:
        raise PermissionError("Untrusted LINxAI folder")
    if source not in sys.path:
        sys.path.insert(0, source)
    from operations import status
    return status.collect(os.path.join(home, ".linxai"))

def run(stdin, stdout, call, report, uid):
    lock, slots = threading.Lock(), threading.BoundedSemaphore(4)
    def work(frame, ident):
        try:
            op = frame.get("op")
            if op == "request":
                request = frame.get("request")
                if not isinstance(request, dict) or not isinstance(request.get("method"), str):
                    raise ValueError("request object with a method required")
                timeout = frame.get("timeout")
                timeout = 40 if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) else min(max(timeout, 1), 200)
                out = {"id": ident, "reply": call(request, timeout)}
            elif op == "readiness":
                source = frame.get("source_dir")
                out = {"id": ident, "readiness": report(source if isinstance(source, str) else None)}
            else:
                raise ValueError("unknown operation")
        except Exception as exc:
            out = {"id": ident, "bridge_error": type(exc).__name__ + ": " + str(exc)[:200]}
        finally:
            slots.release()
        try:
            write_frame(stdout, lock, out)
        except Exception:
            pass
    write_frame(stdout, lock, {"hello": BRIDGE, "uid": uid})
    while True:
        frame = read_frame(stdin)
        if frame is None:
            return 0
        ident = frame.get("id")
        if isinstance(ident, bool) or not isinstance(ident, int):
            continue
        if not slots.acquire(False):
            write_frame(stdout, lock, {"id": ident, "bridge_error": "Busy: too many requests at once"})
            continue
        threading.Thread(target=work, args=(frame, ident), daemon=True).start()

if __name__ == "__main__":
    uid, home = os.getuid(), os.path.expanduser("~")
    out = sys.stdout.buffer
    sys.stdout = sys.stderr                     # a stray print can never corrupt the frame stream
    sys.exit(run(sys.stdin.buffer, out, lambda r, t: agent_call(r, t, home, uid), lambda s: readiness(s, home, uid), uid))
'''
BRIDGE_LOADER = "import sys,zlib;exec(zlib.decompress(bytes.fromhex(sys.argv[1])))"


class RemoteAgentError(ValueError):
    """The agent on the server refused or could not serve a request. Same shape as the local AgentError."""
    def __init__(self, reason, kind=None, message=None):
        super().__init__(reason)
        self.kind, self.message = kind, message if message is not None else reason


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _refuse_constant(value):
    raise ValueError("Nonfinite JSON")


def encode(value):
    data = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ValueError("Request exceeds bound")
    return struct.pack("!I", len(data)) + data


def read_frame(stream):
    """One frame from the server, or None at a clean end. Untrusted: bounded size, strict JSON, an object."""
    head = _exact(stream, 4)
    if head is None:
        return None
    size, = struct.unpack("!I", head)
    if not 1 <= size <= MAX_FRAME + FRAME_SLACK:
        raise ValueError("Frame size out of bounds")
    body = _exact(stream, size)
    if body is None:
        raise EOFError("Short frame")
    value = json.loads(body.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_refuse_constant)
    if not isinstance(value, dict):
        raise ValueError("Frame object required")
    return value


def _exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            if not data:
                return None
            raise EOFError("Short frame")
        data.extend(chunk)
    return bytes(data)


# ---- ssh -----------------------------------------------------------------------------------------
def find_tool(name):
    found = shutil.which(name)
    if found:
        return found
    system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / (name + (".exe" if os.name == "nt" else ""))
    return str(system) if system.exists() else None


def ssh_options(server, known_hosts):
    """Options that cannot be turned off by the user's ssh_config: key only, host key must be known."""
    return ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "PubkeyAuthentication=yes",
            "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=12", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
            "-o", "UserKnownHostsFile=" + str(known_hosts), "-o", "GlobalKnownHostsFile=" + os.devnull,
            "-i", server["key"], "-p", str(server["port"])]


def ssh_command(server, ssh="ssh", known_hosts=None):
    """The exact argument list that is started. The remote command has only shell-safe characters
    apart from the single quotes that make the loader one word. The program travels compressed, as hex,
    because Windows ssh.exe cuts a command line at about 8 000 characters (found 11 Dec 2026)."""
    server = store.validate(server)
    known_hosts = known_hosts or store.known_hosts_path()
    remote = "python3 -I -B -c '" + BRIDGE_LOADER + "' " + zlib.compress(BRIDGE_SOURCE.encode(), 9).hex()
    return [ssh, *ssh_options(server, known_hosts), "--", f"{server['user']}@{server['host']}", remote]


APPROVE_NOTE = ("Yes. Press Approve on the server…: a terminal window opens, signed in to the server by your key, and the "
                "server's own prompt asks for your administrator password there. LINxAI on this PC never sees it.")
JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_CMD_QUOTED = set('"%\r\n')
_CMD_META = _CMD_QUOTED | set("&|<>^!`")


def approval_command(server, job, digest, ssh="ssh", known_hosts=None):
    """The ssh command that opens the approval helper in a terminal: same key, same strict host keys
    and no password methods as the connection (so ssh itself can never ask for one); only `-t` differs,
    giving the helper a terminal for the server's own prompt. `job` and `digest` are checked here, so
    only a UUID and 64 hex digits can reach the server's shell. Raises ValueError when the server has
    no LINxAI folder set (where the helper is) or a setting cannot safely be passed to a terminal."""
    server = store.validate(server)
    if not isinstance(job, str) or not JOB_ID.match(job) or not isinstance(digest, str) or not DIGEST.match(digest):
        raise ValueError("The preview's job id or digest is not in the expected form.")
    folder = server.get("source_dir")
    if not folder:
        raise ValueError("Set “LINxAI folder on the server” for this server (Servers…) so the approval program can be found.")
    known_hosts = known_hosts or store.known_hosts_path()
    options = ["-t" if option == "-T" else option for option in ssh_options(server, known_hosts)]
    remote = f"cd '{folder}' && exec python3 -B -m operations.approve_helper --job {job} --digest {digest}"
    command = [ssh, *options, "--", f"{server['user']}@{server['host']}", remote]
    # cmd.exe runs the line: inside double quotes (an argument with a space) only a quote, % and a line break
    # matter; in a bare argument every cmd metacharacter does.
    if any(char in (_CMD_QUOTED if re.search(r"\s", part) else _CMD_META) for part in command for char in part):
        raise ValueError("A server setting contains a character that cannot be passed to a terminal window.")
    return command


def open_terminal(command, popen=subprocess.Popen):
    """Show `command` in its own visible console window and leave it to the person. The window is never
    read from or written to: LINxAI hands over the command line and does not touch the terminal again.
    `pause` keeps the result readable after ssh ends."""
    if os.name != "nt":
        raise OSError("A terminal window can only be opened on Windows.")
    line = subprocess.list2cmdline(command)
    return popen(f'cmd.exe /d /s /c "title LINxAI approval && {line} & pause"', creationflags=subprocess.CREATE_NEW_CONSOLE)


def explain_ssh_failure(text):
    """(state, plain sentence) for what ssh said when it could not connect. `text` is untrusted."""
    low = (text or "").lower()
    if "remote host identification has changed" in low or "host key for" in low and "has changed" in low:
        return HOST_KEY_CHANGED, ("The server's identity (host key) is not the one you trusted before. LINxAI refused to connect. "
                                  "This can mean the server was reinstalled, or that something is pretending to be it. "
                                  "Check with whoever runs the server before you do anything; do not connect until you are sure. "
                                  "(Trusted identities are kept in " + str(store.known_hosts_path()) + ".)")
    if "host key verification failed" in low or "no ed25519 host key is known" in low or "no ecdsa host key is known" in low \
            or "no rsa host key is known" in low:
        return HOST_KEY_UNKNOWN, "This server's identity (host key) has not been trusted yet."
    if "permission denied" in low:
        return AUTH_FAILED, ("The server did not accept your key. Check the user name and that the matching public key is in "
                             "that account's authorized_keys. LINxAI never asks for a password.")
    if "could not resolve" in low or "name or service not known" in low or "no such host" in low:
        return UNREACHABLE, "The server's address could not be found. Check the spelling and your network."
    if "connection refused" in low:
        return UNREACHABLE, "The server refused the connection. Check the address and port, and that SSH is running there."
    if "timed out" in low or "no route to host" in low or "network is unreachable" in low:
        return UNREACHABLE, "The server did not answer. Check the address, your network and any firewall."
    if "python3" in low and "not found" in low:
        return FAILED, "The server has no python3, which the connection needs."
    if "identity file" in low and ("not accessible" in low or "no such file" in low) or "load key" in low:
        return AUTH_FAILED, "The key file could not be used. Check its path, and that it is a private key without a passphrase prompt."
    if "bad permissions" in low or "unprotected private key" in low:
        return AUTH_FAILED, "Windows says the key file is readable by other users, so ssh will not use it. Restrict its permissions to your account."
    return FAILED, "The connection could not be made."


def _clean(text, limit=300):
    return "".join(ch if ch.isprintable() else " " for ch in str(text))[:limit]


class RemoteAgentClient:
    """Same call(method, **fields) as operations.agent.AgentClient, over one ssh stdio session.

    Requests from several threads are multiplexed over the one pipe by id, so a slow preview does not
    block the window's refresh. State is CONNECTED, CONNECTING or DISCONNECTED; `problem` says why in
    words and `reason` is one of the HOST_KEY_*/AUTH_FAILED/UNREACHABLE/FAILED words (or None)."""

    def __init__(self, server, ssh=None, known_hosts=None, launcher=None):
        self.server = store.validate(server)
        self.ssh, self.known_hosts, self.launcher = ssh, known_hosts, launcher
        self.state, self.reason, self.problem = DISCONNECTED, None, "Not connected yet."
        self.lock, self.send_lock = threading.Lock(), threading.Lock()
        self.proc, self.pending, self.next_id, self.generation = None, {}, 0, 0
        self.stderr_text = ""

    @property
    def label(self):
        return f"{self.server['name']} ({self.server['user']}@{self.server['host']})"

    # ---- connection ----
    def connect(self):
        """Start ssh and wait for the bridge's hello. Returns True when connected; otherwise the state,
        `reason` and `problem` say why. Never raises for an ordinary failure."""
        self.close()
        with self.lock:
            self.generation += 1
            generation = self.generation
            self.state, self.reason, self.problem, self.stderr_text = CONNECTING, None, "Connecting…", ""
        hello = threading.Event()
        try:
            argv = ssh_command(self.server, self.ssh or find_tool("ssh") or "ssh", self.known_hosts)
            proc = self.launcher(argv) if self.launcher else subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, ValueError, store.ServerError) as exc:
            self._lost(generation, FAILED, "The ssh program could not be started (is the Windows OpenSSH client installed?): "
                       + _clean(exc, 120))
            return False
        self.proc = proc
        threading.Thread(target=self._read_stderr, args=(proc, generation), daemon=True).start()
        threading.Thread(target=self._read_frames, args=(proc, generation, hello), daemon=True).start()
        deadline = time.monotonic() + HELLO_TIMEOUT
        while not hello.wait(0.05):
            if self.generation != generation or time.monotonic() > deadline:
                break
        if self.state == CONNECTED and self.generation == generation:
            return True
        if self.state == CONNECTING and self.generation == generation:
            self._lost(generation, UNREACHABLE, "The server did not answer in time.")
            self._kill(proc)
        return False

    def close(self):
        with self.lock:
            self.generation += 1
            proc, self.proc = self.proc, None
            self.state, self.problem = DISCONNECTED, "Disconnected."
            waiting, self.pending = self.pending, {}
        for slot in waiting.values():
            slot["error"] = ConnectionError("The connection was closed.")
            slot["event"].set()
        if proc is not None:
            self._kill(proc)

    reconnect = connect

    @staticmethod
    def _kill(proc):
        try:
            proc.kill()
        except Exception:
            pass
        for name in ("stdin", "stdout", "stderr"):
            try:
                stream = getattr(proc, name, None)
                if stream:
                    stream.close()
            except Exception:
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass

    def _read_stderr(self, proc, generation):
        try:
            for line in iter(proc.stderr.readline, b""):
                if self.generation != generation:
                    return
                if len(self.stderr_text) < 4000:
                    self.stderr_text += line.decode("utf-8", "replace")
        except Exception:
            pass

    def _read_frames(self, proc, generation, hello):
        problem = None
        try:
            first = read_frame(proc.stdout)
            if first is None:
                problem = "ended"
            elif first.get("hello") != 1 or isinstance(first.get("uid"), bool) or not isinstance(first.get("uid"), int):
                problem = "The server did not start the LINxAI bridge."
            else:
                with self.lock:
                    if self.generation == generation:
                        self.state, self.reason, self.problem = CONNECTED, None, ""
                hello.set()
                while True:
                    frame = read_frame(proc.stdout)
                    if frame is None:
                        problem = "ended"
                        break
                    self._deliver(generation, frame)
        except Exception as exc:
            problem = "The connection broke: " + _clean(type(exc).__name__)
        # Give stderr a moment to arrive: it holds ssh's own explanation.
        end = time.monotonic() + 0.5
        while not self.stderr_text and time.monotonic() < end and self.generation == generation:
            time.sleep(0.02)
        reason, sentence = explain_ssh_failure(self.stderr_text)
        was_connected = self.state == CONNECTED
        if problem not in (None, "ended") and reason == FAILED:
            sentence = problem
        if was_connected and reason == FAILED:
            reason, sentence = UNREACHABLE, "The connection to the server was lost."
        if reason == FAILED:                      # an unrecognised ssh message is still the best clue: show its last line
            lines = [ln.strip() for ln in self.stderr_text.splitlines() if ln.strip()]
            if lines:
                sentence += " ssh said: " + _clean(lines[-1], 160)
        self._lost(generation, reason, sentence)
        hello.set()

    def _lost(self, generation, reason, sentence):
        with self.lock:
            if self.generation != generation:
                return
            self.state, self.reason, self.problem = DISCONNECTED, reason, sentence
            waiting, self.pending = self.pending, {}
        for slot in waiting.values():
            slot["error"] = ConnectionError(sentence)
            slot["event"].set()

    def _deliver(self, generation, frame):
        ident = frame.get("id")
        with self.lock:
            slot = self.pending.pop(ident, None) if self.generation == generation and not isinstance(ident, bool) else None
        if slot is None:
            return                                   # a late reply for a call that gave up, or noise
        slot["frame"] = frame
        slot["event"].set()

    # ---- requests ----
    def _exchange(self, frame, timeout):
        with self.lock:
            if self.state != CONNECTED or self.proc is None:
                raise ConnectionError(f"Not connected to {self.server['name']}. {self.problem}".strip())
            self.next_id += 1
            ident, slot = self.next_id, {"event": threading.Event(), "frame": None, "error": None}
            self.pending[ident] = slot
            proc, generation = self.proc, self.generation
        try:
            data = encode({"id": ident, **frame})
            with self.send_lock:
                proc.stdin.write(data)
                proc.stdin.flush()
        except (OSError, ValueError) as exc:
            with self.lock:
                self.pending.pop(ident, None)
            if isinstance(exc, ValueError) and "bound" in str(exc):
                raise
            raise ConnectionError("The connection to the server was lost.") from None
        if not slot["event"].wait(timeout + 10):
            with self.lock:
                self.pending.pop(ident, None)
            raise TimeoutError("timed out")
        if slot["error"] is not None:
            raise slot["error"]
        return slot["frame"]

    def call(self, method, **fields):
        timeout = CALL_TIMEOUTS.get(method, DEFAULT_TIMEOUT)
        frame = self._exchange({"op": "request", "timeout": timeout, "request": {"version": 1, "method": method, **fields}}, timeout)
        if isinstance(frame.get("bridge_error"), str):
            raise RemoteAgentError(_clean(frame["bridge_error"], 300))
        reply = frame.get("reply")
        if not isinstance(reply, dict) or reply.get("status") not in ("ok", "error"):
            raise RemoteAgentError("ValueError: The server sent a reply LINxAI does not understand")
        if reply["status"] != "ok":
            reason = reply.get("reason") if isinstance(reply.get("reason"), str) else "Application request failed"
            kind = reply.get("error") if isinstance(reply.get("error"), str) else None
            message = reply.get("message") if isinstance(reply.get("message"), str) else None
            raise RemoteAgentError(reason[:600], kind, message)
        return reply.get("result")

    def readiness(self):
        """The server's own readiness report when its LINxAI folder is configured; else what this
        connection itself proves (the agent answered)."""
        frame = self._exchange({"op": "readiness", "source_dir": self.server.get("source_dir")}, 30)
        if isinstance(frame.get("bridge_error"), str):
            raise RemoteAgentError(_clean(frame["bridge_error"], 300))
        report = frame.get("readiness")
        if report is None:
            status = self.call("status")
            return {"core": {"state": "ready", "detail": f"agent answering for uid {status.get('uid') if isinstance(status, dict) else '?'}"}}
        if not isinstance(report, dict):
            raise RemoteAgentError("ValueError: unexpected readiness report")
        clean = {}
        for name, row in list(report.items())[:20]:
            if isinstance(name, str) and isinstance(row, dict):
                clean[_clean(name, 24)] = {"state": _clean(row.get("state", "unavailable"), 24), "detail": _clean(row.get("detail", ""), 200)}
        return clean


# ---- host keys -----------------------------------------------------------------------------------
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
_FINGERPRINT = re.compile(r"^\d+ (SHA256:[A-Za-z0-9+/=]+) .*\((\w+)\)$")


def host_pattern(server):
    return server["host"] if server["port"] == 22 else f"[{server['host']}]:{server['port']}"


def _probe_host_key(server, run, scratch_dir, flags):
    """Fallback for ssh-keyscan builds that cannot negotiate with the server (Windows OpenSSH 9.5 stops with
    "choose_kex: unsupported KEX method"). ssh itself is asked to connect as nobody, offering NO key, agent or
    password, and to write the offered host key into a throwaway file. Nothing is trusted here: the lines are
    returned for the owner to compare, exactly like ssh-keyscan output, and the throwaway file is removed."""
    client = find_tool("ssh")
    if not client:
        return []
    scratch_dir.mkdir(parents=True, exist_ok=True)
    probe = scratch_dir / "hostkey-scan.tmp"
    try:
        probe.unlink()
    except OSError:
        pass
    try:
        run([client, "-T", "-F", "none", "-p", str(server["port"]), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
             "-o", "UserKnownHostsFile=" + str(probe), "-o", "GlobalKnownHostsFile=" + os.devnull, "-o", "HashKnownHosts=no",
             "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
             "-o", "KbdInteractiveAuthentication=no", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
             "-o", "ConnectTimeout=10", "-o", "HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512",
             "-l", "linxai-hostkey-probe", "--", server["host"], "true"],
            capture_output=True, timeout=30, creationflags=flags)
        return probe.read_text(encoding="ascii", errors="replace").splitlines()
    except (OSError, subprocess.SubprocessError):
        return []
    finally:
        try:
            probe.unlink()
        except OSError:
            pass


def scan_host_key(server, keyscan=None, keygen=None, run=subprocess.run, scratch=None):
    """Ask the server which host keys it offers, WITHOUT trusting any: a list of
    (key_type, fingerprint, known_hosts_line), best type first, or raise ConnectionError. The owner
    compares the fingerprint with one obtained another way before trusting."""
    server = store.validate(server)
    keyscan, keygen = keyscan or find_tool("ssh-keyscan"), keygen or find_tool("ssh-keygen")
    if not keyscan or not keygen:
        raise ConnectionError("The Windows OpenSSH tools ssh-keyscan and ssh-keygen were not found.")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    done = run([keyscan, "-T", "10", "-p", str(server["port"]), "-t", "ed25519,ecdsa,rsa", "--", server["host"]],
               capture_output=True, timeout=30, creationflags=flags)
    found = []
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    scratch_dir = Path(scratch or store.data_dir())
    if not any(len(l.split()) == 3 and l.split()[1] in KEY_TYPES for l in lines if not l.startswith("#")):
        lines = _probe_host_key(server, run, scratch_dir, flags)
    for line in lines:
        parts = line.split()
        if line.startswith("#") or len(parts) != 3 or parts[1] not in KEY_TYPES or not re.fullmatch(r"[A-Za-z0-9+/=]+", parts[2]):
            continue
        scratch_dir.mkdir(parents=True, exist_ok=True)
        probe = scratch_dir / "hostkey-probe.tmp"
        line = f"{host_pattern(server)} {parts[1]} {parts[2]}"
        try:
            probe.write_text(line + "\n", encoding="ascii")
            shown = run([keygen, "-l", "-f", str(probe)], capture_output=True, timeout=15, creationflags=flags)
        finally:
            try:
                probe.unlink()
            except OSError:
                pass
        match = _FINGERPRINT.match(shown.stdout.decode("utf-8", "replace").strip())
        if match:
            found.append((parts[1], match.group(1), line))
    if not found:
        raise ConnectionError("The server did not offer a host key that could be read. Check the address and port.")
    found.sort(key=lambda item: KEY_TYPES.index(item[0]))
    return found


def trust_host_key(line, known_hosts=None):
    """Append one scanned line to the app's own known_hosts file, after the owner accepted its fingerprint."""
    parts = line.split()
    if len(parts) != 3 or parts[1] not in KEY_TYPES or not re.fullmatch(r"[A-Za-z0-9+/=]+", parts[2]) \
            or not re.fullmatch(r"(\[[A-Za-z0-9.:-]+\]:\d+|[A-Za-z0-9.:-]+)", parts[0]):
        raise ValueError("Not a host key line")
    path = Path(known_hosts or store.known_hosts_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = path.read_text(encoding="ascii", errors="replace") if path.exists() else ""
    if line not in existing.splitlines():
        with open(path, "a", encoding="ascii") as stream:
            stream.write(("" if not existing or existing.endswith("\n") else "\n") + line + "\n")
    return path


if __name__ == "__main__":                              # `python -m ui.remote user@host` is not provided; see docs
    sys.exit("This module is used by ui.console.")
