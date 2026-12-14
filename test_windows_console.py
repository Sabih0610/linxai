"""Windows console: servers file, SSH transport against a fake bridge, host keys, admin wording, no password path.

Everything here is offline and runs on Windows or Linux: the transport is exercised with the REAL bridge
program (ui.remote.BRIDGE_SOURCE) started as a local subprocess in place of `ssh`, with a scripted
agent behind it. What these tests cannot show (a real sshd, a real Unix socket, polkit) is listed in
docs/WINDOWS_CONSOLE.md; scripts/console_session.py covers the real VM when it is available.
The Qt cases at the end run only with LINXAI_TEST_DESKTOP=1.
"""
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import zlib

from ui import remote, servers as store

ROOT = Path(__file__).resolve().parent
GOOD = {"name": "lab", "host": "127.0.0.1", "port": 2222, "user": "linxai", "key": r"C:\Users\me\.ssh\id_ed25519"}

FAKE_BRIDGE = r"""
import sys, time
sys.path.insert(0, {root!r})
from ui import remote
ns = {{"__name__": "bridge"}}
exec(remote.BRIDGE_SOURCE, ns)
def call(request, timeout):
    method = request["method"]
    if method == "slow":
        time.sleep(1.5); return {{"status": "ok", "result": {{"slow": True}}}}
    if method == "boom":
        return {{"status": "error", "reason": "ValueError: Unsupported API request or authority fields",
                "error": "ValueError", "message": "Unsupported API request or authority fields"}}
    if method == "missing":
        raise FileNotFoundError("agent socket absent")
    if method == "huge":
        return {{"status": "ok", "result": "x" * 300000}}
    return {{"status": "ok", "result": {{"echo": request}}}}
def report(source):
    return {{"core": {{"state": "ready", "detail": "agent answering " + repr(source)}}}} if source else None
ns["run"](sys.stdin.buffer, sys.stdout.buffer, call, report, 1000)
"""


def fake_launcher(argv_log=None, script=None):
    code = (script or FAKE_BRIDGE).format(root=str(ROOT))
    def launch(argv):
        if argv_log is not None:
            argv_log.append(argv)
        return subprocess.Popen([sys.executable, "-B", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    return launch


def stderr_launcher(text, delay=0.0):
    """A stand-in for ssh that says `text` on stderr and exits, as ssh does when it cannot connect."""
    code = f"import sys,time; time.sleep({delay}); sys.stderr.write({text!r}); sys.stderr.flush(); sys.exit(255)"
    return lambda argv: subprocess.Popen([sys.executable, "-B", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE)


class ServersFileTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name) / "servers.json"

    def test_good_record_round_trips_and_holds_no_secret(self):
        saved = store.save([GOOD, dict(GOOD, name="two", host="srv.example.com", source_dir="/opt/linxai")], self.path)
        self.assertEqual([s["name"] for s in saved], ["lab", "two"])
        servers, problems = store.load(self.path)
        self.assertEqual((len(servers), problems), (2, []))
        text = self.path.read_text().lower()
        for word in ("password", "passphrase", "secret", "token"):
            self.assertNotIn(word, text)
        self.assertEqual(set(servers[0]), {"name", "host", "port", "user", "key"})

    def test_a_record_carrying_a_password_is_refused_not_trimmed(self):
        for key in ("password", "ssh_password", "passphrase", "Secret", "api_token"):
            with self.assertRaises(store.ServerError, msg=key):
                store.validate(dict(GOOD, **{key: "x"}))
        with self.assertRaises(store.ServerError):
            store.save([dict(GOOD, password="x")], self.path)
        self.assertFalse(self.path.exists())

    def test_bad_fields_are_refused(self):
        bad = [dict(GOOD, host="-oProxyCommand=calc"), dict(GOOD, host="a b"), dict(GOOD, host="user@host"), dict(GOOD, host=""),
               dict(GOOD, user="-x"), dict(GOOD, user="a b"), dict(GOOD, user="root;id"), dict(GOOD, port=0), dict(GOOD, port=70000),
               dict(GOOD, port="22"), dict(GOOD, port=True), dict(GOOD, key=""), dict(GOOD, key="id.pub"), dict(GOOD, key="a\nb"),
               dict(GOOD, name=""), dict(GOOD, name="-x"), dict(GOOD, name="x" * 49), dict(GOOD, source_dir="relative"),
               dict(GOOD, source_dir="/a/../b"), dict(GOOD, source_dir="/a b"), dict(GOOD, extra=1), "text", None]
        for record in bad:
            with self.assertRaises(store.ServerError, msg=repr(record)):
                store.validate(record)

    def test_file_is_untrusted_bad_records_skipped_with_a_reason(self):
        self.path.write_text(json.dumps({"version": 1, "servers": [GOOD, dict(GOOD, name="evil", host="-oProxyCommand=x"),
                                                                    dict(GOOD, name="pw", password="x"), dict(GOOD), "junk"]}))
        servers, problems = store.load(self.path)
        self.assertEqual([s["name"] for s in servers], ["lab"])
        self.assertEqual(len(problems), 4)
        self.assertTrue(any("password" in p for p in problems) and any("same name" in p for p in problems))

    def test_damaged_or_foreign_files_use_nothing(self):
        for content in (b"{not json", b'{"version": 2, "servers": []}', b'[]', b"\xff\xfe", b"x" * 300000):
            self.path.write_bytes(content)
            servers, problems = store.load(self.path)
            self.assertEqual(servers, []); self.assertEqual(len(problems), 1)
        self.assertEqual(store.load(Path(self.dir.name) / "none.json"), ([], []))

    def test_duplicate_names_refused_on_save(self):
        with self.assertRaises(store.ServerError):
            store.save([GOOD, dict(GOOD, name="LAB")], self.path)


class SshCommandTests(unittest.TestCase):
    def argv(self, **extra):
        return remote.ssh_command(dict(GOOD, **extra), ssh="ssh", known_hosts=r"C:\Users\me\AppData\Roaming\LINxAI\known_hosts")

    def test_key_only_strict_no_forwarding(self):
        argv = self.argv()
        joined = " ".join(argv)
        for needed in ("BatchMode=yes", "StrictHostKeyChecking=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
                       "IdentitiesOnly=yes", "ClearAllForwardings=yes", "ForwardAgent=no", "-T"):
            self.assertIn(needed, joined)
        self.assertNotIn("StrictHostKeyChecking=no", joined)
        self.assertNotIn("UserKnownHostsFile=/dev/null", joined)
        self.assertIn("-i", argv); self.assertEqual(argv[argv.index("-p") + 1], "2222")
        self.assertEqual(argv[-2], "linxai@127.0.0.1"); self.assertEqual(argv[-3], "--")
        self.assertNotIn("-L", argv)                                  # no forwarded port: nothing new is opened anywhere

    def test_remote_command_is_short_and_carries_exactly_the_bridge(self):
        remote_command = self.argv()[-1]
        self.assertLess(len(remote_command), 6000)                    # Windows ssh.exe cuts a command line near 8 000
        self.assertNotIn('"', remote_command); self.assertNotIn("\n", remote_command)
        self.assertTrue(remote_command.startswith("python3 -I -B -c '" + remote.BRIDGE_LOADER + "' "))
        payload = remote_command.rsplit(" ", 1)[1]
        self.assertEqual(zlib.decompress(bytes.fromhex(payload)).decode(), remote.BRIDGE_SOURCE)

    def test_hostile_server_records_cannot_inject_options(self):
        for record in (dict(GOOD, host="-oProxyCommand=calc"), dict(GOOD, user="-oProxyCommand=x"), dict(GOOD, host="h;id")):
            with self.assertRaises(store.ServerError):
                remote.ssh_command(record)


class ClientTests(unittest.TestCase):
    def client(self, launcher=None, **server):
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        client = remote.RemoteAgentClient(dict(GOOD, **server), known_hosts=Path(self.dir.name) / "kh", launcher=launcher or fake_launcher())
        self.addCleanup(client.close)
        return client

    def test_connect_call_and_error_shapes(self):
        client = self.client()
        self.assertTrue(client.connect()); self.assertEqual(client.state, remote.CONNECTED)
        reply = client.call("status", x=1)
        self.assertEqual(reply["echo"], {"version": 1, "method": "status", "x": 1})
        with self.assertRaises(remote.RemoteAgentError) as caught:
            client.call("boom")
        self.assertIn("Unsupported API request", str(caught.exception))            # the window's optional() depends on this text
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual((caught.exception.kind, caught.exception.message), ("ValueError", "Unsupported API request or authority fields"))
        with self.assertRaises(remote.RemoteAgentError) as caught:
            client.call("missing")                                                  # agent socket absent on the server
        self.assertIn("FileNotFoundError", str(caught.exception))

    def test_a_slow_request_does_not_block_others(self):
        client = self.client(); client.connect()
        results = {}
        thread = threading.Thread(target=lambda: results.update(slow=client.call("slow")))
        thread.start(); time.sleep(0.2)
        started = time.monotonic()
        self.assertEqual(client.call("jobs")["echo"]["method"], "jobs")
        self.assertLess(time.monotonic() - started, 1.0)
        thread.join(5); self.assertEqual(results["slow"], {"slow": True})

    def test_oversized_reply_from_the_server_is_refused_not_buffered(self):
        client = self.client(); client.connect()
        with self.assertRaises(remote.RemoteAgentError):
            client.call("huge")                                                     # the bridge refuses a frame over the bound

    def test_lost_connection_then_working_reconnect(self):
        client = self.client(); client.connect()
        client.proc.kill()
        deadline = time.monotonic() + 5
        while client.state == remote.CONNECTED and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(client.state, remote.DISCONNECTED)
        self.assertTrue(client.problem)
        with self.assertRaises(ConnectionError):
            client.call("status")
        self.assertTrue(client.reconnect())
        self.assertEqual(client.call("status")["echo"]["method"], "status")

    def test_pending_call_is_released_when_the_link_drops(self):
        client = self.client(); client.connect()
        outcome = []
        def waiting():
            try: client.call("slow")
            except Exception as exc: outcome.append(type(exc).__name__)
        thread = threading.Thread(target=waiting); thread.start(); time.sleep(0.3)
        client.proc.kill(); thread.join(5)
        self.assertEqual(outcome, ["ConnectionError"])

    def test_readiness_uses_the_servers_folder_or_falls_back_to_the_agent(self):
        client = self.client(source_dir="/opt/linxai"); client.connect()
        self.assertEqual(client.readiness()["core"]["detail"], "agent answering '/opt/linxai'")
        client = self.client(); client.connect()
        self.assertEqual(client.readiness()["core"]["state"], "ready")

    def test_host_key_changed_is_refused_and_explained(self):
        text = ("@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@@@@@@@@\n"
                "Host key verification failed.\n")
        client = self.client(stderr_launcher(text))
        self.assertFalse(client.connect())
        self.assertEqual((client.state, client.reason), (remote.DISCONNECTED, remote.HOST_KEY_CHANGED))
        self.assertIn("refused", client.problem)
        self.assertFalse(Path(client.known_hosts).exists())                        # nothing was trusted behind the owner's back

    def test_unknown_host_key_and_other_ssh_failures_are_told_apart(self):
        cases = {"Host key verification failed.\n": remote.HOST_KEY_UNKNOWN,
                 "linxai@127.0.0.1: Permission denied (publickey).\n": remote.AUTH_FAILED,
                 "ssh: Could not resolve hostname nope: No such host is known.\n": remote.UNREACHABLE,
                 "ssh: connect to host 10.0.0.9 port 22: Connection refused\n": remote.UNREACHABLE,
                 "ssh: connect to host 10.0.0.9 port 22: Connection timed out\n": remote.UNREACHABLE,
                 "something odd\n": remote.FAILED}
        for text, reason in cases.items():
            client = self.client(stderr_launcher(text))
            self.assertFalse(client.connect(), text)
            self.assertEqual(client.reason, reason, text)

    def test_ssh_that_cannot_start_is_reported_in_words(self):
        def broken(argv): raise FileNotFoundError("ssh")
        client = self.client(broken)
        self.assertFalse(client.connect())
        self.assertIn("OpenSSH", client.problem)

    def test_server_output_is_untrusted(self):
        for payload in (struct.pack("!I", 5) + b'[1,2]', struct.pack("!I", 17) + b'{"a":1,"a":2,"b":3}'[:17],
                        struct.pack("!I", 9999999) + b"x", struct.pack("!I", 3) + b"{\xff}"):
            with self.assertRaises(Exception):
                remote.read_frame(io.BytesIO(payload))
        self.assertIsNone(remote.read_frame(io.BytesIO(b"")))
        with self.assertRaises(ValueError):
            remote.read_frame(io.BytesIO(struct.pack("!I", 12) + b'{"a":NaN,"b"'[:12]))

    def test_a_server_that_speaks_nonsense_instead_of_hello_is_not_connected(self):
        junk = "import sys,struct;d=b'{\"hello\":2}';sys.stdout.buffer.write(struct.pack('!I',len(d))+d);sys.stdout.flush();sys.stdin.read()"
        client = self.client(lambda argv: subprocess.Popen([sys.executable, "-c", junk], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                           stderr=subprocess.PIPE))
        self.assertFalse(client.connect()); self.assertEqual(client.state, remote.DISCONNECTED)


class BridgeProgramTests(unittest.TestCase):
    """The program that runs on the server, driven in-process with scripted streams."""
    def exec_bridge(self):
        namespace = {"__name__": "bridge"}
        exec(remote.BRIDGE_SOURCE, namespace)
        return namespace

    def run_frames(self, frames, call=None, report=None):
        ns = self.exec_bridge()
        stdin = io.BytesIO(b"".join(remote.encode(f) for f in frames))
        stdout = io.BytesIO()
        code = ns["run"](stdin, stdout, call or (lambda r, t: {"status": "ok", "result": r}), report or (lambda s: None), 1000)
        time.sleep(0.3)                                                           # worker threads write after the loop ends
        out, frames_out = io.BytesIO(stdout.getvalue()), []
        while (frame := remote.read_frame(out)) is not None:
            frames_out.append(frame)
        return code, frames_out

    def test_hello_then_one_reply_per_request(self):
        code, out = self.run_frames([{"id": 1, "op": "request", "timeout": 5, "request": {"version": 1, "method": "status"}}])
        self.assertEqual(code, 0)
        self.assertEqual(out[0], {"hello": 1, "uid": 1000})
        self.assertEqual(out[1], {"id": 1, "reply": {"status": "ok", "result": {"version": 1, "method": "status"}}})

    def test_malformed_requests_never_reach_the_agent(self):
        seen = []
        def call(request, timeout):
            seen.append(request); return {"status": "ok", "result": None}
        frames = [{"id": 1, "op": "request", "request": "text"}, {"id": 2, "op": "request", "request": {"method": 5}},
                  {"id": 3, "op": "shell", "cmd": "id"}, {"id": 4, "op": "request"}, {"id": True, "op": "request"}, {"op": "request"}]
        _, out = self.run_frames(frames, call)
        self.assertEqual(seen, [])
        errors = {f["id"]: f["bridge_error"] for f in out[1:]}
        self.assertEqual(sorted(errors), [1, 2, 3, 4])                              # frames without a usable id are dropped
        self.assertIn("unknown operation", errors[3])

    def test_timeout_is_clamped_and_exceptions_become_bridge_errors(self):
        got = []
        def call(request, timeout):
            got.append(timeout)
            if request["method"] == "bad": raise PermissionError("Untrusted application socket")
            return {"status": "ok", "result": 1}
        _, out = self.run_frames([{"id": 1, "op": "request", "timeout": 99999, "request": {"method": "a"}},
                                  {"id": 2, "op": "request", "timeout": -4, "request": {"method": "b"}},
                                  {"id": 3, "op": "request", "timeout": "x", "request": {"method": "bad"}}], call)
        self.assertEqual(sorted(got), [1, 40, 200])
        self.assertEqual([f for f in out if f.get("id") == 3][0]["bridge_error"], "PermissionError: Untrusted application socket")

    def test_oversized_inbound_frame_ends_the_bridge(self):
        ns = self.exec_bridge()
        with self.assertRaises(ValueError):
            ns["run"](io.BytesIO(struct.pack("!I", 10 ** 7) + b"x"), io.BytesIO(), lambda r, t: None, lambda s: None, 1)

    def test_bridge_adds_no_authority_it_is_only_a_relay(self):
        source = remote.BRIDGE_SOURCE
        for forbidden in ("subprocess", "os.system", "os.exec", "Popen", "sudo", "pkexec", "pkcheck", "pkttyagent", "getpass", "AF_INET", "bind("):
            self.assertNotIn(forbidden, source)
        self.assertIn("SO_PEERCRED", source)                                        # the local client's own peer check is kept

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs AF_UNIX peer credentials (Linux)")
    def test_real_socket_relay_checks_ownership(self):
        import socket
        ns = self.exec_bridge()
        home = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, home, True)   # the socket and its folder never outlive the test
        folder = os.path.join(home, ".linxai"); os.mkdir(folder, 0o700)
        path = os.path.join(folder, "agent.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); self.addCleanup(server.close)
        server.bind(path); os.chmod(path, 0o600); server.listen(1)
        def serve():
            conn, _ = server.accept()
            with conn:
                size, = struct.unpack("!I", conn.recv(4)); request = json.loads(conn.recv(size))
                data = json.dumps({"status": "ok", "result": request["method"]}).encode()
                conn.sendall(struct.pack("!I", len(data)) + data)
        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(ns["agent_call"]({"version": 1, "method": "status"}, 5, home, os.getuid()), {"status": "ok", "result": "status"})
        os.chmod(path, 0o666)
        with self.assertRaises(PermissionError):
            ns["agent_call"]({"version": 1, "method": "status"}, 5, home, os.getuid())


class HostKeyTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        self.hosts = Path(self.dir.name) / "known_hosts"

    def test_scan_never_trusts_and_shows_fingerprints_best_type_first(self):
        keyscan_out = (b"# 127.0.0.1:2222 SSH-2.0-OpenSSH\n[127.0.0.1]:2222 ssh-rsa AAAArsa\n"
                       b"[127.0.0.1]:2222 ssh-ed25519 AAAAed\nbad line\n[127.0.0.1]:2222 ssh-dss AAAA\n")
        def run(argv, **kwargs):
            if "ssh-keyscan" in argv[0]:
                return subprocess.CompletedProcess(argv, 0, keyscan_out, b"")
            line = Path(argv[-1]).read_text()
            kind = line.split()[1]
            return subprocess.CompletedProcess(argv, 0, f"256 SHA256:abc{kind.replace('-', '')} no comment ({'ED25519' if 'ed' in kind else 'RSA'})\n".encode(), b"")
        keys = remote.scan_host_key(dict(GOOD), keyscan="ssh-keyscan", keygen="ssh-keygen", run=run, scratch=self.dir.name)
        self.assertEqual([k[0] for k in keys], ["ssh-ed25519", "ssh-rsa"])
        self.assertTrue(keys[0][1].startswith("SHA256:"))
        self.assertFalse(self.hosts.exists())

    def test_scan_falls_back_to_ssh_when_keyscan_offers_nothing_and_offers_no_credential(self):
        # Windows OpenSSH 9.5: ssh-keyscan stops with "choose_kex: unsupported KEX method" and prints no key.
        seen = {}
        def run(argv, **kwargs):
            if "ssh-keyscan" in argv[0]:
                return subprocess.CompletedProcess(argv, 0, b"# 127.0.0.1:2222 SSH-2.0-OpenSSH\n", b"choose_kex: unsupported KEX method\n")
            if "ssh-keygen" in argv[0]:
                return subprocess.CompletedProcess(argv, 0, b"256 SHA256:abcED no comment (ED25519)\n", b"")
            seen["argv"] = argv
            target = next(a for a in argv if a.startswith("UserKnownHostsFile=")).split("=", 1)[1]
            Path(target).write_text("[127.0.0.1]:2222 ssh-ed25519 AAAAed\n")
            return subprocess.CompletedProcess(argv, 255, b"", b"Permission denied\n")
        find = remote.find_tool
        remote.find_tool = lambda name: name
        self.addCleanup(setattr, remote, "find_tool", find)
        keys = remote.scan_host_key(dict(GOOD), keyscan="ssh-keyscan", keygen="ssh-keygen", run=run, scratch=self.dir.name)
        self.assertEqual(keys, [("ssh-ed25519", "SHA256:abcED", "[127.0.0.1]:2222 ssh-ed25519 AAAAed")])
        argv = seen["argv"]
        for option in ("PreferredAuthentications=none", "PubkeyAuthentication=no", "PasswordAuthentication=no", "IdentityAgent=none", "BatchMode=yes"):
            self.assertIn(option, argv)
        self.assertNotIn("-i", argv)                                   # the owner's key is never offered to an untrusted server
        self.assertNotIn(GOOD["user"], argv)                           # nor the account name
        self.assertFalse(self.hosts.exists())                          # nothing is trusted by scanning
        self.assertEqual([p.name for p in Path(self.dir.name).iterdir() if p.name.startswith("hostkey")], [])   # throwaway file removed

    def test_trusting_writes_only_a_well_formed_line_once(self):
        line = "[127.0.0.1]:2222 ssh-ed25519 AAAAC3Nza+/="
        remote.trust_host_key(line, self.hosts); remote.trust_host_key(line, self.hosts)
        self.assertEqual(self.hosts.read_text().splitlines(), [line])
        for bad in ("h ssh-ed25519 AAAA\nother ssh-rsa BBBB", "h ssh-ed25519", "h evil-type AAAA", "h ssh-rsa AA AA", "*.example.com ssh-rsa AAAA",
                    "h,evil ssh-rsa AAAA", "@cert-authority h ssh-rsa AAAA"):
            with self.assertRaises(ValueError, msg=bad):
                remote.trust_host_key(bad, self.hosts)
        self.assertEqual(len(self.hosts.read_text().splitlines()), 1)

    def test_default_port_pattern(self):
        self.assertEqual(remote.host_pattern(dict(GOOD, port=22)), "127.0.0.1")
        self.assertEqual(remote.host_pattern(dict(GOOD, port=2222)), "[127.0.0.1]:2222")


class ConsoleControllerTests(unittest.TestCase):
    """First-connection flow: unknown key -> fingerprint question -> trust -> connect; changed key -> refuse."""
    def setUp(self):
        from ui.console import Console
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        base = Path(self.dir.name)
        self.hosts = base / "known_hosts"
        def launcher(argv):
            # the stand-in for ssh enforces StrictHostKeyChecking: it connects only when the host key is already trusted
            if self.hosts.exists() and "ssh-ed25519 AAAAkey" in self.hosts.read_text():
                return fake_launcher()(argv)
            return stderr_launcher(self.refusal)(argv)
        self.refusal = "Host key verification failed.\n"
        self.console = Console(known_hosts=self.hosts, servers_file=base / "s.json", state_file=base / "state.json", launcher=launcher)
        self.addCleanup(self.console.close)
        self.line = "[127.0.0.1]:2222 ssh-ed25519 AAAAkey"
        self._scan = remote.scan_host_key
        remote.scan_host_key = lambda server, **kw: [("ssh-ed25519", "SHA256:fingerprint", self.line)]
        self.addCleanup(setattr, remote, "scan_host_key", self._scan)

    def test_declined_fingerprint_trusts_nothing(self):
        asked = []
        self.console.confirm_host_key = lambda server, keys: (asked.append(keys), False)[1]
        self.assertEqual(self.console.activate(GOOD), remote.DISCONNECTED)
        self.assertEqual(len(asked), 1); self.assertEqual(asked[0][0][1], "SHA256:fingerprint")
        self.assertFalse(self.hosts.exists())

    def test_accepted_fingerprint_is_stored_then_connects_and_is_not_asked_again(self):
        asked = []
        self.console.confirm_host_key = lambda server, keys: (asked.append(1), True)[1]
        self.assertEqual(self.console.activate(GOOD), remote.CONNECTED)
        self.assertEqual(self.hosts.read_text().strip(), self.line)
        self.assertEqual(self.console.call("status")["echo"]["method"], "status")
        self.console.close()
        self.assertEqual(self.console.activate(GOOD), remote.CONNECTED)
        self.assertEqual(len(asked), 1)

    def test_activate_never_touches_a_widget_from_its_worker_thread(self):
        """Regression (14 Dec 2026): activate() ran setWindowTitle on the window from its worker thread, which hung the
        real Windows window ("not responding", ssh never started). It must only call the title hook."""
        class Widget:
            def setWindowTitle(self, text): raise AssertionError("widget touched from activate()")
        titles = []
        self.console.window = Widget()
        self.console.set_title = titles.append
        self.console.confirm_host_key = lambda server, keys: True
        self.assertEqual(self.console.activate(GOOD), remote.CONNECTED)
        self.assertEqual(titles, ["LINxAI Console \u2014 " + GOOD["name"]])

    def test_changed_host_key_is_refused_without_asking(self):
        self.refusal = "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.\n"
        asked = []
        self.console.confirm_host_key = lambda server, keys: (asked.append(1), True)[1]
        self.assertEqual(self.console.activate(GOOD), remote.DISCONNECTED)
        self.assertEqual((asked, self.console.client.reason), ([], remote.HOST_KEY_CHANGED))
        self.assertFalse(self.hosts.exists())

    def test_no_server_chosen_is_a_clear_connection_error(self):
        with self.assertRaises(ConnectionError):
            self.console.call("status")

    def test_remembers_the_active_server_by_name_only(self):
        self.console.confirm_host_key = lambda server, keys: True
        self.console.save([GOOD]); self.console.activate(GOOD)
        self.assertEqual(json.loads(self.console.state_file.read_text()), {"active": "lab"})
        self.assertEqual(self.console.last_active()["name"], "lab")


class NoPasswordPathTests(unittest.TestCase):
    """Brief rule: never type, store, log or forward a password; never a route that skips polkit."""
    FILES = ("ui/remote.py", "ui/console.py", "ui/console_gui.py", "ui/servers.py")

    def test_no_password_prompt_input_or_helper_exists_in_the_console(self):
        for name in self.FILES:
            text = (ROOT / name).read_text(encoding="utf-8")
            for forbidden in ("getpass", "EchoMode", "askpass", "ASKPASS", "sshpass", "pexpect", "paramiko", "StrictHostKeyChecking=no",
                              "UserKnownHostsFile=/dev/null", "pkexec", "sudo ", "setPasswordMode"):
                self.assertNotIn(forbidden, text, f"{name}: {forbidden}")
            for line in text.splitlines():
                if "password" in line.lower() and "QLineEdit" in line:
                    self.fail(f"{name}: a password input: {line}")

    def test_ssh_can_only_be_answered_with_frames_and_never_prompts(self):
        sent = []
        class Pipe:
            def write(self, data): sent.append(bytes(data))
            def flush(self): pass
            def close(self): pass
        class Proc:
            stdin, stdout, stderr = Pipe(), io.BytesIO(remote.encode({"hello": 1, "uid": 1})), io.BytesIO()
            def kill(self): pass
        argv_seen = []
        client = remote.RemoteAgentClient(GOOD, known_hosts="kh", launcher=lambda argv: (argv_seen.append(argv), Proc())[1])
        client.state = remote.CONNECTED; client.proc = Proc()
        try:
            with unittest.mock.patch.object(remote, "DEFAULT_TIMEOUT", -9.9):      # nobody answers: give up after 0.1 s
                client.call("status", password="hunter2")                 # a field the window never sends; still only a frame
        except TimeoutError:
            pass
        self.assertTrue(sent)
        client.close()
        for chunk in sent:
            size, = struct.unpack("!I", chunk[:4])
            frame = json.loads(chunk[4:4 + size])
            self.assertEqual(set(frame) - {"id", "op", "timeout", "request"}, set())    # frames only: nothing is typed into ssh itself
        options = " ".join(remote.ssh_options(GOOD, "kh"))
        self.assertIn("BatchMode=yes", options); self.assertIn("-T", options)

    def test_servers_file_has_no_place_for_a_password(self):
        self.assertFalse(any("pass" in field or "secret" in field for field in store.FIELDS))

    def test_admin_wording_is_plain_and_does_not_promise_a_prompt_here(self):
        note = remote.ADMIN_NOTE
        self.assertIn("This needs administrator approval on the server", note)
        self.assertIn("never asks for or sees a server password", note)
        self.assertNotIn("Your computer will ask for your password", note)


DESKTOP = os.environ.get("LINXAI_TEST_DESKTOP") == "1"


@unittest.skipUnless(DESKTOP, "opt in for installed Qt desktop tests")
class ConsoleWindowTests(unittest.TestCase):
    def open(self, chrome=None, agent=None):
        from PySide6.QtWidgets import QApplication
        from tests.test_desktop import Agent, READY
        from ui.desktop import build_window
        self.app = QApplication.instance() or QApplication([])
        agent = agent or Agent()
        if chrome is not None:
            agent.chrome = chrome
        window = build_window(agent, None, readiness=lambda: READY)
        self.addCleanup(self.close, window)
        self.pump(lambda: window.connected is not None)
        return window, agent

    def close(self, window):
        window.timer.stop(); window.clock.stop()
        window.pool.waitForDone(3000); self.app.processEvents(); window.close()

    def test_servers_dialog_closes_and_keeps_qdialog_methods(self):
        # 13 Dec 2026: an attribute named `done` hid QDialog.done, so Close (and every accept/reject) raised TypeError.
        from PySide6.QtWidgets import QApplication, QDialog
        from types import SimpleNamespace
        from ui import console_gui
        self.app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "servers.json"
            console = SimpleNamespace(servers=[], problems=[], client=None, known_hosts=Path(folder) / "known_hosts")
            try:
                dialog = console_gui.ServersDialog(console)
            except AttributeError as exc:
                self.skipTest(f"the dialog needs more of the console than this stand-in has ({exc})")
            for name in ("done", "accept", "reject", "close", "open", "exec", "show", "result"):
                self.assertNotIn(name, vars(dialog), name)             # no instance attribute may hide a QDialog member
            dialog.show(); self.app.processEvents()
            dialog.accept(); self.app.processEvents()
            self.assertEqual(dialog.result(), QDialog.DialogCode.Accepted)
            self.assertFalse(dialog.isVisible())

    def pump(self, predicate=lambda: False, seconds=3):
        end = time.monotonic() + seconds
        while not predicate() and time.monotonic() < end:
            self.app.processEvents(); time.sleep(0.01)
        return predicate()

    class FakeChrome:
        admin_note = remote.ADMIN_NOTE
        def __init__(self): self.up, self.reconnects, self.opened = True, 0, 0
        def label(self): return "lab (linxai@127.0.0.1)"
        def state(self): return "connected" if self.up else "disconnected"
        def problem(self): return "The connection to the server was lost."
        def reconnect(self): self.reconnects += 1; self.up = True; return "connected"
        def open_servers(self, parent): self.opened += 1

    def test_local_window_is_unchanged(self):
        window, _ = self.open()
        self.assertIsNone(window.server_label)
        self.assertIsNone(window.reconnect_button)

    def test_strip_names_the_server_and_offers_reconnect_when_it_drops(self):
        chrome = self.FakeChrome()
        window, _ = self.open(chrome)
        self.assertIn("lab (linxai@127.0.0.1)", window.server_label.text()); self.assertTrue(window.server_label.text().endswith("connected"))
        self.assertFalse(window.reconnect_button.isVisibleTo(window))
        chrome.up = False
        window.show_strip()
        self.assertTrue(window.server_label.text().endswith("disconnected"))
        self.assertTrue(window.reconnect_button.isVisibleTo(window))
        window.reconnect_button.click()
        self.assertTrue(self.pump(lambda: chrome.reconnects == 1))
        self.assertTrue(self.pump(lambda: window.reconnect_button.isEnabled() and not window.reconnect_button.isVisibleTo(window)))
        window.servers_button.click(); self.assertEqual(chrome.opened, 1)

    def test_disconnected_banner_says_why_in_words(self):
        chrome = self.FakeChrome()
        agent = None
        from tests.test_desktop import Agent
        agent = Agent(jobs=lambda **f: (_ for _ in ()).throw(ConnectionError("down")))
        chrome.up = False
        window, _ = self.open(chrome, agent)
        self.assertTrue(self.pump(lambda: window.connected is False))
        self.assertIn("connection to the server was lost", window.last_error)

    def test_admin_card_says_approval_happens_on_the_server_not_here(self):
        window, agent = self.open(self.FakeChrome())
        window.input.setText("restart nginx"); window.plan_button.click()
        self.pump(lambda: window.pending_chat is None)
        card = window.active
        self.assertIsNotNone(card)
        text = card.plain()
        self.assertIn("This needs administrator approval on the server", text)
        self.assertNotIn("Your computer will ask for your password", text)
        self.assertIn("Risk: High.", text)

    def test_local_admin_card_wording_is_unchanged(self):
        window, _ = self.open()
        window.input.setText("restart nginx"); window.plan_button.click()
        self.pump(lambda: window.pending_chat is None)
        self.assertIn("Password needed: Yes. Your computer will ask for your password", window.active.plain())


if __name__ == "__main__":
    unittest.main()
