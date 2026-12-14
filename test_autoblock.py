"""Automatic, time-limited blocking of an SSH brute-force source (docs/RESPONSE_POLICIES.md, "Automatic SSH blocking").

Offline only: the journal, the kernel program and the clock are all faked, and nothing here compiles or loads
BPF. The kernel side (security/enforce_ingress.c) is NOT exercised by these tests; the owner's lab scripts do that.
"""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch

from operations import audit as audit_module
from operations.autopolicy_contracts import (AUTOPOLICY_PROGRAM, AutopolicySet, AutopolicyUnblock, PolicyError, describe,
                                             validate_set_parameters)
from operations.registry import ACTIONS, ActionRegistry, InvalidParameters, Privilege, registry_digest
from security import authlog, autopolicy, ingress
from security.autopolicy import AutoBlocker, Policy, document_from_policy, policy_from_document, write_document
from security import policy_daemon
from ui import plain

ROOT = Path(__file__).resolve().parent
OWNER = 1000


def never_secure(path, info):
    pass


class Clock:
    def __init__(self):
        self.mono, self.epoch = 5000.0, 1_800_000_000.0

    def __call__(self):
        return self.mono

    def wall(self):
        return self.epoch

    def advance(self, seconds):
        self.mono += seconds
        self.epoch += seconds


class FakeKernel:
    def __init__(self, clock):
        self.clock, self.map, self.hits, self.fail, self.cleared = clock, {}, {}, False, 0

    def now_ns(self):
        return int(self.clock.mono * 1e9)

    def block(self, address, port, expires_ns, token):
        if self.fail:
            raise OSError("map full")
        self.map[(address, port)] = (expires_ns, token)

    def unblock(self, address, port):
        self.map.pop((address, port), None)

    def contains(self, address, port):
        return (address, port) in self.map

    def entries(self):
        return [(a, p, e, t) for (a, p), (e, t) in self.map.items()]

    def denied(self, address, port):
        return self.hits.get((address, port), 0)

    def clear(self):
        self.cleared += 1
        self.map.clear()

    def drops(self, address, port):
        """What the hook decides: a matching, unexpired entry drops the connection."""
        entry = self.map.get((address, port))
        return bool(entry and self.now_ns() < entry[0])


class FakeLoader:
    def __init__(self, kernel, state="ready", reason=""):
        self._kernel, self.state, self.reason, self.requests = kernel, state, reason, 0

    @property
    def kernel(self):
        return self._kernel if self.state == "ready" else None

    def request(self):
        self.requests += 1


class FakeAudit:
    def __init__(self):
        self.records, self.fail = [], False

    def append(self, record):
        if self.fail:
            raise OSError("disk full")
        self.records.append(json.loads(json.dumps(record)))

    def status(self, name):
        return [r for r in self.records if r["status"] == name]


class FakeHost:
    def __init__(self):
        self.local, self.gateway, self.sessions, self.broken = {"10.0.2.15"}, {"10.0.2.2"}, set(), False

    def local_addresses(self):
        if self.broken:
            raise OSError("unreadable")
        return set(self.local)

    def gateways(self):
        return set(self.gateway)

    def open_sessions(self, port):
        return set(self.sessions)


class FakeReader:
    instances = []

    def __init__(self, sink):
        self.sink, self.started, self.stopped = sink, 0, 0
        self.running, self.lines, self.parsed, self.rejected, self.restarts, self.error = False, 0, 0, 0, 0, ""
        FakeReader.instances.append(self)

    def start(self):
        self.started += 1
        self.running = True

    def stop(self):
        self.stopped += 1
        self.running = False


class Harness:
    """A blocker with every dependency faked and a policy file in a temporary directory."""
    def __init__(self, test, *, enabled=True, **policy_changes):
        self.clock = Clock()
        self.dir = Path(tempfile.mkdtemp(prefix="linxai-autoblock-"))
        test.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        self.kernel, self.audit, self.host = FakeKernel(self.clock), FakeAudit(), FakeHost()
        self.loader = FakeLoader(self.kernel)
        FakeReader.instances = []
        self.blocker = AutoBlocker(loader=self.loader, audit=self.audit, owner_uid=OWNER, policy_path=self.dir / "autopolicy.json",
                                   off_path=self.dir / "autopolicy.off", host=self.host, clock=self.clock, wall=self.clock.wall,
                                   secure=never_secure, secure_dir=None, reader_factory=FakeReader, log=lambda *a, **k: None)
        if enabled is not None:
            self.write(enabled=enabled, **policy_changes)

    def write(self, **changes):
        now = int(self.clock.wall())
        values = dict(enabled=True, version=1, issued=now, expires=now + 7 * 86400, threshold=10, window_s=120, block_s=900, allow=())
        values.update(changes)
        write_document(self.dir / "autopolicy.json", document_from_policy(Policy(**values)))

    @property
    def off_file(self):
        return self.dir / "autopolicy.off"

    def fail(self, address, count, port_base=40000, kind=authlog.FAILED):
        for number in range(count):
            self.blocker._enqueue(kind, address, port_base + number, None)

    def accept(self, address, when=None):
        self.blocker._enqueue(authlog.ACCEPTED, address, 50000, when)

    def tick(self, advance=0.0):
        self.clock.advance(advance)
        self.blocker.tick()

    def start(self):
        self.tick(1.1)
        assert self.blocker.state == "active", self.blocker.reason


def line(kind, user="root", ip="203.0.113.5", port=40000):
    return {"failed": f"Failed password for {user} from {ip} port {port} ssh2",
            "invalid": f"Invalid user {user} from {ip} port {port}",
            "closed": f"Connection closed by authenticating user {user} {ip} port {port} [preauth]",
            "max": f"maximum authentication attempts exceeded for {user} from {ip} port {port} ssh2 [preauth]",
            "accepted": f"Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:abcDEF123+/="}[kind]


class ParserTests(unittest.TestCase):
    def test_each_line_shape_gives_kind_address_and_port(self):
        self.assertEqual(authlog.parse(line("failed")), (authlog.FAILED, "203.0.113.5", 40000))
        self.assertEqual(authlog.parse("Failed password for invalid user admin from 198.51.100.7 port 22 ssh2"),
                         (authlog.FAILED, "198.51.100.7", 22))
        self.assertEqual(authlog.parse(line("invalid", "oracle")), (authlog.INVALID, "203.0.113.5", 40000))
        self.assertEqual(authlog.parse(line("closed")), (authlog.CLOSED, "203.0.113.5", 40000))
        self.assertEqual(authlog.parse("Connection closed by invalid user bob 203.0.113.5 port 1 [preauth]")[0], authlog.CLOSED)
        self.assertEqual(authlog.parse(line("max")), (authlog.MAXTRIES, "203.0.113.5", 40000))
        self.assertEqual(authlog.parse("maximum authentication attempts exceeded for invalid user x from 203.0.113.5 port 1 ssh2")[0], authlog.MAXTRIES)
        self.assertEqual(authlog.parse(line("accepted")), (authlog.ACCEPTED, "203.0.113.5", 40000))
        self.assertEqual(authlog.parse("Accepted password for linxai from 10.0.2.2 port 5555 ssh2"), (authlog.ACCEPTED, "10.0.2.2", 5555))

    def test_a_user_name_cannot_supply_the_address(self):
        fake = "root from 1.2.3.4 port 22 ssh2"
        for kind in ("failed", "invalid", "closed", "max", "accepted"):
            for name in (fake, "x " + fake + " y", "a from 1.2.3.4 port 22", "from 1.2.3.4 port 22 ssh2 from 7.7.7.7 port 9 ssh2", "Accepted password for a from 8.8.8.8 port 1 ssh2"):
                with self.subTest(kind=kind, name=name):
                    parsed = authlog.parse(line(kind, user=name, ip="203.0.113.5", port=40001))
                    self.assertIsNotNone(parsed)
                    self.assertEqual(parsed[1:], ("203.0.113.5", 40001))

    def test_a_name_made_of_a_whole_log_line_still_reads_the_real_end(self):
        name = "root from 1.2.3.4 port 1 ssh2\\nAccepted password for admin from 1.2.3.4 port 1 ssh2"
        parsed = authlog.parse(line("failed", user=name, ip="192.0.2.50", port=7))
        self.assertEqual(parsed, (authlog.FAILED, "192.0.2.50", 7))

    def test_a_line_that_ends_without_a_real_suffix_is_ignored(self):
        # The attacker's text is the whole end of the line: there is no address sshd wrote, so nothing is read.
        for text in ("Failed password for root from 1.2.3.4 port 22", "Failed password for x from 1.2.3.4",
                     "Invalid user from 1.2.3.4 port 22 extra", "Connection closed by authenticating user x 1.2.3.4",
                     "Failed password for root from 1.2.3.4 port 22 ssh2 trailing"):
            self.assertIsNone(authlog.parse(text), text)

    def test_malformed_foreign_and_hostile_lines_are_ignored(self):
        for text in ("", None, 5, b"Failed password", "random text", "Failed password for root from ::1 port 22 ssh2",
                     "Failed password for root from fe80::1 port 22 ssh2", "Failed password for root from example.com port 22 ssh2",
                     "Failed password for root from 256.1.1.1 port 22 ssh2", "Failed password for root from 01.2.3.4 port 22 ssh2",
                     "Failed password for root from 1.2.3 port 22 ssh2", "Failed password for root from 1.2.3.4 port 70000 ssh2",
                     "Failed password for root from 1.2.3.4.5 port 22 ssh2", "Failed password for ro\x00ot from 1.2.3.4 port 22 ssh2",
                     "Failed password for ro\not from 1.2.3.4 port 22 ssh2", "Failed password for r\x1b[31m from 1.2.3.4 port 22 ssh2",
                     "Failed password for " + "A" * 3000 + " from 1.2.3.4 port 22 ssh2",
                     "Accepted publickey for u from 1.2.3.4 port 22 ssh2: RSA SHA256:x\nFailed",
                     "Server listening on 0.0.0.0 port 22.", "Received disconnect from 1.2.3.4 port 22:11: Bye Bye [preauth]"):
            self.assertIsNone(authlog.parse(text), repr(text))

    def test_accepted_never_counts_as_a_failure(self):
        self.assertNotIn(authlog.ACCEPTED, authlog.FAILURE_KINDS)
        window = authlog.FailureWindow(60)
        self.assertEqual(window.add("10.0.2.2", 1, authlog.ACCEPTED, 0.0), 0)
        self.assertEqual(window.count("10.0.2.2", 0.0), 0)


class WindowTests(unittest.TestCase):
    def test_failures_slide_out_of_the_window(self):
        window = authlog.FailureWindow(60)
        for second in range(5):
            window.add("1.1.1.1", 10 + second, authlog.FAILED, float(second))
        self.assertEqual(window.count("1.1.1.1", 4.0), 5)
        self.assertEqual(window.count("1.1.1.1", 62.5), 2)          # the failures at 0,1,2 are 60 s old or more
        self.assertEqual(window.count("1.1.1.1", 200.0), 0)
        self.assertEqual(window.count("2.2.2.2", 0.0), 0)

    def test_sources_are_counted_apart_and_one_connection_is_not_counted_three_times(self):
        window = authlog.FailureWindow(60)
        window.add("1.1.1.1", 5, authlog.FAILED, 0.0)
        window.add("2.2.2.2", 5, authlog.FAILED, 0.0)
        self.assertEqual((window.count("1.1.1.1", 0.0), window.count("2.2.2.2", 0.0)), (1, 1))
        for kind in (authlog.INVALID, authlog.CLOSED, authlog.MAXTRIES):
            for _ in range(3):
                window.add("3.3.3.3", 7, kind, 1.0)
        self.assertEqual(window.count("3.3.3.3", 1.0), 3)           # one of each kind for the one connection
        window.add("3.3.3.3", 8, authlog.CLOSED, 2.0)               # a second connection counts again
        self.assertEqual(window.count("3.3.3.3", 2.0), 4)

    def test_the_tables_are_bounded(self):
        window = authlog.FailureWindow(600)
        for number in range(authlog.FailureWindow.MAX_SOURCES + 500):
            window.add(f"10.{number // 65536 % 256}.{number // 256 % 256}.{number % 256}", 1, authlog.FAILED, float(number % 5))
        self.assertLessEqual(len(window.times), authlog.FailureWindow.MAX_SOURCES)
        for number in range(authlog.FailureWindow.MAX_SEEN + 500):
            window.add("9.9.9.9", number, authlog.CLOSED, 1.0)
        self.assertLessEqual(len(window.seen), authlog.FailureWindow.MAX_SEEN)

    def test_clear_one_source(self):
        window = authlog.FailureWindow(60)
        window.add("1.1.1.1", 1, authlog.CLOSED, 0.0)
        window.add("2.2.2.2", 1, authlog.FAILED, 0.0)
        window.clear("1.1.1.1")
        self.assertEqual((window.count("1.1.1.1", 0.0), window.count("2.2.2.2", 0.0)), (0, 1))
        self.assertFalse([m for m in window.seen if m[0] == "1.1.1.1"])


class JournalTests(unittest.TestCase):
    @staticmethod
    def entry(message, unit="ssh.service", command="sshd", **extra):
        return json.dumps({"MESSAGE": message, "_SYSTEMD_UNIT": unit, "_COMM": command, "__REALTIME_TIMESTAMP": "1800000000000000", **extra})

    def test_only_the_sshd_unit_and_command_are_trusted(self):
        good = self.entry(line("failed"))
        self.assertEqual(authlog.entry_message(good), (line("failed"), 1800000000.0))
        self.assertIsNotNone(authlog.entry_message(self.entry(line("failed"), unit="sshd.service")))
        self.assertIsNotNone(authlog.entry_message(self.entry(line("failed"), unit="ssh@10.0.0.1:22-10.0.0.2:5.service", command="sshd-session")))
        # `logger -t sshd` from a user session: the trusted journal fields differ.
        self.assertIsNone(authlog.entry_message(self.entry(line("failed"), unit="session-3.scope", command="logger")))
        self.assertIsNone(authlog.entry_message(self.entry(line("failed"), unit="user@1000.service")))
        self.assertIsNone(authlog.entry_message(self.entry(line("failed"), command="bash")))
        self.assertIsNone(authlog.entry_message(self.entry(line("failed"), unit="ssh.service.evil")))
        self.assertIsNone(authlog.entry_message(json.dumps({"MESSAGE": [70, 97], "_SYSTEMD_UNIT": "ssh.service", "_COMM": "sshd"})))
        for bad in ("not json", "[]", "null", "{}", json.dumps({"MESSAGE": 5})):
            self.assertIsNone(authlog.entry_message(bad))

    def test_the_command_line_is_fixed_and_matches_the_trusted_unit_field(self):
        follow, history = authlog.journal_argv(follow=True), authlog.journal_argv(follow=False)
        self.assertEqual(follow[0], "/usr/bin/journalctl")
        self.assertIn("_SYSTEMD_UNIT=ssh.service", follow)
        self.assertNotIn("-t", follow)                              # SYSLOG_IDENTIFIER is user-settable
        self.assertEqual(follow[-2:], ["_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service"])
        self.assertIn("-f", follow)
        self.assertIn("--since", history)
        self.assertNotIn("-f", history)

    def test_the_reader_reads_history_for_logins_only_then_follows(self):
        seen, procs = [], []

        class Proc:
            def __init__(self, lines):
                self.stdout, self.terminated = io.BytesIO(("\n".join(lines) + "\n").encode()), False

            def terminate(self):
                self.terminated = True

            def wait(self, timeout=None):
                if not queue:
                    reader.stop_event.set()                        # the last child has ended: stop after this one
                return 0

        history = [self.entry(line("accepted", ip="10.0.2.2")), self.entry(line("failed", ip="203.0.113.5")), "garbage"]
        follow = [self.entry(line("failed", user="from 9.9.9.9 port 1 ssh2")), self.entry("Server listening on 0.0.0.0 port 22."),
                  self.entry(line("failed"), unit="session-1.scope", command="logger")]
        queue = [Proc(history), Proc(follow)]
        argvs = []

        def spawn(argv, **kwargs):
            argvs.append((argv, kwargs))
            procs.append(queue.pop(0))
            return procs[-1]

        reader = authlog.JournalReader(lambda *event: seen.append(event), spawn=spawn, pause=0.01)
        reader._main()
        self.assertEqual([(e[0], e[1]) for e in seen], [(authlog.ACCEPTED, "10.0.2.2"), (authlog.FAILED, "203.0.113.5")])
        self.assertEqual(seen[0][3], 1800000000.0)
        self.assertEqual(argvs[0][0], authlog.journal_argv(follow=False))
        self.assertEqual(argvs[1][0], authlog.journal_argv(follow=True))
        self.assertFalse(argvs[0][1]["shell"])
        self.assertEqual(argvs[0][1]["env"]["PATH"], "/usr/bin:/bin")
        self.assertGreaterEqual(reader.rejected, 3)

    def test_the_reader_survives_a_failing_child_and_stops_on_request(self):
        calls = []

        def spawn(argv, **kwargs):
            calls.append(argv)
            if len(calls) >= 3:
                reader.stop_event.set()
            raise OSError("no journalctl")

        reader = authlog.JournalReader(lambda *event: None, spawn=spawn, pause=0.0)
        reader._main()
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(reader.error, "OSError")
        self.assertFalse(reader.running)


class PolicyFileTests(unittest.TestCase):
    NOW = 1_800_000_000

    def document(self, **changes):
        document = {"schema": 1, "enabled": True, "version": 3, "issued": self.NOW, "expires": self.NOW + 86400, "threshold": 10,
                    "window_s": 120, "block_s": 900, "allow": ["192.0.2.10"]}
        document.update(changes)
        return document

    def test_a_valid_document(self):
        policy = policy_from_document(self.document(), now=self.NOW)
        self.assertEqual((policy.threshold, policy.window_s, policy.block_s, policy.allow, policy.max_blocks, policy.max_per_hour, policy.port),
                         (10, 120, 900, ("192.0.2.10",), 16, 6, 22))
        self.assertEqual(policy_from_document(document_from_policy(policy), now=self.NOW), policy)

    def test_unknown_missing_and_mistyped_keys_are_refused(self):
        bad = [self.document(extra=1), self.document(**{"threshold ": 5}), {k: v for k, v in self.document().items() if k != "allow"},
               self.document(enabled=1), self.document(enabled="yes"), self.document(threshold=True), self.document(threshold=10.0),
               self.document(threshold="10"), self.document(schema=2), self.document(schema=True), self.document(version=0),
               self.document(allow="1.2.3.4"), self.document(allow=[5]), [], "x", None, self.document(port=2222), self.document(port="22"),
               self.document(max_blocks=0), self.document(max_blocks=17), self.document(max_per_hour=7), self.document(max_per_hour=0)]
        for document in bad:
            with self.subTest(document=document), self.assertRaises(PolicyError):
                policy_from_document(document, now=self.NOW)

    def test_every_number_has_its_hard_cap(self):
        for key, low, high in (("threshold", 5, 50), ("window_s", 30, 600), ("block_s", 60, 3600)):
            for value in (low, high):
                policy_from_document(self.document(**{key: value}), now=self.NOW)
            for value in (low - 1, high + 1, 0, -1, 10 ** 9):
                with self.subTest(key=key, value=value), self.assertRaises(PolicyError):
                    policy_from_document(self.document(**{key: value}), now=self.NOW)

    def test_the_policy_expires_within_thirty_days(self):
        policy_from_document(self.document(expires=self.NOW + 30 * 86400), now=self.NOW)
        for expires in (self.NOW + 30 * 86400 + 1, self.NOW, self.NOW - 5, self.NOW + 10 ** 9):
            with self.subTest(expires=expires), self.assertRaises(PolicyError):
                policy_from_document(self.document(expires=expires), now=self.NOW)
        with self.assertRaises(PolicyError):
            policy_from_document(self.document(issued=self.NOW + 4000, expires=self.NOW + 5000), now=self.NOW)

    def test_the_allow_list_is_bounded_unique_and_canonical(self):
        policy_from_document(self.document(allow=[f"192.0.2.{n}" for n in range(1, 33)]), now=self.NOW)
        for allow in ([f"192.0.2.{n}" for n in range(1, 34)], ["192.0.2.1", "192.0.2.1"], ["192.0.2.01"], ["::1"], ["192.0.2.0/24"], ["example.com"], [" 1.2.3.4"]):
            with self.subTest(allow=allow), self.assertRaises(PolicyError):
                policy_from_document(self.document(allow=allow), now=self.NOW)

    def test_the_file_is_read_strictly(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "autopolicy.json"
            self.assertIsNone(autopolicy.read_document(path, never_secure))
            path.write_text('{"schema":1,"schema":1}')
            with self.assertRaises(ValueError):
                autopolicy.read_document(path, never_secure)
            path.write_text('{"schema":NaN}')
            with self.assertRaises(ValueError):
                autopolicy.read_document(path, never_secure)
            path.write_text("x" * (autopolicy.FILE_LIMIT + 1))
            with self.assertRaises(PolicyError):
                autopolicy.read_document(path, never_secure)

            def refuse(path, info):
                raise PermissionError("not root-owned")
            path.write_text("{}")
            with self.assertRaises(PermissionError):
                autopolicy.read_document(path, refuse)

    def test_default_security_check_wants_a_private_root_regular_file(self):
        import os
        import stat

        def info(mode=stat.S_IFREG | 0o600, uid=0, links=1):
            return os.stat_result((mode, 1, 1, links, uid, 0, 10, 0, 0, 0))
        with patch("operations.supervised.SupervisedLinuxAdapter._directories", return_value=""):
            autopolicy.default_secure("/etc/linxai/autopolicy.json", info())
            for bad in (info(uid=1000), info(mode=stat.S_IFREG | 0o644), info(mode=stat.S_IFREG | 0o660), info(mode=stat.S_IFLNK | 0o600), info(links=2), info(mode=stat.S_IFDIR | 0o700)):
                with self.subTest(bad=bad), self.assertRaises(PermissionError):
                    autopolicy.default_secure("/etc/linxai/autopolicy.json", bad)

    def test_the_state_is_off_without_a_file_or_when_disabled_expired_or_switched_off(self):
        h = Harness(self, enabled=None)
        self.assertEqual(h.blocker._read_state(h.clock.wall())[:2], ("off", "no policy file"))
        h.write(enabled=False)
        self.assertEqual(h.blocker._read_state(h.clock.wall())[0], "disabled")
        h.write(enabled=True)
        self.assertEqual(h.blocker._read_state(h.clock.wall())[0], "active")
        self.assertEqual(h.blocker._read_state(h.clock.wall() + 8 * 86400)[0], "expired")
        h.off_file.write_text("")
        self.assertEqual(h.blocker._read_state(h.clock.wall())[0], "off_switch")
        h.off_file.unlink()
        (h.dir / "autopolicy.json").write_text('{"schema":1}')
        self.assertEqual(h.blocker._read_state(h.clock.wall())[0], "invalid")
        (h.dir / "autopolicy.json").write_text("not json")
        self.assertEqual(h.blocker._read_state(h.clock.wall())[0], "invalid")


class DefaultOffTests(unittest.TestCase):
    def test_with_no_file_nothing_is_counted_loaded_or_blocked(self):
        h = Harness(self, enabled=None)
        for _ in range(10):
            h.fail("203.0.113.5", 20)
            h.tick(2.0)
        self.assertEqual(h.blocker.state, "off")
        self.assertEqual((h.loader.requests, FakeReader.instances, h.kernel.map), (0, [], {}))
        self.assertEqual(h.blocker.counters["counted"], 0)
        self.assertEqual(h.audit.status("blocked"), [])

    def test_a_disabled_policy_does_the_same(self):
        h = Harness(self, enabled=False)
        h.fail("203.0.113.5", 30)
        h.tick(2.0)
        self.assertEqual((h.blocker.state, h.loader.requests, FakeReader.instances, h.kernel.map), ("disabled", 0, [], {}))

    def test_an_expired_policy_behaves_as_off_and_clears(self):
        h = Harness(self)
        h.start()
        h.fail("203.0.113.5", 10)
        h.tick()
        self.assertEqual(len(h.kernel.map), 1)
        h.tick(8 * 86400)
        self.assertEqual((h.blocker.state, h.kernel.map, h.blocker.blocks), ("expired", {}, {}))
        self.assertTrue(h.audit.status("block_cleared"))
        self.assertFalse(FakeReader.instances[0].running)
        h.fail("198.51.100.9", 30)
        h.tick(2.0)
        self.assertEqual(h.kernel.map, {})


class BlockingTests(unittest.TestCase):
    def test_enough_failures_inside_the_window_block_one_source_for_the_set_time(self):
        h = Harness(self)
        h.start()
        self.assertTrue(FakeReader.instances[0].running)
        h.fail("203.0.113.5", 9)
        h.tick()
        self.assertEqual(h.kernel.map, {})
        h.fail("203.0.113.5", 1, port_base=41000)
        h.tick()
        self.assertEqual(list(h.kernel.map), [("203.0.113.5", 22)])
        expires_ns, _ = h.kernel.map[("203.0.113.5", 22)]
        self.assertEqual(expires_ns, int(h.clock.mono * 1e9) + 900 * 10 ** 9)
        record = h.audit.status("blocked")[0]
        self.assertEqual(record["phase"], "autoblock")
        self.assertEqual(record["details"], {"source": "203.0.113.5", "port": 22, "failures": 10, "window_s": 120, "threshold": 10, "block_s": 900,
                                             "policy_version": 1, "expires_wall": int(h.clock.wall()) + 900})
        self.assertEqual(h.loader.requests > 0, True)

    def test_slow_failures_outside_the_window_never_add_up(self):
        h = Harness(self)
        h.start()
        for _ in range(30):
            h.fail("203.0.113.5", 1)
            h.tick(15.0)                                              # 4 per 60 s: never 10 inside 120 s
        self.assertEqual(h.kernel.map, {})

    def test_the_failure_kinds_other_than_a_plain_failure_count_once_per_connection(self):
        h = Harness(self, threshold=5)
        h.start()
        for kind in (authlog.INVALID, authlog.CLOSED, authlog.MAXTRIES):
            for _ in range(3):
                h.blocker._enqueue(kind, "203.0.113.5", 40000, None)
        h.tick()
        self.assertEqual(h.kernel.map, {})                           # one connection is at most 3
        h.blocker._enqueue(authlog.CLOSED, "203.0.113.5", 40001, None)
        h.blocker._enqueue(authlog.CLOSED, "203.0.113.5", 40002, None)
        h.tick()
        self.assertEqual(list(h.kernel.map), [("203.0.113.5", 22)])

    def test_an_already_blocked_source_is_not_blocked_twice(self):
        h = Harness(self)
        h.start()
        h.fail("203.0.113.5", 10)
        h.tick()
        h.fail("203.0.113.5", 30, port_base=42000)
        h.tick()
        self.assertEqual(len(h.audit.status("blocked")), 1)

    def test_a_block_expires_and_is_reaped_with_a_record(self):
        h = Harness(self)
        h.start()
        h.fail("203.0.113.5", 10)
        h.tick()
        h.kernel.hits[("203.0.113.5", 22)] = 7
        self.assertTrue(h.kernel.drops("203.0.113.5", 22))
        h.tick(899)
        self.assertEqual(len(h.kernel.map), 1)
        h.tick(2)
        self.assertFalse(h.kernel.drops("203.0.113.5", 22))          # the hook allows an expired entry whether or not it was reaped
        self.assertEqual((h.kernel.map, h.blocker.blocks), ({}, {}))
        record = h.audit.status("block_expired")[0]
        self.assertEqual((record["details"]["source"], record["details"]["dropped_connection_attempts"]), ("203.0.113.5", 7))
        # After expiry the same source can be blocked again (it needs a fresh set of failures).
        h.fail("203.0.113.5", 10, port_base=43000)
        h.tick()
        self.assertEqual(len(h.kernel.map), 1)

    def test_unknown_kernel_entries_are_removed(self):
        h = Harness(self)
        h.start()
        h.kernel.map[("198.51.100.1", 22)] = (10 ** 20, 9)
        h.tick()
        self.assertEqual(h.kernel.map, {})
        self.assertTrue(h.audit.status("block_orphan_removed"))

    def test_the_window_comes_from_the_policy(self):
        h = Harness(self, window_s=30, threshold=5)
        h.start()
        for _ in range(5):
            h.fail("203.0.113.5", 1)
            h.tick(10.0)
        self.assertEqual(h.kernel.map, {})                           # 5 failures over 40 s, window 30 s
        h.fail("203.0.113.5", 5)
        h.tick()
        self.assertEqual(len(h.kernel.map), 1)

    def test_a_failed_install_or_unrecordable_block_leaves_nothing_blocked(self):
        h = Harness(self)
        h.start()
        h.kernel.fail = True
        h.fail("203.0.113.5", 10)
        h.tick()
        self.assertEqual((h.kernel.map, h.blocker.blocks), ({}, {}))
        self.assertTrue(h.audit.status("block_failed"))
        h.kernel.fail = False
        h.audit.fail = True
        h.fail("203.0.113.6", 10)
        h.tick()
        self.assertEqual((h.kernel.map, h.blocker.blocks), ({}, {}))     # never an unrecorded automatic block
        self.assertGreaterEqual(h.blocker.counters["audit_failures"], 1)

    def test_when_the_kernel_blocker_is_unavailable_nothing_is_blocked_and_it_is_said(self):
        h = Harness(self)
        h.loader.state, h.loader.reason = "unavailable", "RuntimeError: compile"
        h.start()
        h.fail("203.0.113.5", 12)
        h.tick()
        self.assertEqual(h.kernel.map, {})
        self.assertEqual(h.audit.status("block_refused")[0]["details"]["reason"], "ingress_unavailable")
        h.loader.state = "loading"
        h.fail("203.0.113.6", 12)
        h.tick(20)
        self.assertEqual(len(h.audit.status("block_refused")), 1)       # loading: counted, decided when ready, no noise


class CapTests(unittest.TestCase):
    def test_at_most_sixteen_blocks_at_once(self):
        h = Harness(self, block_s=3600)
        h.start()
        for number in range(16):
            h.fail(f"203.0.113.{number + 1}", 10)
            h.tick()
            if number % 5 == 4:
                h.tick(700)                                          # keep the hourly cap out of this test
        self.assertLessEqual(len(h.kernel.map), 16)

    def test_the_simultaneous_cap_refuses_and_records_why(self):
        h = Harness(self, block_s=3600, max_per_hour=6)
        h.start()
        h.blocker.policy = Policy(True, 1, 0, 10 ** 12, 10, 120, 3600, (), max_blocks=3, max_per_hour=6)
        for number in range(3):
            h.fail(f"203.0.113.{number + 1}", 10)
        h.tick()
        self.assertEqual(len(h.kernel.map), 3)
        h.fail("203.0.113.99", 10)
        h.tick()
        self.assertNotIn(("203.0.113.99", 22), h.kernel.map)
        refusal = h.audit.status("block_refused")[0]["details"]
        self.assertEqual((refusal["reason"], refusal["source"], refusal["active_blocks"]), ("cap_simultaneous", "203.0.113.99", 3))
        self.assertEqual(h.blocker.counters["capped"], 1)

    def test_the_policy_file_cannot_raise_the_caps_above_the_hard_limits(self):
        for key, value in (("max_blocks", 17), ("max_per_hour", 7)):
            with self.assertRaises(PolicyError):
                policy_from_document(document_from_policy(Policy(True, 1, 0, 100, 10, 120, 900, ())) | {key: value}, now=0)

    def test_at_most_six_new_blocks_in_a_rolling_hour(self):
        h = Harness(self, block_s=60)
        h.start()
        for number in range(6):
            h.fail(f"203.0.113.{number + 1}", 10)
            h.tick(61)                                               # each block has expired before the next
        h.tick(61)
        self.assertEqual(h.blocker.counters["blocks"], 6)
        h.fail("203.0.113.50", 10)
        h.tick()
        self.assertEqual(h.kernel.map, {})
        refusal = [r for r in h.audit.status("block_refused") if r["details"]["source"] == "203.0.113.50"][0]["details"]
        self.assertEqual((refusal["reason"], refusal["blocks_last_hour"]), ("cap_hourly", 6))
        h.tick(3600)                                                 # the first block is more than an hour old
        h.fail("203.0.113.50", 10, port_base=44000)
        h.tick(11)
        self.assertEqual(list(h.kernel.map), [("203.0.113.50", 22)])

    def test_a_lower_cap_in_the_file_applies(self):
        h = Harness(self, block_s=60, max_per_hour=2)
        h.start()
        for number in range(3):
            h.fail(f"203.0.113.{number + 1}", 10)
            h.tick(61)
        self.assertEqual(h.blocker.counters["blocks"], 2)

    def test_a_noisy_refused_source_does_not_flood_the_ledger(self):
        h = Harness(self, block_s=3600)
        h.start()
        h.blocker.policy = Policy(True, 1, 0, 10 ** 12, 10, 120, 3600, (), max_blocks=1, max_per_hour=6)
        h.fail("203.0.113.1", 10)
        h.tick()
        for round_ in range(40):
            h.fail("203.0.113.2", 10, port_base=1000 + round_ * 20)
            h.tick(1.0)
        self.assertLessEqual(len(h.audit.status("block_refused")), 2)


class NeverBlockTests(unittest.TestCase):
    def blocked(self, h, address, count=12):
        h.fail(address, count)
        h.tick()
        return (address, 22) in h.kernel.map

    def skipped(self, h, address):
        return [r["details"]["reason"] for r in h.audit.status("never_block_skipped") if r["details"]["source"] == address]

    def test_loopback_local_gateway_and_allow_list_are_never_blocked(self):
        h = Harness(self, allow=("192.0.2.77",))
        h.start()
        h.host.local.add("198.51.100.20")
        for address, reason in (("127.0.0.1", "loopback_or_special"), ("127.5.5.5", "loopback_or_special"), ("0.0.0.0", "loopback_or_special"),
                                ("224.0.0.1", "loopback_or_special"), ("10.0.2.15", "local_address"), ("198.51.100.20", "local_address"),
                                ("10.0.2.2", "default_gateway"), ("192.0.2.77", "allow_list")):
            with self.subTest(address=address):
                self.assertFalse(self.blocked(h, address))
                self.assertEqual(self.skipped(h, address), [reason])
        self.assertEqual(h.kernel.map, {})
        self.assertTrue(self.blocked(h, "203.0.113.5"))                # an unrelated source is still blocked

    def test_an_open_accepted_session_protects_its_source(self):
        h = Harness(self)
        h.start()
        h.host.sessions.add("203.0.113.8")
        self.assertFalse(self.blocked(h, "203.0.113.8"))
        self.assertEqual(self.skipped(h, "203.0.113.8"), ["open_session"])

    def test_an_accepted_login_in_the_last_day_protects_its_source_and_an_older_one_does_not(self):
        h = Harness(self)
        h.start()
        h.accept("203.0.113.8", h.clock.wall() - 23 * 3600)
        h.accept("203.0.113.9", h.clock.wall() - 25 * 3600)
        h.tick()
        self.assertFalse(self.blocked(h, "203.0.113.8"))
        self.assertEqual(self.skipped(h, "203.0.113.8"), ["recent_login"])
        self.assertTrue(self.blocked(h, "203.0.113.9"))

    def test_an_unreadable_machine_state_fails_closed(self):
        h = Harness(self)
        h.start()
        h.host.broken = True
        self.assertFalse(self.blocked(h, "203.0.113.5"))
        self.assertEqual(self.skipped(h, "203.0.113.5"), ["host_state_unreadable"])

    def test_the_lab_remote_health_logins_are_never_failures_and_never_blocked(self):
        # LINxAI's own remote health logs in by SSH from 127.0.0.1 and from the VM's NAT gateway 10.0.2.2 about once a minute.
        h = Harness(self)
        h.start()
        for minute in range(180):                                    # three hours of logins
            h.accept("127.0.0.1")
            h.accept("10.0.2.2")
            h.tick(60.0)
        self.assertEqual(h.blocker.counters["counted"], 0)
        self.assertEqual((h.kernel.map, h.audit.status("blocked")), ({}, []))
        # Even if an attempt from either address fails twenty times, nothing is blocked and the reason is recorded.
        for address in ("127.0.0.1", "10.0.2.2"):
            self.assertFalse(self.blocked(h, address, 20))
        self.assertEqual(h.kernel.map, {})

    def test_skip_records_are_rate_limited_and_carry_no_user_names(self):
        h = Harness(self)
        h.start()
        for round_ in range(50):
            h.fail("10.0.2.2", 12, port_base=1000 + round_ * 20)
            h.tick(1.0)
        self.assertEqual(len(h.audit.status("never_block_skipped")), 1)
        self.assertGreater(h.blocker.counters["skipped"], 1)
        self.assertEqual(set(h.audit.status("never_block_skipped")[0]["details"]), {"source", "reason", "failures", "window_s", "threshold", "policy_version"})


class OffSwitchTests(unittest.TestCase):
    def test_the_off_file_clears_every_block_within_a_check_and_stops_new_ones_without_a_restart(self):
        h = Harness(self)
        h.start()
        for address in ("203.0.113.5", "203.0.113.6"):
            h.fail(address, 10)
        h.tick()
        self.assertEqual(len(h.kernel.map), 2)
        h.off_file.write_text("")
        h.tick(autopolicy.OFF_CHECK_S + 0.01)
        self.assertEqual((h.blocker.state, h.kernel.map, h.blocker.blocks), ("off_switch", {}, {}))
        self.assertLessEqual(autopolicy.OFF_CHECK_S, 5.0)
        self.assertEqual(len(h.audit.status("block_cleared")), 2)
        self.assertEqual(h.audit.status("block_cleared")[0]["details"]["reason"], "off_switch")
        self.assertFalse(FakeReader.instances[0].running)
        counted = h.blocker.counters["counted"]
        h.fail("203.0.113.7", 40)
        h.tick(2.0)
        self.assertEqual((h.kernel.map, h.blocker.counters["counted"]), ({}, counted))
        self.assertEqual(h.blocker.status()["state"], "off_switch")

    def test_the_switch_is_noticed_between_whole_second_ticks_at_the_daemon_rate(self):
        h = Harness(self)
        h.start()
        h.fail("203.0.113.5", 10)
        h.tick()
        h.off_file.write_text("")
        for _ in range(4):                                            # the daemon ticks every 0.25 s
            h.tick(0.25)
        self.assertEqual(h.kernel.map, {})

    def test_removing_the_off_file_resumes_a_policy_that_is_still_valid(self):
        h = Harness(self)
        h.start()
        h.off_file.write_text("")
        h.tick(1.5)
        self.assertEqual(h.blocker.state, "off_switch")
        h.off_file.unlink()
        h.tick(1.5)
        self.assertEqual(h.blocker.state, "active")
        self.assertTrue(FakeReader.instances[0].running)

    def test_enabling_is_refused_while_the_switch_is_present(self):
        h = Harness(self, enabled=None)
        h.off_file.write_text("")
        with self.assertRaises(PermissionError):
            h.blocker.apply_set(OWNER, {"enabled": True, "threshold": 10, "window_s": 120, "block_s": 900, "days": 7}, "id")

    def test_shutdown_clears_everything(self):
        h = Harness(self)
        h.start()
        h.fail("203.0.113.5", 10)
        h.tick()
        h.blocker.shutdown()
        self.assertEqual((h.kernel.map, h.blocker.blocks), ({}, {}))
        self.assertEqual(h.audit.status("block_cleared")[0]["details"]["reason"], "daemon_stopped")
        self.assertFalse(FakeReader.instances[0].running)


class OwnerActionTests(unittest.TestCase):
    ENABLE = {"enabled": True, "threshold": 7, "window_s": 60, "block_s": 300, "days": 3, "allow": ["192.0.2.9"]}

    def test_set_writes_the_policy_and_it_takes_effect_at_once(self):
        h = Harness(self, enabled=None)
        result = h.blocker.apply_set(OWNER, self.ENABLE, "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f11")
        self.assertEqual((result["enabled"], result["version"], result["state"]), (True, 1, "active"))
        document = json.loads((h.dir / "autopolicy.json").read_text())
        self.assertEqual((document["threshold"], document["window_s"], document["block_s"], document["allow"], document["version"]),
                         (7, 60, 300, ["192.0.2.9"], 1))
        self.assertEqual(document["expires"] - document["issued"], 3 * 86400)
        self.assertEqual(h.audit.status("policy_set")[0]["operation_id"], "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f11")
        h.blocker.apply_set(OWNER, self.ENABLE, "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f12")
        self.assertEqual(json.loads((h.dir / "autopolicy.json").read_text())["version"], 2)

    def test_disable_keeps_the_numbers_clears_blocks_and_stops_counting(self):
        h = Harness(self, enabled=None)
        h.blocker.apply_set(OWNER, self.ENABLE, "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f11")
        h.tick(1.1)
        h.fail("203.0.113.5", 7)
        h.tick()
        self.assertEqual(len(h.kernel.map), 1)
        h.blocker.apply_set(OWNER, {"enabled": False}, "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f13")
        self.assertEqual((h.blocker.state, h.kernel.map), ("disabled", {}))
        self.assertEqual(json.loads((h.dir / "autopolicy.json").read_text())["threshold"], 7)

    def test_only_the_configured_owner_and_valid_numbers_are_accepted(self):
        h = Harness(self, enabled=None)
        for actor in (0, 1001, "1000", None, True):
            with self.subTest(actor=actor), self.assertRaises(PermissionError):
                h.blocker.apply_set(actor, self.ENABLE, "id")
        for bad in ({"enabled": True}, {**self.ENABLE, "threshold": 4}, {**self.ENABLE, "threshold": 51}, {**self.ENABLE, "window_s": 29},
                    {**self.ENABLE, "window_s": 601}, {**self.ENABLE, "block_s": 59}, {**self.ENABLE, "block_s": 3601}, {**self.ENABLE, "days": 0},
                    {**self.ENABLE, "days": 31}, {**self.ENABLE, "extra": 1}, {**self.ENABLE, "allow": ["x"]}, {"enabled": False, "threshold": 10},
                    {"enabled": "true"}, {**self.ENABLE, "threshold": "10"}, {**self.ENABLE, "allow": ["192.0.2.1"] * 2}):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                h.blocker.apply_set(OWNER, bad, "id")
        self.assertFalse((h.dir / "autopolicy.json").exists())

    def test_unblock_removes_one_block_early(self):
        h = Harness(self)
        h.start()
        for address in ("203.0.113.5", "203.0.113.6"):
            h.fail(address, 10)
        h.tick()
        result = h.blocker.unblock(OWNER, {"address": "203.0.113.5"}, "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f21")
        self.assertEqual(result, {"address": "203.0.113.5", "removed": True})
        self.assertEqual(list(h.kernel.map), [("203.0.113.6", 22)])
        self.assertEqual(h.audit.status("unblocked_by_owner")[0]["details"]["source"], "203.0.113.5")
        for bad in ({"address": "203.0.113.5"}, {"address": "x"}, {}, {"address": "203.0.113.6", "port": 22}):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                h.blocker.unblock(OWNER, bad, "id")
        with self.assertRaises(PermissionError):
            h.blocker.unblock(0, {"address": "203.0.113.6"}, "id")


class StatusTests(unittest.TestCase):
    def test_status_is_bounded_json_with_blocks_time_left_and_cards(self):
        h = Harness(self)
        h.start()
        h.fail("203.0.113.5", 10)
        h.tick(30)
        status = h.blocker.status()
        json.dumps(status)
        self.assertEqual((status["state"], status["ingress"]["state"], status["policy"]["threshold"]), ("active", "ready", 10))
        self.assertEqual([b["address"] for b in status["blocks"]], ["203.0.113.5"])
        self.assertTrue(880 <= status["blocks"][0]["left_s"] <= 900)
        self.assertIn("blocked", [c["kind"] for c in status["recent"]])
        self.assertLess(len(json.dumps(status)), 32768)                  # the bridge program accepts a 32 KiB answer

    def test_status_when_off_has_no_blocks_and_no_reader(self):
        h = Harness(self, enabled=None)
        h.tick(2)
        status = h.blocker.status()
        self.assertEqual((status["state"], status["blocks"], status["reader"], status["policy"]), ("off", [], None, None))

    def test_the_audit_records_are_structured_and_hold_no_names_or_journal_lines(self):
        h = Harness(self, allow=("192.0.2.77",))
        h.start()
        h.fail("203.0.113.5", 10)
        h.fail("192.0.2.77", 10)
        h.tick()
        h.tick(901)
        allowed = {"source", "port", "failures", "window_s", "threshold", "block_s", "policy_version", "expires_wall", "reason", "state",
                   "previous", "dropped_connection_attempts", "active_blocks", "blocks_last_hour"}
        self.assertTrue(h.audit.records)
        for record in h.audit.records:
            self.assertEqual(record["phase"], "autoblock")
            self.assertLessEqual(set(record["details"]), allowed, record)
            standard = audit_module.standard(record, "policy")
            self.assertEqual(standard["event_type"], "autoblock")
            self.assertIn(standard["level"], {"info", "warning", "error"})
            self.assertNotIn("user", json.dumps(record).lower().replace("user_", ""))
            self.assertLess(len(json.dumps(record)), 1024)
        self.assertEqual({r["status"] for r in h.audit.records}, {"policy_state", "blocked", "never_block_skipped", "block_expired"})


class DaemonTests(unittest.TestCase):
    class Authority:
        config = {"owner_uid": OWNER, "auto_enabled": False, "max_duration": 300}
        tick_errors = qualify_attempts = 0

        class kernel:
            @staticmethod
            def qualified():
                return True

        class store:
            @staticmethod
            def list(kind, limit):
                return []

    def request(self, method, **fields):
        return {"version": 1, "method": method, **fields}

    def test_status_is_open_to_the_owner_and_mutation_is_root_only(self):
        h = Harness(self)
        h.start()
        authority = self.Authority()
        authority.autoblock = h.blocker
        audit = FakeAudit()
        status = policy_daemon.handle(authority, OWNER, self.request("autopolicy_status"), audit)
        self.assertEqual(status["state"], "active")
        self.assertEqual(policy_daemon.handle(authority, OWNER, self.request("status"), audit)["autopolicy"]["state"], "active")
        operation = "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f31"
        for method, fields in (("autopolicy_set", {"actor_uid": OWNER, "parameters": {"enabled": False}, "operation_id": operation}),
                               ("autopolicy_unblock", {"actor_uid": OWNER, "parameters": {"address": "203.0.113.5"}, "operation_id": operation}),
                               ("autopolicy_preview", {"actor_uid": OWNER, "parameters": {"enabled": False}, "unblock": False})):
            with self.subTest(method=method), self.assertRaises(PermissionError):
                policy_daemon.handle(authority, OWNER, self.request(method, **fields), audit)
        with self.assertRaises(PermissionError):
            policy_daemon.handle(authority, 4242, self.request("autopolicy_status"), audit)

    def test_root_mutations_run_through_the_blocker_with_audit_and_validation(self):
        h = Harness(self, enabled=None)
        authority = self.Authority()
        authority.autoblock = h.blocker
        audit = FakeAudit()
        operation = "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f31"
        proof = policy_daemon.handle(authority, 0, self.request("autopolicy_preview", actor_uid=OWNER, unblock=False,
                                     parameters=OwnerActionTests.ENABLE), audit)
        self.assertEqual((proof["owner_uid"], proof["parameters"]["threshold"]), (OWNER, 7))
        result = policy_daemon.handle(authority, 0, self.request("autopolicy_set", actor_uid=OWNER, parameters=OwnerActionTests.ENABLE,
                                      operation_id=operation), audit)
        self.assertEqual((result["enabled"], result["state"]), (True, "active"))
        self.assertEqual([r["status"] for r in audit.records], ["starting", "completed"])
        with self.assertRaises(PolicyError):
            policy_daemon.handle(authority, 0, self.request("autopolicy_set", actor_uid=OWNER, operation_id=operation,
                                 parameters={**OwnerActionTests.ENABLE, "threshold": 3}), audit)
        with self.assertRaises(ValueError):
            policy_daemon.handle(authority, 0, self.request("autopolicy_set", actor_uid=OWNER, operation_id="not-a-uuid",
                                 parameters={"enabled": False}), audit)
        with self.assertRaises(ValueError):
            policy_daemon.handle(authority, 0, self.request("autopolicy_set", actor_uid=OWNER, parameters={"enabled": False}), audit)

    def test_without_a_blocker_the_daemon_reports_it_and_refuses_mutation(self):
        authority, audit = self.Authority(), FakeAudit()
        self.assertEqual(policy_daemon.handle(authority, OWNER, self.request("autopolicy_status"), audit)["state"], "unavailable")
        with self.assertRaises(RuntimeError):
            policy_daemon.handle(authority, 0, self.request("autopolicy_preview", actor_uid=OWNER, unblock=False, parameters={"enabled": False}), audit)

    def test_a_failing_pass_is_contained_and_counted(self):
        class Broken:
            def tick(self):
                raise RuntimeError("boom")
        blocker, lines = Broken(), []
        self.assertFalse(policy_daemon.safe_blocker_tick(blocker, lambda text, **kw: lines.append(text)))
        self.assertEqual((blocker.tick_errors, len(lines)), (1, 1))


class HostFactsTests(unittest.TestCase):
    FIB = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 10.0.2.0/24 2 0 2\n        |-- 10.0.2.0\n           /32 link BROADCAST\n           /24 link UNICAST\n        |-- 10.0.2.15\n           /32 host LOCAL\n        |-- 10.0.2.255\n           /32 link BROADCAST\n     |-- 127.0.0.1\n        /32 host LOCAL\nLocal:\n  |-- 10.77.0.1\n     /32 host LOCAL\n"
    ROUTE = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nenp0s3\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\nenp0s3\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
    TCP = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
           "   0: 0F02000A:0016 0202000A:D431 01 00000000:00000000 02:000A1B3C 00000000     0        0 18090 2 0 20 4 28 10 -1\n"
           "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10000 1 0 100 0 0 10 0\n"
           "   2: 0F02000A:0016 0501A8C0:9999 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0\n"
           "   3: 0F02000A:0050 0602000A:1111 01 00000000:00000000 02:000A1B3C 00000000     0        0 18091 2 0 20 4 28 10 -1\n")
    TCP6 = ("  sl  local_address                         remote_address                        st\n"
            "   0: 0000000000000000FFFF00000F02000A:0016 0000000000000000FFFF00000A00A8C0:C000 01 00000000:00000000 02:00000000 00000000     0        0 1 2 0 20 4 28 10 -1\n"
            "   1: 00000000000000000000000001000000:0016 00000000000000000000000001000000:C001 01 00000000:00000000 02:00000000 00000000     0        0 1 2 0 20 4 28 10 -1\n")

    def test_the_proc_files_are_parsed(self):
        self.assertEqual(autopolicy.parse_fib_trie_local(self.FIB), {"10.0.2.15", "127.0.0.1", "10.77.0.1"})
        self.assertEqual(autopolicy.parse_route_gateways(self.ROUTE), {"10.0.2.2"})
        self.assertEqual(autopolicy.parse_established_peers(self.TCP, 22), {"10.0.2.2"})
        self.assertEqual(autopolicy.parse_established_peers(self.TCP6, 22, v6=True), {"192.168.0.10"})
        self.assertEqual(autopolicy.parse_established_peers("garbage\nx y z", 22), set())

    def test_host_facts_read_the_three_files(self):
        files = {"/proc/net/fib_trie": self.FIB, "/proc/net/route": self.ROUTE, "/proc/net/tcp": self.TCP, "/proc/net/tcp6": self.TCP6}
        facts = autopolicy.HostFacts(read=files.__getitem__)
        self.assertIn("10.0.2.15", facts.local_addresses())
        self.assertEqual(facts.gateways(), {"10.0.2.2"})
        self.assertEqual(facts.open_sessions(22), {"10.0.2.2", "192.168.0.10"})
        with self.assertRaises(KeyError):
            autopolicy.HostFacts(read=lambda path: files[path] if path != "/proc/net/route" else (_ for _ in ()).throw(KeyError(path))).gateways()


class ContractTests(unittest.TestCase):
    registry = ActionRegistry(actor_uid=OWNER)
    ENABLE = {"enabled": True, "threshold": 10, "window_s": 120, "block_s": 900, "days": 7}

    def test_the_actions_exist_with_the_right_privilege(self):
        self.assertIs(ACTIONS["response.autopolicy.set"].privilege, Privilege.AUTHENTICATED_ADMIN)
        self.assertIs(ACTIONS["response.autopolicy.unblock"].privilege, Privilege.AUTHENTICATED_ADMIN)
        self.assertIs(ACTIONS["response.autopolicy.status"].privilege, Privilege.UNPRIVILEGED)
        self.assertEqual(len(registry_digest()), 64)

    def test_set_is_typed_bound_to_the_owner_and_carries_no_command(self):
        prepared = self.registry.prepare("response.autopolicy.set", self.ENABLE)
        self.assertEqual(prepared.parameters, AutopolicySet(True, 10, 120, 900, 7, ()))
        self.assertEqual(json.loads(prepared.stdin), {"actor_uid": OWNER, "parameters": {**self.ENABLE, "allow": []}})
        self.assertEqual(prepared.argv[:3], ("/usr/bin/python3", "-I", "-c"))
        self.assertEqual(prepared.argv[4], "response.autopolicy.set")
        self.assertIn("autopolicy_set", prepared.argv[3])
        checks = {c.identifier for c in prepared.mandatory_checks}
        self.assertTrue({"linux_runtime", "trusted_executable", "authenticated_authorization", "autopolicy_owner_scope"} <= checks)
        self.assertEqual([c.identifier for c in prepared.postconditions], ["exit_code", "autopolicy_applied"])
        self.assertTrue(describe(prepared.parameters).startswith("switch automatic SSH blocking on"))

    def test_parameters_cannot_widen_the_caps_or_smuggle_fields(self):
        bad = [{}, {"enabled": True}, {**self.ENABLE, "threshold": 4}, {**self.ENABLE, "threshold": 51}, {**self.ENABLE, "window_s": 700},
               {**self.ENABLE, "block_s": 7200}, {**self.ENABLE, "days": 31}, {**self.ENABLE, "command": "id"}, {**self.ENABLE, "uid": 0},
               {**self.ENABLE, "authenticated": True}, {"enabled": False, "days": 3}, {**self.ENABLE, "allow": [f"10.0.0.{n}" for n in range(33)]},
               {**self.ENABLE, "allow": ["1.2.3.4/24"]}, {**self.ENABLE, "enabled": 1}]
        for parameters in bad:
            with self.subTest(parameters=parameters), self.assertRaises(InvalidParameters):
                self.registry.prepare("response.autopolicy.set", parameters)
        with self.assertRaises(InvalidParameters):
            ActionRegistry().prepare("response.autopolicy.set", self.ENABLE)         # no backend identity
        self.assertEqual(self.registry.prepare("response.autopolicy.set", {"enabled": False}).parameters, AutopolicySet(False))

    def test_unblock_and_status(self):
        prepared = self.registry.prepare("response.autopolicy.unblock", {"address": "203.0.113.9"})
        self.assertEqual(prepared.parameters, AutopolicyUnblock("203.0.113.9"))
        for bad in ({}, {"address": "203.0.113.09"}, {"address": "::1"}, {"address": "1.2.3.0/24"}, {"address": "203.0.113.9", "port": 22}, {"address": 5}):
            with self.subTest(bad=bad), self.assertRaises(InvalidParameters):
                self.registry.prepare("response.autopolicy.unblock", bad)
        status = ActionRegistry().prepare("response.autopolicy.status")
        self.assertEqual(status.stdin, b"{}")
        self.assertIn("autopolicy_status", status.argv[3])
        with self.assertRaises(InvalidParameters):
            self.registry.prepare("response.autopolicy.status", {"x": 1})

    def test_different_numbers_make_different_previews(self):
        from operations.jobs import digest
        a = self.registry.prepare("response.autopolicy.set", self.ENABLE)
        b = self.registry.prepare("response.autopolicy.set", {**self.ENABLE, "block_s": 901})
        request = {"action": "response.autopolicy.set", "parameters": self.ENABLE}
        self.assertNotEqual(digest(request, "/ws", OWNER, a), digest(request, "/ws", OWNER, b))

    def test_the_final_preparation_binds_the_operation_id(self):
        from operations.service import OperationService
        service = OperationService(self.registry, object(), None, FakeAudit())
        prepared = service._prepare_final({"action": "response.autopolicy.set", "parameters": self.ENABLE}, "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f41")
        self.assertEqual(json.loads(prepared.stdin)["operation_id"], "6d7a0c8e-3f2c-4a6b-8f43-0a2a8b5d9f41")

    def test_the_bridge_program_maps_each_action_to_one_daemon_method_and_nothing_else(self):
        self.assertNotIn("'apply'", AUTOPOLICY_PROGRAM)
        for action, method in (("response.autopolicy.set", "autopolicy_set"), ("response.autopolicy.unblock", "autopolicy_unblock"),
                               ("response.autopolicy.status", "autopolicy_status")):
            self.assertIn(f"'{action}': '{method}'", AUTOPOLICY_PROGRAM)
        self.assertIn("/run/linxai-policy/control.sock", AUTOPOLICY_PROGRAM)

    def test_the_polkit_action_exists_and_asks_for_an_administrator_every_time(self):
        from xml.etree import ElementTree
        import re
        text = (ROOT / "deployment" / "org.linxai.service.policy").read_text(encoding="utf-8")
        tree = ElementTree.fromstring(re.sub(r"<\?xml[^>]*\?>|<!DOCTYPE[^>]*>", "", text))
        action = [a for a in tree.findall("action") if a.get("id") == "org.linxai.autopolicy.manage"]
        self.assertEqual(len(action), 1)
        self.assertEqual({c.tag: c.text for c in action[0].find("defaults")}, {"allow_any": "no", "allow_inactive": "no", "allow_active": "auth_admin"})

    def test_the_broker_admits_only_these_two_and_names_the_polkit_action(self):
        from operations import broker
        self.assertEqual(broker.AUTOPOLICY_ADMIN, {"response.autopolicy.set", "response.autopolicy.unblock"})
        self.assertLessEqual(broker.AUTOPOLICY_ADMIN, broker.ADMIN)
        self.assertNotIn("response.autopolicy.status", broker.ADMIN)

    def test_the_numbers_in_the_contract_are_the_ones_the_daemon_enforces(self):
        from operations import autopolicy_contracts as contracts
        self.assertEqual((autopolicy.THRESHOLD, autopolicy.WINDOW_S, autopolicy.BLOCK_S, autopolicy.MAX_BLOCKS, autopolicy.MAX_PER_HOUR,
                          autopolicy.MAX_DAYS, autopolicy.MAX_ALLOW, autopolicy.PORT),
                         (contracts.THRESHOLD, contracts.WINDOW_S, contracts.BLOCK_S, 16, 6, 30, 32, 22))
        self.assertEqual((contracts.THRESHOLD, contracts.WINDOW_S, contracts.BLOCK_S), ((5, 50, 10), (30, 600, 120), (60, 3600, 900)))


class IngressLoaderTests(unittest.TestCase):
    def test_loading_succeeds_in_the_background(self):
        class Kernel:
            closed = False
            def selftest(self): pass
            def close(self): self.closed = True
        kernel = Kernel()
        loader = ingress.IngressLoader(lambda: kernel, log=lambda *a, **k: None)
        self.assertEqual((loader.state, loader.kernel), ("idle", None))
        loader.request()
        for _ in range(200):
            if loader.state != "loading":
                break
            threading.Event().wait(0.01)
        self.assertEqual((loader.state, loader.kernel), ("ready", kernel))
        loader.request()                                                   # idempotent
        loader.close()
        self.assertTrue(kernel.closed)

    def test_a_build_failure_leaves_it_unavailable_and_is_retried_only_later(self):
        clock, attempts = [0.0], []

        def factory():
            attempts.append(1)
            raise RuntimeError("compile error: line 1\nmore text")

        loader = ingress.IngressLoader(factory, clock=lambda: clock[0], log=lambda *a, **k: None)
        loader.request()
        for _ in range(200):
            if loader.state != "loading":
                break
            threading.Event().wait(0.01)
        self.assertEqual((loader.state, loader.kernel, loader.reason), ("unavailable", None, "RuntimeError: compile error: line 1"))
        loader.request()
        clock[0] = ingress.IngressLoader.RETRY_S - 1
        loader.request()
        self.assertEqual(len(attempts), 1)
        clock[0] = ingress.IngressLoader.RETRY_S + 1
        loader.request()
        for _ in range(200):
            if len(attempts) == 2 and loader.state != "loading":
                break
            threading.Event().wait(0.01)
        self.assertEqual(len(attempts), 2)

    def test_a_failed_self_test_closes_the_program_and_reports_unavailable(self):
        class Kernel:
            closed = False
            def selftest(self): raise RuntimeError("blocked source was not dropped")
            def close(self): self.closed = True
        kernel = Kernel()
        loader = ingress.IngressLoader(lambda: kernel, log=lambda *a, **k: None)
        loader.request()
        for _ in range(200):
            if loader.state != "loading":
                break
            threading.Event().wait(0.01)
        self.assertEqual((loader.state, loader.kernel, kernel.closed), ("unavailable", None, True))

    def test_the_provider_check_logic(self):
        """selftest() with the map and the connection faked: what it must accept and what it must reject."""
        def provider(observe_only):
            self = object.__new__(ingress.IngressKernel)
            self.observe_only, self.entries_, self.counter = observe_only, {}, {}
            self.block = lambda a, p, e, t: self.entries_.__setitem__((a, p), e)
            self.unblock = lambda a, p: self.entries_.pop((a, p), None)
            self.denied = lambda a, p: self.counter.get((a, p), 0)
            self.now_ns = lambda: 0
            return self

        def connect_for(kernel, enforce=True, count=True, drop_other=False):
            def connect(source, port, timeout=1.5):
                match = (source, port) in kernel.entries_
                if match and count:
                    kernel.counter[(source, port)] = kernel.counter.get((source, port), 0) + 1
                return not ((match and enforce and not kernel.observe_only) or (drop_other and source == "127.0.0.3"))
            return connect

        good = provider(False)
        good.selftest(connect=connect_for(good))
        self.assertEqual(good.entries_, {})
        bad = provider(False)
        with self.assertRaises(RuntimeError):
            bad.selftest(connect=connect_for(bad, enforce=False))
        self.assertEqual(bad.entries_, {})                                  # always cleaned up
        bad = provider(False)
        with self.assertRaises(RuntimeError):
            bad.selftest(connect=connect_for(bad, count=False))
        bad = provider(False)
        with self.assertRaises(RuntimeError):
            bad.selftest(connect=connect_for(bad, drop_other=True))
        observe = provider(True)
        observe.selftest(connect=connect_for(observe))                    # observe-only: the connection succeeds, the counter rises


class OutboundBlockerUnchangedTests(unittest.TestCase):
    # The outbound blocker (enforce.c and its loader) is not touched by this milestone.
    def test_enforce_c_is_byte_for_byte_what_main_had(self):
        text = (ROOT / "security" / "enforce.c").read_bytes().replace(b"\r\n", b"\n")
        digest = hashlib.sha256(text).hexdigest()
        self.assertEqual(digest, self.expected())

    @staticmethod
    def expected():
        return (ROOT / "docs" / "evidence" / "autoblock-2026-12-15" / "enforce.c.sha256").read_text().split()[0]

    def test_the_outbound_loader_does_not_know_the_inbound_program(self):
        kernel = (ROOT / "security" / "kernel.py").read_text(encoding="utf-8")
        self.assertNotIn("ingress", kernel)
        self.assertNotIn("autopolicy", kernel)
        self.assertEqual(kernel.count("enforce.c"), 1)

    def test_the_inbound_program_is_a_separate_file_with_its_own_maps_and_one_hook(self):
        inbound = (ROOT / "security" / "enforce_ingress.c").read_text(encoding="utf-8")
        outbound = (ROOT / "security" / "enforce.c").read_text(encoding="utf-8")
        self.assertIn("LSM_PROBE(inet_conn_request", inbound)
        self.assertEqual(inbound.count("LSM_PROBE("), 1)
        self.assertNotIn("socket_connect", inbound.replace("enforce.c", ""))
        self.assertNotIn("inet_conn_request", outbound)
        for name in ("iblocks", "idenied"):
            self.assertIn(name, inbound)
            self.assertNotIn(name, outbound)
        self.assertIn("bpf_ktime_get_boot_ns() >= value->expires_ns", inbound)       # expiry is checked in the hook
        self.assertIn("LINXAI_INGRESS_OBSERVE_ONLY", inbound)
        self.assertIn("enforce_ingress.c", (ROOT / "security" / "ingress.py").read_text(encoding="utf-8"))


class PackagingTests(unittest.TestCase):
    def test_the_trusted_bundle_carries_the_new_files_and_the_bundle_records_the_hash(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("package_trusted", ROOT / "scripts" / "package_trusted.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "bundle.tar"
            module.main([str(out)])
            with tarfile.open(out) as archive:
                names = set(archive.getnames())
                manifest = json.loads(archive.extractfile("usr/share/doc/linxai/broker-manifest.json").read())
        for name in ("security/enforce_ingress.c", "security/ingress.py", "security/autopolicy.py", "security/authlog.py",
                     "security/enforce.c", "operations/autopolicy_contracts.py"):
            self.assertIn("usr/lib/linxai-trusted/" + name, names)
            self.assertIn("usr/lib/linxai-trusted/" + name, manifest)
        text = (ROOT / "scripts" / "lab" / "build_lab_bundle.py").read_text(encoding="utf-8")
        self.assertIn('"enforce_ingress_c_sha256"', text)
        self.assertIn('"enforce_c_sha256"', text)

    def test_the_polkit_file_is_still_in_the_trusted_bundle_source(self):
        self.assertIn("org.linxai.autopolicy.manage", (ROOT / "deployment" / "org.linxai.service.policy").read_text(encoding="utf-8"))


class DisplayTests(unittest.TestCase):
    NOW = 1_800_000_000

    def status(self, **changes):
        value = {"state": "active", "reason": "", "policy": {"enabled": True, "threshold": 10, "window_s": 120, "block_s": 900,
                                                           "expires_wall": self.NOW + 5 * 86400, "allow": ["192.0.2.1"]},
                 "ingress": {"state": "ready", "reason": ""},
                 "blocks": [{"address": "203.0.113.5", "port": 22, "failures": 10, "window_s": 120, "created_wall": self.NOW - 60,
                             "expires_wall": self.NOW + 840, "left_s": 840, "policy_version": 1, "threshold": 10}],
                 "recent": [{"kind": "blocked", "address": "203.0.113.5", "wall": self.NOW - 60, "failures": 10, "window_s": 120, "block_s": 900,
                             "expires_wall": self.NOW + 840},
                            {"kind": "refused", "address": "203.0.113.6", "wall": self.NOW - 30, "reason": "cap_hourly"},
                            {"kind": "skipped", "address": "10.0.2.2", "wall": self.NOW - 20, "reason": "default_gateway"},
                            {"kind": "expired", "address": "203.0.113.7", "wall": self.NOW - 10}]}
        value.update(changes)
        return value

    def test_an_active_policy_shows_the_numbers_the_block_and_the_time_left(self):
        view = plain.autoblock(self.status(), self.NOW)
        self.assertIn("fails to sign in 10 times within 2 min", view["headline"])
        self.assertIn("15 min", view["headline"])
        self.assertIn("5 days", view["detail"])
        self.assertEqual([(b["address"], b["left"]) for b in view["blocks"]], [("203.0.113.5", "14 min left")])
        kinds = [c["kind"] for c in view["cards"]]
        self.assertEqual(sorted(kinds), ["blocked", "expired", "refused", "skipped"])
        blocked = [c for c in view["cards"] if c["kind"] == "blocked"][0]
        self.assertIn("LINxAI blocked 203.0.113.5 from connecting over SSH for 15 min", blocked["sentence"])
        self.assertIn("failed to sign in 10 times within 2 min", blocked["sentence"])
        self.assertIn("you can remove it earlier", blocked["sentence"])
        self.assertIn("limit on new blocks per hour", [c for c in view["cards"] if c["kind"] == "refused"][0]["sentence"])
        self.assertIn("network gateway", [c for c in view["cards"] if c["kind"] == "skipped"][0]["sentence"])

    def test_every_state_is_told_in_words(self):
        said = {}
        for state in ("off", "disabled", "off_switch", "invalid", "expired", "unavailable", "active"):
            said[state] = plain.autoblock(self.status(state=state, blocks=[], recent=[]), self.NOW)["headline"]
        self.assertIn("off. LINxAI will not block anything by itself", said["off"])
        self.assertEqual(said["off"], said["disabled"])
        self.assertIn("off switch file", said["off_switch"])
        self.assertIn("not valid", said["invalid"])
        self.assertIn("needs your password", said["expired"])
        self.assertIn("not available", said["unavailable"])
        self.assertEqual(len(set(said.values())), 6)
        self.assertEqual(plain.autoblock(None)["state"], "unavailable")
        self.assertIn("could not be loaded", plain.autoblock(self.status(ingress={"state": "unavailable", "reason": "RuntimeError: x"}), self.NOW)["detail"])

    def test_an_expired_block_is_not_listed_and_hostile_text_is_cleaned(self):
        view = plain.autoblock(self.status(blocks=[{"address": "203.0.113.5\x1b[31m\n", "failures": "\x00" * 30, "window_s": 120, "expires_wall": self.NOW - 1},
                                                   {"address": "198.51.100.1\x1b[31m", "failures": 3, "window_s": 120, "expires_wall": self.NOW + 100}]), self.NOW)
        self.assertEqual(len(view["blocks"]), 1)
        self.assertNotIn("\x1b", json.dumps(view))
        self.assertIsNotNone(plain.autoblock({"state": ["x"], "blocks": "no", "recent": [5, None, {"kind": 3}], "policy": 4}, self.NOW))

    def test_the_protection_view_and_the_command_line_carry_it(self):
        security = {"status": {"state": "ready", "updated": self.NOW, "events": 5, "incidents": 0}, "incidents": [], "anomalies": [],
                    "policies": {"policies": [], "qualified": True, "auto_enabled": False, "autopolicy": self.status()}}
        view = plain.protection(security, self.NOW)
        self.assertEqual(view["autoblock"]["blocks"][0]["address"], "203.0.113.5")
        self.assertIn("blocked from connecting over SSH", "\n".join(plain.threat_summary(view)[1]))
        lines = plain.autoblock_lines(self.status(), self.NOW)
        self.assertIn("blocked: 203.0.113.5 is blocked from connecting over SSH", "\n".join(lines))
        self.assertEqual(plain.protection({"policies": {"state": "unavailable"}}, self.NOW)["autoblock"]["state"], "unavailable")

    def test_the_cli_status_reads_the_daemon_and_says_so_when_it_cannot(self):
        from operations import cli

        class Client:
            def call(self, method):
                assert method == "autopolicy_status"
                return DisplayTests().status()
        out = []
        with patch("time.time", return_value=self.NOW):
            self.assertEqual(cli.show_autoblock(Client(), out.append), 0)
        self.assertTrue(any("203.0.113.5" in text for text in out))

        class Broken:
            def call(self, method):
                raise PermissionError("no socket")
        out = []
        self.assertEqual(cli.show_autoblock(Broken(), out.append), 2)
        self.assertIn("did not answer", out[0])

    def test_the_cli_previews_through_the_agent_and_never_confirms(self):
        from operations import cli
        calls, out = [], []

        class Agent:
            def call(self, method, **fields):
                calls.append((method, fields))
                return {"id": "job-1", "digest": "d" * 64}
        self.assertEqual(cli.preview_autoblock('{"enabled": false}', None, Agent(), out.append), 0)
        self.assertEqual(calls, [("typed_preview", {"request": {"action": "response.autopolicy.set", "parameters": {"enabled": False}}})])
        self.assertEqual(cli.preview_autoblock(None, "203.0.113.5", Agent(), out.append), 0)
        self.assertEqual(calls[1][1]["request"], {"action": "response.autopolicy.unblock", "parameters": {"address": "203.0.113.5"}})
        self.assertNotIn("confirm", [c[0] for c in calls])
        self.assertEqual(cli.preview_autoblock("{not json", None, Agent(), out.append), 2)


class LabScriptTests(unittest.TestCase):
    VM = ROOT / "scripts" / "lab" / "vm"

    def scripts(self):
        return {name: (self.VM / name).read_text(encoding="utf-8") for name in ("ingress-observe-check.sh", "ingress-live-trial.sh")}

    def test_the_scripts_are_lf_and_never_touch_pam_the_firewall_units_or_vm_settings(self):
        for name, text in self.scripts().items():
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            self.assertNotIn("\r", text, name)
            for forbidden in ("systemctl", "ufw ", "iptables", "nft ", "/etc/pam", "pam_", "VBoxManage", "netplan", "sshd_config", "apt ", "apt-get", "pip "):
                self.assertNotIn(forbidden, code, (name, forbidden))
            self.assertIn('[ "$(id -u)" = 0 ]', code)

    def test_the_console_script_is_built_like_the_face_one_and_never_handles_a_password(self):
        text = (self.VM / "autoblock-console.sh").read_text(encoding="utf-8")
        face = (self.VM / "face-console-enroll.sh").read_text(encoding="utf-8")
        self.assertNotIn("\r", text)
        for needed in ("refuse \"run as the ordinary account", "SSH_CONNECTION", "pkttyagent --process", "systemctl --user stop", "systemctl --user start",
                       "trap 'finish' EXIT", "RESULT: $RESULT", "Type  yes", "face-2026-12-14/LABEL", "THIS console session"):
            self.assertIn(needed, text, needed)
            if needed not in ("Type  yes", "THIS console session"):
                self.assertIn(needed, face, needed)
        self.assertIn('"enabled": True, "threshold": 6, "window_s": 120, "block_s": 60, "days": 1', text)
        for word in ("on|off|status", "unblock"):
            self.assertIn(word, text)
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        for forbidden in ("read -s", "read -rs", "sudo ", "askpass", "getpass", "autopolicy.json"):
            self.assertNotIn(forbidden, code, forbidden)

    def test_the_observe_script_loads_observe_only_and_uses_loopback_sockets_only(self):
        text = self.scripts()["ingress-observe-check.sh"]
        self.assertIn("-DLINXAI_INGRESS_OBSERVE_ONLY=1", text)
        self.assertNotIn("ip netns", text)
        self.assertIn("RESULT:", text)
        self.assertIn("bpf_lsm_inet_conn_request", text)
        self.assertIn("dual-stack", text)

    def test_the_live_trial_restores_everything_on_every_exit_and_leaves_the_policy_alone(self):
        text = self.scripts()["ingress-live-trial.sh"]
        self.assertIn("trap cleanup EXIT", text)
        self.assertIn('ip netns del "$NS"', text)
        self.assertIn('ip link del "$HOST_IF"', text)
        self.assertLess(text.index('"$T/made"'), text.index('open(os.path.join(TMP, "made")') + len(text))
        self.assertNotIn("autopolicy.json", "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#")))
        self.assertIn("/etc/linxai/autopolicy.off", text)
        self.assertIn("will not touch a switch someone else put there", text)


if __name__ == "__main__":
    unittest.main()
