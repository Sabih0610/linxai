"""Fix round 11 Dec 2026, package OPSCORE: RA-2 (registry), RB-07, H-3/RC-10, H-10 (service),
CA-08, CA-09, CA-14 and H-9. Offline: no subprocess except the worker-transport test, which
runs this interpreter on a harmless fixed program."""
from dataclasses import asdict, fields
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from operations import conflicts
from operations.registry import ACTIONS, ActionRegistry, InvalidParameters, normalize_service, requirement
from operations.service import (Execution, Identity, LocalPolicy, Observation, OperationResult,
                                OperationService, plain_cause)
from operations import supervised, workflows
from operations.workflow_contracts import CRITICAL_REMOTE_BASES
from test_operations_service import IsolatedSystem, MemoryAudit

TRACEBACK = ('Traceback (most recent call last):\n  File "<string>", line 503, in <module>\n'
             '  File "<string>", line 35, in ssh\n'
             'ConnectionError: SSH failed (host key, reachability or login): %s\n')
PEER = {'platform': 'linux_ssh', 'host': 'example.invalid', 'username': 'owner', 'port': 22, 'expected_uid': 1000,
        'python': '/home/owner/.local/share/linxai/venv/bin/python', 'key_path': '/home/owner/.ssh/key',
        'known_hosts': '/home/owner/.ssh/known_hosts'}
AGENTLESS = {'platform': 'linux_agentless', 'host': '192.0.2.30', 'port': 22, 'username': 'ops',
             'key_path': '/home/owner/.ssh/k', 'known_hosts': '/home/owner/.ssh/known_hosts', 'systemd_scope': 'system'}
WINDOWS = {'platform': 'windows_agentless', 'host': '192.0.2.31', 'port': 22, 'username': 'ops',
           'key_path': '/home/owner/.ssh/k', 'known_hosts': '/home/owner/.ssh/known_hosts'}


class ServiceNameTests(unittest.TestCase):
    """RA-2: a sentence full stop must never become part of a unit name."""
    def test_trailing_full_stop_is_not_part_of_the_unit(self):
        for value, expected in (("nginx.", "nginx.service"), ("x.service.", "x.service"),
                                ("apache.", "apache2.service"), ("getty@tty1.", "getty@tty1.service"),
                                ("nginx", "nginx.service"), ("systemd-resolved.service", "systemd-resolved.service")):
            with self.subTest(value=value):
                self.assertEqual(normalize_service(value), expected)

    def test_doubled_dots_and_other_unit_types_are_refused_not_repaired(self):
        for value in ("nginx..", "x..service", "nginx..service", ".", "..", "a..b", "x.socket.", "x.service.service",
                      "x.service..service", "nginx.!", "nginx?"):
            with self.subTest(value=value), self.assertRaises(InvalidParameters):
                normalize_service(value)

    def test_prepared_command_never_holds_a_doubled_dot(self):
        prepared = ActionRegistry(actor_uid=1000).prepare("service.restart", {"service": "nginx."})
        self.assertEqual(prepared.argv[-1], "nginx.service")
        self.assertEqual(prepared.parameters.service, "nginx.service")
        self.assertNotIn("..", " ".join(prepared.argv))


class ResultTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.system, self.audit, self.now = IsolatedSystem(self.temp), MemoryAudit(), [10.0]
        self.service = OperationService(ActionRegistry("/srv/linxai-work"), self.system, LocalPolicy(1000), self.audit,
                                        clock=lambda: self.now[0])
        ticks = iter(range(100, 10000, 2))
        self.service.timer = lambda: float(next(ticks))        # each command "takes" 2 s

    def run_action(self, action="memory.usage", parameters=None):
        return self.service.run({"action": action, "parameters": parameters or {}})

    # RB-07 -----------------------------------------------------------------------------------
    def test_result_carries_return_code_and_duration_of_the_command(self):
        result = self.run_action()
        self.assertEqual((result.status, result.returncode, result.duration_s), ("succeeded", 0, 2.0))
        record = [r for r in self.audit.records if r["phase"] == "result"][-1]
        self.assertEqual((record["details"]["returncode"], record["details"]["duration_s"]), (0, 2.0))
        self.system.returncode = 3
        failed = self.run_action()
        self.assertEqual((failed.status, failed.returncode, failed.duration_s), ("execution_failed", 3, 2.0))

    def test_nothing_dispatched_means_no_return_code_and_no_duration(self):
        self.system.check_override = lambda op, req, ident: Observation(op, req, False, "unavailable")
        result = self.run_action()
        self.assertEqual((result.status, result.executed, result.returncode, result.duration_s),
                         ("validation_failed", False, None, None))

    def test_adapter_failure_still_reports_how_long_it_ran(self):
        self.system.execute = lambda *a: (_ for _ in ()).throw(OSError("adapter broke"))
        result = self.run_action()
        self.assertEqual((result.status, result.executed, result.returncode, result.duration_s),
                         ("execution_failed", None, None, 2.0))

    def test_old_result_keys_are_all_still_there_and_old_dicts_still_load(self):
        old = {"operation_id", "status", "reason", "fingerprint", "executed", "verified", "stdout", "stderr",
               "recovery", "audit_complete", "restoration"}
        data = asdict(self.run_action())
        self.assertEqual(set(data) - old, {"returncode", "duration_s"})
        self.assertLessEqual(old, set(data))
        self.assertEqual([f.name for f in fields(OperationResult)][:len(old)],
                         ["operation_id", "status", "reason", "fingerprint", "executed", "verified", "stdout", "stderr",
                          "recovery", "audit_complete", "restoration"])       # positional callers keep working
        # A result stored or sent by an older build (no new keys) still loads; json round trip too.
        legacy = OperationResult(**{k: v for k, v in data.items() if k in old})
        self.assertEqual((legacy.returncode, legacy.duration_s), (None, None))
        self.assertEqual(json.loads(json.dumps(data))["returncode"], 0)

    # H-3 / RC-10 -----------------------------------------------------------------------------
    def test_a_traceback_never_reaches_the_owner_reason(self):
        raw = TRACEBACK % "ssh: connect to host 192.0.2.9 port 22: No route to host\r"
        self.system.check_override = lambda op, req, ident: Observation(op, req, False, raw)
        result = self.run_action()
        self.assertEqual(result.status, "validation_failed")
        self.assertNotIn("Traceback", result.reason)
        self.assertNotIn("\n", result.reason)
        self.assertTrue(result.reason.startswith("SSH failed (host key, reachability or login): ssh: connect to host"),
                        result.reason)
        self.assertIn("No route to host", result.reason)
        self.assertIn("linux_runtime", result.reason)                  # the failed check is still named
        failed = [r for r in self.audit.records if r["phase"] == "validation" and r["status"] == "failed"][-1]
        self.assertEqual(failed["details"]["reason"], raw)             # the audit record keeps everything

    def test_cause_comes_first_so_a_short_column_still_shows_it(self):
        self.system.check_override = lambda op, req, ident: Observation(op, req, False, "Command deadline exceeded")
        reason = self.run_action().reason
        self.assertTrue(reason.startswith("Command deadline exceeded"), reason)

    def test_observation_detail_goes_to_the_audit_record_only(self):
        self.system.check_override = lambda op, req, ident: Observation(
            op, req, False, "web1 cannot be reached over the network (no route to host)", "", "Traceback ... raw text")
        result = self.run_action()
        self.assertEqual(result.reason, "web1 cannot be reached over the network (no route to host) (failed check: linux_runtime)")
        failed = [r for r in self.audit.records if r["phase"] == "validation" and r["status"] == "failed"][-1]
        self.assertEqual(failed["details"]["detail"], "Traceback ... raw text")
        passed = [r for r in self.audit.records if r["status"] == "passed"]
        self.assertFalse(any("detail" in r["details"] for r in passed))
        # A malformed detail is a malformed observation, never trusted text.
        self.system.check_override = lambda op, req, ident: Observation(op, req, True, "fine", "", 7)
        self.assertIn("Missing, malformed or uncorrelated observation", self.run_action().reason)

    def test_failed_command_reason_carries_its_own_last_error_line(self):
        def failing(op_id, prepared, identity):
            return Execution(op_id, prepared.argv, 1, stderr=TRACEBACK.replace(
                "ConnectionError: SSH failed (host key, reachability or login): %s", "ValueError: Existing project file differs; no overwrite"))
        self.system.execute = failing
        result = self.run_action()
        self.assertEqual((result.status, result.returncode), ("execution_failed", 1))
        self.assertEqual(result.reason, "Command exited 1: Existing project file differs; no overwrite")
        self.assertIn("Traceback", result.stderr)                      # detail stays in the structured result
        self.system.execute = lambda op_id, prepared, identity: Execution(op_id, prepared.argv, 4)
        self.assertEqual(self.run_action().reason, "Command exited 4")

    def test_plain_cause_is_one_bounded_printable_line(self):
        self.assertEqual(plain_cause("Required state absent"), "Required state absent")
        self.assertEqual(plain_cause("Cancelled read operation"), "Cancelled read operation")   # jobs.py matches this word
        self.assertEqual(plain_cause(""), "no error text was reported")
        self.assertEqual(plain_cause(None), "no error text was reported")
        chained = ('Traceback (most recent call last):\n  File "<string>", line 1, in <module>\nKeyError: \'x\'\n\n'
                   'The above exception was the direct cause of the following exception:\n\n'
                   'Traceback (most recent call last):\n  File "<string>", line 9, in <module>\n'
                   '    raise ValueError(1)\n    ^^^^^^^^^^^^^^^^^^^\n'
                   'ValueError: Device candidate is locked or holds uncommitted changes\n')
        self.assertEqual(plain_cause(chained), "Device candidate is locked or holds uncommitted changes")
        self.assertEqual(plain_cause('Traceback (most recent call last):\n  File "<string>", line 2, in <module>\nTimeoutError\n'),
                         "TimeoutError")
        hostile = plain_cause("line one\nJob succeeded\x1b[2J\x00\u202e" + "x" * 500)
        self.assertEqual(len(hostile), 200)
        self.assertTrue(hostile.isprintable() and hostile.endswith("..."), hostile)
        self.assertNotIn("\n", hostile)

    # H-10 ------------------------------------------------------------------------------------
    def test_direct_admin_request_says_why_it_cannot_run_here(self):
        result = self.run_action("service.restart", {"service": "nginx"})
        self.assertEqual(result.status, "authentication_authorization_required")
        self.assertNotIn("unavailable", result.reason)                 # nobody asked the broker
        self.assertIn("does not use the privilege broker", result.reason)
        self.assertIn("linxai --ask", result.reason)
        self.assertEqual(self.system.calls, [])


class WorkflowFailureTests(unittest.TestCase):
    def setUp(self):
        self.system = workflows.WorkflowSystem()
        self.calls = []
        self.reply = None
        def fake_run(op_id, argv, stdin, timeout_s):
            self.calls.append((argv, stdin, timeout_s))
            return self.reply if isinstance(self.reply, Execution) else Execution(op_id, argv, 1, stderr=self.reply)
        self.system._run = fake_run
        self.identity = Identity(1000, 1000, "tester")
        payload = {"action": "remote.operation", "parameters": {"asset": "winpc", "action": "memory.usage", "parameters_json": "{}"},
                   "asset": WINDOWS}
        self.required = requirement("workflow_prerequisites", payload=json.dumps(payload, sort_keys=True))

    def check(self, stderr):
        self.reply = stderr
        return self.system.check("op", self.required, self.identity)

    def test_remote_failures_become_one_plain_sentence_naming_the_asset(self):
        cases = (
            ("ssh: connect to host 192.0.2.9 port 22: No route to host", "winpc cannot be reached over the network (no route to host)"),
            ("ssh: connect to host 192.0.2.9 port 22: Network is unreachable", "winpc cannot be reached over the network (network unreachable)"),
            ("ssh: Could not resolve hostname winpc.lan: Name or service not known", "winpc cannot be reached over the network (its name does not resolve)"),
            ("ssh: connect to host 192.0.2.9 port 22: Connection timed out", "winpc did not answer in time (connection timed out)"),
            ("ssh: connect to host 192.0.2.9 port 22: Connection refused", "winpc refused the connection (is the service running on that port?)"),
            ("ops@192.0.2.9: Permission denied (publickey,password).", "winpc refused the sign-in (authentication failed)"),
            ("@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.",
             "winpc presented an SSH host key that does not match the pinned one; the connection was dropped"),
        )
        for stderr, expected in cases:
            with self.subTest(stderr=stderr):
                observed = self.check(TRACEBACK % stderr)
                self.assertFalse(observed.ok)
                self.assertEqual(observed.reason, expected)
                self.assertIn("Traceback (most recent call last)", observed.detail)   # kept for the audit record
                self.assertIn(stderr.splitlines()[-1], observed.detail)

    def test_supervisor_deadline_and_worker_budget_read_as_timed_out(self):
        self.reply = Execution("op", (), None, error="Command deadline exceeded")
        observed = self.system.check("op", self.required, self.identity)
        self.assertEqual(observed.reason, "winpc did not finish the check within 25 seconds (timed out)")
        observed = self.check('Traceback (most recent call last):\n  File "<string>", line 22, in remaining\n'
                              'TimeoutError: Remote operation time budget exhausted\n')
        self.assertEqual(observed.reason, "winpc did not answer in time (timed out)")
        observed = self.check('Traceback (most recent call last):\n  File "<string>", line 33, in ps\n'
                              "subprocess.TimeoutExpired: Command '['/usr/bin/ssh', '-F', '/dev/null', '-i', '/home/owner/.ssh/k']' timed out after 20 seconds\n")
        self.assertEqual(observed.reason, "winpc did not answer in time (timed out)")
        self.assertNotIn("/home/owner", observed.reason)

    def test_the_workers_own_message_is_kept_when_it_is_not_a_connection_failure(self):
        observed = self.check('Traceback (most recent call last):\n  File "<string>", line 147, in <module>\n'
                              'ValueError: Device state changed; inspect and preview again\n')
        self.assertEqual(observed.reason, "Device state changed; inspect and preview again")
        # A local file permission error is not an authentication failure.
        observed = self.check('Traceback (most recent call last):\n  File "<string>", line 20, in read\n'
                              "PermissionError: [Errno 13] Permission denied: '/home/owner/ws/app.py'\n")
        self.assertEqual(observed.reason, "[Errno 13] Permission denied: '/home/owner/ws/app.py'")
        self.assertEqual(self.check("").reason, "no error text was reported")

    def test_a_worded_refusal_is_not_replaced_by_a_connection_sentence(self):
        # The agentless worker reports a remote command's stderr inside its own ValueError.
        observed = self.check('Traceback (most recent call last):\n  File "<string>", line 42, in unit\n'
                              'ValueError: systemctl show failed: Failed to connect to bus: Connection refused\n')
        self.assertEqual(observed.reason, "systemctl show failed: Failed to connect to bus: Connection refused")

    def test_local_recipe_failure_has_no_remote_wording(self):
        payload = {"action": "project.node", "parameters": {"path": "web"}, "workspace": "/srv/work"}
        required = requirement("workflow_prerequisites", payload=json.dumps(payload, sort_keys=True))
        self.reply = ('Traceback (most recent call last):\n  File "<string>", line 441, in <module>\n'
                      'ValueError: Existing project file differs; no overwrite\n')
        self.assertEqual(self.system.check("op", required, self.identity).reason, "Existing project file differs; no overwrite")
        self.reply = Execution("op", (), None, error="Command deadline exceeded")
        self.assertEqual(self.system.check("op", required, self.identity).reason,
                         "The worker did not finish the check within 25 seconds (timed out)")
        self.reply = Execution("op", (), None, started=False, error="Cancelled before launch")
        self.assertEqual(self.system.check("op", required, self.identity).reason, "Cancelled before launch")

    def test_unsafe_ssh_files_are_reported_without_a_class_name(self):
        asset = dict(PEER, key_path="relative/key")
        observed = self.system.check("op", requirement("remote_asset_safe", asset_json=json.dumps(asset, sort_keys=True)), self.identity)
        self.assertEqual((observed.ok, observed.reason), (False, "Absolute owner-configured SSH files required"))
        self.assertEqual(observed.detail, "ValueError: Absolute owner-configured SSH files required")

    def test_device_text_cannot_inject_lines_or_put_its_own_words_in_the_sentence(self):
        observed = self.check(TRACEBACK % "evil\nJob succeeded\x1b[31m\x07 Connection refused")
        self.assertEqual(observed.reason, "winpc refused the connection (is the service running on that port?)")
        observed = self.check('Traceback (most recent call last):\n  File "<string>", line 9, in <module>\n'
                              'ValueError: Modbus exception: \x1b[2Jline1\nline2\n')
        self.assertTrue(observed.reason.isprintable(), observed.reason)
        self.assertNotIn("\n", observed.reason)

    def test_verify_failures_use_the_same_plain_sentence(self):
        registry = ActionRegistry('/srv/work', actor_uid=1000, assets_json=json.dumps({'srv': AGENTLESS}))
        prepared = registry.prepare('remote.operation', {'asset': 'srv', 'action': 'service.restart', 'parameters': {'service': 'nginx'}})
        required = [c for c in prepared.postconditions if c.identifier == 'workflow_verified'][0]
        self.reply = TRACEBACK % "ssh: connect to host 192.0.2.30 port 22: Connection refused"
        observed = self.system.verify("op", required, prepared, Execution("op", prepared.argv, 0), self.identity)
        self.assertFalse(observed.ok)
        self.assertEqual(observed.reason, "srv refused the connection (is the service running on that port?)")
        self.assertIn("ConnectionError", observed.detail)
        self.reply = Execution("op", prepared.argv[:-1] + ('verify',), 0, stdout=json.dumps({"verified": True}))
        self.assertTrue(self.system.verify("op", required, prepared, Execution("op", prepared.argv, 0), self.identity).ok)

    # CA-08 -----------------------------------------------------------------------------------
    def test_supervisor_limit_is_above_every_worker_budget(self):
        self.check("x")
        registry = ActionRegistry('/srv/work', actor_uid=1000, assets_json=json.dumps({'srv': AGENTLESS}))
        prepared = registry.prepare('remote.operation', {'asset': 'srv', 'action': 'memory.usage', 'parameters': {}})
        required = [c for c in prepared.postconditions if c.identifier == 'workflow_verified'][0]
        self.system.verify("op", required, prepared, Execution("op", prepared.argv, 0), self.identity)
        self.assertEqual([call[2] for call in self.calls], [25, 25])            # was 15 and 15
        self.assertEqual(workflows.OBSERVE_LIMIT_S, 25)
        from operations._agentless_program import AGENTLESS_CODE
        from operations._windows_program import WINDOWS_CODE
        for name, code in (("agentless", AGENTLESS_CODE), ("windows", WINDOWS_CODE)):
            found = re.search(r"BUDGET_END\s*=\s*time\.monotonic\(\)\s*\+\s*\(\s*(\d+)\s+if mode == 'apply' else (\d+)\s*\)", code)
            self.assertIsNotNone(found, name + " worker budget line changed; update this guard")
            apply_budget, observe_budget = int(found.group(1)), int(found.group(2))
            self.assertLess(observe_budget, workflows.OBSERVE_LIMIT_S, name)
            self.assertLess(apply_budget, ACTIONS["remote.operation"].timeout_s, name)
            # The service's own observation budget for these contracts must outlast the worker too.
            self.assertLess(observe_budget, min(25.0, 0.8 * ACTIONS["remote.operation"].timeout_s), name)

    def test_an_explicit_requirement_limit_is_still_capped(self):
        for given, expected in ((25, 25), (60, 25), (10, 10)):
            self.calls.clear()
            self.reply = "x"
            self.system.check("op", requirement("workflow_prerequisites", payload="{}", timeout_s=given), self.identity)
            self.assertEqual(self.calls[0][2], expected)


class CriticalRemoteServiceTests(unittest.TestCase):
    """CA-09: the guard applies to every kind of remote target, not only agentless ones."""
    def setUp(self):
        self.registry = ActionRegistry('/srv/work', actor_uid=1000,
                                       assets_json=json.dumps({'peer1': PEER, 'web1': AGENTLESS, 'winpc': WINDOWS}))

    def remote(self, asset, action, service):
        return self.registry.prepare('remote.operation', {'asset': asset, 'action': action, 'parameters': {'service': service}})

    def test_typed_peer_refuses_changes_that_cut_off_access(self):
        for asset in ('peer1', 'web1'):
            for service in ('ssh', 'sshd', 'ssh.service', 'ssh.', 'dbus', 'polkit', 'NetworkManager', 'systemd-networkd', 'systemd-logind'):
                for action in ('service.stop', 'service.restart', 'service.start'):
                    with self.subTest(asset=asset, service=service, action=action), self.assertRaises(InvalidParameters) as caught:
                        self.remote(asset, action, service)
                    self.assertIn('could cut off access', str(caught.exception))

    def test_typed_peer_still_reads_status_and_changes_ordinary_services(self):
        self.assertEqual(self.remote('peer1', 'service.status', 'ssh').parameters.action, 'service.status')
        prepared = self.remote('peer1', 'service.restart', 'nginx')
        self.assertEqual(prepared.argv[0], '/usr/bin/ssh')
        self.assertEqual(json.loads(prepared.parameters.parameters_json), {'service': 'nginx'})
        self.assertEqual(self.registry.prepare('remote.operation', {'asset': 'peer1', 'action': 'memory.usage', 'parameters': {}}).parameters.action, 'memory.usage')

    def test_windows_services_that_carry_management_or_protection_are_refused(self):
        for service in ('sshd', 'WinRM', 'TermService', 'Dhcp', 'NlaSvc', 'BFE', 'WinDefend', 'mpssvc'):
            with self.subTest(service=service), self.assertRaises(InvalidParameters):
                self.remote('winpc', 'service.stop', service)
        self.remote('winpc', 'service.restart', 'Spooler')
        self.assertLessEqual({'dhcp', 'nlasvc', 'bfe', 'windefend'}, CRITICAL_REMOTE_BASES)


class WorkerTransportTests(unittest.TestCase):
    """CA-14: one argv string may not exceed 131,072 bytes on Linux; the worker was at 81 % of it."""
    LIMIT = 131072

    def test_large_program_leaves_argv_and_small_ones_are_untouched(self):
        from operations._workflow_program import WORKFLOW_PROGRAM
        argv = ('/usr/bin/python3', '-I', '-c', WORKFLOW_PROGRAM, 'check')
        spawn, stdin = supervised.spooled(argv, b'{"action":"x"}')
        self.assertEqual((spawn[:3], spawn[4:]), (argv[:3], argv[4:]))
        self.assertEqual(spawn[3], supervised.LOADER)
        self.assertLess(max(len(a.encode()) for a in spawn), 1024)
        code = WORKFLOW_PROGRAM.encode()
        self.assertEqual(stdin, b"%d\n" % len(code) + code + b'{"action":"x"}')     # the same program text, then the payload
        small = ('/usr/bin/python3', '-I', '-c', 'print(1)', 'a')
        self.assertEqual(supervised.spooled(small, b'in'), (small, b'in'))
        other = ('/usr/bin/ssh', '-F', '/dev/null', 'x' * 40000)
        self.assertEqual(supervised.spooled(other, b''), (other, b''))            # only the fixed python -I -c form

    def test_a_program_far_beyond_the_kernel_limit_still_has_small_arguments(self):
        program = "print('ok')\n" + "# padding\n" * 40000                           # 400 kB, three times the limit
        self.assertGreater(len(program), 3 * self.LIMIT)
        spawn, stdin = supervised.spooled(('/usr/bin/python3', '-I', '-c', program, 'apply'), b'')
        self.assertLess(max(len(a.encode()) for a in spawn), 1024)
        self.assertTrue(stdin.endswith(program.encode()))

    def test_spooled_program_runs_exactly_as_the_argument_form_does(self):
        program = ("import json, sys\nraw = sys.stdin.buffer.read(65537)\n"
                   "def f(): return __name__\n"
                   "print(json.dumps([sys.argv, raw.decode(), f(), sorted(k for k in globals() if not k.startswith('__'))]))\n"
                   "print('caf\\u00e9', file=sys.stderr)\n"
                   "raise SystemExit(3)\n" + "# padding\n" * 100)
        argv = (sys.executable, '-I', '-c', program, 'verify', 'extra')
        payload = b'{"action":"remote.operation"}'
        direct = subprocess.run(list(argv), input=payload, capture_output=True, timeout=60)
        # Windows cannot start a 32 kB command line at all, so the threshold is lowered for this
        # comparison; the transport is the same at any size.
        with patch.object(supervised, "SPOOL_BYTES", 256):
            spawn, stdin = supervised.spooled(argv, payload)
        self.assertEqual(spawn[3], supervised.LOADER)
        through = subprocess.run(list(spawn), input=stdin, capture_output=True, timeout=60)
        self.assertEqual(direct.returncode, 3)
        self.assertEqual((through.returncode, through.stdout, through.stderr), (direct.returncode, direct.stdout, direct.stderr))
        seen = json.loads(through.stdout)
        self.assertEqual(seen[:3], [['-c', 'verify', 'extra'], payload.decode(), '__main__'])

    def test_the_real_worker_starts_through_the_spool(self):
        from operations._workflow_program import WORKFLOW_PROGRAM
        spawn, stdin = supervised.spooled((sys.executable, '-I', '-c', WORKFLOW_PROGRAM, 'check'), b'{}')
        self.assertEqual(spawn[3], supervised.LOADER)
        result = subprocess.run(list(spawn), input=stdin, capture_output=True, timeout=60)
        # All 100 kB compiled and the worker's own first lines ran: off Linux its first import fails,
        # on Linux it stops at the empty request (or at its root guard).
        self.assertIn(b'File "<linxai-worker>", line ', result.stderr)
        self.assertRegex(result.stderr, b"No module named 'fcntl'|KeyError: 'action'|Ordinary Linux user required")
        self.assertNotIn(b'SyntaxError', result.stderr)
        self.assertEqual(result.returncode, 1)

    def test_a_shortened_program_is_never_run(self):
        program = "import sys\nsys.stdout.write('first half ran')\n" + "sys.stdout.write('second half ran')\n" * 20
        with patch.object(supervised, "SPOOL_BYTES", 64):
            spawn, stdin = supervised.spooled((sys.executable, '-I', '-c', program), b'')
        cut = stdin[:len(stdin) // 2]                                               # a parent that died while writing
        result = subprocess.run(list(spawn), input=cut, capture_output=True, timeout=60)
        self.assertEqual(result.stdout, b'')
        self.assertIn(b'arrived incomplete; nothing was run', result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_every_workflow_contract_command_fits_after_spooling(self):
        registry = ActionRegistry('/srv/work', actor_uid=1000, assets_json=json.dumps({'web1': AGENTLESS, 'winpc': WINDOWS}))
        for action, parameters in (('project.mern', {'path': 'shop'}),
                                   ('remote.operation', {'asset': 'web1', 'action': 'memory.usage', 'parameters': {}}),
                                   ('remote.operation', {'asset': 'winpc', 'action': 'memory.usage', 'parameters': {}})):
            prepared = registry.prepare(action, parameters)
            spawn, stdin = supervised.spooled(prepared.argv, prepared.stdin)
            self.assertLess(max(len(a.encode()) for a in spawn), 4096, action)
            self.assertTrue(stdin.endswith(prepared.stdin), action)

    @unittest.skipUnless(sys.platform == 'linux', 'process supervision needs Linux')
    def test_supervised_run_passes_an_oversized_program(self):
        program = ("import sys\nsys.stdout.write(sys.argv[1] + ':' + sys.stdin.read())\n" + "# padding\n" * 20000)
        self.assertGreater(len(program), self.LIMIT)
        system = supervised.SupervisedLinuxAdapter()
        argv = ('/usr/bin/python3', '-I', '-c', program, 'check')
        result = system._run('op', argv, b'payload', 20)
        self.assertEqual((result.error, result.returncode, result.stdout, result.argv), ('', 0, 'check:payload', argv))


class ConflictTests(unittest.TestCase):
    """H-9: say that the broker will refuse, and keep the firewall note for requests it is about."""
    UNITS = {"cron.service": {"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled"},
             "nginx.service": {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "enabled"}}

    def runner(self, argv):
        props = self.UNITS.get(argv[-1], {"LoadState": "not-found"})
        return "".join(f"{k}={v}\n" for k, v in {"Id": argv[-1], **props}.items())

    def analyze(self, action, parameters, allowlist=frozenset({"nginx.service"}), firewall=True):
        return conflicts.analyze(action, parameters, runner=self.runner, firewall=lambda: firewall, ports=set,
                                 allowlist=lambda: allowlist)

    def test_service_outside_the_allowlist_is_announced_at_preview(self):
        for action in ("service.restart", "service.stop", "service.start"):
            with self.subTest(action=action):
                result = self.analyze(action, {"service": "cron.service"})
                self.assertEqual(result["decision"], "warn")
                self.assertEqual([f["code"] for f in result["findings"]], ["service_not_allowlisted"])
                detail = result["findings"][0]["detail"]
                self.assertIn("cron.service is not in the administrator's allowlist", detail)
                self.assertIn("/etc/linxai/broker.json", detail)
                self.assertIn("refuse", detail)

    def test_allowlisted_service_without_a_port_gets_no_firewall_noise(self):
        result = self.analyze("service.restart", {"service": "nginx.service"})
        self.assertEqual(result, {"decision": "approve", "findings": [], "alternatives": []})

    def test_firewall_note_stays_when_the_request_names_a_port(self):
        result = self.analyze("service.start", {"service": "nginx.service", "port_free": 8080})
        self.assertEqual([f["code"] for f in result["findings"]], ["firewall_enabled"])
        self.assertEqual(result["alternatives"][0]["request"], {"action": "firewall.inspect", "parameters": {"port": 8080}})
        result = self.analyze("service.restart", {"service": "nginx.service", "port_occupied": 443})
        self.assertEqual(result["alternatives"][0]["request"], {"action": "firewall.inspect", "parameters": {"port": 443}})
        self.assertEqual(self.analyze("service.start", {"service": "nginx.service", "port_free": 8080}, firewall=False)["decision"], "approve")

    def test_unknown_allowlist_and_reads_say_nothing(self):
        self.assertEqual(self.analyze("service.restart", {"service": "cron.service"}, allowlist=None)["decision"], "approve")
        self.assertEqual(self.analyze("service.status", {"service": "cron.service"})["decision"], "approve")
        missing = self.analyze("service.restart", {"service": "gone.service"})
        self.assertEqual([f["code"] for f in missing["findings"]], ["unit_not_found"])   # one certain reason is enough

    def test_allowlist_reader_is_bounded_and_never_guesses(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "broker.json"
            self.assertIsNone(conflicts.broker_services(path))                      # not installed
            path.write_text(json.dumps({"owner_uid": 1000, "services": ["nginx", "apache", "x.service"]}))
            self.assertEqual(conflicts.broker_services(path, trusted=lambda info: True),
                             frozenset({"nginx.service", "apache2.service", "x.service"}))
            self.assertIsNone(conflicts.broker_services(path, trusted=lambda info: False))   # not root-owned: ignored
            for bad in ("not json", "[]", json.dumps({"services": "nginx"}), json.dumps({"services": ["ok", 7]}),
                        json.dumps({"services": ["bad name"]}), json.dumps({"services": ["a"] * 33})):
                path.write_text(bad)
                self.assertIsNone(conflicts.broker_services(path, trusted=lambda info: True), bad)
            path.write_text(" " * 70000)
            self.assertIsNone(conflicts.broker_services(path, trusted=lambda info: True))

    def test_agent_default_reads_the_installed_allowlist_path(self):
        with patch.object(conflicts, "broker_services", return_value=frozenset({"nginx.service"})) as reader:
            result = conflicts.analyze("service.restart", {"service": "cron.service"}, runner=self.runner,
                                       firewall=lambda: False, ports=set)
        reader.assert_called_once_with()
        self.assertEqual(result["findings"][0]["code"], "service_not_allowlisted")


if __name__ == "__main__":
    unittest.main()
