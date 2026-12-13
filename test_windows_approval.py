"""Remote approval of administrator actions from the Windows console (docs/WINDOWS_CONSOLE.md section 9).

Offline, no password and no real polkit, ssh or terminal: the agent, the polkit text agent, the person
at the keyboard and the Windows terminal are all fakes. What these cannot show (the real polkit decision
for an SSH session, a real pkttyagent, a real console window) is listed in the document.
The Qt cases at the end run only with LINXAI_TEST_DESKTOP=1.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from operations import approve_helper as helper, remote_approval as rules
from test_fix_packaging import Systemd
from test_root_components import build_archive, installer as system
from ui import plain, remote, servers as store

ROOT = Path(__file__).resolve().parent
JOB = "11111111-2222-4333-8444-555555555555"
DIGEST = "ab" * 32
SERVER = {"name": "lab", "host": "127.0.0.1", "port": 2222, "user": "linxai", "key": r"C:\Users\me\.ssh\id_ed25519",
          "source_dir": "/opt/linxai"}


def policy_actions():
    return re.findall(r'<action id="([^"]+)"', (ROOT / "deployment/org.linxai.service.policy").read_text(encoding="utf-8"))


class RuleTests(unittest.TestCase):
    def test_rule_can_only_answer_authenticate_as_admin_or_no_opinion(self):
        text = rules.rule_text("alice")
        results = set(re.findall(r"polkit\.Result\.([A-Z_]+)", text))
        self.assertEqual(results, {"AUTH_ADMIN", "NOT_HANDLED"})
        for forbidden in ("YES", "AUTH_SELF", "_KEEP", "polkit.spawn", "polkit.log", "eval", "Function(", "require", "import",
                          "subject.local", "subject.active", "return true"):
            self.assertNotIn(forbidden, text, forbidden)
        self.assertEqual(text.count("return "), 2)

    def test_rule_names_only_the_brokers_actions_and_the_owner(self):
        text = rules.rule_text("alice")
        named = re.findall(r'action\.id == "([^"]+)"', text)
        self.assertEqual(named, list(rules.ACTION_IDS))
        self.assertEqual(len(set(re.findall(r"org\.[a-z.]+", text))), 4)
        self.assertEqual(re.findall(r'subject\.(\w+) == "([^"]+)"', text), [("user", "alice")])
        self.assertEqual(len(re.findall(r"\bsubject\.", text)), 1)
        self.assertEqual(text.count("polkit.addRule"), 1)
        # Only actions this project's own policy defines, never face enrollment, and the broker's own list.
        self.assertTrue(set(rules.ACTION_IDS) <= set(policy_actions()))
        self.assertNotIn("org.linxai.face.manage", rules.ACTION_IDS)
        broker = (ROOT / "operations/broker.py").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r'"(org\.linxai\.[a-z.]+)"', broker)), set(policy_actions()))
        self.assertEqual(set(policy_actions()) - set(rules.ACTION_IDS), {"org.linxai.face.manage"})

    def test_owner_cannot_smuggle_code_into_the_rule(self):
        for bad in ('a" || true || "b', "root\n", "al ice", "", "A", "x" * 40, "a;b", "$(id)", None, 1000):
            with self.assertRaises(ValueError, msg=repr(bad)):
                rules.rule_text(bad)
            with self.assertRaises(system.InstallError, msg=repr(bad)):
                system.rule_text(bad)

    def test_installer_carries_the_same_text(self):
        for name in ("alice", "svc_user-1"):
            self.assertEqual(system.rule_text(name), rules.rule_text(name))
        self.assertEqual(system.RULE, rules.RULE_FILE)
        self.assertEqual(system.RULE_ACTIONS, rules.ACTION_IDS)

    @unittest.skipUnless(shutil.which("node"), "node is not installed; the structural checks above still ran")
    def test_rule_behaves_as_described_when_run(self):
        harness = ("let rule; const polkit = {addRule: f => rule = f, Result: {YES: 'yes', NO: 'no', AUTH_SELF: 'auth_self', "
                   "AUTH_ADMIN: 'auth_admin', AUTH_ADMIN_KEEP: 'auth_admin_keep', NOT_HANDLED: null}};\n"
                   + rules.rule_text("alice") + "\nconst out = [];\n"
                   "for (const user of ['alice','bob','root'])\n for (const id of " + json.dumps(list(rules.ACTION_IDS) + ["org.linxai.face.manage", "org.freedesktop.login1.reboot"])
                   + ")\n  out.push([user, id, rule({id}, {user})]);\nconsole.log(JSON.stringify(out));")
        done = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=30, check=True)
        for user, action, result in json.loads(done.stdout):
            expected = "auth_admin" if user == "alice" and action in rules.ACTION_IDS else None
            self.assertEqual(result, expected, (user, action))

    def test_probe_is_passive_and_exact(self):
        seen = []
        def fake(code):
            def run(argv, **options):
                seen.append((argv, options))
                return subprocess.CompletedProcess(argv, code)
            return run
        self.assertTrue(rules.challenge_possible(10, 20, 1000, run=fake(2)))
        for code in (0, 1, 3):
            self.assertFalse(rules.challenge_possible(10, 20, 1000, run=fake(code)))
        self.assertFalse(rules.challenge_possible(10, 20, 1000, run=lambda *a, **k: (_ for _ in ()).throw(OSError())))
        argv = seen[0][0]
        self.assertEqual(argv, ["/usr/bin/pkcheck", "--action-id", "org.linxai.service.manage", "--process", "10,20,1000"])
        self.assertNotIn("--allow-user-interaction", argv)               # it can never start an authentication


class InstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = tempfile.TemporaryDirectory()
        cls.files = system.read_archive(build_archive(cls.archive.name))

    @classmethod
    def tearDownClass(cls):
        cls.archive.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "root"
        (self.root / "etc/polkit-1/rules.d").mkdir(parents=True)
        self.tool = system.Installer(self.root, run=Systemd(), chown=False, clock=lambda: 1_800_000_000.0,
                                     user_name=lambda uid: "alice")
        self.rule = self.root / system.RULE

    def tearDown(self):
        self.temp.cleanup()

    def install(self, **options):
        return self.tool.install(self.files, ["broker"], owner_uid=1000, services=["web.service"], **options)

    def test_off_by_default(self):
        record = self.install()
        self.assertFalse(self.rule.exists())
        self.assertFalse(record["remote_approval"])
        self.assertNotIn(system.RULE, record["files"])
        self.assertFalse(self.tool.status()["remote_approval_rule"])

    def test_option_installs_exactly_the_rule_for_the_owner_and_uninstall_removes_it(self):
        record = self.install(remote_approval=True)
        self.assertEqual(self.rule.read_text(encoding="utf-8"), rules.rule_text("alice"))
        self.assertIn(system.RULE, record["files"])
        self.assertTrue(self.tool.status()["remote_approval_rule"])
        self.tool.uninstall()
        self.assertFalse(self.rule.exists())
        self.assertEqual(list((self.root / "etc/polkit-1/rules.d").iterdir()), [])

    def test_an_install_without_the_option_withdraws_the_rule(self):
        self.install(remote_approval=True)
        self.assertTrue(self.rule.exists())
        record = self.install()
        self.assertFalse(self.rule.exists())
        self.assertNotIn(system.RULE, record["files"])

    def test_refusals_change_nothing(self):
        with patch.object(system, "resolve", lambda names: ["sensor"]):               # no broker among the components
            with self.assertRaisesRegex(system.InstallError, "needs the broker"):
                self.tool.install(self.files, ["sensor"], owner_uid=1000, services=["web.service"], remote_approval=True)
        (self.root / "etc/polkit-1/rules.d").rmdir()
        with self.assertRaisesRegex(system.InstallError, "rules.d does not exist"):
            self.install(remote_approval=True)
        self.assertIsNone(self.tool.record())
        bad = system.Installer(self.root, run=Systemd(), chown=False, user_name=lambda uid: 'a" || true')
        (self.root / "etc/polkit-1/rules.d").mkdir(parents=True)
        with self.assertRaisesRegex(system.InstallError, "plain Linux user name"):
            bad.install(self.files, ["broker"], owner_uid=1000, services=["web.service"], remote_approval=True)
        self.assertIsNone(bad.record())
        self.assertFalse(self.rule.exists())

    def test_command_line_option_exists_and_defaults_off(self):
        text = (ROOT / "scripts/install_system.py").read_text(encoding="utf-8")
        self.assertIn('"--allow-remote-approval", action="store_true"', text)


class FakeAgent:
    """The user's agent as the helper sees it: issues jobs, checks digests on confirm, runs a scripted outcome."""

    def __init__(self, **row):
        self.row = {"id": JOB, "digest": DIGEST, "state": "preview", "privilege": "authenticated_admin",
                    "request": {"action": "service.restart", "parameters": {"service": "nginx.service"}},
                    "target": {"account_uid": 1000, "workspace": "/ws"}, "created": 1000.0, "expires": 1060.0, **row}
        self.calls, self.outcome, self.polls = [], None, 0

    def __call__(self, method, **fields):
        self.calls.append((method, fields))
        if method == "job":
            if fields["id"] != self.row["id"]:
                raise helper.Refused("Unknown job")
            if self.row["state"] == "queued" and self.outcome:
                self.polls += 1
                if self.polls >= 2:
                    self.row = {**self.row, **self.outcome}
            return json.loads(json.dumps(self.row)), 4242
        if method == "confirm":
            if fields["digest"] != self.row["digest"]:
                raise helper.Refused("The digest does not match this preview")
            self.row = {**self.row, "state": "queued"}
            return self.row, 4242
        if method == "cancel":
            self.row = {**self.row, "state": "cancelled"}
            return self.row, 4242
        raise AssertionError(method)

    def methods(self):
        return [name for name, _ in self.calls]


class FakeTextAgent:
    def __init__(self, ok=True):
        self.ok, self.events, self.subjects = ok, [], None

    def start(self, subjects):
        self.subjects = subjects
        self.events.append("start")
        return self.ok

    def stop(self):
        self.events.append("stop")


class HelperTests(unittest.TestCase):
    def go(self, agent=None, answer="yes", job=JOB, digest=DIGEST, text=None, now=1010.0):
        self.agent = agent or FakeAgent()
        self.text = text or FakeTextAgent()
        self.said = []
        asked = []
        def call(method, **fields):
            if method == "confirm":
                self.text.events.append("confirm")           # the order against the text agent is part of the contract
            result = self.agent(method, **fields)
            return result if method == "job" else (result[0], result[1])
        def ask(prompt):
            asked.append(prompt)
            return answer
        moment = [now]
        with patch.object(helper, "process_start", lambda pid: 777):
            self.code = helper.run(job, digest, call=call, agent=self.text, ask=ask, out=self.said.append,
                                   clock=lambda: moment[0], sleep=lambda s: moment.__setitem__(0, moment[0] + s), wait_s=30)
        self.asked = asked
        return "\n".join(self.said)

    def finish(self, **result):
        self.agent = FakeAgent()
        self.agent.outcome = {"state": "succeeded", "result": {"status": "succeeded", "executed": True, "verified": True,
                                                              "stdout": "", "reason": ""}, **result}
        return self.agent

    # what the person is shown and what is asked --------------------------------------------------
    def test_shows_the_exact_action_target_risk_and_digest_then_asks(self):
        text = self.go(self.finish())
        for expected in ("nginx.service", "Risk:", "Where:", "Digest: " + DIGEST, "Code:   " + DIGEST[:12], "service.restart"):
            self.assertIn(expected, text)
        self.assertEqual(len(self.asked), 1)

    def test_approval_runs_through_the_agents_confirm_once_with_the_issued_digest(self):
        text = self.go(self.finish())
        self.assertEqual(self.agent.methods().count("confirm"), 1)
        self.assertEqual([f for m, f in self.agent.calls if m == "confirm"], [{"id": JOB, "digest": DIGEST}])
        self.assertEqual(self.code, 0)
        self.assertIn("You can close this window", text)

    def test_text_agent_is_registered_for_the_agents_process_before_confirming_and_removed_after(self):
        self.go(self.finish())
        self.assertEqual(self.text.events, ["start", "confirm", "stop"])
        self.assertEqual(self.text.subjects[0], (4242, 777))                # the pid the socket's kernel credentials gave

    def test_no_text_agent_means_no_confirmation(self):
        text = self.go(self.finish(), text=FakeTextAgent(ok=False))
        self.assertNotIn("confirm", self.agent.methods())
        self.assertIn("Not approved. Nothing was changed.", text)
        self.assertEqual(self.code, 1)

    # refusals: the helper cannot be given another operation ---------------------------------------
    def test_refuses_a_job_id_the_agent_did_not_issue(self):
        other = "99999999-2222-4333-8444-555555555555"
        text = self.go(job=other)
        self.assertEqual(self.agent.methods(), ["job"])
        self.assertIn("Nothing was changed", text)
        self.assertEqual((self.code, self.asked), (1, []))

    def test_refuses_a_digest_the_agent_did_not_issue(self):
        text = self.go(digest="cd" * 32)
        self.assertEqual(self.agent.methods(), ["job"])
        self.assertIn("digest does not match", text)
        self.assertEqual((self.code, self.asked, self.text.events), (1, [], ["stop"]))

    def test_refuses_a_job_reply_that_names_another_job(self):
        agent = FakeAgent()
        def swapped(method, **fields):
            result = agent(method, **fields)
            return ({**result[0], "id": "99999999-2222-4333-8444-555555555555"}, result[1])
        self.agent, said = agent, []
        with patch.object(helper, "process_start", lambda pid: 1):
            code = helper.run(JOB, DIGEST, call=swapped, agent=FakeTextAgent(), ask=lambda p: "yes", out=said.append)
        self.assertEqual(code, 1)
        self.assertIn("did not issue this job", " ".join(said))
        self.assertNotIn("confirm", agent.methods())

    def test_agent_side_expiry_at_confirm_is_said_in_plain_words(self):
        # Trial of 13 Dec 2026, case (d): the person waited at the prompt, typed yes, and read "ValueError: Preview expired, consumed or absent".
        agent, said = FakeAgent(), []
        def late(method, **fields):
            if method == "confirm":
                raise helper.Refused("ValueError: Preview expired, consumed or absent")
            return agent(method, **fields)
        with patch.object(helper, "process_start", lambda pid: 1):
            code = helper.run(JOB, DIGEST, call=late, agent=FakeTextAgent(), ask=lambda p: "yes", out=said.append, clock=lambda: 1010.0, sleep=lambda s: None)
        text = " ".join(said)
        self.assertEqual(code, 1)
        self.assertIn("This preview has expired or was already used", text)
        self.assertIn("Not approved. Nothing was changed.", text)
        self.assertNotIn("ValueError", text)

    def test_malformed_arguments_never_reach_the_agent(self):
        for job, digest in (("; rm -rf ~", DIGEST), (JOB, "abc"), ("AAAAAAAA-2222-4333-8444-555555555555", DIGEST), (JOB, DIGEST.upper()), ("", ""), (None, None),
                            (JOB + " --x", DIGEST), (JOB, DIGEST + "\n")):
            text = self.go(job=job, digest=digest)
            self.assertEqual(self.agent.calls, [], (job, digest))
            self.assertEqual(self.code, 2)

    def test_refuses_expired_confirmed_unprivileged_and_automatic_previews(self):
        cases = [({}, 1100.0, "expired"), ({"state": "queued"}, 1010.0, "already"), ({"state": "succeeded"}, 1010.0, "already"),
                 ({"privilege": "unprivileged"}, 1010.0, "only approves administrator"),
                 ({"interactive": False}, 1010.0, "automatic")]
        for extra, now, word in cases:
            text = self.go(FakeAgent(**extra), now=now)
            self.assertIn(word, text)
            self.assertNotIn("confirm", self.agent.methods(), word)
            self.assertEqual(self.asked, [], word)

    # cancel, wrong password -------------------------------------------------------------------
    def test_anything_but_yes_cancels_and_changes_nothing(self):
        for answer in ("", "no", "y", "YES please", "yes!"):
            text = self.go(answer=answer)
            self.assertIn("Not approved. Nothing was changed.", text)
            self.assertEqual(self.agent.methods(), ["job", "cancel"], answer)
            self.assertEqual(self.code, 1)

    def test_waiting_is_bounded_even_if_the_clock_never_moves_and_the_job_never_ends(self):
        agent, said, seen = FakeAgent(), [], []
        def call(method, **fields):
            seen.append(method)
            if method == "job" and len(seen) > 1:
                return {**agent.row, "state": "dispatching"}, 4242       # never reaches a final state
            return agent.row, 4242
        with patch.object(helper, "process_start", lambda pid: 1):
            code = helper.run(JOB, DIGEST, call=call, agent=FakeTextAgent(), ask=lambda p: "yes", out=said.append,
                              clock=lambda: 1000.0, sleep=lambda s: None, wait_s=5)
        self.assertEqual(code, 1)
        self.assertLessEqual(len(seen), 12)
        self.assertIn("Still waiting", " ".join(said))

    def test_yes_is_accepted_in_any_case_with_spaces(self):
        self.go(self.finish(), answer="  YES ")
        self.assertIn("confirm", self.agent.methods())

    def test_wrong_password_or_dismissed_prompt_ends_as_not_approved(self):
        for status in ("authentication_authorization_required", "authentication_cancelled"):
            text = self.go(self.finish(state="failed", result={"status": status, "executed": False, "verified": False,
                                                              "stdout": "", "reason": "OS authorization was refused"}))
            self.assertIn("Not approved. Nothing was changed.", text.splitlines()[-2], status)
            self.assertEqual(self.code, 1)

    def test_success_shows_the_verified_outcome(self):
        text = self.go(self.finish())
        self.assertEqual(self.code, 0)
        self.assertTrue(plain.job_result(self.agent.row)["ok"])

    def test_it_never_asks_for_or_reads_a_password(self):
        source = (ROOT / "operations/approve_helper.py").read_text(encoding="utf-8")
        for word in ("getpass", "askpass", "sshpass", "termios", "echo", "/dev/tty", "password="):
            self.assertNotIn(word, source, word)
        self.go(self.finish())
        self.assertEqual(self.asked, ["> "])                          # the only thing it ever asks is the yes

    def test_it_builds_no_request_and_opens_no_port(self):
        source = (ROOT / "operations/approve_helper.py").read_text(encoding="utf-8").split('"""', 2)[2]      # code, not the docstring
        for word in ("BrokerClient", ".listen(", "setuid", "sudo", "shell=True", "os.system", "typed_preview", 'call("preview"'):
            self.assertNotIn(word, source, word)
        self.assertEqual(set(re.findall(r'call\("(\w+)"', source)), {"job", "cancel", "confirm"})


class TextAgentTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "needs pipes and a real child process; the Windows run skips it")
    def test_registration_is_awaited_and_a_failed_one_is_ended(self):
        with tempfile.TemporaryDirectory() as folder:
            def tool(name, body):
                path = Path(folder) / name
                # bash, not sh: dash cannot close a descriptor numbered 10 or more ("exec 12>&-" fails), and the pipe's
                # write end gets such a number when earlier tests of the full offline run have leaked descriptors
                # (found on the VM, 13 Dec 2026: passes alone, failed in both full runs).
                path.write_text("#!/bin/bash\n" + body)
                path.chmod(0o755)
                return str(path)
            good = tool("good", 'while [ "$1" != "--notify-fd" ]; do shift; done; fd=$2\neval "exec $fd>&-"\nsleep 30\n')
            bad = tool("bad", "exit 1\n")
            with patch("os.stat", lambda path: os.stat_result((0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0))):
                # VM 12 Dec 2026: one failure at load 6.9, none on a quiet rerun. The product waits on the real clock
                # (8 s for registration, 0.4 s to see that the agent stays up, and the "bad" tool must be seen to
                # exit within the same 0.4 s after closing its descriptor). Under load a shell start or an exit can
                # take longer than that, so the test widens both bounds; the logic is the same, only slower to give up.
                helper.TextAgent.REGISTER_SECONDS, helper.TextAgent.SETTLE_SECONDS = 60, 3.0
                self.addCleanup(setattr, helper.TextAgent, "REGISTER_SECONDS", 8)
                self.addCleanup(setattr, helper.TextAgent, "SETTLE_SECONDS", 0.4)
                agent = helper.TextAgent(tool=good)
                self.assertTrue(agent.start([(1, 2)]))
                self.assertIsNotNone(agent.child)
                agent.stop()
                self.assertIsNone(agent.child)
                self.assertFalse(helper.TextAgent(tool=bad).start([(1, 2), (3, 4)]))

    def test_a_tool_that_is_not_root_owned_is_refused(self):
        with patch("os.stat", lambda path: os.stat_result((0o100755, 0, 0, 1, 1000, 0, 0, 0, 0, 0))):
            with self.assertRaises(helper.Refused):
                helper.TextAgent(tool="/usr/bin/pkttyagent").start([(1, 2)])


class CommandTests(unittest.TestCase):
    KNOWN = Path("C:/known_hosts")

    def command(self, **override):
        return remote.approval_command({**SERVER, **override}, JOB, DIGEST, ssh="ssh", known_hosts=self.KNOWN)

    def test_same_strict_options_as_the_connection_with_a_terminal(self):
        command = self.command()
        self.assertEqual(command[0], "ssh")
        self.assertIn("-t", command)
        self.assertNotIn("-T", command)
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
                       "IdentitiesOnly=yes", "ClearAllForwardings=yes"):
            self.assertIn(option, command)
        self.assertNotIn("StrictHostKeyChecking=no", " ".join(command))
        self.assertEqual(command[-2], "linxai@127.0.0.1")
        self.assertEqual(command[-1], f"cd '/opt/linxai' && exec python3 -B -m operations.approve_helper --job {JOB} --digest {DIGEST}")
        self.assertEqual(remote.ssh_options(store.validate(SERVER), self.KNOWN)[0], "-T")      # the connection is unchanged

    def test_only_a_uuid_and_64_hex_digits_can_reach_the_servers_shell(self):
        for job, digest in (("x; reboot", DIGEST), (JOB, "z" * 64), (JOB + ";id", DIGEST), (JOB, DIGEST[:-1]), ("", ""), (None, DIGEST)):
            with self.assertRaises(ValueError, msg=(job, digest)):
                remote.approval_command(SERVER, job, digest, ssh="ssh", known_hosts=self.KNOWN)

    def test_needs_the_servers_folder_and_safe_settings(self):
        with self.assertRaisesRegex(ValueError, "LINxAI folder"):
            self.command(source_dir="")
        with self.assertRaises(ValueError):
            self.command(key='C:\\k&calc.exe')
        with self.assertRaises(ValueError):
            self.command(key="C:\\k%PATH%")

    def test_terminal_is_a_visible_window_handed_over_and_never_read(self):
        calls = []
        class Popen:
            def __init__(self, *a, **k):
                calls.append((a, k))
        with patch.object(remote.os, "name", "nt"), patch.object(subprocess, "CREATE_NEW_CONSOLE", 16, create=True):
            remote.open_terminal(["ssh", "-t", "--", "u@h", "cd '/x'"], popen=Popen)
        (line,), options = calls[0]
        self.assertEqual(options, {"creationflags": 16})                 # no stdin/stdout/stderr pipes: nothing is read or written
        self.assertTrue(line.startswith('cmd.exe /d /s /c "title LINxAI approval && ssh -t'))
        self.assertTrue(line.endswith('& pause"'))


class ConsoleTests(unittest.TestCase):
    def console(self, enabled=True, state=remote.CONNECTED, server=None):
        from ui.console import Console
        self.opened = []
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        console = Console(known_hosts=tmp / "kh", servers_file=tmp / "s.json", state_file=tmp / "state.json", ssh="ssh",
                          terminal=self.opened.append)
        client = type("C", (), {})()
        client.state, client.server, client.label = state, store.validate(server or SERVER), "lab"
        client.call = lambda method, **f: {"uid": 1000, "remote_approval": enabled} if method == "status" else {}
        console.client = client
        return console

    def test_server_must_report_it_and_the_status_is_only_a_hint(self):
        console = self.console(enabled=True)
        self.assertFalse(console.chrome.can_approve())                 # nothing reported yet
        console.call("status")
        self.assertTrue(console.chrome.can_approve())
        self.assertIn("Approve on the server", console.chrome.admin_note)
        self.assertNotIn("only does so for someone signed in", console.chrome.admin_note)
        console = self.console(enabled=False)
        console.call("status")
        self.assertFalse(console.chrome.can_approve())
        self.assertEqual(console.chrome.admin_note, remote.ADMIN_NOTE)    # today's plain message without the rule
        self.assertIn("never asks for or sees a server password", console.chrome.admin_note)

    def test_not_offered_without_the_folder_or_when_disconnected(self):
        console = self.console(server={k: v for k, v in SERVER.items() if k != "source_dir"})
        console.call("status")
        self.assertFalse(console.chrome.can_approve())
        console = self.console(state=remote.DISCONNECTED)
        console.call("status")
        self.assertFalse(console.chrome.can_approve())

    def test_a_reply_that_is_not_exactly_true_does_not_enable_it(self):
        for value in ("true", 1, "yes", None, [True]):
            console = self.console()
            console.client.call = lambda method, value=value, **f: {"remote_approval": value}
            console.call("status")
            self.assertFalse(console.remote_approval, repr(value))

    def test_approve_opens_one_terminal_for_that_job_and_nothing_else(self):
        console = self.console()
        console.call("status")
        console.chrome.approve(JOB, DIGEST)
        self.assertEqual(len(self.opened), 1)
        self.assertIn(f"--job {JOB} --digest {DIGEST}", self.opened[0][-1])

    def test_approve_refuses_when_not_enabled_or_malformed(self):
        console = self.console(enabled=False)
        console.call("status")
        with self.assertRaisesRegex(ValueError, "not enabled"):
            console.chrome.approve(JOB, DIGEST)
        console = self.console()
        console.call("status")
        with self.assertRaises(ValueError):
            console.chrome.approve("x; id", DIGEST)
        self.assertEqual(self.opened, [])

    def test_no_password_path_was_added_on_the_pc_side(self):
        for name in ("ui/remote.py", "ui/console.py", "ui/console_gui.py", "ui/servers.py", "operations/approve_helper.py"):
            source = (ROOT / name).read_text(encoding="utf-8")
            for word in ("getpass", "sshpass", "SSH_ASKPASS", "EchoMode", "askpass", "StrictHostKeyChecking=no", "PasswordAuthentication=yes"):
                self.assertNotIn(word, source, (name, word))


class WordingTests(unittest.TestCase):
    def test_not_approved_is_plain_and_only_when_nothing_ran(self):
        said = "Not approved. Nothing was changed."
        self.assertEqual(plain.remote_not_approved({"state": "cancelled"}), said)
        self.assertEqual(plain.remote_not_approved({"state": "failed", "result": {"status": "authentication_cancelled", "executed": False}}), said)
        self.assertEqual(plain.remote_not_approved({"state": "failed", "result": {"status": "authentication_authorization_required", "executed": False}}), said)
        for row in ({"state": "succeeded", "result": {"status": "succeeded", "executed": True}},
                    {"state": "unknown", "result": {"status": "authentication_authorization_required", "executed": None}},
                    {"state": "review_required", "result": {"status": "failed", "executed": True}},
                    {"state": "failed", "result": {"status": "execution_failed", "executed": True}},
                    {"state": "cancelled", "result": {"executed": True}}, {}, None):
            self.assertIsNone(plain.remote_not_approved(row), row)

    def test_agent_reports_the_flag_only_through_the_passive_probe(self):
        source = (ROOT / "operations/agent.py").read_text(encoding="utf-8")
        self.assertIn('"remote_approval": self.remote_approval()', source)
        self.assertIn("challenge_possible", source)


@unittest.skipUnless(os.environ.get("LINXAI_TEST_DESKTOP") == "1", "set LINXAI_TEST_DESKTOP=1 (and QT_QPA_PLATFORM=offscreen) for the Qt cases")
class ApprovalWindowTests(unittest.TestCase):
    class Chrome:
        admin_note = remote.APPROVE_NOTE
        def __init__(self, approvable): self.approvable, self.approved, self.fail = approvable, [], None
        def label(self): return "lab (linxai@127.0.0.1)"
        def state(self): return "connected"
        def problem(self): return ""
        def reconnect(self): return "connected"
        def open_servers(self, parent): pass
        def can_approve(self): return self.approvable
        def approve(self, job, digest):
            if self.fail: raise ValueError(self.fail)
            self.approved.append((job, digest))

    def open(self, chrome):
        from PySide6.QtWidgets import QApplication
        from tests.test_desktop import Agent, READY
        from ui.desktop import build_window
        self.app = QApplication.instance() or QApplication([])
        agent = Agent()
        agent.chrome = chrome
        window = build_window(agent, None, readiness=lambda: READY)
        self.addCleanup(self.close, window)
        self.pump(lambda: window.connected is not None)
        return window, agent

    def close(self, window):
        window.timer.stop(); window.clock.stop()
        window.pool.waitForDone(3000); self.app.processEvents(); window.close()

    def pump(self, predicate=lambda: False, seconds=3):
        end = time.monotonic() + seconds
        while not predicate() and time.monotonic() < end:
            self.app.processEvents(); time.sleep(0.01)
        return predicate()

    def preview(self, window):
        window.input.setText("restart nginx"); window.plan_button.click()
        self.pump(lambda: window.pending_chat is None)
        card = window.active
        self.pump(lambda: card.confirm.isEnabled())
        return card

    def test_button_only_when_the_server_enabled_remote_approval(self):
        window, _ = self.open(self.Chrome(False))
        self.assertIsNone(self.preview(window).approve)
        window, _ = self.open(self.Chrome(True))
        card = self.preview(window)
        self.assertIsNotNone(card.approve)
        self.assertEqual(card.approve.text(), "Approve on the server…")
        self.assertTrue(card.approve.isEnabled())
        self.assertIn("Password needed: Yes. Press Approve on the server", card.plain())

    def test_pressing_it_opens_the_terminal_and_confirms_nothing_in_the_window(self):
        chrome = self.Chrome(True)
        window, agent = self.open(chrome)
        card = self.preview(window)
        card.approve.click()
        self.assertEqual(chrome.approved, [("job-1", "d" * 64)])
        self.assertEqual(agent.sent("confirm"), [])                       # the window never confirms on this path
        self.assertIsNone(window.active)
        self.assertIn(("d" * 64)[:12], card.status.text())
        self.assertIn("job-1", window.watching)

    def test_result_comes_back_through_the_job_watch_as_not_approved(self):
        chrome = self.Chrome(True)
        window, agent = self.open(chrome)
        card = self.preview(window)
        card.approve.click()
        job = {"id": "job-1", "state": "failed", "request": card.row["request"], "privilege": "authenticated_admin",
               "result": {"status": "authentication_authorization_required", "executed": False, "reason": "OS authorization was refused"}}
        window.job_finished(card, job)
        self.assertEqual(card.status.text(), "Not approved. Nothing was changed.")

    def test_a_terminal_that_cannot_open_leaves_the_card_usable(self):
        chrome = self.Chrome(True)
        chrome.fail = "The Windows OpenSSH client (ssh.exe) was not found."
        window, _ = self.open(chrome)
        card = self.preview(window)
        card.approve.click()
        self.assertIn("could not be opened", card.status.text())
        self.assertIs(window.active, card)
        self.assertTrue(card.confirm.isEnabled())


if __name__ == "__main__":
    unittest.main()
