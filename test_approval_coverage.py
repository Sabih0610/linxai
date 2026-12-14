"""Approval coverage (audit of 13 Dec 2026, docs/evidence/approval-coverage-2026-12-13/COVERAGE.md).

For EVERY administrator action in the registry: the broker admits it, polkit has an action for it that always asks for an
administrator password, the remote-approval rule covers it (or the action is deliberately local-only), and the window and the
approval helper describe it in words. Offline: no polkit, ssh, password or Linux. The Qt case runs only with LINXAI_TEST_DESKTOP=1.
"""
import json
import os
from pathlib import Path
import re
import time
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from operations import approve_helper as helper, remote_approval as rules
from operations.broker import ADMIN, AUTOPOLICY_ADMIN, FACE_ADMIN, FIREWALL_ADMIN, PROCESS_ADMIN, RESPONSE_ADMIN, SERVICE_ADMIN
from operations.registry import ACTIONS, Privilege
from test_windows_approval import DIGEST, JOB, FakeAgent, FakeTextAgent
from ui import plain

ROOT = Path(__file__).resolve().parent
UUID_A, UUID_B = "5ab9e10b-679e-41c6-8c85-5b65de5b828d", "f6905fe7-a211-438f-9849-7d63de4878ae"
# One representative request per administrator action; a new administrator action needs a row here.
REQUESTS = {
    "service.start": {"service": "linxai-lab-acceptance.service"},
    "service.stop": {"service": "linxai-lab-acceptance.service"},
    "service.restart": {"service": "linxai-lab-acceptance.service"},
    "firewall.inspect": {"port": 8443, "protocol": "tcp"},
    "response.network.block": {"policy_id": UUID_A, "event_id": UUID_B, "address": "203.0.113.9", "port": 8081, "duration": 60},
    "response.policy.revoke": {"policy_id": UUID_A},
    "process.priority.restore": {"pid": 4000, "start_ticks": 40000, "nice": 0},
    "auth.face.enroll": {}, "auth.face.revoke": {},
    "response.autopolicy.set": {"enabled": True, "threshold": 10, "window_s": 120, "block_s": 900, "days": 7},
    "response.autopolicy.unblock": {"address": "203.0.113.9"},
}
POLKIT = {**{a: "org.linxai.service.manage" for a in SERVICE_ADMIN}, **{a: "org.linxai.response.manage" for a in RESPONSE_ADMIN},
          **{a: "org.linxai.process.manage" for a in PROCESS_ADMIN}, **{a: "org.linxai.firewall.read" for a in FIREWALL_ADMIN},
          **{a: "org.linxai.face.manage" for a in FACE_ADMIN}, **{a: "org.linxai.autopolicy.manage" for a in AUTOPOLICY_ADMIN}}


def row(action, **extra):
    return {"id": JOB, "digest": DIGEST, "state": "preview", "privilege": "authenticated_admin",
            "request": {"action": action, "parameters": REQUESTS[action]}, "target": {"account_uid": 1000, "workspace": "/ws"},
            "created": 1000.0, "expires": 1060.0, **extra}


class PolicyTests(unittest.TestCase):
    def test_the_admin_actions_are_exactly_the_registrys_and_each_has_one_request_row(self):
        registry_admin = {name for name, contract in ACTIONS.items() if contract.privilege is Privilege.AUTHENTICATED_ADMIN}
        self.assertEqual(registry_admin, set(ADMIN))
        self.assertEqual(set(REQUESTS), registry_admin)
        self.assertEqual(set(POLKIT), registry_admin)

    def test_every_polkit_action_the_broker_uses_exists_and_always_asks_for_a_password(self):
        text = (ROOT / "deployment/org.linxai.service.policy").read_text(encoding="utf-8")
        tree = ElementTree.fromstring(re.sub(r"<\?xml[^>]*\?>|<!DOCTYPE[^>]*>", "", text))
        defaults = {a.get("id"): {c.tag: c.text for c in a.find("defaults")} for a in tree.findall("action")}
        self.assertLessEqual(set(POLKIT.values()), set(defaults))
        for name, value in defaults.items():
            self.assertEqual(value, {"allow_any": "no", "allow_inactive": "no", "allow_active": "auth_admin"}, name)

    def test_the_rule_covers_every_admin_action_except_the_local_only_face_ones(self):
        covered = {action for action, polkit in POLKIT.items() if polkit in rules.ACTION_IDS}
        self.assertEqual(set(ADMIN) - covered, set(FACE_ADMIN))
        self.assertEqual(set(plain.LOCAL_ONLY), set(FACE_ADMIN))          # exactly the uncovered ones are the ones the window refuses
        text = rules.rule_text("alice")
        self.assertEqual(set(re.findall(r"polkit\.Result\.([A-Z_]+)", text)), {"AUTH_ADMIN", "NOT_HANDLED"})   # still a password every time


class WordsTests(unittest.TestCase):
    def test_every_admin_preview_says_what_will_change_in_its_own_words(self):
        for action in ADMIN:
            view = plain.preview_card(row(action))
            self.assertFalse(view["title"].startswith("Run the action"), action)
            self.assertTrue(view["admin"], action)
            self.assertTrue(view["confirmable"], action)
        risk = {action: plain.preview_card(row(action))["risk"] for action in ADMIN}
        for action in SERVICE_ADMIN:
            self.assertIn("system service", risk[action])
        self.assertIn("nothing is changed", plain.preview_card(row("firewall.inspect"))["title"])
        self.assertEqual(plain.preview_card(row("firewall.inspect"))["risk_level"], "none")
        # The defects of this audit: these two used to say "It changes a system service on this computer".
        self.assertNotIn("service", risk["process.priority.restore"])
        self.assertIn("priority", risk["process.priority.restore"])
        self.assertIn("lifts a network block", risk["response.policy.revoke"])
        self.assertNotIn("ends by itself", risk["response.policy.revoke"])
        self.assertIn("ends by itself", risk["response.network.block"])
        self.assertIn(UUID_A[:8], plain.preview_card(row("response.policy.revoke"))["title"])
        self.assertIn("203.0.113.9", plain.preview_card(row("response.network.block"))["title"])
        self.assertIn("4000", plain.preview_card(row("process.priority.restore"))["title"])

    def test_every_admin_success_is_told_in_a_specific_headline(self):
        for action in ADMIN:
            result = {"status": "succeeded", "executed": True, "verified": True, "reason": "",
                      "stdout": json.dumps({"verdict": "allowed by ufw", "port": 8443, "protocol": "tcp", "backends": ["ufw"]})}
            view = plain.job_result({"id": JOB, "state": "succeeded", "privilege": "authenticated_admin",
                                     "request": row(action)["request"], "result": result})
            self.assertTrue(view["ok"], action)
            self.assertNotIn("Here is what came back", view["headline"], action)
            self.assertNotIn("Traceback", " ".join(view["lines"]))
            if action != "firewall.inspect":
                self.assertIn("checked afterwards", " ".join(view["lines"]), action)       # the verification is shown

    def test_a_refusal_before_polkit_is_a_plain_failure_not_a_raw_exception(self):
        for action in ADMIN:
            failed = {"id": JOB, "state": "failed", "privilege": "authenticated_admin", "request": row(action)["request"],
                      "result": {"status": "authorization_denied", "executed": False,
                                 "reason": "Caller, action or service not in root-owned allowlist"}}
            view = plain.job_result(failed)
            self.assertEqual(view["headline"], "This did not work.")
            self.assertIn("Nothing was changed.", view["lines"])
            self.assertIsNone(plain.remote_not_approved(failed))
        self.assertFalse(re.search(r"\b\w+Error\b", " ".join(plain.job_result(failed)["lines"])))


class HelperTests(unittest.TestCase):
    def go(self, agent, call=None, answer="yes"):
        said = []
        moment = [1010.0]
        def default(method, **fields):
            result = agent(method, **fields)
            return result if method == "job" else (result[0], result[1])
        with patch.object(helper, "process_start", lambda pid: 777):
            code = helper.run(JOB, DIGEST, call=call or default, agent=FakeTextAgent(), ask=lambda prompt: answer, out=said.append,
                              clock=lambda: moment[0], sleep=lambda s: moment.__setitem__(0, moment[0] + s), wait_s=30)
        return code, "\n".join(said)

    def test_face_actions_are_refused_with_a_reason_before_anything_is_asked(self):
        for action in FACE_ADMIN:
            agent = FakeAgent(request={"action": action, "parameters": {}})
            code, text = self.go(agent)
            self.assertEqual(code, 1)
            self.assertIn("at the server itself", text)
            self.assertIn("Not approved. Nothing was changed.", text)
            self.assertNotIn("confirm", agent.methods())

    def test_every_other_admin_action_is_shown_and_can_be_approved(self):
        for action in set(ADMIN) - set(FACE_ADMIN):
            agent = FakeAgent(request=row(action)["request"])
            agent.outcome = {"state": "succeeded", "result": {"status": "succeeded", "executed": True, "verified": True,
                                                              "stdout": json.dumps({"verdict": "open", "port": 8443, "protocol": "tcp"}), "reason": ""}}
            code, text = self.go(agent)
            self.assertIn("Risk:", text, action)
            self.assertIn(action, text, action)
            self.assertEqual(agent.methods().count("confirm"), 1, action)
            self.assertEqual(code, 0, action)

    def test_the_conflict_notes_the_window_shows_are_shown_in_the_terminal_too(self):
        agent = FakeAgent(conflicts={"decision": "warn", "findings": [{"code": "service_not_allowlisted", "level": "warn",
                                     "detail": "nginx.service is not in the administrator's allowlist; the privilege broker is expected to refuse this change"}]})
        code, text = self.go(agent, answer="no")
        self.assertIn("Note:   nginx.service is not in the administrator's allowlist", text)

    def test_a_missing_socket_or_down_agent_is_not_a_raw_exception(self):
        for error in (FileNotFoundError(2, "No such file or directory"), ConnectionRefusedError(111, "Connection refused")):
            def call(method, **fields):
                raise error
            code, text = self.go(FakeAgent(), call=call)
            self.assertEqual(code, 1)
            self.assertNotIn("Error", text)
            self.assertIn("not answering", text)
            self.assertIn("Not approved. Nothing was changed.", text)

    def test_the_agents_own_refusals_lose_their_class_names(self):
        self.assertNotIn("ValueError", helper.plain_reason("ValueError: Unknown job"))
        self.assertIn("no record", helper.plain_reason("ValueError: Unknown job"))
        self.assertEqual(helper.plain_reason("ValueError: Preview expired, consumed or absent"), helper.EXPIRED)
        self.assertEqual(helper.plain_reason(None), "The agent refused the request.")


@unittest.skipUnless(os.environ.get("LINXAI_TEST_DESKTOP") == "1", "set LINXAI_TEST_DESKTOP=1 for the window cases")
class WindowTests(unittest.TestCase):
    def open(self, chrome):
        from PySide6.QtWidgets import QApplication
        from tests.test_desktop import Agent, READY
        from ui.desktop import build_window
        self.app = QApplication.instance() or QApplication([])
        agent = Agent()
        agent.chrome = chrome
        window = build_window(agent, None, readiness=lambda: READY)
        self.addCleanup(lambda: (window.timer.stop(), window.clock.stop(), window.pool.waitForDone(3000), self.app.processEvents(), window.close()))
        end = time.monotonic() + 3
        while window.connected is None and time.monotonic() < end:
            self.app.processEvents(); time.sleep(0.01)
        return window, agent

    def test_the_console_refuses_face_cards_and_offers_no_approve_button_while_other_admin_cards_keep_it(self):
        from test_windows_approval import ApprovalWindowTests
        window, agent = self.open(ApprovalWindowTests.Chrome(True))
        card = window.show_preview(agent.row({"action": "auth.face.enroll", "parameters": {}}, "authenticated_admin"))
        self.assertIsNone(card.approve)
        self.assertIn("at the server itself", card.plain())
        self.assertNotIn("Password needed", card.plain())
        self.assertFalse(card.confirm.isVisible())
        card = window.show_preview(agent.row(row("process.priority.restore")["request"], "authenticated_admin"))
        self.assertIsNotNone(card.approve)
        self.assertNotIn("system service", card.plain())

    def test_the_local_window_is_unchanged_for_face(self):
        window, agent = self.open(None)
        card = window.show_preview(agent.row({"action": "auth.face.enroll", "parameters": {}}, "authenticated_admin"))
        self.assertNotIn("at the server itself", card.plain())


if __name__ == "__main__":
    unittest.main()
