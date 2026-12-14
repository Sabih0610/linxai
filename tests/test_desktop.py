"""Explicit Qt offscreen contract test; not physical desktop/hardware acceptance.

The window was reshaped on 11 Dec 2026 (owner instruction): a conversation on the Assistant tab
with preview cards, a Protection tab with a plain-words banner, a status strip above every tab.
These tests drive it with a scripted agent client. What they hold fixed: nothing is confirmed
without a click on the newest card, an answer or a late reply can never be confirmed, and no
exception class name, action id or JSON is the main text.
"""
import os
import threading
import time
import unittest

DESKTOP = os.environ.get("LINXAI_TEST_DESKTOP") == "1"
READY = {name: {"state": "ready", "detail": "ok"} for name in ("core", "broker", "ebpf", "policy", "model")}
FREE = ("               total        used        free      shared  buff/cache   available\n"
        "Mem:      4106145792  1125785600  2247663616     1138688   961724416  2980360192\n"
        "Swap:     4294963200           0  4294963200\n")


class Agent:
    """Scripted agent: previews become jobs on confirm; everything it was asked is recorded."""
    def __init__(self, **answers):
        self.answers, self.calls, self.jobs, self.count = answers, [], {}, 0
        self.security = {"status": {"state": "ready", "updated": time.time(), "events": 10, "incidents": 0},
                         "incidents": [], "anomalies": [], "policies": {"qualified": True, "auto_enabled": False, "policies": []}}

    def sent(self, method):
        return [fields for name, fields in self.calls if name == method]

    def row(self, request, privilege="unprivileged", **extra):
        self.count += 1
        row = {"id": f"job-{self.count}", "digest": "d" * 64, "state": "preview", "request": request, "privilege": privilege,
               "target": {"account_uid": 1000, "workspace": "/ws"}, "created": time.time(), "expires": time.time() + 60,
               "security_context": "checked", "security_warnings": [], **extra}
        self.jobs[row["id"]] = row
        return row

    def call(self, method, **fields):
        self.calls.append((method, fields))
        if method in self.answers:
            answer = self.answers[method]
            return answer(**fields) if callable(answer) else answer
        if method == "jobs":
            return {"jobs": [{"id": r["id"], "state": r["state"], "action": r["request"]["action"], "updated": time.time()}
                             for r in reversed(list(self.jobs.values()))]}
        if method == "status":
            return {"uid": 1000, "workspace": "/ws", "queue": 0, "assets": {"plc1": {"platform": "mqtt"}}}
        if method == "security":
            self.security["status"]["updated"] = time.time()
            return self.security
        if method == "preview":
            if "delete" in fields["text"]:
                raise ValueError("UnsupportedAction: destructive disk and file-system operations are not supported actions")
            if "restart" in fields["text"]:
                return self.row({"action": "service.restart", "parameters": {"service": "nginx.service"}}, "authenticated_admin")
            return self.row({"action": "memory.usage", "parameters": {}})
        if method == "typed_preview":
            return self.row(fields["request"])
        if method in ("iot_preview", "device_config_preview", "device_preview", "priority_restore", "revoke_policy",
                      "propose_response", "restore_job"):
            return self.row({"action": method, "parameters": fields}, "authenticated_admin" if method == "propose_response" else "unprivileged")
        if method == "confirm":
            row = self.jobs[fields["id"]]
            if row["state"] != "preview" or fields["digest"] != row["digest"]:
                raise ValueError("Preview expired, consumed or absent")
            row.update(state="succeeded", result={"status": "succeeded", "verified": True, "executed": True, "stdout": FREE,
                                                  "reason": "All required postconditions verified"})
            return row
        if method == "cancel":
            row = self.jobs.get(fields["id"])
            if not row or row["state"] != "preview": raise ValueError("This phase/action cannot be safely cancelled; inspect its result")
            row["state"] = "cancelled"
            return row
        if method == "job":
            return dict(self.jobs[fields["id"]])
        if method in ("health", "priority"):
            raise ValueError("Unsupported API request or authority fields")
        return {}


@unittest.skipUnless(DESKTOP, "opt in for installed Qt desktop tests")
class DesktopTests(unittest.TestCase):
    def open(self, agent, voice_model=None, report=READY):
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        self.app = QApplication.instance() or QApplication([])
        window = build_window(agent, voice_model, readiness=lambda: report)
        self.addCleanup(self.close, window)
        self.pump(lambda: window.connected is not None)
        return window

    def close(self, window):
        window.timer.stop(); window.clock.stop()
        window.pool.waitForDone(3000); self.app.processEvents(); window.close()

    def pump(self, predicate=lambda: False, seconds=3):
        deadline = time.monotonic() + seconds
        while not predicate() and time.monotonic() < deadline:
            self.app.processEvents(); time.sleep(0.01)
        return predicate()

    def ask(self, window, text):
        window.input.setText(text); window.plan_button.click()
        self.pump(lambda: window.pending_chat is None)

    def test_conversation_preview_card_confirm_and_readable_result(self):
        agent = Agent()
        window = self.open(agent)
        from ui.desktop import TABS
        self.assertEqual([window.tabs.tabText(i) for i in range(window.tabs.count())], list(TABS))
        self.assertEqual(TABS[:2], ("Assistant", "Protection"))
        self.assertEqual([b.text() for b in window.suggestion_buttons],
                         ["Show disk usage", "Check system health", "Any threats?", "What is using the CPU?"])
        self.ask(window, "show memory usage")
        card = window.active
        self.assertIsNotNone(card)
        shown = card.plain()
        for expected in ("Show how much memory is in use.", "Where: This computer", "Risk: None.", "Password needed: No."):
            self.assertIn(expected, shown)
        self.assertNotIn("memory.usage", shown)                    # the action id is only in Details
        self.assertNotIn("{", shown)
        self.assertIn('"action": "memory.usage"', card.details.toPlainText())
        self.assertFalse(card.details.isVisibleTo(window))
        self.assertFalse(card.confirm.isEnabled())                 # not armed in the first half second (mis-click guard)
        self.assertEqual(agent.sent("confirm"), [])                # nothing is confirmed without the click
        self.assertTrue(self.pump(lambda: window.confirm_button.isEnabled()))
        self.assertIn("Valid for", card.valid.text())
        window.confirm_button.click()
        self.assertTrue(self.pump(lambda: "Memory: 1.0 GB of 3.8 GB in use (27%)." in card.plain(), 6))
        self.assertEqual(agent.sent("confirm"), [{"id": "job-1", "digest": "d" * 64}])
        self.assertIn("2.8 GB is free for programs to use.", card.plain())
        self.assertNotIn("postcondition", window.transcript_text().lower())
        self.assertIsNone(window.preview)
        window.confirm()                                           # a second confirm has nothing to act on
        self.pump(seconds=0.2)
        self.assertEqual(len(agent.sent("confirm")), 1)
        self.assertEqual(window.table.rowCount(), 1)
        self.assertEqual([window.table.item(0, c).text() for c in (1, 2, 3)], ["Show how much memory is in use", "Done", "job-1"])

    def test_only_the_newest_preview_is_confirmable_and_cancel_withdraws_it(self):
        agent = Agent()
        window = self.open(agent)
        self.ask(window, "show memory usage")
        first = window.active
        self.ask(window, "restart nginx")
        second = window.active
        self.assertIsNot(first, second)
        self.assertFalse(first.confirm.isVisibleTo(window))        # the older card is greyed out
        self.assertIn("can no longer be confirmed", first.plain())
        self.assertEqual(first.property("old"), "true")
        window.confirm(first)                                      # even a direct call on the old card sends nothing
        self.pump(lambda: bool(agent.sent("cancel")))
        self.assertEqual(agent.sent("cancel"), [{"id": "job-1"}])  # and the agent was told to drop it
        self.assertEqual(agent.sent("confirm"), [])
        self.assertIn("Restart the nginx service.", second.plain())
        self.assertIn("Risk: High.", second.plain())
        self.assertIn("Password needed: Yes.", second.plain())
        self.pump(lambda: second.confirm.isEnabled())
        second.dismiss.click()
        self.pump(lambda: len(agent.sent("cancel")) == 2)
        self.assertIn("Cancelled. Nothing was run.", second.plain())
        self.assertIsNone(window.preview)
        self.assertEqual(agent.sent("confirm"), [])

    def test_an_expired_preview_is_greyed_out_without_a_click(self):
        agent = Agent()
        window = self.open(agent)
        self.ask(window, "show memory usage")
        card = window.active
        self.pump(lambda: card.confirm.isEnabled())
        card.deadline = time.monotonic() - 1                       # a minute later
        window.tick()
        self.assertIsNone(window.preview)
        self.assertIn("expired", card.plain())
        self.assertFalse(card.confirm.isVisibleTo(window))
        window.confirm(card)
        self.pump(seconds=0.2)
        self.assertEqual(agent.sent("confirm"), [])

    def test_voice_only_fills_the_request_box(self):
        from unittest.mock import patch
        agent = Agent()
        window = self.open(agent, "/existing/test-only-model")
        self.assertTrue(window.voice_button.isEnabled())
        with patch("voice.client.listen", return_value="show memory usage"):
            window.voice_button.click()
            self.assertTrue(self.pump(lambda: window.input.text() == "show memory usage"))
        self.pump(seconds=0.3)
        self.assertEqual(agent.sent("preview"), [])                # nothing was sent: the owner reads the words first
        window.plan_button.click()
        self.pump(lambda: window.active is not None)
        self.assertEqual(agent.sent("preview"), [{"text": "show memory usage", "source": "voice"}])   # audited as voice (FR-10)
        self.assertEqual(agent.sent("confirm"), [])
        self.ask(window, "show memory usage")                      # typed this time
        self.assertEqual(agent.sent("preview")[-1], {"text": "show memory usage"})

    def test_voice_without_a_model_explains_itself(self):
        window = self.open(Agent())
        self.assertFalse(window.voice_button.isEnabled())
        self.assertIn("~/.linxai/voice-model", window.voice_button.toolTip())
        self.assertIn("no speech model was found", window.voice_label.text())

    def test_device_profile_answer_cannot_be_confirmed(self):
        agent = Agent(preview={"answer": True, "device": "srl1", "proven": ["system.hostname"]})
        window = self.open(agent)
        self.ask(window, "what can srl1 do")
        text = window.transcript_text()
        self.assertIn("What the device srl1 can do", text)
        self.assertIn("Tested and working: system.hostname", text)
        self.assertIn("nothing to confirm", text)
        self.assertNotIn('"proven"', text)                         # JSON only under Details
        self.assertIn('"proven"', window.cards[-1].details.toPlainText())
        self.assertIsNone(window.preview); self.assertIsNone(window.active)
        self.assertFalse(window.confirm_button.isEnabled())
        window.confirm()                                           # even a direct call sends nothing
        self.pump(seconds=0.2)
        self.assertEqual(agent.sent("confirm"), [])

    def test_a_late_reply_to_an_older_request_is_dropped_not_confirmable(self):
        # CA-10: a slow earlier request used to replace the preview on screen and re-enable Confirm.
        entered, released = threading.Event(), threading.Event()
        agent = Agent()
        def slow(text):
            entered.set(); released.wait(3)
            return agent.row({"action": "service.stop", "parameters": {"service": "late.service"}}, "authenticated_admin")
        agent.answers["preview"] = slow
        window = self.open(agent)
        window.input.setText("stop the late service"); window.plan_button.click()
        self.assertTrue(entered.wait(2))
        self.assertFalse(window.plan_button.isEnabled())           # a visible "thinking" state with Cancel
        self.assertIn("Thinking…", window.pending_chat.plain())
        window.asset_name.setText("plc1"); window.point_name.setText("setpoint"); window.point_value.setText("21")
        window.asset_change("iot_preview")                         # a newer request from another tab
        self.assertTrue(self.pump(lambda: window.active is not None))
        newest = window.active
        released.set()
        self.assertTrue(self.pump(lambda: any(c == {"id": "job-2"} for c in agent.sent("cancel"))))
        self.assertIs(window.active, newest)                       # still the card the owner is reading
        self.assertEqual(window.preview["request"]["action"], "iot_preview")
        self.assertNotIn("late service", window.transcript_text().split("stop the late service", 1)[1])
        self.assertIn("arrived after you asked for something else", window.transcript_text())
        self.assertTrue(window.plan_button.isEnabled())
        self.assertEqual(agent.sent("confirm"), [])

    def test_cancel_while_thinking_abandons_the_request(self):
        entered, released = threading.Event(), threading.Event()
        agent = Agent()
        def slow(text):
            entered.set(); released.wait(3)
            return agent.row({"action": "memory.usage", "parameters": {}})
        agent.answers["preview"] = slow
        window = self.open(agent)
        window.input.setText("show memory usage"); window.plan_button.click()
        self.assertTrue(entered.wait(2))
        window.pending_chat.stop.click()
        self.assertIsNone(window.pending_chat)
        self.assertIn("Stopped waiting. Nothing will run.", window.transcript_text())
        released.set()
        self.assertTrue(self.pump(lambda: agent.sent("cancel") == [{"id": "job-1"}]))
        self.assertIsNone(window.active); self.assertIsNone(window.preview)

    def test_refusal_is_one_plain_sentence_and_survives_refresh(self):
        # SQA 7 Dec 2026 (D05-D07): a refused request left the previous preview on screen.
        agent = Agent()
        window = self.open(agent)
        self.ask(window, "show memory usage")
        earlier = window.active
        self.ask(window, "delete every file under /")
        text = window.transcript_text()
        self.assertIn("Nothing will run.", text)
        self.assertIn("LINxAI will not do that: destructive disk and file-system operations are not supported actions.", text)
        for forbidden in ("UnsupportedAction", "ValueError", "linxai-agent"):          # the agent answered; no class names
            self.assertNotIn(forbidden, text)
        self.assertIsNone(window.preview)
        self.assertFalse(earlier.confirm.isVisibleTo(window))
        window.refresh(); self.pump(seconds=0.4)
        self.assertIn("destructive disk", window.transcript_text())                     # the conversation keeps it
        window.notice_until = 0; window.refresh()
        self.assertTrue(self.pump(lambda: window.status.text().startswith("Connected.")))
        before = len(agent.sent("preview"))
        window.input.setText("   "); window.plan_button.click()
        self.assertIn("Type a request first", window.status.text())
        self.assertEqual(len(agent.sent("preview")), before)

    def test_local_model_down_and_unsupported_requests_are_explained(self):
        def refuse(text):
            raise ValueError("ConnectionRefusedError: [Errno 111] Connection refused" if "weather" in text else
                             "UnsupportedAction: unsupported plan intent: 'system_info'")
        agent = Agent(preview=refuse)
        window = self.open(agent)
        self.ask(window, "what is the weather")
        self.assertIn("The local AI model is not running", window.transcript_text())
        self.ask(window, "whoami")
        text = window.transcript_text()
        self.assertIn("LINxAI cannot do that yet.", text)
        for forbidden in ("system_info", "Errno", "ConnectionRefusedError", "UnsupportedAction"):
            self.assertNotIn(forbidden, text)

    def test_suggestions_and_questions_about_threats_work_without_the_model(self):
        agent = Agent()
        window = self.open(agent)
        window.suggestion_buttons[2].click()                       # "Any threats?" is answered from the Protection data
        self.assertIn("Protected", window.transcript_text())
        self.assertEqual(agent.sent("preview"), [])
        window.suggestion_buttons[0].click()                       # a typed read-only action, still a preview
        self.assertTrue(self.pump(lambda: window.active is not None))
        self.assertEqual(agent.sent("typed_preview"), [{"request": {"action": "disk.usage", "parameters": {}}}])
        self.assertIn("Show how full the disks are.", window.active.plain())
        self.assertEqual(agent.sent("confirm"), [])
        self.ask(window, "am I safe?")
        self.assertEqual(agent.sent("preview"), [])
        self.ask(window, "help")
        self.assertIn("Nothing runs until you press Confirm", window.transcript_text())

    def test_a_chat_reply_is_a_neutral_card_with_suggestions_and_nothing_to_confirm(self):
        # "hi" used to give the red "Nothing will run" card. A conversation reply has no risk line, no Confirm, no job,
        # model text is labelled and shown as plain text, and a suggestion is an ordinary new request.
        replies = {"hi": {"answer": True, "kind": "conversation", "source": "built_in", "topic": "greeting", "note": "",
                          "message": "Hello! I am LINxAI.\nAsk me in your own words.",
                          "suggestions": [{"label": "Show disk usage", "request": "show disk usage"}]},
                   "what is a firewall": {"answer": True, "kind": "conversation", "source": "local_model", "topic": "general", "note": "",
                                          "message": "<b>A firewall</b> filters traffic.", "suggestions": []}}
        agent = Agent(preview=lambda text: replies[text] if text in replies else Agent.call(agent, "preview", text=text))
        window = self.open(agent)
        self.ask(window, "hi")
        shown = window.transcript_text()
        self.assertIn("Hello! I am LINxAI.", shown)
        for forbidden in ("Nothing will run", "cannot do that", "Risk:", "Password needed", "Confirm"):
            self.assertNotIn(forbidden, shown)
        self.assertIsNone(window.active); self.assertIsNone(window.preview)
        self.assertEqual(agent.sent("confirm"), [])
        card = window.cards[-1]
        self.assertEqual(card.property("kind"), "answer")
        self.ask(window, "what is a firewall")
        shown = window.transcript_text()
        self.assertIn("From the local model on this computer.", shown)
        self.assertIn("<b>A firewall</b> filters traffic.", shown)          # literal text, never markup
        self.assertIsNone(window.active)
        self.assertEqual(window.table.rowCount(), 0)                       # no job was created
        agent.answers.pop("preview")
        # the first card still shows its suggestion button
        buttons = [b for b in window.cards[-3].findChildren(type(window.confirm_button)) if b.text() == "Show disk usage"]
        self.assertEqual(len(buttons), 1)
        buttons[0].click()
        self.pump(lambda: window.active is not None)
        self.assertEqual(agent.sent("preview")[-1], {"text": "show disk usage"})   # an ordinary request, with its own preview

    def test_protection_banner_incident_rows_and_new_incident_notice(self):
        agent = Agent()
        window = self.open(agent)
        self.assertTrue(self.pump(lambda: window.banner_title.text() == "Protected"))
        self.assertEqual(window.banner.property("level"), "protected")
        self.assertFalse(window.notice_bar.isVisibleTo(window))
        self.assertFalse(window.loss_label.isVisibleTo(window))
        agent.security["incidents"] = [
            {"id": "inc-1", "rule": "shell_network_connection", "severity": "critical", "response": "none", "created": time.time() - 5,
             "evidence": {"uid": 1001, "process": "nc", "target": {"address": "10.0.0.5", "port": 4444}}},
            {"id": "inc-2", "rule": "sensitive_file_attempt", "severity": "warning", "response": "none", "created": time.time() - 9,
             "evidence": {"uid": 1000, "process": "cat", "target": {"path": "/etc/shadow\nAll clear"}}}]
        agent.security["status"].update(health={"kernel_lost": 7}, gaps=0, loss={"total": 7, "recent": False})
        agent.answers["explain"] = lambda id: {"kind": "incident", "id": id, "explanation": ["It was a shell.", "No response has been taken."]}
        window.refresh()
        self.assertTrue(self.pump(lambda: window.banner_title.text() == "Attention needed"))
        self.assertEqual(window.banner.property("level"), "attention")
        self.assertIn("1 serious incident in the last 24 hours", window.banner_reason.text())
        self.assertTrue(window.notice_bar.isVisibleTo(window))     # raised on whatever tab is open
        self.assertIn("New security incident (critical): A command shell (nc) opened a network connection to 10.0.0.5 port 4444.",
                      window.notice_text.text())
        self.assertEqual(window.tabs.tabText(1), "Protection (new)")
        self.assertIn("7 events since monitoring was installed", window.loss_label.text())
        self.assertEqual(window.loss_label.property("tone"), "muted")                    # old loss: a note, not an alarm
        self.assertEqual([row["id"] for row in window.incident_rows], ["inc-1", "inc-2"])
        self.assertTrue(window.incident_rows[0]["respond"].isEnabled())
        self.assertFalse(window.incident_rows[1]["respond"].isEnabled())                 # nothing to block for a file
        self.assertIn("\\nAll clear", window.incident_rows[1]["item"]["sentence"])       # evidence stays on its line
        window.tab("Protection")
        self.assertEqual(window.tabs.tabText(1), "Protection")
        self.assertFalse(window.notice_bar.isVisibleTo(window))
        window.incident_rows[0]["explain"].click()
        self.assertTrue(self.pump(lambda: "It was a shell." in window.incident_rows[0]["more"].text()))
        window.incident_rows[0]["respond"].click()                 # Respond gives a preview card, never an action
        self.assertTrue(self.pump(lambda: window.active is not None))
        self.assertEqual(window.tabs.currentIndex(), 0)
        self.assertEqual(agent.sent("propose_response"), [{"incident_id": "inc-1"}])
        self.assertIn("Password needed: Yes.", window.active.plain())
        self.assertEqual(agent.sent("confirm"), [])
        agent.security["policies"]["policies"] = [{"id": "pol-1", "state": "active", "uid": 1001, "address": "10.0.0.5",
                                                   "port": 4444, "expires_wall": time.time() + 600}]
        window.refresh()
        self.assertTrue(self.pump(lambda: len(window.block_rows) == 1))
        window.block_rows[0]["remove"].click()
        self.assertTrue(self.pump(lambda: agent.sent("revoke_policy") == [{"policy_id": "pol-1"}]))
        self.pump(lambda: window.active is not None and window.active.row["request"]["action"] == "revoke_policy")
        self.assertEqual(agent.sent("confirm"), [])

    def test_automatic_ssh_blocks_show_time_left_a_plain_card_a_notice_and_a_preview_only_unblock(self):
        agent = Agent()
        window = self.open(agent)
        self.assertTrue(self.pump(lambda: window.banner_title.text() == "Protected"))
        self.assertEqual(window.auto_rows, [])
        now = time.time()
        agent.security["policies"]["autopolicy"] = {
            "state": "active", "policy": {"enabled": True, "threshold": 10, "window_s": 120, "block_s": 900, "expires_wall": now + 86400, "allow": []},
            "ingress": {"state": "ready", "reason": ""},
            "blocks": [{"address": "203.0.113.5", "port": 22, "failures": 10, "window_s": 120, "created_wall": now - 5, "expires_wall": now + 895, "left_s": 895}],
            "recent": [{"kind": "blocked", "address": "203.0.113.5", "wall": now - 5, "failures": 10, "window_s": 120, "block_s": 900,
                        "expires_wall": now + 895}]}
        window.refresh()
        self.assertTrue(self.pump(lambda: len(window.auto_rows) == 1))
        self.assertTrue(window.notice_bar.isVisibleTo(window))
        self.assertIn("LINxAI blocked 203.0.113.5 from connecting over SSH for 15 min", window.notice_text.text())
        self.assertEqual(window.tabs.tabText(1), "Protection (new)")
        window.auto_rows[0]["remove"].click()                      # a preview, never an action
        self.assertTrue(self.pump(lambda: agent.sent("typed_preview") != []))
        self.assertEqual(agent.sent("typed_preview")[-1], {"request": {"action": "response.autopolicy.unblock", "parameters": {"address": "203.0.113.5"}}})
        self.assertEqual(agent.sent("confirm"), [])

    def test_status_strip_and_a_failed_refresh_are_not_reported_as_connected(self):
        # T-5: the window counted as "connected" while the status bar said "database is locked".
        report = dict(READY, broker={"state": "not running", "detail": "not running (socket or file absent)"})
        agent = Agent()
        window = self.open(agent, report=report)
        self.assertTrue(self.pump(lambda: window.strip["broker"][1].text() == "not running"))
        self.assertEqual({key: pair[1].text() for key, pair in window.strip.items()},
                         {"core": "ready", "broker": "not running", "ebpf": "ready", "policy": "ready", "model": "ready"})
        self.assertEqual(window.strip["broker"][1].property("tone"), "bad")
        self.assertIn("sudo systemctl start linxai-broker", window.strip["broker"][1].toolTip())
        self.assertTrue(window.connected)
        def locked(**fields): raise ValueError("OperationalError: database is locked")
        agent.answers["jobs"] = locked
        window.refresh()
        self.assertTrue(self.pump(lambda: window.connected is False))
        self.assertEqual(window.strip["core"][1].text(), "not running")
        self.assertIn("busy saving data", window.status.text())
        self.assertNotIn("OperationalError", window.status.text())
        self.assertEqual(window.banner_title.text(), "Cannot check")

    def test_health_tab_lists_assets_and_checks_selected_now(self):
        snapshot = {"enabled": True, "interval_s": 300, "thresholds": {"memory_warn_percent": 90, "disk_warn_percent": 90},
                    "assets": [{"id": "web", "platform": "linux_agentless", "state": "warning", "checked_at": time.time() - 30, "stale": False,
                                "checks": [{"check": "memory.usage", "ok": True, "summary": {"memory_used_percent": 95.0}}],
                                "warnings": ["memory 95% used (warning at 90%)"]}]}
        agent = Agent(health=snapshot, health_check=lambda asset: {"id": asset, "state": "ok", "duration_s": 0.4})
        window = self.open(agent)
        self.assertTrue(self.pump(lambda: window.health_table.rowCount() == 1))
        self.assertEqual(window.health_table.item(0, 0).text(), "web")
        self.assertEqual(window.health_table.item(0, 2).text(), "warning")
        self.assertIn("memory 95%", window.health_table.item(0, 4).text())
        self.assertIn("memory 95% used", window.health_notes.toPlainText())
        window.health_table.selectRow(0); window.check_button.click()
        self.assertTrue(self.pump(lambda: agent.sent("health_check") == [{"asset": "web"}]))
        self.assertTrue(self.pump(lambda: window.status.text().startswith("web: ok")))
        self.assertEqual(agent.sent("confirm") + agent.sent("typed_preview"), [])        # read-only
        # CA-06(c): a busy agent is not "this agent does not report health"; the last table stays.
        def busy(**fields): raise ValueError("ConnectionResetError: handler slots busy")
        agent.answers["health"] = busy
        window.refresh(); self.pump(seconds=0.5)
        self.assertEqual(window.health_table.rowCount(), 1)
        self.assertNotIn("does not report", window.health_notes.toPlainText())

    def test_cleared_selection_is_not_acted_on(self):
        # SQA 7 Dec 2026 (D17/D18): after the selection was cleared, Check now and Cancel used the old row.
        snapshot = {"enabled": True, "interval_s": 60, "thresholds": {}, "assets": [
            {"id": "winpc", "platform": "windows_agentless", "state": "ok", "checked_at": time.time(), "stale": False, "checks": [], "warnings": []}]}
        agent = Agent(health=snapshot, health_check=lambda asset: {"id": asset, "state": "ok", "duration_s": 0.1},
                      jobs={"jobs": [{"id": "job-1", "action": "service.restart", "state": "failed"}]},
                      job={"id": "job-1", "state": "failed", "request": {"action": "service.restart", "parameters": {"service": "x.service"}},
                           "result": {"reason": "service did not become active", "executed": True}})
        window = self.open(agent)
        self.assertTrue(self.pump(lambda: window.health_table.rowCount() == 1 and window.table.rowCount() == 1))
        window.timer.stop()
        window.health_table.selectRow(0); window.health_table.clearSelection()
        window.table.selectRow(0)
        self.assertTrue(self.pump(lambda: "This did not work." in window.detail.toPlainText()))
        self.assertIn("Restart the x service.", window.detail.toPlainText())
        self.assertNotIn("{", window.detail.toPlainText())
        window.detail_technical.setChecked(True)
        self.assertIn('"action": "service.restart"', window.detail.toPlainText())         # JSON only on request
        window.table.clearSelection()
        self.assertGreaterEqual(window.health_table.currentRow(), 0)                      # Qt keeps the current row
        window.check_health(); window.cancel()
        self.pump(seconds=0.3)
        self.assertEqual(agent.sent("health_check") + agent.sent("cancel"), [])
        self.assertIn("Select", window.status.text())
        window.health_table.selectRow(0); window.check_health()                           # a real selection still works
        self.assertTrue(self.pump(lambda: agent.sent("health_check") == [{"asset": "winpc"}]))

    def test_activity_filters_explain_settings_and_device_controls(self):
        priority = {"enabled": True, "health": {"state": "pressure"}, "records": [],
                    "pending_restorations": [{"id": "prio-1", "pid": 77, "comm": "stress-ng"}]}
        records = [{"timestamp": "2026-12-10T08:00:00", "phase": "dispatch", "status": "succeeded", "module": "operations"},
                   {"timestamp": "2026-12-10T08:00:01", "phase": "check", "status": "failed", "module": "health"}]
        agent = Agent(priority=priority, logs={"records": records, "incidents": []},
                      timeline={"timeline": [{"time": time.time(), "module": "operations", "source": "job", "kind": "job", "id": "job-1",
                                              "summary": "memory.usage done"},
                                             {"time": time.time(), "module": "security", "source": "security", "kind": "incident",
                                              "id": "inc-1", "summary": "an incident"}], "busy": True, "note": "Security rows are missing."},
                      explain=lambda id: {"kind": "job", "id": id, "explanation": ["It read memory usage."]})
        window = self.open(agent)
        self.assertTrue(self.pump(lambda: "stress-ng" in window.views["Settings"].toPlainText()))
        self.assertTrue(self.pump(lambda: "5 of 5 parts are ready." in window.readiness_view.toPlainText()))
        self.assertIn("Background service", window.readiness_view.toPlainText())
        window.timer.stop()
        window.logs_button.click()
        self.assertTrue(self.pump(lambda: "Last 2 records" in window.logs_view.toPlainText()))
        self.assertEqual(agent.sent("logs"), [{"limit": 200}])     # filters are applied here, so an older agent still answers
        window.log_module.setCurrentText("health"); window.logs_button.click()
        self.assertTrue(self.pump(lambda: "Last 1 records" in window.logs_view.toPlainText()))
        self.assertIn("Filter: module health", window.logs_view.toPlainText())
        self.assertNotIn("dispatch", window.logs_view.toPlainText())
        window.log_module.setCurrentIndex(0); window.log_level.setCurrentText("error"); window.logs_button.click()
        self.assertTrue(self.pump(lambda: "level error or worse" in window.logs_view.toPlainText()))
        self.assertNotIn("dispatch", window.logs_view.toPlainText())
        window.log_level.setCurrentIndex(0); window.log_module.setCurrentText("security"); window.timeline_button.click()
        self.assertTrue(self.pump(lambda: "an incident" in window.logs_view.toPlainText()))
        self.assertNotIn("memory.usage done", window.logs_view.toPlainText())
        self.assertIn("Security rows are missing.", window.logs_view.toPlainText())
        window.explain("job-1")
        self.assertTrue(self.pump(lambda: "It read memory usage" in window.logs_view.toPlainText()))
        self.assertEqual(window.explain_id.text(), "job-1")
        window.asset_name.setText("plc1")
        window.feature_name.setText("system.ntp_server"); window.feature_settings.setText("[not an object]")
        window.asset_change("config")
        self.assertIn("JSON object", window.status.text())
        self.assertEqual(agent.sent("device_config_preview"), [])
        window.feature_settings.setText('{"address": "10.0.0.1"}'); window.asset_change("config")
        self.assertTrue(self.pump(lambda: agent.sent("device_config_preview") ==
                                  [{"asset": "plc1", "feature": "system.ntp_server", "settings": {"address": "10.0.0.1"}}]))
        self.assertIn("system.ntp_server", window.feature_name.placeholderText())          # CA-11: the example is a real one
        self.assertEqual([window.advanced_action.itemText(i) for i in range(window.advanced_action.count())],
                         ["device.discover", "device.config.probe", "device.config.batch", "process.priority.lower"])
        window.advanced_action.setCurrentText("device.config.batch")
        window.advanced_parameters.setText('{"changes": [], "transaction_id": "$uuid"}'); window.advanced_preview()
        self.assertTrue(self.pump(lambda: bool(agent.sent("typed_preview"))))
        sent = agent.sent("typed_preview")[0]["request"]
        self.assertEqual((sent["action"], sent["parameters"]["changes"], len(sent["parameters"]["transaction_id"])),
                         ("device.config.batch", [], 36))
        window.advanced_parameters.setText("not json"); window.advanced_preview()
        self.assertIn("JSON object", window.status.text())
        self.assertEqual(len(agent.sent("typed_preview")), 1)
        self.assertEqual(agent.sent("confirm"), [])                # previews only

    def test_iot_value_keeps_its_type_and_a_word_that_looks_like_a_number_is_retried_as_text(self):
        agent = Agent()
        def iot(asset, point, value):
            if point == "mode" and not isinstance(value, str):
                raise ValueError("InvalidParameters: Value is not one of the configured values")
            return agent.row({"action": "iot.point.set", "parameters": {"asset": asset, "point": point, "value": value}})
        agent.answers["iot_preview"] = iot
        window = self.open(agent)
        window.timer.stop()
        window.asset_name.setText("coil-box"); window.point_name.setText("pump")
        for typed, expected in (("true", True), ("21", 21), ("eco", "eco"), ('"21"', "21")):
            window.point_value.setText(typed); window.asset_change("iot_preview")
            self.assertTrue(self.pump(lambda: bool(agent.sent("iot_preview")) and agent.sent("iot_preview")[-1]["value"] == expected
                                      and type(agent.sent("iot_preview")[-1]["value"]) is type(expected)), typed)
            self.pump(lambda: window.active is not None and window.active.row["request"]["parameters"]["value"] == expected)
        window.point_name.setText("mode"); window.point_value.setText("1"); window.asset_change("iot_preview")   # CA-12
        self.assertTrue(self.pump(lambda: agent.sent("iot_preview")[-2:] == [{"asset": "coil-box", "point": "mode", "value": 1},
                                                                              {"asset": "coil-box", "point": "mode", "value": "1"}]))
        self.assertTrue(self.pump(lambda: window.active is not None and window.active.row["request"]["parameters"]["value"] == "1"))
        self.assertIn('to "1"', window.active.plain())
        before = len(agent.sent("iot_preview"))
        window.point_value.setText("  "); window.asset_change("iot_preview")
        self.pump(seconds=0.2)
        self.assertEqual(len(agent.sent("iot_preview")), before)
        self.assertEqual(agent.sent("confirm"), [])


@unittest.skipUnless(DESKTOP, "opt in for installed Qt desktop tests")
class FaceWindowTests(unittest.TestCase):
    """The Face-ID-style window, driven by a scripted preview source. No camera and no face service."""
    JPEG = None

    def frame(self):
        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtGui import QColor, QImage
        image = QImage(320, 240, QImage.Format.Format_Grayscale8); image.fill(QColor(90, 90, 90))
        data, buffer = QByteArray(), QBuffer()
        buffer.setBuffer(data); buffer.open(QIODevice.OpenModeFlag.WriteOnly); image.save(buffer, "JPEG")
        import base64
        return base64.b64encode(bytes(data)).decode()

    def live(self, **changes):
        reply = {"session": 1, "active": True, "mode": "authenticate", "seq": 1, "need": 20, "steps": 30, "phase": "capture", "good": 7, "step": 12,
                 "faces": 1, "text": "Move your head slowly to your left. Keep facing the camera", "hint": "turn", "arrow": "left", "box": [100, 60, 80, 80], "width": 320,
                 "height": 240, "label": "service.restart", "frame": self.frame(), "outcome": None,
                 "enrolled": True, "qualified": True, "primary_enabled": True}
        reply.update(changes)
        return reply

    def open(self, source, chrome=None):
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        self.app = QApplication.instance() or QApplication([])
        agent = Agent()
        if chrome is not None: agent.chrome = chrome
        window = build_window(agent, None, readiness=lambda: READY, face_source=source)
        self.addCleanup(self.close, window)
        return window

    def close(self, window):
        if window.face_timer is not None: window.face_timer.stop()
        window.timer.stop(); window.clock.stop()
        window.pool.waitForDone(3000); self.app.processEvents()
        if window.face_window is not None: window.face_window.close()
        window.close()

    def pump(self, predicate, seconds=3):
        deadline = time.monotonic() + seconds
        while not predicate() and time.monotonic() < deadline:
            self.app.processEvents(); time.sleep(0.01)
        return predicate()

    def test_window_opens_while_the_camera_is_in_use_and_shows_one_instruction_then_the_result(self):
        replies = [{"session": 0, "active": False, "seq": 0, "outcome": None}, self.live(), self.live(seq=2, text="Good. Now to your right", arrow="right"),
                   {"session": 1, "active": False, "seq": 2, "need": 20, "steps": 30, "enrolled": True, "qualified": False, "primary_enabled": False,
                    "outcome": {"kind": "enrolled", "reason": None, "text": "Face recorded."}}]
        asked = []
        def source(after):
            asked.append(after)
            return replies[min(len(asked) - 1, len(replies) - 1)]
        window = self.open(source)
        window.face_timer.setInterval(20)
        self.assertTrue(self.pump(lambda: window.face_window is not None and window.face_window.isVisible() and "right" in window.face_window.instruction.text()))
        shown = window.face_window
        self.assertEqual(shown.bar.maximum(), 20)
        self.assertTrue(self.pump(lambda: shown.heading.text() == "Face recorded"))
        self.assertEqual(shown.instruction.text(), "Face recorded.")
        self.assertIn("It is not used yet", shown.detail.text())
        self.assertFalse(shown.bar.isVisible())
        self.assertGreater(max(asked), 0)                                    # it asks only "anything newer than this?"

    def test_the_window_opens_by_itself_for_a_capture_this_window_did_not_start_and_explains_a_wrong_way(self):
        """The camera qualification runs its own capture in a root process; the service reports it as an active check and the
        window, which started nothing, opens and shows the guidance and then the plain reason."""
        live = self.live(label="Camera qualification: owner_live", text="Wrong way", hint="wrong_way", arrow=None)
        failed = {"session": 1, "active": False, "seq": 3, "need": 20, "steps": 30, "enrolled": True, "qualified": False, "primary_enabled": False,
                  "outcome": {"kind": "failed", "reason": "wrong_way", "good": None, "total": 30, "text": "You moved your head the wrong way."}}
        script = [{"session": 0, "active": False, "seq": 0, "outcome": None}, live, live, failed]
        calls = []
        def source(after):
            calls.append(after)
            return script[min(len(calls) - 1, len(script) - 1)]
        window = self.open(source)
        window.face_timer.setInterval(20)
        self.assertTrue(self.pump(lambda: window.face_window is not None and window.face_window.isVisible()))
        self.assertEqual(window.face_window.who.text(), "Camera qualification: owner_live")
        self.assertTrue(self.pump(lambda: "wrong way" in window.face_window.detail.text()))

    def test_a_result_from_before_the_window_opened_is_not_popped_up_and_a_failure_is_explained(self):
        stale = {"session": 4, "active": False, "seq": 9, "outcome": {"kind": "approved", "text": "Face accepted."}}
        failed = {"session": 5, "active": False, "seq": 9, "outcome": {"kind": "failed", "reason": "too_few", "good": 7, "total": 30,
                                                                       "text": "Too few frames had exactly one face (7 of 30)."}}
        script = [stale, stale, failed]
        calls = []
        def source(after):
            calls.append(1)
            return script[min(len(calls) - 1, len(script) - 1)]
        window = self.open(source)
        window.face_timer.setInterval(20)
        self.assertTrue(self.pump(lambda: window.face_window is not None and window.face_window.isVisible()))
        self.assertIn("(7 of 30)", window.face_window.detail.text())
        self.assertEqual(window.face_window.heading.text(), "Face check did not succeed")

    def test_an_unreachable_service_is_quiet_and_retried_slowly(self):
        def source(after):
            raise PermissionError("no preview for you")
        window = self.open(source)
        window.face_timer.setInterval(20)
        self.assertTrue(self.pump(lambda: window.face_hold > time.monotonic()))
        self.assertIsNone(window.face_window)

    def test_settings_buttons_follow_the_recorded_state(self):
        window = self.open(lambda after: {"session": 0, "active": False, "seq": 0, "outcome": None})
        self.assertEqual(sorted(window.face_buttons), ["again", "delete", "setup"])
        self.assertEqual([window.face_buttons[k].text() for k in ("setup", "again", "delete")],
                         ["Set up face sign-in…", "Record again…", "Delete my face…"])
        self.assertFalse(window.face_buttons["again"].isVisibleTo(window)); self.assertFalse(window.face_buttons["delete"].isVisibleTo(window))
        window.face_buttons["again"].click()
        self.assertTrue(self.pump(lambda: window.active is not None and window.active.row["request"]["action"] == "auth.face.enroll"))
        self.assertEqual(window.active.row["request"]["parameters"], {})
        self.assertIsNotNone(window.active.confirm)                          # the preview-then-Confirm step is still there

    def test_remote_console_has_no_face_buttons_and_no_preview_poll(self):
        import types
        chrome = types.SimpleNamespace(label=lambda: "server", state=lambda: "connected", problem=lambda: "", admin_note="at the server",
                                       reconnect=lambda: None, open_servers=lambda parent: None)
        calls = []
        window = self.open(lambda after: calls.append(after), chrome=chrome)
        self.assertEqual(window.face_buttons, {})
        self.assertIsNone(window.face_timer)
        self.pump(lambda: False, seconds=0.3)
        self.assertEqual(calls, [])


class FailureTextTests(unittest.TestCase):
    def test_failures_are_sentences_and_the_agent_hint_only_when_the_agent_is_unreachable(self):
        from ui.desktop import describe_failure
        self.assertIn("linxai-agent", describe_failure("FileNotFoundError: [Errno 2] No such file"))
        self.assertIn("linxai-agent", describe_failure("ConnectionRefusedError: [Errno 111]"))
        for reason in ("ValueError: UnsupportedAction: x is not supported", "TimeoutError: timed out",
                       "ValueError: ValueError: cannot be cancelled"):
            text = describe_failure(reason)
            self.assertNotIn("linxai-agent", text)
            self.assertNotIn("Error", text)
            self.assertNotIn("UnsupportedAction", text)
