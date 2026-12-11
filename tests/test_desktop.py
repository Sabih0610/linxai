"""Explicit Qt offscreen contract test; not physical desktop/hardware acceptance."""
import os
import time
import unittest


@unittest.skipUnless(os.environ.get("LINXAI_TEST_DESKTOP") == "1", "opt in for installed Qt desktop tests")
class DesktopTests(unittest.TestCase):
    def test_nonblocking_preview_and_confirm_with_deterministic_backend(self):
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        class Backend:
            def __init__(self): self.confirmed = False
            def call(self, method, **fields):
                if method == "preview": return {"id": "preview-1", "digest": "exact", "state": "preview"}
                if method == "confirm": self.confirmed = True; return {"id": "preview-1"}
                if method == "jobs": return {"jobs": []}
                if method == "status": return {"uid": 1000, "workspace": "/lab"}
                if method == "security": return {"status": "test double; no actual sensor", "incidents": []}
        backend = Backend()
        app = QApplication.instance() or QApplication([])
        window = build_window(backend)
        window.input.setText("show memory usage")
        window.plan_button.click()
        deadline = time.monotonic() + 3
        while not window.confirm_button.isEnabled() and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        self.assertTrue(window.confirm_button.isEnabled())
        window.confirm_button.click()
        while not backend.confirmed and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        self.assertTrue(backend.confirmed)
        self.assertEqual(window.tabs.count(), 7)          # Assistant, Operations, Assets, Security, Activity, Health, Logs
        window.timer.stop()
        window.pool.waitForDone(3000)
        app.processEvents()
        window.close()

    def test_voice_reaches_preview_without_confirmation(self):
        from unittest.mock import Mock, patch
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[]}
            if method=="preview":return {"id":"voice-job","digest":"bound"}
            return {}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend,"/existing/test-only-model")
        with patch("voice.client.listen",return_value="show memory usage"):
            window.voice_button.click()
            deadline=time.monotonic()+3
            while not window.confirm_button.isEnabled() and time.monotonic()<deadline:
                app.processEvents();time.sleep(0.01)
        self.assertEqual(window.input.text(),"show memory usage")
        self.assertTrue(window.confirm_button.isEnabled())
        self.assertFalse(any(call.args[0]=="confirm" for call in backend.call.call_args_list))
        previews=[call for call in backend.call.call_args_list if call.args[0]=="preview"]
        self.assertEqual(previews[-1].kwargs,{"text":"show memory usage","source":"voice"})   # audited as voice (FR-10)
        window.timer.stop();window.pool.waitForDone(3000);app.processEvents();window.close()

    def test_device_profile_answer_cannot_be_confirmed(self):
        from unittest.mock import Mock
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[]}
            if method=="preview":return {"answer":True,"device":"srl1","proven":["system.hostname"]}
            return {}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        window.input.setText("what can srl1 do");window.plan_button.click()
        deadline=time.monotonic()+3
        while '"answer"' not in window.preview_text.toPlainText() and time.monotonic()<deadline:
            app.processEvents();time.sleep(0.01)
        self.assertIn('"proven"',window.preview_text.toPlainText())
        self.assertFalse(window.confirm_button.isEnabled())       # an answer is information, never a job
        self.assertIsNone(window.preview)
        window.confirm()                                           # even a direct call sends nothing
        window.pool.waitForDone(3000);app.processEvents()
        self.assertFalse(any(call.args[0]=="confirm" for call in backend.call.call_args_list))
        window.timer.stop();window.close()

    def test_health_tab_lists_assets_and_checks_selected_now(self):
        from unittest.mock import Mock
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        snapshot={"enabled":True,"interval_s":300,"thresholds":{"memory_warn_percent":90,"disk_warn_percent":90},
                  "assets":[{"id":"web","platform":"linux_agentless","state":"warning","checked_at":time.time()-30,"stale":False,
                             "checks":[{"check":"memory.usage","ok":True,"summary":{"memory_used_percent":95.0}}],
                             "warnings":["memory 95% used (warning at 90%)"]}]}
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[]}
            if method=="health":return snapshot
            if method=="health_check":return {"id":fields["asset"],"state":"ok","duration_s":0.4}
            return {}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        deadline=time.monotonic()+3
        while window.health_table.rowCount()==0 and time.monotonic()<deadline:
            app.processEvents();time.sleep(0.01)
        self.assertEqual(window.health_table.item(0,0).text(),"web")
        self.assertEqual(window.health_table.item(0,2).text(),"warning")
        self.assertIn("memory 95%",window.health_table.item(0,4).text())
        self.assertIn("memory 95% used",window.health_notes.toPlainText())
        window.health_table.selectRow(0);window.check_health()
        while not any(c.args[0]=="health_check" for c in backend.call.call_args_list) and time.monotonic()<deadline:
            app.processEvents();time.sleep(0.01)
        checks=[c for c in backend.call.call_args_list if c.args[0]=="health_check"]
        self.assertEqual(checks[0].kwargs,{"asset":"web"})
        self.assertFalse(any(c.args[0] in {"confirm","typed_preview"} for c in backend.call.call_args_list))   # read-only
        window.timer.stop();window.pool.waitForDone(3000);app.processEvents();window.close()

    def test_changed_input_cannot_accept_stale_async_preview(self):
        import threading
        from unittest.mock import Mock
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        entered,released=threading.Event(),threading.Event()
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[]}
            if method=="preview":
                entered.set();released.wait(2)
                return {"id":"stale","digest":"old"}
            return {}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        window.input.setText("show memory usage");window.plan_button.click()
        self.assertTrue(entered.wait(2))
        window.input.setText("restart another service");released.set()
        window.pool.waitForDone(3000);app.processEvents()
        self.assertFalse(window.confirm_button.isEnabled())
        self.assertIsNone(window.preview)
        window.timer.stop();window.close()

    def test_refusal_replaces_old_preview_and_survives_refresh(self):
        # SQA 7 Dec 2026 (desktop D05-D07 on the lab VM): a refused request left the previous
        # preview on screen, and the 1.5 s refresh replaced the reason with "Agent connected".
        from unittest.mock import Mock
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[]}
            if method=="preview":
                if "delete" in fields["text"]:
                    raise ValueError("UnsupportedAction: destructive disk and file-system operations are not supported actions")
                return {"id":"p1","digest":"d1","action":"memory.usage"}
            return {}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        def pump(predicate, seconds=3):
            deadline=time.monotonic()+seconds
            while not predicate() and time.monotonic()<deadline:
                app.processEvents();time.sleep(0.01)
        window.input.setText("show memory usage");window.plan_button.click()
        pump(lambda: window.confirm_button.isEnabled())
        self.assertIn("memory.usage",window.preview_text.toPlainText())
        window.input.setText("delete every file under /");window.plan_button.click()
        self.assertNotIn("memory.usage",window.preview_text.toPlainText())    # cleared at once
        pump(lambda: "Reason" in window.preview_text.toPlainText())
        shown=window.preview_text.toPlainText()
        self.assertIn("nothing will run",shown)
        self.assertIn("destructive disk",shown)
        self.assertNotIn("start linxai-agent",shown)                           # the agent answered
        self.assertFalse(window.confirm_button.isEnabled())
        window.refresh();pump(lambda: False, 0.5)                              # a refresh completes
        self.assertIn("preview box",window.status.text())
        self.assertIn("destructive disk",window.preview_text.toPlainText())
        window.notice_until=0;window.refresh();pump(lambda: "Agent connected" in window.status.text())
        self.assertIn("Agent connected",window.status.text())                  # after the hold
        window.input.setText("   ");window.plan_button.click()
        self.assertIn("type a request",window.preview_text.toPlainText())
        self.assertFalse(any(c.args[0]=="preview" and not c.kwargs["text"].strip() for c in backend.call.call_args_list))
        window.timer.stop();window.pool.waitForDone(3000);app.processEvents();window.close()

    def test_cleared_selection_is_not_acted_on(self):
        # SQA 7 Dec 2026 (D17/D18 on the lab VM): after the selection was cleared, Check now
        # checked the previously selected asset and Cancel tried the previously selected job.
        from unittest.mock import Mock
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        snapshot={"enabled":True,"interval_s":60,"thresholds":{},"assets":[
            {"id":"winpc","platform":"windows_agentless","state":"ok","checked_at":time.time(),"stale":False,"checks":[],"warnings":[]}]}
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[{"id":"job-1","action":"service.restart","state":"failed"}]}
            if method=="health":return snapshot
            return {"id":"x","state":"ok","duration_s":0.1}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        deadline=time.monotonic()+3
        while (window.health_table.rowCount()==0 or window.table.rowCount()==0) and time.monotonic()<deadline:
            app.processEvents();time.sleep(0.01)
        window.timer.stop();window.pool.waitForDone(3000);app.processEvents()
        window.health_table.selectRow(0);window.health_table.clearSelection()
        window.table.selectRow(0);window.table.clearSelection()
        self.assertGreaterEqual(window.health_table.currentRow(),0)        # Qt keeps the current row
        backend.call.reset_mock()
        window.check_health();window.cancel()
        window.pool.waitForDone(3000);app.processEvents()
        self.assertFalse(any(c.args[0] in {"health_check","cancel"} for c in backend.call.call_args_list))
        self.assertIn("Select",window.status.text())
        window.health_table.selectRow(0);window.check_health()              # a real selection still works
        window.pool.waitForDone(3000);app.processEvents()
        self.assertEqual([c.kwargs for c in backend.call.call_args_list if c.args[0]=="health_check"],[{"asset":"winpc"}])
        window.close()

    def test_logs_tab_priority_view_and_iot_controls_reach_the_agent(self):
        # Desktop coverage, 10 Dec 2026: logs, timeline, explain, readiness, the automatic
        # priority policy and IoT/device-feature previews were reachable only from the CLI.
        from unittest.mock import Mock, patch
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        priority={"enabled":True,"health":{"state":"pressure"},"records":[],
                  "pending_restorations":[{"id":"prio-1","pid":77,"comm":"stress-ng"}]}
        backend=Mock()
        def response(method,**fields):
            if method=="jobs":return {"jobs":[{"id":"job-1","action":"memory.usage","state":"succeeded"}]}
            if method=="priority":return priority
            if method=="logs":return {"records":[{"timestamp":"2026-12-10T08:00:00","phase":"dispatch","status":"succeeded"}],"incidents":[]}
            if method=="timeline":return {"timeline":[{"time":time.time(),"module":"operations","kind":"job","id":"job-1","summary":"memory.usage done"}]}
            if method=="explain":return {"kind":"job","id":fields["id"],"explanation":["It read memory usage."]}
            if method in {"iot_preview","device_config_preview","priority_restore"}:
                return {"id":"p-"+method,"digest":"d","state":"preview","request":{"action":method,"parameters":fields}}
            return {}
        backend.call.side_effect=response
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        def pump(predicate, seconds=3):
            deadline=time.monotonic()+seconds
            while not predicate() and time.monotonic()<deadline:
                app.processEvents();time.sleep(0.01)
        pump(lambda: "prio-1" in window.views["Security"].toPlainText() and window.table.rowCount()==1)
        self.assertIn("Waiting for you to restore",window.views["Security"].toPlainText())
        window.timer.stop();window.pool.waitForDone(3000);app.processEvents()
        self.assertEqual(window.tabs.tabText(window.tabs.count()-1),"Logs")
        window.logs_button.click();pump(lambda: "Last 1 records" in window.logs_view.toPlainText())
        self.assertIn("dispatch",window.logs_view.toPlainText())
        window.timeline_button.click();pump(lambda: "memory.usage done" in window.logs_view.toPlainText())
        window.table.selectRow(0);window.pool.waitForDone(3000);app.processEvents()
        window.explain_selected();pump(lambda: "It read memory usage" in window.logs_view.toPlainText())
        self.assertEqual(window.explain_id.text(),"job-1")
        with patch("operations.status.collect",return_value={"core":{"state":"ready","detail":"agent answering"}}):
            window.readiness_button.click();pump(lambda: "1 of 1 ready" in window.logs_view.toPlainText())
        self.assertIn("1 of 1 ready",window.logs_view.toPlainText())
        window.asset_name.setText("plc1");window.point_name.setText("setpoint");window.point_value.setText("21")
        window.asset_change("iot_preview");pump(lambda: window.confirm_button.isEnabled())
        self.assertTrue(window.confirm_button.isEnabled())
        window.feature_name.setText("ntp");window.feature_settings.setText("[not an object]")
        backend.call.reset_mock()
        window.asset_change("config");window.pool.waitForDone(3000);app.processEvents()
        self.assertIn("JSON object",window.status.text())
        window.feature_settings.setText('{"server": "10.0.0.1"}')
        window.asset_change("config");window.pool.waitForDone(3000);app.processEvents()
        window.incident_id.setText(" prio-1 ");window.security_preview("priority_restore","id")
        window.pool.waitForDone(3000);app.processEvents()
        calls={c.args[0]:c.kwargs for c in backend.call.call_args_list}
        self.assertEqual(calls["device_config_preview"],{"asset":"plc1","feature":"ntp","settings":{"server":"10.0.0.1"}})
        self.assertEqual(calls["priority_restore"],{"id":"prio-1"})
        self.assertFalse(any(c.args[0]=="confirm" for c in backend.call.call_args_list))   # previews only
        window.close()

    def test_iot_value_keeps_its_type(self):
        from unittest.mock import Mock
        from PySide6.QtWidgets import QApplication
        from ui.desktop import build_window
        backend=Mock()
        backend.call.side_effect=lambda method,**fields: {"jobs":[]} if method=="jobs" else {"id":"p","digest":"d"}
        app=QApplication.instance() or QApplication([])
        window=build_window(backend)
        window.timer.stop();window.pool.waitForDone(3000);app.processEvents()
        window.asset_name.setText("coil-box");window.point_name.setText("pump")
        for typed,expected in (("true",True),("21",21),("eco","eco")):
            window.point_value.setText(typed);window.asset_change("iot_preview")
            window.pool.waitForDone(3000);app.processEvents()
            sent=[c.kwargs for c in backend.call.call_args_list if c.args[0]=="iot_preview"][-1]
            self.assertEqual(sent,{"asset":"coil-box","point":"pump","value":expected})
            self.assertIs(type(sent["value"]),type(expected))
        window.point_value.setText("  ");backend.call.reset_mock();window.asset_change("iot_preview")
        window.pool.waitForDone(3000);app.processEvents()
        self.assertFalse(any(c.args[0]=="iot_preview" for c in backend.call.call_args_list))
        window.close()


class FailureTextTests(unittest.TestCase):
    def test_agent_hint_only_when_the_agent_is_unreachable(self):
        from ui.desktop import describe_failure
        self.assertIn("start linxai-agent", describe_failure("FileNotFoundError: [Errno 2] No such file"))
        self.assertIn("start linxai-agent", describe_failure("ConnectionRefusedError: [Errno 111]"))
        self.assertEqual(describe_failure("ValueError: UnsupportedAction: x"), "ValueError: UnsupportedAction: x")
        self.assertEqual(describe_failure("TimeoutError: timed out"), "TimeoutError: timed out")
        self.assertEqual(describe_failure("ValueError: ValueError: cannot be cancelled"), "ValueError: cannot be cancelled")
