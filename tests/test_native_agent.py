"""Native authenticated agent, actual operations and durable restart; no model/GUI."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest

from operations.agent import Agent, AgentClient, serve


@unittest.skipUnless(sys.platform == "linux", "native Linux required")
class NativeAgentTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0: self.skipTest("ordinary user required")
        self.temp = self.enterContext(tempfile.TemporaryDirectory(prefix=".linxai-agent-", dir=Path.home()))
        self.state = Path(self.temp) / "state"
        self.workspace = Path(self.temp) / "workspace"
        self.workspace.mkdir(mode=0o700)
        self.agent = Agent(self.state, str(self.workspace))
        self.stop = threading.Event()
        self.thread = threading.Thread(target=serve, args=(self.agent, self.state / "agent.sock", self.stop), daemon=True)
        self.thread.start()
        for _ in range(100):
            if (self.state / "agent.sock").exists(): break
            time.sleep(0.01)
        self.client = AgentClient(self.state / "agent.sock")

    def tearDown(self):
        self.stop.set()
        self.thread.join(timeout=4)
        self.agent.store.close()

    def wait_result(self, key):
        row = self.client.call("job", id=key)
        # Observe the complete existing lifecycle: command + three check phases
        # and IPC scheduling. This does not change any product execution deadline.
        service = self.agent.jobs.service_factory(threading.Event())
        timeout = self.agent.registry.prepare(row["request"]["action"], row["request"]["parameters"]).contract.timeout_s + 3 * service.validation_timeout + 5
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            row = self.client.call("job", id=key)
            if row["state"] in {"succeeded", "failed", "unknown", "review_required"}: return row
            time.sleep(0.02)
        self.fail("Job did not finish within native test bound: state=" + repr(row.get("state")) + "; worker_degraded=" + repr(self.agent.jobs.degraded))

    def test_real_read_survives_client_disconnect_and_reopen(self):
        preview = self.client.call("preview", text="show memory usage")
        self.assertEqual(preview["state"], "preview")
        self.client.call("confirm", id=preview["id"], digest=preview["digest"])
        # A new client observes the independently running agent's durable result.
        self.client = AgentClient(self.state / "agent.sock")
        result = self.wait_result(preview["id"])
        self.assertEqual(result["state"], "succeeded", result)
        self.assertTrue(result["result"]["verified"])
        self.assertTrue(self.client.call("jobs")["jobs"])
        with self.assertRaises(ValueError):
            self.client.call("confirm", id=preview["id"], digest=preview["digest"])

    def test_second_agent_cannot_unlink_socket_or_reconcile_running_jobs(self):
        other = Agent(self.state, str(self.workspace))
        try:
            with self.assertRaises(BlockingIOError):
                serve(other, self.state / "agent.sock", threading.Event())
            self.assertTrue((self.state / "agent.sock").is_socket())
            self.assertEqual(self.client.call("status")["uid"], os.getuid())
        finally:
            other.store.close()

    def test_client_authority_fields_and_wrong_identity_rejected(self):
        with self.assertRaises(PermissionError):
            self.agent.handle(self.agent.uid + 1, {"version": 1, "method": "jobs"})
        with self.assertRaises(ValueError):
            self.client.call("preview", text="memory usage", authenticated=True)
        with self.assertRaises(ValueError):        # "source" labels voice only; nothing else is accepted
            self.client.call("preview", text="memory usage", source="web")

    def ledger(self):
        import json
        path = self.state / "operations.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_agent_audits_start_voice_and_stop_with_standard_fields(self):
        # Requirement 59 (standard fields) and SRS FR-10 (voice, startup and shutdown records).
        preview = self.client.call("preview", text="show memory usage", source="voice")
        self.assertEqual(preview["state"], "preview")
        self.stop.set(); self.thread.join(timeout=4)
        records = self.ledger()
        events = [(r["event_type"], r["status"]) for r in records]
        self.assertIn(("agent", "started"), events)
        self.assertIn(("voice", "transcribed"), events)
        self.assertEqual(events[-1], ("agent", "stopped"))
        voice = next(r for r in records if r["event_type"] == "voice")
        self.assertEqual(voice["details"], {"characters": 17, "words": 3})
        self.assertNotIn("memory", json.dumps(voice))           # the transcript is not copied into the ledger
        for record in records:
            for field in ("timestamp", "session_id", "host", "module", "event_type", "level", "details"):
                self.assertIn(field, record)
            # The opt-in priority policy (D3) writes its own records to the same ledger.
            expected = next((m for m in ("priority", "health") if str(record["event_type"]).startswith(m)), "operations")
            self.assertEqual(record["module"], expected, record["event_type"])
            self.assertEqual(record["session_id"], records[0]["session_id"])
