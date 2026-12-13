"""Requirements 61-62: log viewer and deterministic explain mode."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from operations.explain import explain_anomaly, explain_incident, explain_job, tail_jsonl, timeline


class ExplainTests(unittest.TestCase):
    def test_tail_skips_corrupt_lines_filters_and_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "operations.jsonl"
            lines = [json.dumps({"operation_id": "a" if n % 2 else "b", "n": n}) for n in range(10)] + ["{broken"]
            path.write_text("\n".join(lines) + "\n")
            self.assertEqual([r["n"] for r in tail_jsonl(path, 3)], [7, 8, 9])
            self.assertEqual({r["operation_id"] for r in tail_jsonl(path, 50, operation_id="a")}, {"a"})
            self.assertEqual(tail_jsonl(Path(temp) / "missing.jsonl"), [])
            self.assertLessEqual(len(tail_jsonl(path, 10_000)), 200)

    def test_succeeded_job_with_restoration_and_warning(self):
        row = {"text": "lower priority of my build", "privilege": "unprivileged", "state": "succeeded",
               "request": {"action": "process.priority.lower", "parameters": {"pid": 42, "start_ticks": 7, "nice": 10}},
               "security_warnings": [{"rule": "temporary_executable_attempt", "target": "/tmp/*"}],
               "result": {"verified": True, "restoration": {"action": "process.priority.restore"}}}
        audit = [{"phase": "validation", "status": "passed"}] * 3
        text = " ".join(explain_job(row, audit))
        for fragment in ("process 42", "ordinary account", "3 mandatory", "verified", "process.priority.restore", "temporary_executable_attempt"):
            self.assertIn(fragment, text)

    def test_failed_and_uncertain_jobs_report_only_recorded_facts(self):
        failed = {"state": "failed", "privilege": "authenticated_admin",
                  "request": {"action": "service.restart", "parameters": {"service": "nginx.service"}}, "result": {"reason": "denied"}}
        audit = [{"phase": "validation", "status": "failed", "details": {"requirement": "service_exists", "reason": "Required state absent"}}]
        text = " ".join(explain_job(failed, audit))
        self.assertIn("administrator authorization", text)
        self.assertIn("service_exists", text)
        self.assertNotIn("verified", text)
        unknown = " ".join(explain_job({"state": "unknown", "request": {"action": "service.stop", "parameters": {"service": "x.service"}}}))
        self.assertIn("does not retry", unknown)

    def test_incident_and_anomaly_are_framed_as_evidence_not_proof(self):
        incident = {"rule": "sensitive_file_attempt", "severity": "warning", "response": "none",
                    "evidence": {"uid": 1000, "process": "cat", "target": {"path": "/etc/shadow"}}}
        self.assertIn("outcome is unknown", " ".join(explain_incident(incident)))
        anomaly = {"key": "/usr/bin/nc", "uid": 1000, "score_bits": 8.6, "baseline_events": 3000}
        self.assertIn("advisory", " ".join(explain_anomaly(anomaly)))

    def test_timeline_merges_modules_newest_first_and_bounds(self):
        rows = timeline(jobs=[{"id": "j1", "created": 10.0, "request": {"action": "memory.usage"}, "state": "succeeded"}],
                        audit=[{"operation_id": "o1", "phase": "result", "status": "succeeded",
                                "timestamp": "1970-01-01T00:00:20+00:00"}, {"phase": "broken"}],
                        incidents=[{"id": "i1", "created": 30.0, "rule": "shell_network_connection",
                                    "evidence": {"target": {"address": "203.0.113.9", "port": 443}}}],
                        anomalies=[{"id": "a1", "created": 40.0, "key": "exec:/usr/bin/factor", "score_bits": 8.6}],
                        policies=[{"id": "p1", "created": 50.0, "state": "active", "address": "127.0.0.1", "port": 4444}])
        # RC-8 (audit 11 Dec 2026): a ledger row names the module that wrote it, not "audit";
        # `source` says where the row was read from. This test now also runs off Linux.
        self.assertEqual([r["module"] for r in rows], ["response", "learning", "security", "operations", "operations"])
        self.assertEqual([r["source"] for r in rows], ["response", "learning", "security", "audit", "job"])
        self.assertIn("shell_network_connection on 203.0.113.9:443", rows[2]["summary"])
        self.assertEqual(len(timeline(jobs=[{"id": str(i), "created": float(i), "request": {}} for i in range(500)], limit=500)), 200)


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "getuid") and os.getuid() != 0, "native agent")
class NativeAgentExplainTests(unittest.TestCase):
    def test_agent_runs_read_then_lists_logs_and_explains(self):
        from operations.agent import Agent
        with tempfile.TemporaryDirectory(prefix=".linxai-explain-", dir=Path.home()) as temp:
            os.chmod(temp, 0o700)
            state, workspace = Path(temp) / "state", Path(temp) / "work"
            workspace.mkdir(mode=0o700)
            agent = Agent(state, str(workspace))
            uid = os.getuid()
            row = agent.handle(uid, {"version": 1, "method": "typed_preview", "request": {"action": "memory.usage", "parameters": {}}})
            agent.handle(uid, {"version": 1, "method": "confirm", "id": row["id"], "digest": row["digest"]})
            agent.jobs.process(row["id"])
            logs = agent.handle(uid, {"version": 1, "method": "logs", "limit": 20})
            self.assertTrue(any(r.get("phase") == "result" for r in logs["records"]))
            explained = agent.handle(uid, {"version": 1, "method": "explain", "id": row["id"]})
            self.assertEqual(explained["kind"], "job")
            self.assertIn("postconditions were verified", " ".join(explained["explanation"]))
            self.assertIn("Memory:", " ".join(explained["explanation"]))        # H-2: the figures themselves
            self.assertTrue(any(r.get("phase") == "job" and r["details"]["job_id"] == row["id"] for r in logs["records"]))
            events = agent.handle(uid, {"version": 1, "method": "timeline", "limit": 20})["timeline"]
            self.assertEqual({(r["module"], r["source"]) for r in events}, {("operations", "job")})   # a job is one row
            self.assertTrue(all(a["time"] >= b["time"] for a, b in zip(events, events[1:])))
            with self.assertRaises(ValueError):
                agent.handle(uid, {"version": 1, "method": "logs", "limit": 0})

    def test_security_view_says_busy_while_the_monitor_holds_the_lock(self):
        # SQA 10 Dec 2026: after a reboot the monitor's catch-up writes outlasted the 5 s lock
        # timeout and the desktop showed "OperationalError: database is locked".
        import sqlite3
        from unittest.mock import patch
        from operations.agent import Agent
        import operations.agent as agent_module
        with tempfile.TemporaryDirectory(prefix=".linxai-busy-", dir=Path.home()) as temp:
            os.chmod(temp, 0o700)
            state, workspace = Path(temp) / "state", Path(temp) / "work"
            workspace.mkdir(mode=0o700)
            agent = Agent(state, str(workspace))
            (state / "security.sqlite").touch(mode=0o600)
            uid = os.getuid()
            with patch.object(agent_module, "Store", side_effect=sqlite3.OperationalError("database is locked")):
                answer = agent.handle(uid, {"version": 1, "method": "security"})
            self.assertEqual(answer["status"], "busy")
            self.assertIn("catching up", answer["reason"])
            self.assertEqual(answer["incidents"], [])
            with patch.object(agent_module, "Store", side_effect=sqlite3.OperationalError("no such table: records")):
                with self.assertRaises(sqlite3.OperationalError):    # other database faults are not hidden
                    agent.handle(uid, {"version": 1, "method": "security"})


if __name__ == "__main__":
    unittest.main()
