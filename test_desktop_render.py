"""Requirement 41: the desktop shows previews, security state and activity as readable text."""
import json
import unittest

from ui.render import (format_detail, format_health, format_inspection, format_jobs, format_preview, format_security,
                       format_status, health_rows)

NOW = 1_800_000_000.0


def preview_row(**extra):
    row = {"id": "p-1", "digest": "d", "state": "preview", "created": NOW, "expires": NOW + 60,
           "request": {"action": "service.restart", "parameters": {"service": "nginx.service"}},
           "target": {"account_uid": 1000, "workspace": "/home/owner/work"}, "privilege": "authenticated_admin",
           "mandatory_checks": ["linux_runtime", "authenticated_authorization"], "postconditions": ["service_active"],
           "security_context": "checked", "security_warnings": []}
    row.update(extra)
    return row


class PreviewTextTests(unittest.TestCase):
    def test_summary_then_the_full_preview_that_confirm_binds_to(self):
        row = preview_row()
        text = format_preview(row)
        self.assertTrue(text.startswith("Action: service.restart\nParameters: service=nginx.service\n"))
        self.assertIn("Privilege: authenticated_admin", text)
        self.assertIn("Checked again at dispatch: linux_runtime, authenticated_authorization", text)
        self.assertIn("Security: no recent incidents on this host", text)
        self.assertIn("Preview valid for 60s", text)
        full = text.split("Full preview (what Confirm binds to):\n", 1)[1]
        self.assertEqual(json.loads(full), row)                        # nothing is hidden from the owner

    def test_warnings_read_as_rule_target_and_age_not_json(self):
        warning = {"incident_id": "i-1", "rule": "credential_read", "severity": "critical", "age_s": 240,
                   "target": "/etc/shadow", "uid": 1001, "related_to_action": True,
                   "message": "Recent security incident on this host; review it before authorizing this privileged operation.",
                   "interpretation": "Advisory evidence only; it does not block or authorize this preview."}
        summary = format_preview(preview_row(security_warnings=[warning])).split("Full preview")[0]
        self.assertIn("Security warnings (1):", summary)
        self.assertIn("! [critical] credential_read on /etc/shadow by uid 1001, 4 min ago", summary)
        self.assertIn("This operation is related to that incident.", summary)
        self.assertIn("does not block or authorize", summary)
        self.assertNotIn("{", summary)

    def test_monitor_states_conflicts_and_answers(self):
        self.assertIn("monitor has not recorded state", format_preview(preview_row(security_context="monitor_not_connected")))
        conflicts = {"decision": "warn", "findings": [{"level": "warn", "code": "port_in_use", "detail": "port 8080 is in use"}],
                     "alternatives": [{"reason": "free port", "request": {"action": "service.start",
                                                                       "parameters": {"service": "web.service", "port_free": 8082}}}]}
        text = format_preview(preview_row(conflicts=conflicts))
        self.assertIn("Conflict analysis: warn", text)
        self.assertIn("- [warn] port 8080 is in use", text)
        self.assertIn("alternative: service.start (service=web.service, port_free=8082) — free port", text)
        answer = format_preview({"answer": True, "device": "srl1", "proven": ["system.hostname"]})
        self.assertTrue(answer.startswith("Answer (information only; nothing to confirm)"))
        self.assertIn('"proven"', answer)


class SecurityAndActivityTextTests(unittest.TestCase):
    def test_security_view_lists_monitor_incidents_anomalies_and_policies(self):
        security = {"status": {"state": "running", "updated": NOW - 2, "events": 5120, "incidents": 3, "gaps": 0},
                    "incidents": [{"id": "e-9", "rule": "shell_network_connection", "severity": "warning", "state": "observed",
                                   "response": "proposed", "created": NOW - 30,
                                   "evidence": {"uid": 1001, "process": "nc", "target": {"address": "10.0.0.5", "port": 4444}}}],
                    "anomalies": [{"kind": "process_exec", "uid": 1000, "key": "/usr/bin/xmrig", "score_bits": 9.1, "created": NOW - 7200}],
                    "policies": {"qualified": True, "auto_enabled": False,
                                 "policies": [{"id": "pol-1", "version": 1, "state": "active", "uid": 1001,
                                               "address": "10.0.0.5", "port": 4444, "expires_wall": NOW + 600}]},
                    "enforcement": "Only independently qualified active policies assert scoped prevention"}
        text = format_security(security, now=NOW)
        self.assertIn("Monitor: running, updated 2s ago", text)
        self.assertIn("Totals: events 5120, incidents 3, gaps 0", text)
        self.assertIn("30s ago  [warning] shell_network_connection on 10.0.0.5:4444 uid 1001 (nc)", text)
        self.assertIn("id e-9; state observed; response proposed", text)
        self.assertIn("2 h ago  process_exec uid 1000: /usr/bin/xmrig (9.1 bits)", text)
        self.assertIn("kernel hook qualified this boot; automatic reuse off", text)
        self.assertIn("active: block uid 1001 -> 10.0.0.5:4444, 600s left (v1, pol-1)", text)
        self.assertNotIn('"', text)

    def test_security_view_without_a_monitor(self):
        text = format_security({"status": "not_connected", "reason": "Independent monitor has not recorded state", "incidents": []})
        self.assertIn("Monitor: not_connected", text)
        self.assertIn("Independent monitor has not recorded state", text)
        self.assertIn("Incidents: none recorded", text)
        unavailable = format_security({"status": {"state": "stale"}, "incidents": [],
                                       "policies": {"state": "unavailable; no kernel enforcement acceptance inferred"}})
        self.assertIn("Response policies: unavailable; no kernel enforcement acceptance inferred", unavailable)

    def test_activity_is_one_line_per_job_and_detail_has_the_result_first(self):
        jobs = {"jobs": [{"id": "j-2", "state": "succeeded", "action": "disk.usage", "operation_id": "op-2", "updated": NOW - 5},
                         {"id": "j-1", "state": "failed", "action": "service.start", "operation_id": "", "updated": NOW - 4000}]}
        text = format_jobs(jobs, now=NOW)
        self.assertEqual(text.splitlines()[0], "2 job(s)")
        self.assertIn("5s ago  succeeded    disk.usage  job j-2  operation op-2", text)
        self.assertIn("66 min ago  failed       service.start  job j-1", text)
        self.assertEqual(format_jobs({"jobs": []}), "No jobs yet.")
        detail = format_detail({"id": "j-2", "state": "succeeded", "request": {"action": "disk.usage", "parameters": {}},
                                "result": {"status": "succeeded", "verified": True, "reason": "", "stdout": "/dev/sda1 40%\n"}})
        self.assertTrue(detail.startswith("Job j-2: succeeded\nAction: disk.usage (none)\nResult: succeeded, verified\nOutput:\n  /dev/sda1 40%"))
        self.assertIn("Full record:", detail)

    def test_hostile_values_are_clipped(self):
        long_rule = "x" * 5000
        text = format_security({"status": {"state": "running"}, "incidents": [{"rule": long_rule, "severity": "s" * 99}]}, now=NOW)
        self.assertLess(len(text), 600)


class HealthAndAssetsTextTests(unittest.TestCase):
    SNAPSHOT = {"enabled": True, "interval_s": 300, "thresholds": {"memory_warn_percent": 90, "disk_warn_percent": 85},
                "assets": [
                    {"id": "web", "platform": "linux_agentless", "state": "warning", "checked_at": 940, "stale": False,
                     "checks": [{"check": "memory.usage", "ok": True, "summary": {"memory_used_percent": 41.5}},
                                {"check": "disk.usage", "ok": True, "summary": {"disk_max_percent": 91, "disk_max_mount": "/var"}},
                                {"check": "service.status nginx", "ok": True, "summary": {"service": "nginx", "active": "active"}}],
                     "warnings": ["disk /var 91% full (warning at 85%)"]},
                    {"id": "win", "platform": "windows_agentless", "state": "failed", "checked_at": 100, "stale": True,
                     "checks": [{"check": "memory.usage", "ok": False, "reason": "TimeoutError: ssh"}], "warnings": []},
                    {"id": "gone", "platform": None, "state": "failed", "checked_at": 990, "checks": [],
                     "note": "asset is not configured"}]}

    def test_health_rows_are_short_and_readable(self):
        rows = health_rows(self.SNAPSHOT, now=1000)
        self.assertEqual(rows[0], ("web", "linux_agentless", "warning", "60s ago", "memory 41.5%, disk /var 91%, nginx active"))
        self.assertEqual(rows[1][2], "failed (stale)")
        self.assertIn("memory.usage failed: TimeoutError", rows[1][4])
        self.assertEqual(rows[2][1:], ("?", "failed", "10s ago", "asset is not configured"))
        for bad in (None, {}, {"assets": "x"}, {"assets": [1, None]}):
            self.assertEqual(health_rows(bad), [])

    def test_health_notes(self):
        text = format_health(self.SNAPSHOT)
        self.assertIn("Polling every 300 s", text)
        self.assertIn("web: disk /var 91% full", text)
        self.assertIn("win: memory.usage failed", text)
        off = format_health({"enabled": False, "config": "disabled_no_config", "detail": "no owner config", "assets": []})
        self.assertIn("Automatic polling is off: disabled_no_config (no owner config)", off)
        self.assertEqual(format_health(None), "Health status unavailable.")

    def test_agent_status_and_inspection(self):
        text = format_status({"workspace": "/home/o/work", "queue": 0, "assets": {"srl1": {"platform": "netconf"}},
                              "face": {"state": "unavailable"}, "broker": "OS authorization required"})
        self.assertIn("Workspace: /home/o/work", text)
        self.assertIn("srl1", text); self.assertIn("netconf", text)
        self.assertIn("Face: unavailable", text)
        self.assertIn("No configured assets", format_status({"workspace": None, "queue": 1}))
        inspected = format_inspection({"status": "succeeded", "verified": True, "stdout": json.dumps({"revision": "r1"})})
        self.assertTrue(inspected.startswith("Inspection: succeeded, verified"))
        self.assertIn('"revision": "r1"', inspected)
        self.assertIn("not json", format_inspection({"status": "failed", "verified": False, "stdout": "not json"}))



class LogsAndPriorityTextTests(unittest.TestCase):
    """Desktop coverage, 10 Dec 2026: the Logs tab and the priority policy view."""

    def test_log_records_and_incident_ids(self):
        from ui.render import format_log_records
        value = {"records": [{"timestamp": "2026-12-10T08:00:00", "phase": "dispatch", "status": "succeeded",
                              "operation_id": "abcdef1234", "details": {"action": "memory.usage"}}],
                 "incidents": [{"id": "inc-1", "rule": "sensitive_read"}]}
        text = format_log_records(value)
        self.assertIn("Last 1 records", text)
        self.assertIn("dispatch", text)
        self.assertIn("inc-1", text)
        self.assertIn("sensitive_read", text)
        self.assertIn("no records yet", format_log_records({"records": []}))

    def test_timeline_skips_rows_without_time_and_clips_ids(self):
        from ui.render import format_timeline
        text = format_timeline({"timeline": [
            {"time": NOW, "module": "security", "kind": "incident", "id": "x" * 40, "summary": "reverse_shell on 10.0.0.5:4444"},
            {"time": None, "module": "audit", "kind": "dispatch", "id": "y", "summary": "hidden"}]})
        self.assertIn("reverse_shell", text)
        self.assertIn("[" + "x" * 12 + "]", text)
        self.assertNotIn("hidden", text)
        self.assertIn("nothing recorded yet", format_timeline({"timeline": []}))

    def test_explanation_and_readiness(self):
        from ui.render import format_explanation, format_readiness
        self.assertEqual(format_explanation({"kind": "job", "id": "j1", "explanation": ["It read memory.", "It passed."]}),
                         "Job j1\n\nIt read memory.\nIt passed.")
        text = format_readiness({"core": {"state": "ready", "detail": "agent answering"},
                                 "voice": {"state": "not installed", "detail": "missing faster_whisper"}})
        self.assertIn("1 of 2 ready", text)
        self.assertIn("missing faster_whisper", text)

    def test_priority_off_lowered_and_pending(self):
        from ui.render import format_priority
        self.assertIn("not reported", format_priority(None))
        self.assertIn("off (absent)", format_priority({"enabled": False, "config": "absent"}))
        status = {"enabled": True, "health": {"state": "pressure"}, "system_cpu_percent": 97.4,
                  "records": [{"id": "r1", "pid": 4242, "comm": "stress-ng", "original_nice": 0, "applied_nice": 10,
                               "state": "restore_pending", "lowered_at": NOW - 120}],
                  "pending_restorations": [{"id": "r1", "pid": 4242, "comm": "stress-ng"}]}
        text = format_priority(status, now=NOW)
        self.assertIn("pressure, system CPU 97%", text)
        self.assertIn("nice 0 -> 10", text)
        self.assertIn("2 min ago", text)
        self.assertIn("Waiting for you to restore", text)
        self.assertIn("r1", text)
        self.assertIn("Nothing lowered", format_priority({"enabled": True, "health": {"state": "watching"}, "records": []}))

    def test_typed_values_keep_their_json_type(self):
        from ui.render import parse_point_value, parse_settings
        self.assertIs(parse_point_value(" TRUE "), True)
        self.assertIs(parse_point_value("false"), False)
        self.assertEqual(parse_point_value("21"), 21)
        self.assertEqual(parse_point_value("eco"), "eco")
        self.assertEqual(parse_settings('{"server": "10.0.0.1"}'), {"server": "10.0.0.1"})
        self.assertEqual(parse_settings(""), {})
        for bad in ("[1]", "not json", '"text"'):
            with self.assertRaises(ValueError):
                parse_settings(bad)

if __name__ == "__main__":
    unittest.main()
