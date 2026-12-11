"""Requirement 59 (SRS FR-30): every audit record carries the standard fields."""
from pathlib import Path
import unittest

from operations.audit import HOST, SESSION_ID, severity, standard

ROOT = Path(__file__).resolve().parent


class StandardRecordTests(unittest.TestCase):
    def test_every_record_gets_the_standard_fields(self):
        record = standard({"operation_id": "op", "phase": "execution", "status": "completed",
                           "fingerprint": "", "details": {"exit": 0}}, "operations")
        self.assertEqual(record["session_id"], SESSION_ID)
        self.assertEqual(record["host"], HOST)
        self.assertEqual(record["module"], "operations")
        self.assertEqual(record["event_type"], "execution")
        self.assertEqual(record["level"], "info")
        self.assertEqual(record["details"], {"exit": 0})
        self.assertRegex(record["timestamp"], r"^\d{4}-\d\d-\d\dT")

    def test_values_the_writer_set_are_kept(self):
        record = standard({"phase": "policy", "status": "failed", "timestamp": "fixed", "level": "info"}, "policy")
        self.assertEqual(record["timestamp"], "fixed")
        self.assertEqual(record["level"], "info")
        self.assertEqual(standard({}, "broker")["event_type"], "event")
        with self.assertRaises(TypeError):
            standard(["not", "an", "object"], "broker")

    def test_severity_maps_the_status_words_modules_use(self):
        for status in ("failed", "audit_failed", "authorization_denied", "approval_invalid", "error", "timed_out"):
            self.assertEqual(severity(status), "error", status)
        for status in ("cancelled", "review_required", "approval_expired", "identity_unavailable",
                       "state_changed", "unknown", "authentication_authorization_required"):
            self.assertEqual(severity(status), "warning", status)
        for status in ("succeeded", "completed", "starting", "allowed", "ready", "started", "stopped", None):
            self.assertEqual(severity(status), "info", status)

    def test_each_ledger_names_its_module(self):
        expected = {"operations/broker.py": 'module="broker"', "security/face.py": "module='face'",
                    "security/policy_daemon.py": 'module="policy"', "operations/remote_peer.py": "module='remote'"}
        for name, text in expected.items():
            self.assertIn(text, (ROOT / name).read_text(encoding="utf-8"), name)


def _write(path, records, mode="a"):
    import json
    with open(path, mode, encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record) + "\n")


RECORDS = [
    {"timestamp": "2026-12-07T10:00:00+00:00", "module": "operations", "event_type": "agent", "phase": "agent", "status": "started", "level": "info", "operation_id": ""},
    {"timestamp": "2026-12-07T10:00:01+00:00", "module": "operations", "event_type": "voice", "phase": "voice", "status": "transcribed", "level": "info", "operation_id": "", "details": {"words": 3}},
    {"timestamp": "2026-12-07T10:00:02+00:00", "module": "operations", "event_type": "execution", "phase": "execution", "status": "completed", "level": "info", "operation_id": "op-1"},
    {"timestamp": "2026-12-07T10:00:03+00:00", "module": "remote", "event_type": "result", "phase": "result", "status": "execution_failed", "level": "error", "operation_id": "op-2"},
    {"operation_id": "op-3", "phase": "approval", "status": "approval_expired"},      # written before the standard fields
]


class LogViewerTests(unittest.TestCase):
    # Requirement 61 (SRS FR-31): summaries, recent records, module-specific events, followed logs.
    def setUp(self):
        import tempfile
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.ledger = Path(self.temp) / "operations.jsonl"
        _write(self.ledger, RECORDS, "w")

    def run_cli(self, *flags):
        import argparse
        from operations.cli import show_logs
        args = argparse.Namespace(logs=50, module=None, level=None, summary=False, follow=False, audit_path=str(self.ledger))
        for flag, value in flags:
            setattr(args, flag, value)
        lines = []
        code = show_logs(args, out=lines.append, stop=lambda: True)
        return code, lines

    def test_module_and_level_filters(self):
        from operations.explain import select_records
        self.assertEqual([r["operation_id"] for r in select_records(RECORDS, "remote")], ["op-2"])
        self.assertEqual(len(select_records(RECORDS, "voice")), 1)                 # an event type works as a filter too
        self.assertEqual(len(select_records(RECORDS, "operations")), 4)            # old records count as operations
        self.assertEqual([r["operation_id"] for r in select_records(RECORDS, level="warning")], ["op-2", "op-3"])
        self.assertEqual([r["operation_id"] for r in select_records(RECORDS, level="error")], ["op-2"])

    def test_summary_counts_modules_levels_events_and_failed_operations(self):
        from operations.explain import summarize_records
        summary = summarize_records(RECORDS)
        self.assertEqual(summary["records"], 5)
        self.assertEqual(summary["by_module"], {"operations": 4, "remote": 1})
        self.assertEqual(summary["by_level"], {"info": 3, "error": 1, "warning": 1})
        self.assertEqual(summary["operations"], 3)
        self.assertEqual(summary["operations_with_errors"], ["op-2"])
        self.assertEqual(summary["first"], "2026-12-07T10:00:00+00:00")
        code, lines = self.run_cli(("summary", True))
        self.assertEqual(code, 0)
        self.assertIn("5 records", lines[0])
        self.assertTrue(any("operations with errors: op-2" in line for line in lines))

    def test_recent_records_print_one_readable_line_each(self):
        code, lines = self.run_cli(("logs", 2))
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 2)
        self.assertIn("error", lines[0])
        self.assertIn("remote", lines[0])
        self.assertIn("approval_expired", lines[1])
        self.assertEqual(self.run_cli(("logs", 0))[0], 2)
        code, lines = self.run_cli(("module", "nosuchmodule"))
        self.assertIn("No matching records", lines[0])

    def test_follow_prints_appended_records_and_survives_rotation(self):
        from operations.explain import follow_jsonl
        seen, polls = [], []
        def stop():
            polls.append(1)
            if len(polls) == 2:
                _write(self.ledger, [{"operation_id": "new-1", "status": "completed"}])
                with open(self.ledger, "a", encoding="utf-8") as stream:
                    stream.write('{"operation_id": "torn"')             # incomplete line: never emitted
            if len(polls) == 4:
                rotated = self.ledger.with_name("operations.jsonl.1")
                self.ledger.replace(rotated)
                _write(self.ledger, [{"operation_id": "after-rotation", "status": "completed"}], "w")
            return len(polls) > 6
        follow_jsonl(self.ledger, seen.append, stop, interval=0.001)
        self.assertEqual([r["operation_id"] for r in seen], ["new-1", "after-rotation"])

    def test_viewer_options_need_logs(self):
        from operations import cli
        from unittest.mock import patch
        identity = type("I", (), {"ordinary": lambda self: True})()
        with patch.object(cli.LinuxSystemAdapter, "resolve_identity", return_value=identity):
            for flags in (["--follow"], ["--summary"], ["--module", "voice"], ["--status", "--logs", "5"]):
                with self.assertRaises(SystemExit), patch("sys.stderr"):
                    cli.main(flags)


class StatusTests(unittest.TestCase):
    # Requirement 67: `linxai --status` shows readiness per module; one failure hides nothing else.
    def test_each_check_is_isolated_and_reported(self):
        from operations import status
        def ready(state): return status.READY, "fine"
        def absent(state): raise FileNotFoundError("/run/x.sock")
        def refused(state): raise ConnectionRefusedError()
        def broken(state): raise PermissionError("untrusted socket")
        report = status.collect("/nowhere", (("core", ready), ("broker", absent), ("model", refused), ("policy", broken), ("voice", ready)))
        self.assertEqual({k: v["state"] for k, v in report.items()},
                         {"core": "ready", "broker": "not running", "model": "not running", "policy": "unavailable", "voice": "ready"})
        self.assertIn("untrusted socket", report["policy"]["detail"])
        lines = status.format_report(report)
        self.assertEqual(len(lines), 5)
        self.assertTrue(lines[1].startswith("broker   not running"))

    def test_status_lists_every_module_the_requirement_names(self):
        from operations import status
        names = [name for name, _ in status.CHECKS]
        for needed in ("core", "ebpf", "voice", "remote", "logging", "broker", "policy", "model", "face"):
            self.assertIn(needed, names)

    def test_remote_assets_are_counted_by_platform(self):
        import json, tempfile
        from operations import status
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(status.check_remote(temp)[0], status.NOT_INSTALLED)
            (Path(temp) / "assets.json").write_text(json.dumps({"a": {"platform": "linux"}, "b": {"platform": "linux"}, "srl1": {"platform": "srlinux"}}))
            state, detail = status.check_remote(temp)
        self.assertEqual(state, status.READY)
        self.assertIn("linux 2", detail)
        self.assertIn("srlinux 1", detail)

    def test_exit_code_follows_core_readiness(self):
        from operations import status
        from unittest.mock import patch
        with patch.object(status, "collect", return_value={"core": {"state": "ready", "detail": ""}}):
            self.assertEqual(status.main_status(out=lambda line: None), 0)
        with patch.object(status, "collect", return_value={"core": {"state": "not running", "detail": ""}}):
            self.assertEqual(status.main_status(out=lambda line: None), 1)


if __name__ == "__main__":
    unittest.main()
