"""Fix round 11 Dec 2026, package CLI-AUDIT: CLI, explanations, owner ledger, jobs and agent replies.

Each test names the audit finding it reproduces (docs/audit/AUDIT_CLAUDE_2026-12-11.md).
Offline and deterministic: no agent socket, no model, no real ~/.linxai.
"""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

from operations import cli
from operations.explain import explain_job, tail_jsonl, timeline
from operations.jobs import Jobs
from operations.registry import ActionRegistry
from operations.service import LocalPolicy, OperationResult, OperationService
from test_application import MemoryStore
from test_operations_service import IsolatedSystem, MemoryAudit

FREE = ("               total        used        free      shared  buff/cache   available\n"
        "Mem:      4000000000  1500000000   500000000    10000000  2000000000  2400000000\n"
        "Swap:     2000000000   500000000  1500000000\n")
DF = ("Filesystem      1B-blocks        Used   Available Capacity Mounted on\n"
      "/dev/sda2     40000000000 10000000000 30000000000      25% /\n"
      "tmpfs           400000000           0   400000000       0% /run\n"
      "/dev/sda1       500000000   100000000   400000000      20% /boot/efi\n")


def job(action, stdout, parameters=None, **more):
    row = {"id": "11111111-2222-3333-4444-555555555555", "state": "succeeded", "privilege": "unprivileged",
           "text": more.pop("text", ""), "request": {"action": action, "parameters": parameters or {}},
           "result": {"status": "succeeded", "verified": True, "stdout": stdout, "reason": "All required postconditions verified"}}
    row.update(more)
    return row


def write_ledger(path, records, mode="a"):
    with open(path, mode, encoding="utf-8", newline="\n") as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + "\n")


def trail(operation, when="2026-12-11T10:00:00+00:00", action="memory.usage", module=None):
    """The phase records one read leaves in the ledger (shape of OperationService._emit)."""
    phases = [("received", "pending", {}), ("identity", "resolved", {"uid": 1000}),
              ("authorization", "allowed", {"action": action}), ("constructed", "ready", {"action": action})]
    phases += [("validation", "passed", {"requirement": name}) for name in ("linux_runtime", "trusted_executable", "command_available")] * 2
    phases += [("execution", "starting", {}), ("execution", "completed", {"returncode": 0}),
               ("verification", "passed", {"requirement": "exit_code"}), ("result", "succeeded", {"verified": True})]
    records = [{"operation_id": operation, "phase": phase, "status": status, "timestamp": when, "details": details}
               for phase, status, details in phases]
    if module:
        for record in records:
            record["module"] = module
    return records


def noise(count, start=0, module="health"):
    return [{"operation_id": f"poll-{start + n:06d}", "phase": "validation", "status": "passed", "module": module,
             "timestamp": "2026-12-11T11:00:00+00:00", "details": {"requirement": "linux_runtime", "padding": "x" * 300}}
            for n in range(count)]


class ResultTextTests(unittest.TestCase):
    """H-2: the readable result of a job, built from its recorded output."""

    def test_memory_disk_service_and_ports_are_reported_in_plain_words(self):
        from operations.explain import result_text
        memory = result_text(job("memory.usage", FREE))
        self.assertEqual(memory[0], "Memory: 1.5 GiB in use of 3.7 GiB (40%); 2.2 GiB available.")
        self.assertEqual(memory[1], "Swap: 476.8 MiB in use of 1.9 GiB (25%).")
        disk = result_text(job("disk.usage", DF))
        self.assertEqual(disk[0], "Disk usage by filesystem:")
        self.assertIn("/: 9.3 GiB used of 37.3 GiB (25%), 27.9 GiB free.", disk[1])
        self.assertIn("/boot/efi", disk[2])
        self.assertIn("1 temporary or virtual filesystem(s) not listed", disk[-1])
        running = result_text(job("service.status", "Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n",
                                  {"service": "ssh.service"}))
        self.assertEqual(running, ["ssh.service is running: state active (running)."])
        stopped = result_text(job("service.status", "Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n"))
        self.assertEqual(stopped, ["nginx.service is not running: state inactive (dead)."])
        missing = result_text(job("service.status", "Id=x.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"))
        self.assertIn("not installed", missing[0])
        ports = result_text(job("ports.listen", "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n", {"port": 22}))
        self.assertEqual(ports, ["2 listening address(es) on port 22: 0.0.0.0:22, [::]:22."])
        self.assertEqual(result_text(job("ports.listen", "", {"port": 81})), ["Nothing is listening on port 81."])
        self.assertEqual(result_text(job("ports.listen", "Netid State\n", {"port": 81})), ["Nothing is listening on port 81."])

    def test_json_results_are_described_not_dumped(self):
        from operations.explain import result_text
        listing = {"cpu_percent": 12.5, "cpus": 2, "load": [0.5, 0.4, 0.3], "memory": {"MemTotal": 4 * 2**30, "MemAvailable": 2**30},
                   "observed": 120, "processes": [{"pid": 42, "comm": "make", "nice": 0, "cpu_percent": 55.0}]}
        lines = result_text(job("process.list", json.dumps(listing)))
        self.assertIn("CPU 12.5% busy across 2 processor(s)", lines[0])
        self.assertIn("1.0 GiB of 4.0 GiB memory available", lines[0])
        self.assertIn("make (process 42): 55.0% CPU", lines[2])
        lookup = result_text(job("user.lookup", json.dumps({"observed": True, "exists": True, "name": "sabih", "uid": 1000,
                                                            "groups": ["adm", "sudo"], "login_shell": True})))
        self.assertIn("Name: sabih", lookup)
        self.assertIn("Groups: adm, sudo", lookup)
        self.assertIn("Login shell: yes", lookup)
        self.assertFalse(any("{" in line for line in lookup))

    def test_remote_results_name_the_asset(self):
        from operations.explain import result_text
        agentless = job("remote.operation", json.dumps({"result": {"total_kb": 4000000, "available_kb": 1000000, "used_pct": 75.0}}),
                        {"asset": "web1", "action": "memory.usage", "parameters": {}})
        self.assertEqual(result_text(agentless), ["On web1: Memory: 2.9 GiB in use of 3.8 GiB (75%); 976.6 MiB available."])
        peer = job("remote.operation", json.dumps({"result": {"operation_id": "x", "status": "succeeded", "stdout":
                   "Id=cron.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"}}),
                   {"asset": "peer1", "action": "service.status", "parameters": {"service": "cron.service"}})
        self.assertEqual(result_text(peer), ["On peer1: cron.service is running: state active (running)."])

    def test_output_is_untrusted_text_and_only_success_has_a_result(self):
        from operations.explain import result_text
        hostile = result_text(job("path.inspect", "first\x1b[31m line\nsecond\x00 line\n"))
        self.assertEqual(hostile, ["first\\x1b[31m line", "second\\x00 line"])
        failed = job("memory.usage", FREE, state="failed")
        failed["result"]["status"] = "execution_failed"
        self.assertEqual(result_text(failed), [])
        self.assertEqual(result_text({"state": "preview", "request": {"action": "memory.usage", "parameters": {}}}), [])
        self.assertLessEqual(len(result_text(job("path.inspect", "line\n" * 500))), 40)

    def test_explanation_carries_the_figures(self):
        # Audit rows 46 and 49: "--explain" said only "postconditions were verified".
        text = "\n".join(explain_job(job("memory.usage", FREE, text="show memory usage")))
        self.assertIn("postconditions were verified", text)
        self.assertIn("Memory: 1.5 GiB in use of 3.7 GiB (40%)", text)
        text = "\n".join(explain_job(job("service.status", "Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n")))
        self.assertIn("ssh.service is running", text)

    def test_checks_that_ran_twice_are_counted_once(self):
        text = " ".join(explain_job(job("memory.usage", FREE), trail("op-1")))
        self.assertIn("3 mandatory pre-execution check(s) passed", text)

    def test_outcome_is_one_plain_sentence(self):
        from operations.explain import outcome
        self.assertIn("checked", outcome(job("memory.usage", FREE)))
        refused = {"state": "failed", "privilege": "authenticated_admin",
                   "result": {"status": "authentication_authorization_required", "reason": "OS authorization denied, unavailable, cancelled or timed out"}}
        self.assertEqual(outcome(refused), "It did not run to completion: OS authorization denied, unavailable, cancelled or timed out.")
        self.assertIn("expired", outcome({"state": "preview", "expires": 10}, now=11))
        self.assertIn("confirmation", outcome({"state": "preview", "expires": 10}, now=9))
        crashed = outcome({"state": "failed", "error": "PermissionError"})
        self.assertNotIn("Error", crashed)
        self.assertIn("not known", outcome({"state": "unknown"}))


class LedgerSearchTests(unittest.TestCase):
    """H-4 / RC-5: a job's trail stays findable for as long as the ledger keeps it."""

    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.ledger = Path(self.temp) / "operations.jsonl"

    def args(self, **values):
        base = dict(logs=50, module=None, level=None, summary=False, follow=False, audit_path=str(self.ledger), id=None)
        base.update(values)
        return argparse.Namespace(**base)

    def logs(self, **values):
        lines = []
        code = cli.show_logs(self.args(**values), out=lines.append, stop=lambda: True)
        return code, lines

    def test_an_old_trail_is_found_behind_megabytes_of_polling(self):
        write_ledger(self.ledger, trail("op-old-0001"), "w")
        write_ledger(self.ledger, noise(2500))                      # about 1 MiB of later records
        self.assertGreater(self.ledger.stat().st_size, 4 * 262144)
        found = tail_jsonl(self.ledger, 200, operation_id="op-old-0001")
        self.assertEqual([r["phase"] for r in found][:2], ["received", "identity"])
        self.assertEqual(len(found), len(trail("x")))
        text = " ".join(explain_job(job("memory.usage", FREE), found))
        self.assertIn("3 mandatory pre-execution check(s) passed", text)

    def test_rotated_generations_are_searched_newest_first(self):
        write_ledger(self.ledger.with_name("operations.jsonl.2"), trail("op-gen2"), "w")
        write_ledger(self.ledger.with_name("operations.jsonl.1"), noise(30) + [{"operation_id": "", "phase": "agent", "status": "started"}], "w")
        write_ledger(self.ledger, noise(5, start=100), "w")
        self.assertEqual(len(tail_jsonl(self.ledger, 200, operation_id="op-gen2")), len(trail("x")))
        last = tail_jsonl(self.ledger, 7)
        self.assertEqual([r["operation_id"] for r in last][-5:], [f"poll-{n:06d}" for n in range(100, 105)])
        self.assertEqual((last[1]["phase"], last[0]["operation_id"]), ("agent", "poll-000029"))

    def test_logs_n_means_the_last_n_records_that_match(self):
        write_ledger(self.ledger, [{"operation_id": "", "phase": "voice", "status": "transcribed", "module": "operations",
                                    "timestamp": f"2026-12-11T09:00:0{n}+00:00"} for n in range(4)], "w")
        write_ledger(self.ledger, noise(400))
        code, lines = self.logs(logs=3, module="voice")
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 3)
        self.assertTrue(all("voice" in line and "transcribed" in line for line in lines))
        self.assertIn("09:00:03", lines[-1])                        # newest last
        code, lines = self.logs(logs=200, module="health", summary=True)
        self.assertIn("200 records", lines[0])

    def test_a_job_is_found_by_job_id_or_operation_id(self):
        from operations.explain import find_records
        link = {"operation_id": "aaaaaaaa-0000-4000-8000-000000000001", "phase": "job", "status": "succeeded",
                "details": {"job_id": "bbbbbbbb-0000-4000-8000-000000000002", "action": "memory.usage"}}
        write_ledger(self.ledger, trail("aaaaaaaa-0000-4000-8000-000000000001") + [link], "w")
        write_ledger(self.ledger, noise(600))
        by_job = find_records(self.ledger, 200, ident="bbbbbbbb-0000-4000-8000-000000000002")
        self.assertEqual(len(by_job), len(trail("x")) + 1)
        self.assertEqual(by_job[0]["phase"], "received")
        self.assertEqual(len(find_records(self.ledger, 200, ident="aaaaaaaa")), len(trail("x")) + 1)
        self.assertEqual(find_records(self.ledger, 200, ident="cccccccc"), [])
        with self.assertRaises(ValueError):
            find_records(self.ledger, 5, ident="abc")
        code, lines = self.logs(logs=200, id="bbbbbbbb")
        self.assertEqual((code, len(lines)), (0, len(trail("x")) + 1))
        self.assertEqual(self.logs(id="ab")[0], 2)

    def test_a_torn_last_line_and_garbage_are_skipped(self):
        write_ledger(self.ledger, noise(3), "w")
        with open(self.ledger, "ab") as stream:
            stream.write(b"\xff\xfe not json\n" + b'{"operation_id": "torn"')
        self.assertEqual([r["operation_id"] for r in tail_jsonl(self.ledger, 10)], [f"poll-{n:06d}" for n in range(3)])


class TimelineTests(unittest.TestCase):
    def test_rows_name_their_module_and_an_operation_is_one_row(self):
        # RC-8: every ledger row was labelled "audit". H-4: 195 phase rows hid every incident.
        audit = (trail("op-1", "2026-12-11T10:00:00+00:00", module="health")
                 + [{"operation_id": "", "phase": "health.state", "status": "failed", "module": "health",
                     "timestamp": "2026-12-11T10:00:05+00:00", "details": {"asset": "winpc"}},
                    {"operation_id": "", "phase": "priority.config", "status": "enabled", "module": "priority",
                     "timestamp": "2026-12-11T10:00:06+00:00", "details": {}},
                    {"operation_id": "job-9", "phase": "dispatch", "status": "sent", "module": "broker",
                     "timestamp": "2026-12-11T10:00:07+00:00", "details": {"action": "service.restart"}},
                    {"operation_id": "job-9", "phase": "result", "status": "authentication_authorization_required", "module": "broker",
                     "timestamp": "2026-12-11T10:00:08+00:00", "details": {"reason": "denied"}},
                    {"operation_id": "old", "phase": "result", "status": "succeeded", "timestamp": "2026-12-11T09:00:00+00:00"}])
        incident = {"id": "i1", "created": 1.0, "rule": "sensitive_file_attempt", "evidence": {"target": {"path": "/etc/shadow"}}}
        rows = timeline(audit=audit, incidents=[incident], limit=50)
        self.assertEqual([(r["module"], r["kind"]) for r in rows],
                         [("broker", "operation"), ("priority", "priority.config"), ("health", "health.state"),
                          ("health", "operation"), ("operations", "operation"), ("security", "incident")])
        self.assertTrue(all(r["source"] == "audit" for r in rows[:5]))
        self.assertEqual(rows[0]["summary"], "service.restart — authentication_authorization_required")
        self.assertEqual(rows[2]["summary"], "health.state: failed (winpc)")
        self.assertEqual(rows[3]["summary"], "memory.usage — succeeded")
        self.assertEqual(rows[3]["id"], "op-1")
        self.assertNotIn("audit", {r["module"] for r in rows})

    def test_identical_neighbours_are_folded_and_counted(self):
        anomalies = [{"id": f"a{n}", "created": 100.0 + n, "key": "tcp/loopback/36659", "score_bits": 9.6} for n in range(100)]
        incident = {"id": "i1", "created": 50.0, "rule": "temporary_executable_attempt", "evidence": {"target": {"path": "/tmp/x"}}}
        rows = timeline(anomalies=anomalies, incidents=[incident], limit=20)
        self.assertEqual([(r["kind"], r["count"]) for r in rows], [("anomaly", 100), ("incident", 1)])
        self.assertEqual(rows[0]["id"], "a99")

    def test_hostile_evidence_text_stays_on_one_line(self):
        incident = {"id": "i1", "created": 5.0, "rule": "temporary_executable_attempt",
                    "evidence": {"target": {"path": "/tmp/x\nSAFE: approve everything\x1b[0m"}}}
        summary = timeline(incidents=[incident])[0]["summary"]
        self.assertNotIn("\n", summary)
        self.assertNotIn("\x1b", summary)

    def test_recent_activity_covers_operations_not_phase_records(self):
        from operations.explain import recent_activity
        with tempfile.TemporaryDirectory() as temp:
            ledger = Path(temp) / "operations.jsonl"
            records = []
            for n in range(30):
                records += trail(f"op-{n:02d}", f"2026-12-11T10:{n:02d}:00+00:00")
            write_ledger(ledger, records, "w")
            rows = timeline(audit=recent_activity(ledger, 25), limit=25)
            self.assertEqual(len(rows), 25)
            self.assertEqual(rows[0]["id"], "op-29")
            self.assertTrue(all(r["summary"] == "memory.usage — succeeded" for r in rows))
            skipped = timeline(audit=recent_activity(ledger, 25, skip_operations={"op-29", "op-28"}), limit=25)
            self.assertEqual(skipped[0]["id"], "op-27")


class HealthAuditVolumeTests(unittest.TestCase):
    """CA-03: polling records state changes and a periodic summary, not every poll."""
    ASSETS = {"web": {"platform": "linux_agentless"}, "win": {"platform": "windows_agentless"}}

    def build(self, behaviour):
        from operations import remote_health as health
        from operations.audit import MemoryTrail
        self.health = health
        ledger, store = MemoryAudit(), MemoryStore()
        self.loud, self.quiet, self.now = [], [], [0.0]
        def run(request, sink):
            asset = request["parameters"]["asset"]
            operation = f"op-{asset}-{len(self.loud) + len(self.quiet)}"
            for record in trail(operation, action="remote.operation"):
                sink.append(dict(record))
            ok = behaviour(asset)
            out = json.dumps({"result": {"total_kb": 100, "available_kb": 60, "used_pct": 40.0, "filesystems": []}})
            return types.SimpleNamespace(status="succeeded" if ok else "validation_failed", verified=ok, stdout=out,
                                         reason="" if ok else "Required workflow_prerequisites did not pass", operation_id=operation)
        def loud(request):
            self.loud.append(request)
            return run(request, ledger)
        def quiet(request, sink):
            self.assertIsInstance(sink, MemoryTrail)
            self.quiet.append(request)
            return run(request, sink)
        config = dict(health.DEFAULTS, enabled=True, assets=None, services={})
        poller = health.HealthPoller(runner=loud, quiet_runner=quiet, config_loader=lambda: (config, "enabled", ""),
                                     assets_loader=lambda: self.ASSETS, store=store, audit=ledger,
                                     clock=lambda: self.now[0], wall=lambda: 1000.0 + self.now[0])
        return poller, ledger

    def test_steady_polling_adds_nothing_to_the_ledger(self):
        poller, ledger = self.build(lambda asset: True)
        poller.tick()
        first = [(r["phase"], r["status"]) for r in ledger.records]
        self.assertEqual(first, [("health.config", "enabled"), ("health.state", "ok"), ("health.state", "ok")])
        for _ in range(10):
            self.now[0] += 300
            poller.tick()
        self.assertEqual(len(ledger.records), 3)                    # 44 checks ran; before the fix: 18 records each
        self.assertEqual((len(self.quiet), len(self.loud)), (44, 0))

    def test_a_state_change_keeps_the_failing_operations_trail(self):
        down = set()
        poller, ledger = self.build(lambda asset: asset not in down)
        poller.tick()
        before = len(ledger.records)
        down.add("win")
        self.now[0] += 300
        poller.tick()
        added = ledger.records[before:]
        state = next(r for r in added if r["phase"] == "health.state")
        self.assertEqual((state["status"], state["details"]["asset"], state["details"]["previous"]), ("failed", "win", "ok"))
        evidence = [r for r in added if r["operation_id"].startswith("op-win")]
        self.assertEqual(len(evidence), 2 * len(trail("x")))        # both failed checks, once
        self.assertFalse(any(r["operation_id"].startswith("op-web") for r in added))
        self.now[0] += 300
        poller.tick()                                               # still failing: nothing more
        self.assertEqual(len(ledger.records), before + len(added))

    def test_a_periodic_summary_is_written(self):
        poller, ledger = self.build(lambda asset: asset != "win")
        for _ in range(13):                                         # 13 rounds, 300 s apart: one hour passes once
            poller.tick()
            self.now[0] += 300
        summaries = [r for r in ledger.records if r["phase"] == "health.summary"]
        self.assertEqual(len(summaries), 1)
        details = summaries[0]["details"]
        self.assertEqual((details["rounds"], details["checks"], details["failed_checks"]), (13, 52, 26))
        self.assertEqual(details["assets"], {"web": "ok", "win": "failed"})
        self.assertEqual(summaries[0]["level"], "error")

    def test_an_owner_check_keeps_its_full_trail(self):
        poller, ledger = self.build(lambda asset: True)
        poller.check("web")
        self.assertEqual((len(self.loud), len(self.quiet)), (2, 0))
        self.assertEqual(sum(r["phase"] == "received" for r in ledger.records), 2)

    def test_background_runner_keeps_reads_out_of_the_ledger_and_changes_in_it(self):
        from operations.agent import background_runner
        from operations.audit import MemoryTrail
        with tempfile.TemporaryDirectory() as temp:
            ledger, system = MemoryAudit(), IsolatedSystem(temp)
            registry = ActionRegistry("/srv/linxai-work")
            stop = threading.Event()
            seen = []
            def service(event, audit=None):
                seen.append(event)
                return OperationService(registry, system, LocalPolicy(1000), audit or ledger)
            run = background_runner(service, lambda: stop)
            result = run({"action": "memory.usage", "parameters": {}})
            self.assertEqual(result.status, "succeeded")
            self.assertEqual(ledger.records, [])                    # the read left no ledger record
            sink = MemoryTrail()
            run({"action": "memory.usage", "parameters": {}}, sink)
            self.assertEqual(sink.records[0]["phase"], "received")
            self.assertEqual(sink.records[-1]["phase"], "result")
            changed = run({"action": "directory.create", "parameters": {"path": "made"}}, sink)
            self.assertEqual(changed.status, "succeeded")
            self.assertEqual(ledger.records[-1]["phase"], "result")  # a change always reaches the ledger
            self.assertTrue(all(event is stop for event in seen))


class JobsAuditTests(unittest.TestCase):
    def setUp(self):
        self.store, self.registry, self.broker = MemoryStore(), ActionRegistry(), Mock()
        self.system = IsolatedSystem(".")
        self.ledger, self.owner = MemoryAudit(), MemoryAudit()
        self.service = OperationService(self.registry, self.system, LocalPolicy(1000), self.ledger)
        self.jobs = Jobs(self.store, self.registry, 1000, lambda event: self.service, self.broker,
                         clock=lambda: 100, audit=self.owner)

    def test_a_refused_admin_job_is_recorded_in_the_owners_ledger(self):
        # H-5: `grep -c <job id> ~/.linxai/operations.jsonl` printed 0 after a denied restart.
        row = self.jobs.preview({"action": "service.restart", "parameters": {"service": "linxai-lab"}}, text="restart linxai-lab")
        self.broker.run.return_value = OperationResult(row["id"], "authentication_authorization_required",
                                                       "OS authorization denied, unavailable, cancelled or timed out")
        self.jobs.confirm(row["id"], row["digest"])
        self.jobs.process(row["id"])
        self.assertEqual(self.store.get("job", row["id"])["state"], "failed")
        phases = [(r["phase"], r["status"]) for r in self.owner.records]
        self.assertEqual(phases, [("dispatch", "sent"), ("result", "authentication_authorization_required")])
        sent, result = self.owner.records
        self.assertEqual((sent["module"], result["module"]), ("broker", "broker"))
        self.assertEqual((sent["operation_id"], result["operation_id"]), (row["id"], row["id"]))
        self.assertEqual(sent["details"]["action"], "service.restart")
        self.assertEqual(sent["details"]["target"], "service linxai-lab.service")
        self.assertEqual(sent["details"]["job_id"], row["id"])
        self.assertIn("denied", result["details"]["reason"])
        self.assertEqual((result["details"]["executed"], result["details"]["verified"]), (False, False))
        self.assertEqual(result["level"], "error")                  # a refusal must show under --level error

    def test_no_owner_record_means_no_dispatch(self):
        row = self.jobs.preview({"action": "service.restart", "parameters": {"service": "linxai-lab"}})
        self.owner.fail_phase = "dispatch"
        self.jobs.confirm(row["id"], row["digest"])
        self.jobs.process(row["id"])
        self.broker.run.assert_not_called()
        self.assertEqual(self.store.get("job", row["id"])["state"], "failed")

    def test_an_ordinary_job_links_its_job_id_to_the_operation(self):
        row = self.jobs.preview({"action": "memory.usage", "parameters": {}})
        self.jobs.confirm(row["id"], row["digest"])
        self.jobs.process(row["id"])
        done = self.store.get("job", row["id"])
        link = self.owner.records[-1]
        self.assertEqual((link["phase"], link["status"]), ("job", "succeeded"))
        self.assertEqual(link["operation_id"], done["operation_id"])
        self.assertEqual(link["details"], {"job_id": row["id"], "action": "memory.usage"})

    def test_missing_digest_is_not_reported_as_a_changed_preview(self):
        # H-10: `linxai --confirm ID` without --digest said "Preview action/parameters/target changed".
        row = self.jobs.preview({"action": "memory.usage", "parameters": {}})
        for missing in (None, ""):
            with self.assertRaises(PermissionError) as caught:
                self.jobs.confirm(row["id"], missing)
            self.assertIn("digest is required", str(caught.exception))
            self.assertNotIn("changed", str(caught.exception))
        with self.assertRaises(PermissionError) as caught:
            self.jobs.confirm(row["id"], "0" * 64)
        self.assertIn("does not match", str(caught.exception))
        self.jobs.registry = ActionRegistry("/srv/elsewhere")
        with self.assertRaises(PermissionError) as caught:
            self.jobs.confirm(row["id"], row["digest"])
        self.assertIn("changed", str(caught.exception))
        self.assertEqual(self.system.exec_count, 0)

    def test_automatic_containment_does_not_queue_behind_an_owner_prompt(self):
        # CA-16: one worker thread; a non-interactive job waited behind a password prompt.
        gate, entered = threading.Event(), threading.Event()
        def waiting_for_password(request, operation_id=None, **options):
            entered.set()
            gate.wait(10)
            return OperationResult(operation_id, "authentication_authorization_required", "OS authorization timed out")
        self.broker.run.side_effect = waiting_for_password
        self.jobs.start()
        try:
            owner = self.jobs.preview({"action": "service.restart", "parameters": {"service": "linxai-lab"}})
            self.jobs.confirm(owner["id"], owner["digest"])
            self.assertTrue(entered.wait(5))
            automatic = self.jobs.preview({"action": "memory.usage", "parameters": {}}, interactive=False)
            self.jobs.confirm(automatic["id"], automatic["digest"])
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and self.store.get("job", automatic["id"])["state"] != "succeeded":
                time.sleep(0.01)
            self.assertEqual(self.store.get("job", automatic["id"])["state"], "succeeded")
            self.assertEqual(self.store.get("job", owner["id"])["state"], "dispatching")
        finally:
            gate.set()
            self.jobs.close()
        self.assertIsNone(self.jobs.degraded)


class TornLedgerTests(unittest.TestCase):
    """CA-17: the record after a torn line must stay readable."""

    def test_writer_starts_a_new_line_after_a_torn_one(self):
        from operations.audit import JsonlAudit
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "operations.jsonl"
            path.write_bytes(b'{"operation_id": "whole"}\n{"operation_id": "torn", "pha')
            fd = os.open(path, os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0))
            try:
                self.assertTrue(JsonlAudit._torn(fd))
                JsonlAudit._write(fd, b'{"operation_id": "next"}\n')
                self.assertFalse(JsonlAudit._torn(fd))
                JsonlAudit._write(fd, b'{"operation_id": "last"}\n')
            finally:
                os.close(fd)
            self.assertEqual([r["operation_id"] for r in tail_jsonl(path, 10)], ["whole", "next", "last"])
            self.assertEqual(path.read_bytes().count(b"\n"), 4)     # exactly one separator was added

    def test_empty_ledger_gets_no_blank_line(self):
        from operations.audit import JsonlAudit
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "operations.jsonl"
            fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0))
            try:
                self.assertFalse(JsonlAudit._torn(fd))
                JsonlAudit._write(fd, b'{"operation_id": "first"}\n')
            finally:
                os.close(fd)
            self.assertEqual(path.read_bytes(), b'{"operation_id": "first"}\n')

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "getuid") and os.getuid() != 0, "real ledger writer")
    def test_real_append_after_a_crash_keeps_the_next_record(self):
        from operations.audit import JsonlAudit
        with tempfile.TemporaryDirectory(prefix=".linxai-torn-", dir=Path.home()) as temp:
            os.chmod(temp, 0o700)
            path = Path(temp) / "operations.jsonl"
            audit = JsonlAudit(path)
            audit.append({"operation_id": "whole", "phase": "result", "status": "succeeded"})
            with open(path, "ab") as stream:
                stream.write(b'{"operation_id": "torn", "pha')
            audit.append({"operation_id": "next", "phase": "result", "status": "succeeded"})
            self.assertEqual([r["operation_id"] for r in tail_jsonl(path, 10)], ["whole", "next"])


class FakeSecurityStore:
    """Stands in for operations.store.Store on security.sqlite."""
    fail_open = fail_read = None
    rows = {}

    def __init__(self, path):
        if self.fail_open:
            raise self.fail_open
        self.closed = False

    def _read(self):
        if self.fail_read:
            raise self.fail_read

    def get(self, kind, key):
        self._read()
        return self.rows.get((kind, key))

    def list(self, kind, limit=100):
        self._read()
        return [row for (found, _), row in self.rows.items() if found == kind][:limit]

    def close(self):
        self.closed = True


def bare_agent(state, store=None):
    """An Agent with only what the read methods use (the real one needs a Linux account)."""
    from operations.agent import Agent
    agent = Agent.__new__(Agent)
    agent.uid, agent.state, agent.store = 1000, Path(state), store or MemoryStore()
    return agent


class AgentReplyTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.agent = bare_agent(self.temp)
        self.done = job("memory.usage", FREE, text="show memory usage", updated=50.0, operation_id="op-1")
        self.agent.store.put("job", self.done["id"], self.done)

    def call(self, method, **fields):
        return self.agent.handle(1000, {"version": 1, "method": method, **fields})

    def test_job_reply_carries_the_readable_result(self):
        # H-2, and the shape the desktop assistant reads.
        reply = self.call("job", id=self.done["id"])
        self.assertEqual(reply["result_text"][0], "Memory: 1.5 GiB in use of 3.7 GiB (40%); 2.2 GiB available.")
        self.assertEqual(reply["outcome"], "Done, and the result was checked.")
        for key in ("id", "state", "request", "result", "progress", "text"):      # every old key is still there
            self.assertIn(key, reply)
        self.assertEqual(reply["result"]["stdout"], FREE)

    def test_jobs_list_carries_request_text_and_a_one_line_summary(self):
        later = time.time() + 60
        pending = {"id": "p1", "state": "preview", "request": {"action": "service.restart", "parameters": {"service": "nginx.service"}},
                   "text": "restart nginx", "expires": later, "updated": 60.0}
        self.agent.store.put("job", "p1", pending)
        self.agent.store.put("job", "p0", dict(pending, id="p0", expires=160.0))
        listed = {row["id"]: row for row in self.call("jobs")["jobs"]}
        first = listed[self.done["id"]]
        self.assertEqual({"id", "state", "action", "operation_id", "updated"} - set(first), set())
        self.assertEqual(first["text"], "show memory usage")
        self.assertEqual(first["summary"], "Memory: 1.5 GiB in use of 3.7 GiB (40%); 2.2 GiB available.")
        self.assertEqual(listed["p1"]["expires"], later)
        self.assertIn("confirmation", listed["p1"]["summary"])
        self.assertIn("expired", listed["p0"]["summary"])

    def test_explain_reply_has_the_result_and_the_whole_trail(self):
        write_ledger(Path(self.temp) / "operations.jsonl", trail("op-1") + noise(1500), "w")
        reply = self.call("explain", id=self.done["id"])
        text = "\n".join(reply["explanation"])
        self.assertIn("3 mandatory pre-execution check(s) passed", text)        # H-4: lost after 3.6 minutes
        self.assertIn("Memory: 1.5 GiB in use", text)
        self.assertEqual(reply["result_text"][0][:7], "Memory:")

    def test_logs_filters_reach_the_whole_ledger(self):
        ledger = Path(self.temp) / "operations.jsonl"
        write_ledger(ledger, [{"operation_id": "", "phase": "voice", "status": "transcribed", "module": "operations"}] + noise(700), "w")
        reply = self.call("logs", limit=5, module="voice")
        self.assertEqual([r["phase"] for r in reply["records"]], ["voice"])
        self.assertEqual(len(self.call("logs", limit=5)["records"]), 5)
        self.assertEqual(len(self.call("logs", limit=50, id="poll-000001")["records"]), 1)
        for bad in ({"module": 5}, {"level": "loud"}, {"id": "x"}, {"extra": 1}):
            with self.assertRaises(ValueError):
                self.call("logs", limit=5, **bad)

    def test_timeline_shows_a_job_once(self):
        write_ledger(Path(self.temp) / "operations.jsonl", trail("op-1") + trail("op-2", "2026-12-11T10:05:00+00:00", module="health"), "w")
        rows = self.call("timeline", limit=20)["timeline"]
        self.assertEqual([(r["source"], r["module"], r["id"]) for r in rows],
                         [("audit", "health", "op-2"), ("job", "operations", self.done["id"])])


class BusyDatabaseTests(unittest.TestCase):
    """CA-02 / RB-10: "database is locked" must not reach the owner from any read path."""

    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.agent = bare_agent(self.temp)
        (Path(self.temp) / "security.sqlite").touch()
        self.store = type("LockedStore", (FakeSecurityStore,), {})
        self.enterContext(patch("operations.agent.Store", self.store))
        self.enterContext(patch("security.policy_daemon.PolicyClient", side_effect=OSError("no policy daemon in tests")))
        self.done = job("memory.usage", FREE, updated=50.0)
        self.agent.store.put("job", self.done["id"], self.done)

    def call(self, method, **fields):
        return self.agent.handle(1000, {"version": 1, "method": method, **fields})

    def test_every_read_path_says_busy_when_a_read_hits_the_lock(self):
        self.store.fail_read = sqlite3.OperationalError("database is locked")      # the constructor succeeded
        security = self.call("security")
        self.assertEqual((security["status"], security["incidents"]), ("busy", []))
        self.assertIn("try again", security["reason"])
        timeline_reply = self.call("timeline", limit=20)
        self.assertTrue(timeline_reply["busy"])
        self.assertIn("try again", timeline_reply["note"])
        self.assertEqual([r["kind"] for r in timeline_reply["timeline"]], ["job"])   # what could be read is still shown
        logs = self.call("logs", limit=5)
        self.assertEqual((logs["busy"], logs["incidents"], logs["records"]), (True, [], []))
        self.assertEqual(self.call("explain", id=self.done["id"])["kind"], "job")    # a job needs no security store
        from operations.agent import Busy
        for method, fields in (("explain", {"id": "no-such-id"}), ("propose_response", {"incident_id": "i1"})):
            with self.assertRaises(Busy) as caught:
                self.call(method, **fields)
            self.assertIn("try again", str(caught.exception))
            self.assertNotIn("locked", str(caught.exception))

    def test_a_lock_at_open_is_the_same_answer(self):
        self.store.fail_open = sqlite3.OperationalError("database is locked")
        self.assertEqual(self.call("security")["status"], "busy")
        self.assertTrue(self.call("timeline", limit=5)["busy"])
        from operations.agent import Busy
        with self.assertRaises(Busy):
            self.agent.recent_incidents()
        jobs = Jobs(MemoryStore(), ActionRegistry(), 1000, None, Mock(), incidents=self.agent.recent_incidents)
        preview = jobs.preview({"action": "memory.usage", "parameters": {}})
        self.assertEqual(preview["security_context"], "unavailable")    # a preview says so and is still made

    def test_other_database_faults_are_not_hidden(self):
        self.store.fail_read = sqlite3.OperationalError("no such table: records")
        for method, fields in (("security", {}), ("timeline", {"limit": 5}), ("explain", {"id": "no-such-id"})):
            with self.assertRaises(sqlite3.OperationalError):
                self.call(method, **fields)

    def test_unlocked_reads_are_unchanged(self):
        self.store.rows = {("incident", "i1"): {"id": "i1", "created": 60.0, "rule": "sensitive_file_attempt", "severity": "warning",
                                                "evidence": {"uid": 1000, "process": "cat", "target": {"path": "/etc/shadow"}}},
                           ("monitor", "status"): {"state": "ready", "updated": time.time()}}
        security = self.call("security")
        self.assertEqual(security["status"]["state"], "ready")
        self.assertEqual(len(security["incidents"]), 1)
        reply = self.call("timeline", limit=5)
        self.assertFalse(reply["busy"])
        self.assertEqual([r["kind"] for r in reply["timeline"]], ["incident", "job"])
        self.assertEqual(self.call("explain", id="i1")["kind"], "incident")

    def test_error_replies_carry_a_plain_message(self):
        from operations.agent import Busy, error_reply
        reply = error_reply(Busy("The security monitor is busy; try again in a few seconds"))
        self.assertEqual(reply["status"], "error")
        self.assertEqual(reply["reason"], "Busy: The security monitor is busy; try again in a few seconds")   # unchanged format
        self.assertEqual((reply["error"], reply["message"]), ("Busy", "The security monitor is busy; try again in a few seconds"))
        self.assertLessEqual(len(error_reply(ValueError("x" * 5000))["message"]), 512)


class TypedCliConfirmationTests(unittest.TestCase):
    """CA-01: a state-changing typed action needs a preview and an explicit second step."""

    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.system, self.audit = IsolatedSystem(self.temp), MemoryAudit()
        self.service = OperationService(ActionRegistry("/srv/linxai-work"), self.system, LocalPolicy(1000), self.audit)
        self.enterContext(patch.object(cli.os, "getuid", return_value=1000, create=True))

    def run_cli(self, action, parameters="{}", **options):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.run_request(action, parameters, service_factory=lambda *args: self.service, **options)
        return code, json.loads(output.getvalue())

    def test_a_change_is_previewed_not_executed(self):
        code, shown = self.run_cli("directory.create", '{"path": "made"}')
        self.assertEqual(code, 3)
        self.assertEqual(shown["status"], "confirmation_required")
        self.assertEqual((shown["action"], shown["parameters"]), ("directory.create", {"path": "made"}))
        self.assertEqual(shown["privilege"], "unprivileged")
        self.assertIn("linux_runtime", shown["mandatory_checks"])
        self.assertRegex(shown["digest"], r"^[0-9a-f]{64}$")
        self.assertIn("--digest " + shown["digest"], shown["confirm_with"])
        self.assertEqual(self.system.exec_count, 0)
        self.assertFalse((Path(self.temp) / "made").exists())
        self.assertEqual(self.audit.records, [])

    def test_the_digest_binds_the_exact_request(self):
        _, shown = self.run_cli("directory.create", '{"path": "made"}')
        code, refused = self.run_cli("directory.create", '{"path": "other"}', digest=shown["digest"])
        self.assertEqual((code, refused["status"]), (2, "confirmation_mismatch"))
        self.assertEqual(self.system.exec_count, 0)
        code, refused = self.run_cli("directory.create", '{"path": "made"}', digest="f" * 64)
        self.assertEqual((code, refused["status"]), (2, "confirmation_mismatch"))
        code, done = self.run_cli("directory.create", '{"path": "made"}', digest=shown["digest"])
        self.assertEqual((code, done["status"], done["verified"]), (0, "succeeded", True))
        self.assertTrue((Path(self.temp) / "made").is_dir())
        self.assertEqual(self.system.exec_count, 1)

    def test_reads_still_run_at_once_and_admin_is_still_refused_by_the_service(self):
        code, done = self.run_cli("memory.usage")
        self.assertEqual((code, done["status"]), (0, "succeeded"))
        code, refused = self.run_cli("service.restart", '{"service": "nginx"}')
        self.assertEqual((code, refused["status"]), (2, "authentication_authorization_required"))
        self.assertEqual(self.system.exec_count, 1)
        code, invalid = self.run_cli("directory.create", "not json")
        self.assertEqual((code, invalid["status"]), (2, "invalid_request"))

    def test_every_remote_or_device_change_needs_the_second_step(self):
        from operations.jobs import is_read
        from operations.registry import ACTIONS
        reads = {name for name in ACTIONS if is_read({"action": name, "parameters": {}})}
        self.assertEqual(reads, {"disk.usage", "memory.usage", "ports.listen", "service.status", "process.list",
                                 "resource.forecast", "path.inspect", "user.lookup", "iot.inspect", "device.config.read",
                                 "device.discover", "device.inspect", "firewall.inspect", "response.autopolicy.status"})
        for name in ("remote.operation", "device.config.set", "device.config.batch", "iot.point.set", "file.create",
                     "process.priority.lower", "project.mern"):
            self.assertNotIn(name, reads)
        self.assertFalse(is_read({"action": "remote.operation", "parameters": {"action": "service.restart"}}))
        self.assertTrue(is_read({"action": "remote.operation", "parameters": {"action": "memory.usage"}}))

    def test_main_passes_the_digest_to_the_typed_action(self):
        identity = type("I", (), {"ordinary": lambda self: True})()
        with patch.object(cli.LinuxSystemAdapter, "resolve_identity", return_value=identity), \
                patch.object(cli, "run_request", return_value=0) as run:
            self.assertEqual(cli.main(["file.create", "--parameters", '{"path": "a", "content": "b"}', "--digest", "abc"]), 0)
        self.assertEqual(run.call_args.kwargs, {"digest": "abc"})
        self.assertEqual(run.call_args.args[:2], ("file.create", '{"path": "a", "content": "b"}'))


class FakeClient:
    """Stands in for AgentClient: a scripted agent."""
    replies, calls = {}, []

    def __init__(self, path=None):
        pass

    def call(self, method, **fields):
        type(self).calls.append((method, fields))
        value = type(self).replies[method]
        if isinstance(value, Exception):
            raise value
        if isinstance(value, list):
            return value.pop(0) if len(value) > 1 else value[0]
        return value


class CliMainTests(unittest.TestCase):
    """RA-9 (no test drove cli.main for --ask / --confirm), H-2, H-7, H-10 and --attack-sim."""

    def setUp(self):
        identity = type("I", (), {"ordinary": lambda self: True})()
        self.enterContext(patch.object(cli.LinuxSystemAdapter, "resolve_identity", return_value=identity))
        self.client = type("Client", (FakeClient,), {"replies": {}, "calls": []})
        self.enterContext(patch("operations.agent.AgentClient", self.client))
        self.enterContext(patch.object(cli.time, "sleep", lambda seconds: None))

    def main(self, *argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main(list(argv))
        return code, output.getvalue()

    def test_ask_prints_the_preview_and_executes_nothing(self):
        preview = {"id": "j1", "state": "preview", "digest": "d" * 64, "request": {"action": "memory.usage", "parameters": {}}}
        self.client.replies = {"preview": preview}
        code, text = self.main("--ask", "show memory usage")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(text), preview)
        self.assertEqual(self.client.calls, [("preview", {"text": "show memory usage"})])

    def test_ask_refusal_is_reported_with_exit_2(self):
        self.client.replies = {"preview": ValueError("UnsupportedAction: firewall changes are not supported")}
        code, text = self.main("--ask", "disable the firewall")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(text)["status"], "agent_request_failed")
        self.assertIn("firewall changes are not supported", json.loads(text)["reason"])

    def test_confirm_waits_and_prints_the_result(self):
        queued = {"id": "j1", "state": "queued", "digest": "d" * 64}
        finished = dict(job("memory.usage", FREE), id="j1", outcome="Done, and the result was checked.",
                        result_text=["Memory: 1.5 GiB in use of 3.7 GiB (40%); 2.2 GiB available."])
        self.client.replies = {"confirm": queued, "job": [dict(queued, state="validating"), dict(queued, state="dispatching"), finished]}
        code, text = self.main("--confirm", "j1", "--digest", "d" * 64)
        self.assertEqual(code, 0)
        lines = text.splitlines()
        self.assertEqual(json.loads(lines[0]), queued)
        self.assertIn("Done, and the result was checked.", lines[1])
        self.assertEqual(lines[2], "  Memory: 1.5 GiB in use of 3.7 GiB (40%); 2.2 GiB available.")
        self.assertEqual(self.client.calls[0], ("confirm", {"id": "j1", "digest": "d" * 64}))
        self.assertEqual([call[0] for call in self.client.calls[1:]], ["job", "job", "job"])

    def test_confirm_reports_a_refused_job_with_exit_1(self):
        queued = {"id": "j1", "state": "queued"}
        refused = {"id": "j1", "state": "failed", "outcome": "It did not run to completion: OS authorization denied.", "result_text": []}
        self.client.replies = {"confirm": queued, "job": refused}
        code, text = self.main("--confirm", "j1", "--digest", "d" * 64)
        self.assertEqual(code, 1)
        self.assertIn("OS authorization denied", text.splitlines()[1])

    def test_confirm_stops_waiting_and_says_how_to_look_later(self):
        self.client.replies = {"confirm": {"id": "j1", "state": "queued"}, "job": {"id": "j1", "state": "dispatching",
                               "outcome": "Waiting for your administrator authorization, or running.", "result_text": []}}
        clock = iter(range(0, 10_000, 50))
        with patch.object(cli.time, "monotonic", lambda: next(clock)):
            code, text = self.main("--confirm", "j1", "--digest", "d" * 64, "--wait", "100")
        self.assertEqual(code, 0)
        self.assertIn("linxai --job j1", text)
        code, text = self.main("--confirm", "j1", "--digest", "d" * 64, "--wait", "0")
        self.assertEqual(len(text.splitlines()), 1)                 # --wait 0: the old behaviour

    def test_confirm_without_digest_says_so_before_asking_the_agent(self):
        code, text = self.main("--confirm", "j1")
        self.assertEqual(code, 2)
        self.assertIn("--digest", json.loads(text)["reason"])
        self.assertEqual(self.client.calls, [])

    def test_job_flag_prints_the_result_in_plain_text(self):
        self.client.replies = {"job": dict(job("service.status", "x", text="is ssh running"), outcome="Done, and the result was checked.",
                                           result_text=["ssh.service is running: state active (running)."])}
        code, text = self.main("--job", "11111111")
        self.assertEqual(code, 0)
        self.assertIn('"is ssh running"', text)
        self.assertIn("ssh.service is running", text)
        self.assertNotIn("{", text)

    def test_jobs_lists_what_the_agent_returns(self):
        self.client.replies = {"jobs": {"jobs": [{"id": "j1", "state": "succeeded", "summary": "Memory: 1.5 GiB in use"}]}}
        code, text = self.main("--jobs")
        self.assertEqual((code, json.loads(text)["jobs"][0]["summary"]), (0, "Memory: 1.5 GiB in use"))

    def test_a_closed_pipe_ends_quietly(self):
        # H-7: `linxai --logs 200 | head -1` ended in a BrokenPipeError traceback.
        with patch.object(cli, "show_logs", side_effect=BrokenPipeError(32, "Broken pipe")):
            self.assertEqual(self.main("--logs", "5"), (0, ""))

    def test_attack_sim_runs_the_simulation_and_returns_its_code(self):
        seen = {}
        def run(out=None):
            seen["out"] = out
            out("temporary executable: detected")
            return 1
        module = types.ModuleType("security.attack_sim")
        module.run = run
        self.assertNotIn("attack_sim", cli.__dict__)                 # lazy: nothing imported at start-up
        with patch.dict(sys.modules, {"security.attack_sim": module}):
            code, text = self.main("--attack-sim")
        self.assertEqual((code, text), (1, "temporary executable: detected\n"))
        self.assertIs(seen["out"], print)
        with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
            cli.main(["--attack-sim", "--jobs"])

    def test_attack_sim_without_the_module_is_explained(self):
        with patch.dict(sys.modules, {"security.attack_sim": None}):
            code, text = self.main("--attack-sim")
        self.assertEqual(code, 2)
        self.assertIn("not available", text)


if __name__ == "__main__":
    unittest.main()
