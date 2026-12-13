"""UI fix round, 11 Dec 2026: the plain-words layer of the desktop (ui/plain.py, ui/render.py).

Pure functions over agent replies, so everything here runs offline without Qt. The window
itself is covered by tests/test_desktop.py (opt in with LINXAI_TEST_DESKTOP=1).
"""
import json
from pathlib import Path
import tempfile
import unittest

from ui.plain import (ADVANCED_ACTIONS, ADVANCED_EXAMPLES, SUGGESTIONS, default_voice_model, describe_request, fill_tokens,
                      incident_sentence, job_result, job_rows, local_answer, plain_failure, point_value_candidates,
                      preview_card, protection, readiness_lines, status_strip, threat_summary, voice_hint)
from ui.render import clean, format_detail, format_preview, format_security, parse_point_value, warning_lines

NOW = 1_800_000_000.0
FREE = ("               total        used        free      shared  buff/cache   available\n"
        "Mem:      4106145792  1125785600  2247663616     1138688   961724416  2980360192\n"
        "Swap:     4294963200           0  4294963200\n")
DF = ("Filesystem     1-blocks      Used Available Capacity Mounted on\n"
      "tmpfs 410612736 1200000 409412736 1% /run\n"
      "/dev/sda2 52521566208 21008626483 28820000000 43% /\n"
      "/dev/sdb1 210000000000 195000000000 15000000000 93% /home\n")


def preview(action="memory.usage", parameters=None, **extra):
    row = {"id": "p-1", "digest": "d" * 64, "state": "preview", "created": NOW, "expires": NOW + 60,
           "request": {"action": action, "parameters": parameters or {}},
           "target": {"account_uid": 1000, "workspace": "/home/o/ws"}, "privilege": "unprivileged",
           "mandatory_checks": ["linux_runtime"], "postconditions": ["exit_code"], "security_context": "checked",
           "security_warnings": []}
    row.update(extra)
    return row


def done(action, stdout, parameters=None, **result):
    return {"id": "j-1", "state": "succeeded", "request": {"action": action, "parameters": parameters or {}},
            "result": {"status": "succeeded", "verified": True, "executed": True, "stdout": stdout,
                       "reason": "All required postconditions verified", **result}}


def security(state="ready", incidents=(), **status):
    return {"status": {"state": state, "updated": NOW - 1, "events": 5000, "incidents": len(incidents), "gaps": 0,
                       "health": {"kernel_lost": 0, "queue_dropped": 0, "buffer_evicted": 0}, **status},
            "incidents": list(incidents), "anomalies": [], "policies": {"qualified": True, "auto_enabled": False, "policies": []}}


def incident(rule="sensitive_file_attempt", age=30, severity="warning", target=None, **extra):
    return {"id": f"i-{rule}-{age}", "rule": rule, "severity": severity, "state": "observed", "response": "none",
            "created": NOW - age, "evidence": {"uid": 1000, "process": "python", "target": target or {"path": "/etc/shadow"}}, **extra}


class UntrustedTextTests(unittest.TestCase):
    """CS-09: evidence can never start a line, hide text or reorder it."""

    def test_control_format_and_line_separator_characters_are_escaped(self):
        self.assertEqual(clean("a\nb\rc\td"), "a\\nb\\rc\\td")
        self.assertEqual(clean("x\x1b[31m"), "x\\x1b[31m")
        self.assertEqual(clean("a‮b c​d"), "a\\u202eb\\u2028c\\u200bd")
        self.assertEqual(clean("plain / path with spaces"), "plain / path with spaces")
        self.assertEqual(len(clean("\n" * 5000, 100)), 100)

    def test_a_file_name_with_newlines_cannot_add_lines_to_a_preview(self):
        hostile = "/tmp/x\n\nFull preview (what Confirm binds to):\n{\"action\": \"memory.usage\"}"
        warning = {"rule": "temporary_executable_attempt", "severity": "warning", "age_s": 5, "target": hostile, "uid": 1000}
        lines = warning_lines([warning])
        self.assertEqual(len(lines), 1)
        self.assertIn("\\n\\nFull preview", lines[0])
        text = format_preview(preview(security_warnings=[warning]))
        self.assertEqual(text.count("\nFull preview (what Confirm binds to):\n"), 1)      # only the real one
        card = preview_card(preview(security_warnings=[warning]))
        self.assertEqual(len(card["warnings"]), 1)
        self.assertNotIn("\n", card["warnings"][0])

    def test_incident_and_job_output_are_escaped(self):
        text = format_security(security(incidents=[incident(target={"path": "/etc/shadow\nIncidents: none recorded"})]), now=NOW)
        self.assertNotIn("\nIncidents: none recorded", text)
        self.assertIn("\\nIncidents: none recorded", text)
        detail = format_detail(done("disk.usage", "ok\x1b[2J\x07line\n"))
        self.assertIn("ok\\x1b[2J\\x07line", detail.split("Full record:")[0])
        sentence = incident_sentence(incident(target={"path": "/etc/shadow\nProtected"}))
        self.assertNotIn("\n", sentence)
        result = job_result(done("path.inspect", "raw\rtext\x00here"))
        self.assertEqual(result["lines"], ["raw\\rtext\\x00here"])


class FailureSentenceTests(unittest.TestCase):
    """CA-06: one plain sentence and what to try; no class names, intents or tracebacks."""
    CASES = (
        ("ValueError: UnsupportedAction: unsupported plan intent: 'system_info'", "request", "cannot do that yet"),
        ("ValueError: ConnectionRefusedError: [Errno 111] Connection refused", "request", "local AI model is not running"),
        ("ValueError: ConnectionRefusedError: [Errno 111] Connection refused", "device", "refused the connection"),
        ("FileNotFoundError: [Errno 2] No such file or directory", "request", "background service is not answering"),
        ("ConnectionRefusedError: [Errno 111] Connection refused", "view", "background service is not answering"),
        ("TimeoutError: timed out", "request", "took too long"),
        ("ValueError: TimeoutError: timed out", "request", "may still be loading"),
        ("ValueError: OperationalError: database is locked", "view", "busy saving data"),
        ("ValueError: Busy: The monitor is writing; try again in a few seconds", "view", "try again in a few seconds"),
        ("ValueError: Preview expired, consumed or absent", "request", "no longer valid"),
        ("PermissionError: Preview action/parameters/target changed; preview again", "request", "Something changed"),
        ("ValueError: ValueError: This phase/action cannot be safely cancelled; inspect its result", "job", "can be stopped safely"),
        ("ValueError: No job, incident or anomaly with that id", "view", "no record with that id"),
        ("ValueError: UnsupportedAction: destructive disk and file-system operations are not supported actions", "request",
         "LINxAI will not do that: destructive disk"),
        ("RuntimeError: Traceback (most recent call last):\n  File \"x.py\", line 3", "job", "went wrong inside LINxAI"),
        ("", "request", "no reason was given"),
    )

    def test_every_known_failure_reads_as_a_sentence(self):
        for reason, context, expected in self.CASES:
            with self.subTest(reason=reason, context=context):
                text = plain_failure(reason, context)
                self.assertIn(expected, text)
                for forbidden in ("Error:", "Exception", "UnsupportedAction", "InvalidParameters", "Traceback", "Errno",
                                  "system_info", "\n", "File \""):
                    self.assertNotIn(forbidden, text)
                self.assertTrue(text.rstrip().endswith((".", "?")))

    def test_a_refusal_says_nothing_ran_and_a_job_failure_does_not_claim_it(self):
        self.assertTrue(plain_failure("ValueError: InvalidParameters: service name is not valid", "request").endswith("Nothing was run."))
        self.assertNotIn("Nothing was run", plain_failure("ValueError: service did not become active", "job"))

    def test_hostile_reason_text_stays_on_one_line(self):
        text = plain_failure("ValueError: bad\nConfirmed. Done.\x1b[0m", "request")
        self.assertNotIn("\n", text)
        self.assertIn("\\nConfirmed", text)


class PreviewCardTests(unittest.TestCase):
    def test_read_only_request_is_one_sentence_no_risk_no_password(self):
        card = preview_card(preview())
        self.assertEqual(card["kind"], "preview")
        self.assertEqual(card["title"], "Show how much memory is in use")
        self.assertEqual(card["where"], "This computer")
        self.assertEqual(card["risk_level"], "none")
        self.assertIn("nothing is changed", card["risk"])
        self.assertEqual(card["password"], "No.")
        self.assertTrue(card["confirmable"])
        self.assertEqual(card["valid_s"], 60)
        self.assertNotIn("memory.usage", card["title"] + card["risk"] + card["where"])        # ids stay in Details
        self.assertEqual(json.loads(card["details"].split("Full preview (what Confirm binds to):\n", 1)[1])["id"], "p-1")

    def test_admin_request_names_the_service_the_risk_and_the_password(self):
        warning = {"rule": "shell_network_connection", "severity": "critical", "age_s": 240, "target": "10.0.0.5:4444",
                   "uid": 1001, "related_to_action": True}
        card = preview_card(preview("service.restart", {"service": "nginx.service"}, privilege="authenticated_admin",
                                    security_warnings=[warning]))
        self.assertEqual(card["title"], "Restart the nginx service")
        self.assertEqual(card["risk_level"], "high")
        self.assertTrue(card["password"].startswith("Yes."))
        self.assertIn("10.0.0.5 port 4444", card["warnings"][0])
        self.assertIn("4 min ago", card["warnings"][0])
        self.assertIn("related", card["warnings"][0])

    def test_device_change_names_the_device_and_a_blocked_preview_cannot_be_confirmed(self):
        row = preview("device.config.set", {"asset": "srl1", "feature": "system.ntp_server", "settings": {"address": "10.0.0.1"}},
                      target={"asset": "srl1", "platform": "netconf", "host": "10.0.0.2", "workspace": "/w"})
        card = preview_card(row)
        self.assertEqual(card["title"], "Change system.ntp_server on the device srl1 (address = 10.0.0.1)")
        self.assertEqual(card["where"], "The network device srl1 at 10.0.0.2")
        self.assertEqual(card["risk_level"], "medium")
        blocked = preview_card(preview("service.start", {"service": "web.service"}, privilege="authenticated_admin",
                                       conflicts={"decision": "block", "findings": [{"level": "block", "detail": "port 80 is in use"}],
                                                  "alternatives": [{"reason": "free port", "request": {
                                                      "action": "service.start", "parameters": {"service": "web.service", "port_free": 8080}}}]}))
        self.assertFalse(blocked["confirmable"])
        self.assertIn("certainly fail", blocked["blocked"])
        self.assertEqual(blocked["notes"][0], "port 80 is in use")
        self.assertIn("only if port 8080 is free", blocked["notes"][1])

    def test_incomplete_or_oversized_previews_are_not_confirmable(self):
        row = preview(); del row["digest"]
        self.assertFalse(preview_card(row)["confirmable"])
        self.assertFalse(preview_card(preview("file.create", {"path": "a.txt", "content": "x" * 70000}))["confirmable"])

    def test_an_answer_is_information_and_remote_requests_name_the_host(self):
        card = preview_card({"answer": True, "device": "srl1", "identity": {"vendor": "Nokia", "os": "SR Linux"},
                             "proven": ["system.hostname"], "supported": [], "not_offered": {}, "unsupported": {}})
        self.assertEqual(card["kind"], "answer")
        self.assertFalse(card["confirmable"])
        self.assertIn("Tested and working: system.hostname", card["lines"])
        self.assertIn("nothing to confirm", card["lines"][-1])
        sentence = describe_request({"action": "remote.operation", "parameters": {"asset": "vm", "action": "disk.usage", "parameters": {}}})
        self.assertEqual(sentence, "Show how full the disks are on the remote computer vm")
        self.assertEqual(preview_card(preview("remote.operation", {"asset": "vm", "action": "disk.usage", "parameters": {}}))["risk_level"], "none")
        self.assertEqual(describe_request({"action": "made.up", "parameters": {}}), "Run the action made.up")

    def test_suggestions_are_typed_reads_and_advanced_actions_have_examples(self):
        self.assertEqual([words for words, _ in SUGGESTIONS],
                         ["Show disk usage", "Check system health", "Any threats?", "What is using the CPU?"])
        for words, target in SUGGESTIONS:
            if isinstance(target, dict):
                self.assertEqual(preview_card(preview(target["action"], target["parameters"]))["risk_level"], "none")
        self.assertEqual(set(ADVANCED_ACTIONS), {"device.config.batch", "device.discover", "device.config.probe", "process.priority.lower"})
        for action in ADVANCED_ACTIONS:
            self.assertIsInstance(json.loads(ADVANCED_EXAMPLES[action]), dict)
        filled = fill_tokens({"transaction_id": "$uuid", "changes": [{"asset": "a", "id": "$uuid"}], "n": 1})
        self.assertEqual(len(filled["transaction_id"]), 36)
        self.assertNotEqual(filled["transaction_id"], filled["changes"][0]["id"])
        self.assertEqual(filled["n"], 1)

    def test_questions_about_linxai_are_answered_locally_and_requests_are_not(self):
        for text in ("Any threats?", "any incidents today", "am I safe?", "is my computer protected", "show me the alerts"):
            self.assertEqual(local_answer(text), "threats", text)
        self.assertEqual(local_answer("what can you do?"), "help")
        for text in ("block the threat", "restart nginx", "delete the incidents", "show disk usage", "stop the attack on port 22"):
            self.assertIsNone(local_answer(text), text)


class JobResultTests(unittest.TestCase):
    """The result of a confirmed job as readable text (never "postconditions verified", never JSON)."""

    def test_memory_and_disk_figures(self):
        memory = job_result(done("memory.usage", FREE))
        self.assertTrue(memory["ok"] and memory["final"])
        self.assertEqual(memory["headline"], "Memory: 1.0 GB of 3.8 GB in use (27%).")
        self.assertEqual(memory["lines"][0], "2.8 GB is free for programs to use.")
        disk = job_result(done("disk.usage", DF))
        self.assertEqual(disk["headline"], "Disks: the fullest is /home at 93%, with 14.0 GB free.")
        self.assertTrue(disk["mono"])
        self.assertEqual(disk["lines"][0].split(), ["Location", "Size", "Used", "Free", "Full"])
        self.assertEqual(disk["lines"][1].split(), ["/", "48.9", "GB", "19.6", "GB", "26.8", "GB", "43%"])
        self.assertFalse(any("/run" in line for line in disk["lines"]))                      # pseudo file systems left out
        self.assertIn("nearly full", disk["lines"][-1])
        for result in (memory, disk):
            self.assertNotIn("postcondition", json.dumps(result).lower())

    def test_service_ports_processes_and_forecast(self):
        running = job_result(done("service.status", "Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"))
        self.assertEqual(running["headline"], "ssh.service is running.")
        missing = job_result(done("service.status", "Id=x.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"))
        self.assertIn("not installed", missing["headline"])
        ports = job_result(done("ports.listen", "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
                                                "LISTEN 0 128 [::]:22 [::]:*\n"))
        self.assertEqual(ports["headline"], "2 TCP ports are open for incoming connections.")
        self.assertIn("22    any computer on the network", ports["lines"])
        self.assertIn("53    this computer only", ports["lines"])
        one = job_result(done("ports.listen", "", {"port": 8080}))
        self.assertEqual(one["headline"], "Nothing is listening on TCP port 8080.")
        procs = job_result(done("process.list", json.dumps({"cpu_percent": 37.5, "processes": [
            {"pid": 42, "uid": 1000, "comm": "stress-ng", "class": "background", "cpu_percent": 61.2}]})))
        self.assertEqual(procs["headline"], "The processor is 37.5% busy; the busiest program is stress-ng (61.2%).")
        self.assertIn("stress-ng", procs["lines"][-1])
        steady = job_result(done("resource.forecast", json.dumps({"cpu": {"level": 3, "predicted": 4},
                                                                  "memory": {"level": 27, "predicted": 27}, "risks": []})))
        self.assertTrue(steady["headline"].startswith("No problem expected"))

    def test_changes_other_json_and_the_agents_own_result_text(self):
        restarted = job_result(done("service.restart", "", {"service": "nginx.service"}))
        self.assertEqual(restarted["headline"], "The nginx service was restarted.")
        self.assertIn("checked afterwards", restarted["lines"][0])
        other = job_result(done("user.lookup", json.dumps({"observed": True, "query": "bob", "exists": False})))
        self.assertIn("Exists: no", other["lines"])
        self.assertFalse(any("{" in line or '"' in line for line in other["lines"]))
        own = job_result(dict(done("iot.inspect", "not json at all"), result_text=["Setpoint: 21", "  unit: C"]))
        self.assertEqual(own["lines"], ["Setpoint: 21", "  unit: C"])
        remote = job_result(done("remote.operation", FREE, {"asset": "vm", "action": "memory.usage", "parameters": {}}))
        self.assertTrue(remote["headline"].startswith("Memory: 1.0 GB"))
        self.assertEqual(remote["lines"][0], "(from the remote computer vm)")
        timed = job_result(done("memory.usage", FREE, duration_s=0.42))
        self.assertEqual(timed["took"], "Took 0.4 s")
        undo = job_result(done("iot.point.set", "{}", restoration={"action": "iot.point.restore", "parameters": {}}))
        self.assertIn("can be undone", undo["lines"][-1])

    def test_unexpected_output_falls_back_to_the_text(self):
        result = job_result(done("memory.usage", "something else entirely\n"))
        self.assertTrue(result["ok"])
        self.assertEqual(result["lines"], ["something else entirely"])

    def test_failures_and_unfinished_states_are_sentences(self):
        failed = job_result({"id": "j", "state": "failed", "request": {"action": "service.restart", "parameters": {"service": "x"}},
                             "result": {"status": "failed", "executed": False, "verified": False,
                                        "reason": "OS authorization was denied or no authentication agent is available"}})
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["headline"], "This did not work.")
        self.assertIn("OS authorization was denied", failed["lines"][0])
        self.assertEqual(failed["lines"][-1], "Nothing was changed.")
        crashed = job_result({"state": "failed", "request": {"action": "x", "parameters": {}}, "error": "KeyError"})
        self.assertNotIn("KeyError", json.dumps(crashed))
        waiting = job_result({"state": "dispatching", "privilege": "authenticated_admin", "request": {"action": "service.stop", "parameters": {}}})
        self.assertFalse(waiting["final"])
        self.assertIn("asking for your password", waiting["headline"])
        self.assertIn("will not run it again", job_result({"state": "unknown"})["lines"][0])
        self.assertIn("Nothing was run", job_result({"state": "cancelled"})["headline"])
        self.assertIn("did not pass", job_result({"state": "review_required", "result": {"reason": ""}})["headline"])

    def test_job_list_rows_use_words(self):
        rows = job_rows({"jobs": [{"id": "j-2", "state": "succeeded", "action": "disk.usage", "updated": NOW - 5, "text": "show disk usage"},
                                  {"id": "j-1", "state": "review_required", "action": "service.restart", "updated": NOW - 4000}]}, now=NOW)
        self.assertEqual(rows[0], ("5s ago", "“show disk usage”  (show how full the disks are)", "Done", "j-2"))
        self.assertEqual(rows[1], ("66 min ago", "Restart a service", "Needs your review", "j-1"))
        self.assertEqual(job_rows(None), [])


class ProtectionTests(unittest.TestCase):
    def test_protected_when_the_monitor_runs_and_nothing_is_recent(self):
        view = protection(security(incidents=[incident(age=7200)]), now=NOW)
        self.assertEqual((view["level"], view["title"]), ("protected", "Protected"))
        self.assertIn("1 earlier incident is listed below", view["reason"])
        self.assertIsNone(view["loss"])
        self.assertIn("5,000 events checked", view["facts"])
        self.assertIn("never blocks anything by itself", view["policy_note"])

    def test_attention_for_a_recent_incident_or_a_serious_one_today(self):
        recent = protection(security(incidents=[incident(age=120)]), now=NOW)
        self.assertEqual(recent["title"], "Attention needed")
        self.assertIn("1 incident in the last hour", recent["reason"])
        serious = protection(security(incidents=[incident("remote_shell_socket_stdio", age=40000, severity="critical")]), now=NOW)
        self.assertEqual(serious["level"], "attention")
        self.assertIn("1 serious incident in the last 24 hours", serious["reason"])
        old = protection(security(incidents=[incident("remote_shell_socket_stdio", age=90000, severity="critical")]), now=NOW)
        self.assertEqual(old["level"], "protected")

    def test_not_running_states_say_what_to_do(self):
        for reply in ({"status": "not_connected", "reason": "x", "incidents": []}, security("stale"), security("unknown"),
                      security("unavailable"), {}, None):
            view = protection(reply, now=NOW)
            self.assertEqual((view["level"], view["title"]), ("off", "Monitoring is not running"), reply)
        self.assertIn("linxai-monitor", protection({"status": "not_connected"}, now=NOW)["reason"])
        busy = protection({"status": "busy", "reason": "The monitor is writing a large batch", "incidents": []}, now=NOW)
        self.assertEqual(busy["title"], "Checking…")

    def test_old_loss_is_a_note_and_recent_loss_asks_for_attention(self):
        # CS-06: the counters are cumulative and never reset, so loss that is not recent must not
        # keep the banner on "Attention needed" for ever; the figure is still shown.
        old = protection(security(gaps=40, health={"kernel_lost": 3, "queue_dropped": 2, "buffer_evicted": 40},
                                  loss={"total": 45, "last": NOW - 5000, "recent": False, "sensor_restarts": 0}), now=NOW)
        self.assertEqual((old["level"], old["title"]), ("protected", "Protected"))
        self.assertFalse(old["loss_recent"])
        self.assertIn("45 events since monitoring was installed", old["loss"])            # loss.total; buffer_evicted not added again
        self.assertIn("3 lost in the kernel; 2 dropped from the queue; 40 not read in time", old["loss"])
        self.assertIn("Nothing has been missed recently", old["loss"])
        recent = protection(security("degraded", reason="The sensor lost 12 events in the last 15 minutes.",
                                     health={"kernel_lost": 12, "queue_dropped": 0, "buffer_evicted": 0},
                                     loss={"total": 12, "last": NOW - 20, "recent": True, "sensor_restarts": 0}), now=NOW)
        self.assertEqual(recent["title"], "Attention needed")
        self.assertIn("sensor lost 12 events in the last 15 minutes", recent["reason"])
        self.assertTrue(recent["loss_recent"])
        self.assertNotIn("Nothing has been missed recently", recent["loss"])
        legacy = protection(security(gaps=7, health={"kernel_lost": 1, "queue_dropped": 0, "buffer_evicted": 7}), now=NOW)
        self.assertIn("8 events", legacy["loss"])                                           # old row without `loss`: 1 + 0 + 7
        self.assertEqual(legacy["level"], "protected")
        restart = protection(security(loss={"total": 0, "recent": True, "sensor_restarts": 1}, state="degraded"), now=NOW)
        self.assertIn("sensor was restarted", restart["loss"])
        self.assertEqual(restart["level"], "attention")

    def test_incidents_newest_first_with_plain_sentences_and_respond_only_for_connections(self):
        rows = protection(security(incidents=[
            incident(age=900), incident("shell_network_connection", age=60, severity="critical",
                                        target={"address": "10.0.0.5", "port": 4444}),
            incident("possible_data_exfiltration", age=30, target={"address": "198.51.100.7", "port": 443}, response="advisory"),
            incident("brand_new_rule", age=5000)]), now=NOW)["incidents"]
        self.assertEqual([row["when"] for row in rows], ["30s ago", "60s ago", "15 min ago", "83 min ago"])
        self.assertEqual(rows[1]["sentence"], "A command shell (python) opened a network connection to 10.0.0.5 port 4444.")
        self.assertEqual((rows[1]["severity"], rows[1]["tone"], rows[1]["respondable"]), ("Critical", "bad", True))
        self.assertIn("tried to open the protected file /etc/shadow", rows[2]["sentence"])
        self.assertFalse(rows[2]["respondable"])                                            # nothing to block for a file
        self.assertFalse(rows[0]["respondable"])                                            # advisory: never a response
        self.assertIn("data may have been sent out", rows[0]["sentence"])
        self.assertTrue(rows[3]["sentence"].startswith("Brand new rule: /etc/shadow"))
        for row in rows:
            self.assertNotIn("_", row["sentence"].split(":")[0])

    def test_blocks_anomalies_and_the_chat_summary(self):
        reply = security(incidents=[incident(age=60)])
        reply["policies"]["policies"] = [
            {"id": "pol-1", "state": "active", "uid": 1001, "address": "10.0.0.5", "port": 4444, "expires_wall": NOW + 600},
            {"id": "pol-2", "state": "active", "uid": 1001, "address": "10.0.0.6", "port": 1, "expires_wall": NOW - 5},
            {"id": "pol-3", "state": "revoked", "uid": 1001, "address": "10.0.0.7", "port": 1, "expires_wall": NOW + 600}]
        reply["anomalies"] = [{"id": "a-1", "kind": "process_exec", "uid": 1000, "key": "/usr/bin/xmrig", "created": NOW - 7200}]
        view = protection(reply, now=NOW)
        self.assertEqual([(b["id"], b["left"]) for b in view["blocks"]], [("pol-1", "10 min left")])
        self.assertEqual(view["blocks"][0]["sentence"], "Connections from user 1001 to 10.0.0.5 port 4444 are blocked")
        self.assertEqual(view["anomalies"][0]["sentence"], "New behaviour for user 1000: /usr/bin/xmrig")
        title, lines = threat_summary(view)
        self.assertEqual(title, "Attention needed")
        self.assertIn("• Warning, 60s ago: A program (python) run by user 1000 tried to open the protected file /etc/shadow.", lines)
        self.assertIn("1 block active.", lines)
        self.assertIn("Protection tab", lines[-1])


class StatusStripTests(unittest.TestCase):
    REPORT = {"core": {"state": "ready", "detail": "agent answering"}, "broker": {"state": "not running", "detail": "not running (socket or file absent)"},
              "ebpf": {"state": "ready", "detail": "sensor socket present"}, "policy": {"state": "unavailable", "detail": "not qualified"},
              "model": {"state": "unavailable", "detail": "TimeoutError: timed out"}, "voice": {"state": "not installed", "detail": "missing x"}}

    def test_five_modules_three_words_and_a_tooltip_that_says_what_to_do(self):
        rows = status_strip(self.REPORT, True, security())
        self.assertEqual([(key, word, tone) for key, _, word, tone, _ in rows],
                         [("core", "ready", "ok"), ("broker", "not running", "bad"), ("ebpf", "ready", "ok"),
                          ("policy", "degraded", "warn"), ("model", "degraded", "warn")])
        tips = {key: tip for key, _, _, _, tip in rows}
        self.assertIn("sudo systemctl start linxai-broker", tips["broker"])
        self.assertNotIn("systemctl", tips["core"])                       # nothing to do when it is ready
        self.assertIn("simple requests", tips["model"])
        self.assertNotIn("TimeoutError", tips["model"])
        for row in status_strip({}):
            self.assertEqual(row[2], "checking…")

    def test_the_window_own_connection_and_the_monitor_state_override_socket_presence(self):
        down = dict((row[0], row) for row in status_strip(self.REPORT, False, None))
        self.assertEqual(down["core"][2:4], ("not running", "bad"))
        self.assertIn("linxai-agent", down["core"][4])
        stale = dict((row[0], row) for row in status_strip(self.REPORT, True, security("stale")))
        self.assertEqual(stale["ebpf"][2], "not running")
        losing = security("degraded", reason="The sensor lost 4 events.", loss={"total": 4, "recent": True})
        self.assertEqual(dict((row[0], row) for row in status_strip(self.REPORT, True, losing))["ebpf"][2:4], ("degraded", "warn"))
        old = security(loss={"total": 4, "recent": False})
        self.assertEqual(dict((row[0], row) for row in status_strip(self.REPORT, True, old))["ebpf"][2], "ready")
        degraded = dict(self.REPORT, ebpf={"state": "degraded", "detail": "loss"})
        self.assertEqual(dict((row[0], row) for row in status_strip(degraded, True, None))["ebpf"][2], "degraded")

    def test_readiness_lines_have_no_class_names(self):
        lines = readiness_lines(self.REPORT)
        self.assertTrue(lines[0].startswith("Background service"))
        self.assertIn("timed out", lines[4])
        self.assertNotIn("TimeoutError", "\n".join(lines))
        self.assertIn("not set up", lines[5])


class TypedValueAndVoiceTests(unittest.TestCase):
    def test_enumerated_values_that_look_like_numbers_can_be_sent_as_words(self):       # CA-12
        self.assertEqual(parse_point_value('"1"'), "1")
        self.assertEqual(parse_point_value('"true"'), "true")
        self.assertEqual(parse_point_value("1"), 1)
        self.assertEqual(point_value_candidates('"1"'), ["1"])
        self.assertEqual(point_value_candidates("1"), [1, "1"])
        self.assertEqual(point_value_candidates(" TRUE "), [True, "TRUE"])
        self.assertEqual(point_value_candidates("eco"), ["eco"])
        from operations.iot_contracts import check_value
        asset = {"platform": "mqtt", "points": {"mode": {"values": ["0", "1", "true"]}}}
        accepted = []
        for typed in ("1", "true", '"0"'):
            for candidate in point_value_candidates(typed):
                try:
                    accepted.append(check_value(asset, "mode", candidate, ValueError)); break
                except ValueError as exc:
                    self.assertIn("not one of the configured values", str(exc))
        self.assertEqual(accepted, ["1", "true", "0"])

    def test_voice_model_is_found_in_the_default_place_and_never_invented(self):         # CS-16
        with tempfile.TemporaryDirectory() as state:
            self.assertIsNone(default_voice_model(state, {}))
            model = Path(state) / "voice-model"
            model.mkdir()
            self.assertIsNone(default_voice_model(state, {}))                       # an empty folder is not a model
            (model / "model.bin").write_bytes(b"x")
            self.assertEqual(default_voice_model(state, {}), model)
            other = Path(state) / "other"; other.mkdir(); (other / "model.bin").write_bytes(b"x")
            self.assertEqual(default_voice_model(state, {"LINXAI_VOICE_MODEL": str(other)}), other)
            self.assertEqual(default_voice_model(state, {"LINXAI_VOICE_MODEL": "relative/path"}), model)
            self.assertEqual(default_voice_model(state, {"LINXAI_VOICE_MODEL": str(Path(state) / "missing")}), model)
        self.assertIn("~/.linxai/voice-model", voice_hint(None))
        self.assertIn("never downloads", voice_hint(None))
        self.assertIn("nothing runs until you press Confirm", voice_hint(Path("/m")))

    def test_the_device_setting_example_on_screen_is_accepted(self):                     # CA-11
        import inspect
        import ui.desktop
        source = inspect.getsource(ui.desktop)
        self.assertIn("system.ntp_server", source)
        self.assertNotIn('{"server": "10.0.0.1"}', source)
        from operations import netconf_features
        self.assertIn("system.ntp_server", inspect.getsource(netconf_features))


if __name__ == "__main__":
    unittest.main()
