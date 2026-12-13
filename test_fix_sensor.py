"""Fix round 11 Dec 2026, package SENSOR: capture loss, status truth, bounded sockets and workers,
exfiltration correlation (requirement 38) and the attack simulation (requirement 43).

Everything here is offline and deterministic: no BPF, no sockets, no /proc, no real ~/.linxai."""
import copy
import json
import threading
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from security.events import normalize
from security.monitor import Monitor
from security.sensor import Buffer


class MemoryStore:
    """Same contract as operations.store.Store for the calls used here, including the record bound."""
    BOUND = 196608

    def __init__(self): self.rows, self.batches, self.fail = {}, 0, None
    def _check(self, value):
        if len(json.dumps(value, separators=(",", ":")).encode()) > self.BOUND:
            raise ValueError("Stored payload exceeds bound")
    def put(self, kind, key, value, **kwargs):
        if self.fail: raise self.fail
        self._check(value)
        self.rows[kind, key] = copy.deepcopy(value)
    def get(self, kind, key): return copy.deepcopy(self.rows.get((kind, key)))
    def list(self, kind, limit=100): return [copy.deepcopy(v) for (k, _), v in list(self.rows.items())[::-1] if k == kind][:limit]
    def count(self, kind): return sum(k == kind for k, _ in self.rows)
    def prune(self, kind, keep):
        keys = [key for key in self.rows if key[0] == kind]
        for key in keys[:max(0, len(keys) - keep)]: self.rows.pop(key)
    def write_batch(self, records=(), *, prune=None):
        if self.fail: raise self.fail
        records = list(records)
        for _kind, _key, value, _replace, _limit in records: self._check(value)
        self.batches += 1
        for kind, keep in (prune or {}).items(): self.prune(kind, keep)
        for kind, key, value, _replace, _limit in records: self.rows[kind, key] = copy.deepcopy(value)
    def close(self): pass


class Source:
    def __init__(self, buffer, trusted=False): self.buffer, self.trusted = buffer, trusted
    def poll(self, cursor, epoch): return self.buffer.poll(cursor, epoch)


def exec_record(pid=10, path="/bin/true", uid=1000, ppid=0, process="sh"):
    return {"event_type": "process_exec", "payload": {"uid": uid, "pid": pid, "ppid": ppid, "start_ns": 5, "monotonic_ns": 6,
                                                      "process": process, "filename": path}}


def open_record(pid=10, path="/etc/shadow", uid=1000, process="cat"):
    return {"event_type": "file_open", "payload": {"uid": uid, "pid": pid, "start_ns": 5, "monotonic_ns": 6,
                                                   "process": process, "filename": path, "flags": 0}}


def connect_record(pid=10, address="203.0.113.9", port=443, uid=1000, process="curl"):
    return {"event_type": "network_connect", "payload": {"uid": uid, "pid": pid, "start_ns": 5, "monotonic_ns": 6, "protocol": 6,
                                                         "process": process, "dest_ip": address, "dest_port": port}}


def event(record, at=None):
    value = normalize(record, "host", "boot", source="kernel")
    if at is not None: value["received_ns"] = int(at * 1_000_000_000)
    return value


class CaptureLossTests(unittest.TestCase):
    """CS-05 and CS-06."""

    def ready_buffer(self, now, capacity=2048):
        buffer = Buffer("h", "b", None, capacity=capacity, source="kernel", clock=lambda: now[0])
        buffer.status.update(state="ready", last_poll=now[0])
        return buffer

    def test_flood_that_evicts_unread_events_degrades_capture_and_is_counted(self):
        # Audit cs_tmp/buf.py: 3,000 exec events, no reader -> gap 952 while the state stayed "ready".
        now = [100.0]
        buffer = self.ready_buffer(now)
        buffer.publish_many([exec_record(pid=10 + n) for n in range(3000)])
        batch = buffer.poll(0, None)
        self.assertEqual(batch["gap"], 952)
        self.assertEqual(batch["health"]["buffer_evicted"], 952)
        self.assertEqual(batch["health"]["state"], "degraded")
        self.assertTrue(batch["health"]["recent_loss"])

    def test_a_reader_that_keeps_up_is_not_reported_as_loss(self):
        # buffer_evicted used to count every event once the ring was full, read or not.
        now = [100.0]
        buffer = self.ready_buffer(now, capacity=64)
        cursor, epoch, seen = 0, buffer.epoch, 0
        for round_ in range(20):
            buffer.publish_many([exec_record(pid=1000 + round_ * 32 + n) for n in range(32)])
            batch = buffer.poll(cursor, epoch)
            cursor, seen = batch["cursor"], seen + len(batch["events"])
            self.assertEqual(batch["gap"], 0)
        health = buffer.poll(cursor, epoch)["health"]
        self.assertEqual(seen, 640)
        self.assertEqual(health["buffer_evicted"], 0)
        self.assertEqual(health["state"], "ready")

    def monitor(self, buffer, wall):
        return Monitor(MemoryStore(), Source(buffer), clock=lambda: wall[0])

    def test_loss_stays_visible_after_the_sensor_recovers(self):
        # CS-06: the state returned to "ready" 10 s after 500 kernel-lost events and nothing showed them.
        from security.monitor import LOSS_HOLD_S
        now, wall = [100.0], [5000.0]
        buffer = self.ready_buffer(now)
        monitor = self.monitor(buffer, wall)
        self.assertEqual(monitor.tick()["state"], "ready")
        self.assertEqual(monitor.status["loss"]["total"], 0)
        self.assertEqual(monitor.status["reason"], "")
        from security.monitor import STARTUP_GRACE_S
        wall[0] += STARTUP_GRACE_S + 1; now[0] += STARTUP_GRACE_S + 1; buffer.status["last_poll"] = now[0]    # past the start-up grace
        buffer.loss("kernel_lost", 500)
        status = monitor.tick()
        self.assertEqual(status["state"], "degraded")
        self.assertEqual(status["loss"]["total"], 500)
        self.assertEqual(status["loss"]["last"], 5000.0 + STARTUP_GRACE_S + 1)
        now[0] += 11; buffer.status["last_poll"] = now[0]; wall[0] += 11
        self.assertEqual(buffer.health()["state"], "ready")              # the sensor itself has recovered
        status = monitor.tick()
        self.assertEqual(status["state"], "degraded")                    # the owner still sees it
        self.assertTrue(status["loss"]["recent"])
        self.assertIn("500", status["reason"])
        wall[0] += LOSS_HOLD_S; now[0] += 1; buffer.status["last_poll"] = now[0]
        status = monitor.tick()
        self.assertEqual(status["state"], "ready")
        self.assertFalse(status["loss"]["recent"])
        self.assertEqual(status["loss"]["total"], 500)                   # the count is never forgotten
        self.assertEqual(status["health"]["kernel_lost"], 500)

    def test_loss_counters_survive_sensor_and_monitor_restarts(self):
        now, wall = [100.0], [5000.0]
        first = self.ready_buffer(now)
        store = MemoryStore()
        source = Source(first)
        monitor = Monitor(store, source, clock=lambda: wall[0])
        first.loss("kernel_lost", 7); first.loss("queue_dropped", 2)
        monitor.tick()
        source.buffer = self.ready_buffer(now)                           # sensor restarted: counters back to zero
        source.buffer.loss("kernel_lost", 1)
        wall[0] += 2000                                                  # long after the first loss
        status = monitor.tick()
        self.assertEqual(status["loss"]["sensor_restarts"], 1)
        self.assertEqual(status["health"]["kernel_lost"], 8)
        self.assertEqual(status["health"]["queue_dropped"], 2)
        self.assertEqual(status["loss"]["total"], 10)
        self.assertEqual(status["loss"]["startup_lost"], 10)             # everything lost while each sensor was starting: history (12 Dec 2026)
        self.assertFalse(status["loss"]["recent"])                       # a restart and its start-up loss do not hold the state
        from security.monitor import STARTUP_GRACE_S
        wall[0] += STARTUP_GRACE_S + 1
        source.buffer.loss("kernel_lost", 1)                             # a loss after the start-up grace is real
        status = monitor.tick()
        self.assertEqual(status["state"], "degraded")
        self.assertIn("restart", status["reason"])
        again = Monitor(store, source, clock=lambda: wall[0])            # monitor restarted: reads its own row
        status = again.tick()
        self.assertEqual(status["health"]["kernel_lost"], 9)
        self.assertEqual(status["loss"]["sensor_restarts"], 1)

    def test_unread_gap_is_part_of_the_loss_total_once(self):
        now, wall = [100.0], [5000.0]
        buffer = self.ready_buffer(now, capacity=4)
        monitor = self.monitor(buffer, wall)
        buffer.publish_many([exec_record(pid=10 + n) for n in range(10)])
        status = monitor.tick()
        self.assertEqual(status["gaps"], 6)
        self.assertEqual(status["health"]["buffer_evicted"], 6)
        self.assertEqual(status["loss"]["total"], 6)                     # not 12: one event is not lost twice

    def test_incident_flood_is_aggregated_not_allowed_to_push_others_out(self):
        from security.monitor import INCIDENT_BURST
        now, wall = [100.0], [5000.0]
        buffer = self.ready_buffer(now)
        monitor = self.monitor(buffer, wall)
        buffer.publish_many([open_record(pid=77)])                       # the incident that matters
        buffer.publish_many([exec_record(pid=100 + n, path=f"/tmp/flood{n}") for n in range(100)])
        monitor.drain()
        store, status = monitor.store, monitor.status
        rules = [row["rule"] for row in store.list("incident", 1000)]
        self.assertEqual(rules.count("temporary_executable_attempt"), INCIDENT_BURST)
        self.assertEqual(rules.count("sensitive_file_attempt"), 1)
        self.assertEqual(status["incidents"], 101)                       # every detection is counted
        self.assertEqual(status["suppressed"]["total"], 100 - INCIDENT_BURST)
        self.assertEqual(status["suppressed"]["rules"], {"temporary_executable_attempt": 100 - INCIDENT_BURST})
        marked = [row for row in store.list("event", 1000) if row.get("suppressed_rule")]
        self.assertEqual(len(marked), 100 - INCIDENT_BURST)              # evidence kept, and labelled for the baseline
        # A new window admits the rule again.
        monitor.monotonic = lambda: time.monotonic() + 120
        buffer.publish_many([exec_record(pid=900, path="/tmp/later")])
        monitor.drain()
        self.assertEqual([row["rule"] for row in store.list("incident", 1000)].count("temporary_executable_attempt"),
                         INCIDENT_BURST + 1)


class MonitorRobustnessTests(unittest.TestCase):
    """CA-20."""

    def test_failed_status_write_does_not_end_the_monitor(self):
        buffer = Buffer("h", "b", capacity=64)
        buffer.status["state"] = "ready"
        store = MemoryStore()
        monitor = Monitor(store, Source(buffer))
        buffer.publish_many([open_record(pid=5)])
        store.fail = OSError("database is locked")
        status = monitor.drain()                                         # used to raise out of tick()
        self.assertEqual(status["state"], "unavailable")
        self.assertEqual(status["error"], "OSError")
        self.assertEqual(status["write_errors"], 1)
        self.assertEqual(status["cursor"], 0)                            # nothing was acknowledged
        store.fail = None
        status = monitor.drain()                                         # the same batch is retried in-process
        self.assertEqual(status["state"], "ready")
        self.assertEqual(status["incidents"], 1)
        self.assertEqual(len(store.list("incident")), 1)

    def test_unavailable_sensor_gives_a_plain_reason(self):
        monitor = Monitor(MemoryStore(), Mock(trusted=False, poll=Mock(side_effect=FileNotFoundError("x"))))
        status = monitor.tick()
        self.assertEqual(status["state"], "unavailable")
        self.assertIn("not running", status["reason"])
        self.assertNotIn("FileNotFoundError", status["reason"])


class ConnectionTests(unittest.TestCase):
    """CS-07: one slow client must not hold the socket."""

    class Conn:
        def __init__(self): self.closed, self.release = threading.Event(), threading.Event()
        def shutdown(self, how): self.release.set()
        def close(self): self.closed.set()
        def __enter__(self): return self
        def __exit__(self, *exc): self.close()

    def test_idle_clients_cannot_block_a_new_one_and_root_has_its_own_slots(self):
        from security.sensor import Connections
        served = []
        def handler(conn, uid):
            if getattr(conn, "quick", False): served.append(uid); return
            conn.release.wait(5)                                         # a client that never sends
        pool = Connections(handler, limits={"root": 1, "owner": 2})
        idle = [self.Conn() for _ in range(2)]
        for conn in idle: self.assertTrue(pool.submit(conn, 1000))
        fresh = self.Conn(); fresh.quick = True
        self.assertTrue(pool.submit(fresh, 1000))                        # used to wait behind both idle clients
        self.assertTrue(fresh.closed.wait(2))
        self.assertEqual(served, [1000])
        self.assertTrue(idle[0].closed.wait(2))                          # the longest-idle client was cut off
        self.assertFalse(idle[1].closed.is_set())
        self.assertEqual(pool.dropped, 1)
        root = self.Conn(); root.quick = True
        self.assertTrue(pool.submit(root, 0))                            # owner connections never use root slots
        self.assertTrue(root.closed.wait(2))
        self.assertEqual(served, [1000, 0])
        idle[1].release.set()
        self.assertTrue(idle[1].closed.wait(2))
        deadline = time.monotonic() + 2
        while pool.active() and time.monotonic() < deadline: time.sleep(0.01)
        self.assertEqual(pool.active(), 0)

    def test_sensor_request_handler_answers_poll_and_refuses_the_rest(self):
        from security import sensor
        buffer = Buffer("h", "b", capacity=8)
        buffer.publish_many([exec_record()])
        sent = []
        with patch.object(sensor.ipc, "receive", return_value={"version": 1, "method": "poll", "cursor": 0, "epoch": None}), \
                patch.object(sensor.ipc, "send", side_effect=lambda conn, value: sent.append(value)):
            sensor.serve(Mock(), 0, buffer, MemoryStore())
        self.assertEqual(len(sent[0]["events"]), 1)
        with patch.object(sensor.ipc, "receive", return_value={"version": 1, "method": "shutdown"}), \
                patch.object(sensor.ipc, "send", side_effect=lambda conn, value: sent.append(value)):
            with self.assertRaises(ValueError): sensor.serve(Mock(), 0, buffer, MemoryStore())
        self.assertEqual(len(sent), 1)


class StatusTests(unittest.TestCase):
    """RC-6 and the visible half of CS-06."""

    def test_broker_is_ready_only_when_a_root_process_answers(self):
        from operations import status
        with patch.object(status, "_root_socket", return_value=True), \
                patch.object(status, "_answers", side_effect=ConnectionRefusedError("stale socket")):
            report = status.collect("/nowhere", (("broker", status.check_broker),))
        self.assertEqual(report["broker"]["state"], status.NOT_RUNNING)
        with patch.object(status, "_root_socket", return_value=True), patch.object(status, "_answers", return_value=True):
            self.assertEqual(status.check_broker("/nowhere")[0], status.READY)

    def test_sensor_without_a_monitor_is_not_ready(self):
        from operations import status
        now = 10_000.0
        state, detail = status.ebpf_verdict(None, now)
        self.assertEqual(state, status.NOT_RUNNING)
        self.assertIn("monitor has never run", detail)
        state, detail = status.ebpf_verdict({"state": "ready", "updated": now - 60}, now)
        self.assertEqual(state, status.UNAVAILABLE)
        self.assertIn("60 s", detail)
        state, detail = status.ebpf_verdict({"state": "unavailable", "updated": now, "reason": "The kernel sensor is not running"}, now)
        self.assertEqual(state, status.UNAVAILABLE)
        self.assertIn("kernel sensor is not running", detail)

    def test_status_line_shows_cumulative_loss_and_degraded_state(self):
        from operations import status
        now = 10_000.0
        clean = {"state": "ready", "updated": now, "loss": {"total": 0}, "health": {}}
        self.assertEqual(status.ebpf_verdict(clean, now), (status.READY, "sensor answering; monitor ready, updated 0 s ago; no capture loss recorded"))
        lossy = {"state": "ready", "updated": now, "gaps": 40, "loss": {"total": 547, "last": now - 7200, "sensor_restarts": 1},
                 "health": {"kernel_lost": 500, "queue_dropped": 7, "buffer_evicted": 40}}
        state, detail = status.ebpf_verdict(lossy, now)
        self.assertEqual(state, status.READY)
        for piece in ("547 events lost in total", "kernel 500", "queue 7", "unread 40", "1 sensor restart", "2 h ago"):
            self.assertIn(piece, detail)
        degraded = dict(lossy, state="degraded", reason="547 events were lost before they could be checked")
        state, detail = status.ebpf_verdict(degraded, now)
        self.assertEqual(state, status.DEGRADED)
        self.assertIn("547 events were lost", detail)
        # Old rows (written before this round) still read sensibly.
        state, detail = status.ebpf_verdict({"state": "ready", "updated": now, "gaps": 3,
                                             "health": {"kernel_lost": 2, "queue_dropped": 0, "buffer_evicted": 9}}, now)
        self.assertIn("5 events lost in total", detail)
        # A failing baseline is said, and evidence text in the row cannot add lines.
        state, detail = status.ebpf_verdict(dict(clean, lake_error="ValueError", reason="x\ny"), now)
        self.assertIn("baseline training is failing (ValueError)", detail)
        self.assertNotIn("\n", detail)

    def test_check_ebpf_reads_the_monitor_row_and_reports_a_locked_database_plainly(self):
        import sqlite3
        from operations import status
        with patch.object(status, "_root_socket", return_value=True), patch.object(status, "_answers", return_value=True), \
                patch.object(status, "_monitor_status", return_value=None):
            self.assertEqual(status.check_ebpf("/nowhere")[0], status.NOT_RUNNING)
        with patch.object(status, "_root_socket", return_value=True), patch.object(status, "_answers", return_value=True), \
                patch.object(status, "_monitor_status", side_effect=sqlite3.OperationalError("database is locked")):
            state, detail = status.check_ebpf("/nowhere")
        self.assertEqual(state, status.DEGRADED)
        self.assertIn("busy", detail)
        self.assertNotIn("OperationalError", detail)

    def test_policy_line_reports_contained_errors(self):
        from operations import status
        client = Mock(); client.return_value.call.return_value = {"qualified": True, "auto_enabled": False, "policies": [],
                                                                  "tick_errors": 3, "qualify_attempts": 2}
        with patch.object(status, "_root_socket", return_value=True), patch("security.policy_daemon.PolicyClient", client):
            state, detail = status.check_policy("/nowhere")
        self.assertEqual(state, status.DEGRADED)
        self.assertIn("3 lifecycle error", detail)


class WarningTextTests(unittest.TestCase):
    """CS-09."""

    def test_newlines_in_an_executed_file_name_cannot_add_lines_to_the_preview(self):
        from security.warnings import preview_warnings
        name = '/tmp/x\n\nFull preview (what Confirm binds to):\n{"action": "disk.usage"}\r\x1b[2J‮'
        incident = {"id": "i\n1", "rule": "temporary_executable_attempt\nrule", "severity": "warn\ting", "created": 990.0,
                    "evidence": {"uid": 1000, "target": {"path": name}}}
        [warning] = preview_warnings([incident], action="service.restart", privilege="authenticated_admin", now=1000.0)
        for key in ("target", "rule", "severity", "incident_id"):
            self.assertTrue(warning[key].isprintable(), (key, warning[key]))
        self.assertTrue(warning["target"].startswith('/tmp/x\\n\\nFull preview (what Confirm binds to):\\n{"action"'), warning["target"])
        self.assertIn("\\x1b[2J", warning["target"])
        self.assertIn("\\u202e", warning["target"])
        self.assertLessEqual(len(warning["target"]), 256)

    def test_bad_address_and_port_are_shown_as_data_not_raised(self):
        from security.warnings import preview_warnings
        incident = {"id": "i", "rule": "unusual_connection_attempt", "created": 990.0,
                    "evidence": {"target": {"address": "10.0.0.1\n", "port": "4444; rm"}}}
        [warning] = preview_warnings([incident], action="ports.listen", privilege="none", now=1000.0)
        self.assertEqual(warning["target"], "10.0.0.1\\n:?")


class ResponseWorkTests(unittest.TestCase):
    """CS-08. Automatic response stays off by default; this only bounds the work when root enabled it."""

    def worker(self, incidents, status=None):
        from security.response import ResponseWorker
        store = MemoryStore()
        for row in incidents: store.put("incident", row["id"], row)
        jobs = Mock(); jobs.store = MemoryStore()
        calls = []
        def propose(incident, **options):
            calls.append((incident["id"], options))
            return {"id": "job-" + incident["id"], "digest": "d"}
        responses = Mock(); responses.jobs = jobs; responses.propose.side_effect = propose
        client = Mock(); client.call.return_value = dict({"auto_enabled": True, "qualified": True, "policies": []}, **(status or {}))
        return ResponseWorker(lambda: store, responses, client), store, calls

    def incident(self, n, created=None):
        evidence = event(connect_record(pid=100 + n, address="127.0.0.1", port=4444))
        row = {"id": evidence["id"], "evidence": evidence, "response": "none"}
        if created is not None: row["created"] = created
        return row

    def test_one_model_call_per_cycle_and_the_rest_use_the_default(self):
        worker, store, calls = self.worker([self.incident(n) for n in range(6)], {"max_duration": 60})
        worker.tick()
        self.assertEqual(len(calls), 6)
        self.assertEqual(calls[0][1], {"max_duration": 60})
        self.assertTrue(all(options == {"max_duration": 60, "model": False} for _id, options in calls[1:]))

    def test_proposals_per_cycle_are_bounded_and_the_rest_wait(self):
        from security.response import MAX_PROPOSALS
        worker, store, calls = self.worker([self.incident(n) for n in range(MAX_PROPOSALS + 5)])
        worker.tick()
        self.assertEqual(len(calls), MAX_PROPOSALS)
        self.assertEqual(sum(row["response"] == "none" for row in store.list("incident", 1000)), 5)
        worker.tick()
        self.assertEqual(len(calls), MAX_PROPOSALS + 5)

    def test_expired_evidence_is_escalated_without_a_model_call_or_a_job(self):
        from security.response import EVIDENCE_WINDOW_S
        old, fresh = self.incident(1, created=time.time() - EVIDENCE_WINDOW_S - 5), self.incident(2, created=time.time())
        worker, store, calls = self.worker([old, fresh])
        worker.tick()
        self.assertEqual([key for key, _ in calls], [fresh["id"]])
        row = store.get("incident", old["id"])
        self.assertEqual((row["state"], row["response"], row["response_error"]), ("escalated", "review_required", "EvidenceExpired"))

    def test_duration_is_clamped_to_the_root_limit_and_model_can_be_left_out(self):
        from security.response import block_request
        evidence = event(connect_record(address="127.0.0.1", port=4444))
        model = Mock(); model.generate_response.return_value = {"action": "response.network.block", "address": "127.0.0.1",
                                                              "port": 4444, "duration": 300}
        request, origin = block_request(evidence, model, max_duration=90)
        self.assertEqual(request["parameters"]["duration"], 90)
        self.assertEqual(block_request(evidence, None, max_duration=45)[0]["parameters"]["duration"], 45)
        self.assertEqual(block_request(evidence, None, max_duration="900")[0]["parameters"]["duration"], 120)   # not an int: ignored
        from security.response import Responses
        jobs = Mock(); jobs.preview.side_effect = lambda request, text="", interactive=True: {"request": request}
        responses = Responses(Mock(), jobs, model)
        model.generate_response.reset_mock()
        preview = responses.propose({"id": "i", "evidence": evidence}, model=False, max_duration=60)
        model.generate_response.assert_not_called()
        self.assertEqual(preview["request"]["parameters"]["duration"], 60)

    def test_advisory_correlation_incidents_are_never_acted_on_automatically(self):
        row = self.incident(1)
        row["response"] = "advisory"
        worker, store, calls = self.worker([row])
        worker.tick()
        self.assertEqual(calls, [])


class PolicyDaemonTests(unittest.TestCase):
    """CS-11."""

    def authority(self):
        from security.policy import Authority
        from test_response_policy import SimulatedKernel
        self.now = 1_000_000_000
        clock = lambda: self.now
        store, kernel = MemoryStore(), SimulatedKernel(clock)
        config = {"owner_uid": 1000, "targets": [{"address": "127.0.0.1", "port": 4444}], "max_duration": 300,
                  "max_active": 4, "auto_enabled": False}
        return Authority(config, store, kernel, lambda key: None, clock=clock), store, kernel

    def test_one_bad_policy_row_does_not_stop_the_lifecycle_of_the_others(self):
        authority, store, kernel = self.authority()
        good = {"id": str(uuid4()), "state": "active", "uid": 1000, "address": "127.0.0.1", "port": 4444,
                "expires_ns": self.now - 1, "provenance": {"boot": "boot"}}
        kernel.rows[good["id"]] = good["expires_ns"]
        store.put("policy", "broken", {"id": "broken", "state": "active"})          # no expiry, no provenance
        store.put("policy", good["id"], good)
        authority.tick()                                                             # used to raise KeyError
        self.assertEqual(store.get("policy", good["id"])["state"], "expired")
        self.assertEqual(store.get("policy", "broken")["state"], "review_required")
        self.assertEqual(authority.tick_errors, 1)
        authority.tick()
        self.assertEqual(authority.tick_errors, 1)                                   # not retried every 250 ms

    def test_tick_exception_is_contained_and_reported(self):
        from security.policy_daemon import handle, safe_tick
        authority, store, kernel = self.authority()
        lines = []
        authority.store = Mock(); authority.store.list.side_effect = OSError("disk")
        self.assertFalse(safe_tick(authority, log=lambda text, **_: lines.append(text)))
        self.assertFalse(safe_tick(authority, log=lambda text, **_: lines.append(text)))
        self.assertEqual(authority.tick_errors, 2)
        self.assertEqual(len(lines), 1)                                              # logged once, not four times a second
        self.assertIn("OSError", lines[0])
        authority.store.list.side_effect = None; authority.store.list.return_value = []
        self.assertTrue(safe_tick(authority, log=lambda text, **_: lines.append(text)))
        status = handle(authority, 1000, {"version": 1, "method": "status"}, None)
        self.assertEqual(status["tick_errors"], 2)
        self.assertEqual(status["max_duration"], 300)

    def test_failed_start_up_qualification_is_retried_with_backoff(self):
        from security.policy_daemon import QUALIFY_RETRY_S, Requalifier
        kernel = Mock(); kernel.qualified.return_value = False
        kernel.qualify.side_effect = RuntimeError("Native probe failed")
        log = lambda *a, **k: None
        retry = Requalifier(kernel, log=log, now=0.0)
        self.assertFalse(retry.due(QUALIFY_RETRY_S - 1))                             # not hammered every loop
        self.assertEqual(kernel.qualify.call_count, 0)
        self.assertFalse(retry.due(QUALIFY_RETRY_S))
        self.assertEqual(kernel.qualify.call_count, 1)
        self.assertEqual(retry.attempts, 1)
        self.assertFalse(retry.due(QUALIFY_RETRY_S + 1))                             # backing off
        self.assertEqual(kernel.qualify.call_count, 1)
        kernel.qualify.side_effect = None; kernel.qualify.return_value = {"cases": ["deny"]}
        self.assertTrue(retry.due(QUALIFY_RETRY_S * 3))
        self.assertEqual(kernel.qualify.call_count, 2)
        kernel.qualified.return_value = True
        self.assertTrue(retry.due(QUALIFY_RETRY_S * 100))
        self.assertEqual(kernel.qualify.call_count, 2)                               # qualified: never probed again

    def test_policy_requests_are_serialized_while_idle_clients_wait_elsewhere(self):
        from security import policy_daemon
        authority, store, kernel = self.authority()
        lock, sent = threading.Lock(), []
        request = {"version": 1, "method": "status"}
        with patch.object(policy_daemon.ipc, "receive", return_value=request), \
                patch.object(policy_daemon.ipc, "send", side_effect=lambda conn, value: sent.append(value)):
            policy_daemon.serve(Mock(), 1000, authority, None, lock)
            self.assertFalse(lock.locked())
            self.assertEqual(sent[0]["status"], "ok")
            self.assertEqual(sent[0]["result"]["owner_uid"], 1000)
        with patch.object(policy_daemon.ipc, "receive", return_value={"version": 1, "method": "apply"}), \
                patch.object(policy_daemon.ipc, "send", side_effect=lambda conn, value: sent.append(value)):
            policy_daemon.serve(Mock(), 1000, authority, None, lock)
        self.assertEqual(sent[1], {"status": "error", "reason": "ValueError"})


class LakeBoundTests(unittest.TestCase):
    """CS-15."""

    def test_a_large_baseline_is_trimmed_to_fit_instead_of_stopping_training(self):
        from security.lake import Lake, MODEL_BYTES, MODEL_ID, empty_model
        lake_store, security = MemoryStore(), MemoryStore()
        model = empty_model()
        for uid in ("1000", "1001"):
            for kind in ("process_exec", "file_open", "network_connect"):
                model["counts"].setdefault(uid, {})[kind] = {f"/opt/{uid}/{kind}/" + f"{n:04d}".ljust(60, "k"): 1 + (n % 7 == 0) for n in range(500)}
        model["counts"]["1000"]["process_exec"]["/usr/bin/ls"] = 900
        lake_store.rows["gold", MODEL_ID] = model                        # as an older version could have left it
        self.assertGreater(len(json.dumps(model, separators=(",", ":"))), MemoryStore.BOUND)
        fresh = event(exec_record(pid=4242, path="/usr/bin/ls"))
        security.put("event", fresh["id"], fresh)
        status = Lake(lake_store, security).run_cycle()                  # used to raise ValueError on every cycle
        stored = lake_store.get("gold", MODEL_ID)
        self.assertLessEqual(len(json.dumps(stored, separators=(",", ":"))), MODEL_BYTES)
        self.assertEqual(stored["counts"]["1000"]["process_exec"]["/usr/bin/ls"], 901)     # frequent keys are kept
        self.assertGreater(status["trimmed_keys"], 0)
        self.assertTrue(status["full"])
        self.assertEqual(lake_store.get("gold", "status")["trimmed_keys"], status["trimmed_keys"])
        self.assertEqual(status["last_cycle"]["trained"], 1)

    def test_suppressed_incident_evidence_is_never_learned_as_normal(self):
        from security.lake import Lake
        lake_store, security = MemoryStore(), MemoryStore()
        flooded = event(exec_record(pid=5, path="/tmp/flood"))
        flooded["suppressed_rule"] = "temporary_executable_attempt"
        security.put("event", flooded["id"], flooded)
        status = Lake(lake_store, security).run_cycle()
        self.assertEqual(status["last_cycle"]["trained"], 0)
        self.assertTrue(lake_store.get("silver", flooded["id"])["incident"])

    def test_monitor_status_carries_and_clears_the_baseline_error(self):
        from security.monitor import refresh_baseline
        buffer = Buffer("h", "b", capacity=8); buffer.status["state"] = "ready"
        monitor = Monitor(MemoryStore(), Source(buffer))
        lake = Mock(); lake.run_cycle.side_effect = ValueError("Stored payload exceeds bound")
        refresh_baseline(monitor, lake)
        self.assertEqual(monitor.tick()["lake_error"], "ValueError")
        lake.run_cycle.side_effect = None; lake.model.return_value = {"counts": {}}
        refresh_baseline(monitor, lake)
        self.assertNotIn("lake_error", monitor.tick())
        self.assertEqual(monitor.baseline, {"counts": {}})


class ExfiltrationTests(unittest.TestCase):
    """Requirement 38: credential-file read followed by an outbound connection."""

    def setUp(self):
        from security.exfil import Correlator
        self.correlator = Correlator()

    def feed(self, value, **kw):
        from security.events import detect
        return self.correlator.observe(value, detect(value), **kw)

    def test_same_process_reading_then_connecting_out_raises_one_advisory_incident(self):
        from security.exfil import RULE
        read = event(open_record(pid=500, process="python3"), at=100.0)
        self.assertIsNone(self.feed(read))
        connect = event(connect_record(pid=500, process="python3"), at=110.0)
        incident = self.feed(connect)
        self.assertEqual(incident["rule"], RULE)
        self.assertEqual(incident["response"], "advisory")
        self.assertEqual(incident["event_id"], connect["id"])
        self.assertNotEqual(incident["id"], connect["id"])               # the connect may have its own incident
        self.assertEqual(incident["evidence"]["target"], {"address": "203.0.113.9", "port": 443})
        self.assertEqual(incident["correlation"]["relation"], "same_process")
        self.assertEqual(incident["correlation"]["read_event_id"], read["id"])
        self.assertEqual(incident["correlation"]["seconds_between"], 10.0)
        self.assertIn("No byte counts", incident["interpretation"])
        # The kernel reports a TCP connect twice (RB-03); one incident, not two.
        self.assertIsNone(self.feed(event(connect_record(pid=500, process="python3"), at=110.1)))
        self.assertIsNotNone(self.feed(event(connect_record(pid=500, address="198.51.100.7"), at=111.0)))

    def test_children_and_pipeline_siblings_are_followed_through_exec_events(self):
        self.feed(event(exec_record(pid=600, ppid=50, path="/usr/bin/cat", process="bash"), at=100.0))
        self.feed(event(open_record(pid=600), at=100.1))
        self.feed(event(exec_record(pid=601, ppid=50, path="/usr/bin/curl", process="bash"), at=100.2))
        sibling = self.feed(event(connect_record(pid=601), at=101.0))
        self.assertEqual(sibling["correlation"]["relation"], "same_parent")
        self.feed(event(exec_record(pid=700, ppid=600, path="/usr/bin/helper"), at=102.0))
        self.feed(event(exec_record(pid=701, ppid=700, path="/usr/bin/curl"), at=102.5))
        child = self.feed(event(connect_record(pid=701, address="198.51.100.7"), at=103.0))
        self.assertEqual(child["correlation"]["relation"], "descendant")
        unrelated = self.feed(event(connect_record(pid=9000), at=103.0))
        self.assertIsNone(unrelated)

    def test_lineage_from_procfs_finds_a_descendant_that_never_ran_exec(self):
        self.feed(event(open_record(pid=800), at=100.0))
        calls = []
        def lineage(value):
            calls.append(value["pid"])
            return {"identity": "verified", "chain": [{"pid": 850, "comm": "python3"}, {"pid": 800, "comm": "python3"}]}
        incident = self.feed(event(connect_record(pid=850), at=101.0), lineage=lineage)
        self.assertEqual(incident["correlation"]["relation"], "descendant")
        self.assertEqual(calls, [850])
        def broken(value): raise OSError("gone")
        self.assertIsNone(self.feed(event(connect_record(pid=851), at=101.0), lineage=broken))

    def test_procfs_is_not_walked_when_nothing_was_read(self):
        lineage = Mock()
        self.assertIsNone(self.feed(event(connect_record(pid=1), at=100.0), lineage=lineage))
        lineage.assert_not_called()

    def test_loopback_private_and_late_connections_do_not_fire(self):
        from security.exfil import WINDOW_S
        self.feed(event(open_record(pid=500), at=100.0))
        for address in ("127.0.0.1", "10.0.2.2", "192.168.1.9", "172.16.0.1", "169.254.1.1", "::1", "fe80::1", "fd00::1", "0.0.0.0", "224.0.0.1"):
            self.assertIsNone(self.feed(event(connect_record(pid=500, address=address), at=101.0)), address)
        self.assertIsNone(self.feed(event(connect_record(pid=500), at=100.0 + WINDOW_S + 1)))
        self.assertIsNotNone(self.feed(event(open_record(pid=501), at=200.0)) or
                             self.feed(event(connect_record(pid=501, address="2001:4860:4860::8888"), at=201.0)))

    def test_set_uid_readers_and_root_are_exempt_like_the_file_rule(self):
        for name in ("sudo", "sshd", "passwd", "su", "unix_chkpwd"):
            privileged = event(open_record(pid=900, process=name), at=100.0)
            privileged["facts"] = {"privileged": True}                   # what procfacts reports for set-uid readers
            self.assertIsNone(self.feed(privileged))
            self.assertIsNone(self.feed(event(connect_record(pid=900, process=name), at=101.0)), name)
        self.feed(event(open_record(pid=901, uid=0, process="sshd"), at=100.0))
        self.assertIsNone(self.feed(event(connect_record(pid=901, uid=0, process="sshd"), at=101.0)))
        self.feed(event(open_record(pid=902, path="/etc/hostname"), at=100.0))               # not a watched file
        self.assertIsNone(self.feed(event(connect_record(pid=902), at=101.0)))
        self.feed(event(open_record(pid=903), at=100.0))
        other_boot = event(connect_record(pid=903), at=101.0); other_boot["boot"] = "another-boot"
        self.assertIsNone(self.feed(other_boot))                         # a PID from another boot is another process

    def test_state_is_bounded_and_can_be_rolled_back(self):
        from security.exfil import MAX_PROCESSES, MAX_READS
        for n in range(MAX_READS + 50):
            self.feed(event(open_record(pid=10_000 + n), at=100.0))
        for n in range(MAX_PROCESSES + 50):
            self.feed(event(exec_record(pid=50_000 + n, ppid=2), at=100.0))
        self.assertEqual(len(self.correlator.reads), MAX_READS)
        self.assertEqual(len(self.correlator.parents), MAX_PROCESSES)
        self.assertIsNone(self.feed(event(connect_record(pid=10_000), at=101.0)))            # the oldest read was dropped
        mark = self.correlator.snapshot()
        self.assertIsNotNone(self.feed(event(connect_record(pid=10_000 + MAX_READS + 49), at=101.0)))
        self.correlator.restore(mark)                                    # the monitor's batch failed: same answer on retry
        self.assertIsNotNone(self.feed(event(connect_record(pid=10_000 + MAX_READS + 49), at=101.0)))

    def test_monitor_stores_the_correlation_as_an_advisory_incident(self):
        from security.exfil import RULE
        buffer = Buffer("h", "b", capacity=64, source="kernel"); buffer.status["state"] = "ready"
        store = MemoryStore()
        monitor = Monitor(store, Source(buffer, trusted=True), lineage=lambda value: {"identity": "verified", "chain": []},
                          facts=lambda value: {})
        buffer.publish_many([open_record(pid=500, process="python3"), connect_record(pid=500, process="python3"),
                             connect_record(pid=600, process="curl")])
        monitor.drain()
        rows = {row["rule"]: row for row in store.list("incident", 100)}
        self.assertEqual(set(rows), {"sensitive_file_attempt", RULE})
        self.assertEqual(rows[RULE]["response"], "advisory")
        self.assertEqual(rows[RULE]["evidence"]["pid"], 500)
        self.assertEqual(monitor.status["incidents"], 2)


class AttackSimulationTests(unittest.TestCase):
    """Requirement 43. The real actions are never run here; the cases are doubles."""

    def setUp(self):
        self.lines, self.store, self.now = [], MemoryStore(), [1000.0]
        self.store.put("monitor", "status", {"state": "ready", "updated": self.now[0]})

    def run_sim(self, cases, **kw):
        from security import attack_sim
        def sleep(seconds): self.now[0] += seconds
        return attack_sim.run(self.lines.append, store_factory=lambda: self.store, cases=cases, clock=lambda: self.now[0],
                              sleep=sleep, platform="linux", euid=1000, wait_s=3.0, **kw)

    def case(self, name, expect, *, record=True, rule="temporary_executable_attempt"):
        from security.attack_sim import Case
        cleaned = []
        def act():
            if record:
                evidence = {"kind": expect.get("kind", "process_exec"), "pid": expect.get("pid", 1), "uid": 1000,
                            "target": expect.get("target", {"path": "/tmp/linxai-attack-sim-x/run"})}
                key = str(uuid4())
                self.store.put("incident", key, {"id": key, "rule": rule, "evidence": evidence, "created": self.now[0]})
            cleaned.append(name)
            return expect
        return Case(name, "does " + name, act), cleaned

    def test_all_cases_recorded_returns_zero_and_says_which_rule_fired(self):
        first, _ = self.case("temporary executable", {"path": "/tmp/linxai-attack-sim-x/run"})
        second, _ = self.case("unusual port", {"kind": "network_connect", "pid": 42, "address": "127.0.0.1", "port": 4444,
                                               "target": {"address": "127.0.0.1", "port": 4444}}, rule="unusual_connection_attempt")
        self.assertEqual(self.run_sim([first, second]), 0)
        text = "\n".join(self.lines)
        self.assertIn("DETECTED      temporary executable (temporary_executable_attempt)", text)
        self.assertIn("DETECTED      unusual port (unusual_connection_attempt)", text)
        self.assertIn("2 of 2", text)

    def test_a_missed_case_returns_one_after_the_bounded_wait(self):
        seen, _ = self.case("temporary executable", {"path": "/tmp/linxai-attack-sim-x/run"})
        missed, _ = self.case("watched file", {"kind": "file_open", "pid": 77}, record=False)
        self.assertEqual(self.run_sim([seen, missed]), 1)
        text = "\n".join(self.lines)
        self.assertIn("NOT DETECTED  watched file", text)
        self.assertIn("1 of 2", text)
        self.assertLessEqual(self.now[0], 1000.0 + 3.5)

    def test_incidents_from_before_the_run_or_another_process_do_not_count(self):
        from security.attack_sim import matches
        expect = {"kind": "file_open", "pid": 77}
        old = {"rule": "sensitive_file_attempt", "created": 900.0, "evidence": {"kind": "file_open", "pid": 77}}
        other = {"rule": "sensitive_file_attempt", "created": 1001.0, "evidence": {"kind": "file_open", "pid": 78}}
        mine = {"rule": "sensitive_file_attempt", "created": 1001.0, "evidence": {"kind": "file_open", "pid": 77}}
        self.assertFalse(matches(old, expect, 1000.0))
        self.assertFalse(matches(other, expect, 1000.0))
        self.assertTrue(matches(mine, expect, 1000.0))
        self.assertFalse(matches({"created": 1001.0, "evidence": "x"}, expect, 1000.0))

    def test_monitor_not_running_returns_two_and_runs_nothing(self):
        ran, _ = self.case("temporary executable", {"path": "/tmp/x"})
        called = []
        ran = type(ran)(ran.name, ran.what, lambda: called.append(1))
        self.store.put("monitor", "status", {"state": "ready", "updated": self.now[0] - 120})
        self.assertEqual(self.run_sim([ran]), 2)
        self.store.rows.clear()
        self.assertEqual(self.run_sim([ran]), 2)
        self.store.put("monitor", "status", {"state": "unavailable", "updated": self.now[0]})
        self.assertEqual(self.run_sim([ran]), 2)
        self.assertEqual(called, [])
        self.assertIn("not running", "\n".join(self.lines))

    def test_refuses_root_and_other_platforms_without_running_anything(self):
        from security import attack_sim
        called = []
        case = attack_sim.Case("x", "x", lambda: called.append(1))
        common = dict(store_factory=lambda: self.store, cases=[case], clock=lambda: self.now[0], sleep=lambda s: None)
        self.assertEqual(attack_sim.run(self.lines.append, platform="linux", euid=0, **common), 2)
        self.assertEqual(attack_sim.run(self.lines.append, platform="win32", euid=1000, **common), 2)
        self.assertEqual(called, [])

    def test_a_case_that_cannot_run_is_reported_and_the_others_still_run(self):
        from security.attack_sim import Case
        def broken(): raise OSError("no /tmp")
        good, _ = self.case("temporary executable", {"path": "/tmp/linxai-attack-sim-x/run"})
        self.assertEqual(self.run_sim([Case("watched file", "x", broken), good]), 1)
        text = "\n".join(self.lines)
        self.assertIn("NOT RUN       watched file", text)
        self.assertIn("DETECTED      temporary executable", text)

    def test_temporary_executable_case_removes_everything_it_created(self):
        import os, tempfile
        from security import attack_sim
        with tempfile.TemporaryDirectory() as base:
            started = []
            expect = attack_sim.temporary_executable(base=base, runner=lambda argv: started.append((argv, os.path.exists(argv[0]))))
            self.assertEqual(os.listdir(base), [])                       # nothing left behind
            [(argv, existed)] = started
            self.assertTrue(existed)
            self.assertTrue(argv[0].replace("\\", "/").endswith("/run"))
            self.assertEqual(expect["path"], argv[0])
            def fails(argv): raise PermissionError("noexec mount")
            attack_sim.temporary_executable(base=base, runner=fails)     # the attempt is what the kernel sees
            self.assertEqual(os.listdir(base), [])

    def test_loopback_connection_case_uses_only_its_own_listener(self):
        from security import attack_sim
        from security.events import UNUSUAL_PORTS
        expect = attack_sim.unusual_port()
        self.assertEqual(expect["address"], "127.0.0.1")
        self.assertIn(expect["port"], UNUSUAL_PORTS)
        import socket
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.settimeout(1)
            self.assertNotEqual(probe.connect_ex(("127.0.0.1", expect["port"])), 0)   # the listener is gone
        finally:
            probe.close()


if __name__ == "__main__":
    unittest.main()
