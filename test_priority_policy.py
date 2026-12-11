"""Original requirements 48/49 (decision D3): opt-in automatic priority lowering and restoration.

Offline: the clock, process table (the observer), identity reader, action runner, store and
audit ledger are injected. No real process is reniced and no subprocess is started.
"""
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from operations.priority_policy import (
    BUILTIN_EXCLUDED, CONFIG_NAME, MAX_RECORDS, ConfigError, PriorityPolicy, load_config, parse_config,
)
from operations.registry import ActionRegistry, InvalidParameters
from operations.service import OperationResult

OWNER, OTHER, AGENT = 1000, 1001, 500
POSIX = os.name == "posix" and hasattr(os, "getuid")


def config(**overrides):
    return parse_config(json.dumps({"schema": 1, "enabled": True, "window_s": 30, "interval_s": 10, **overrides}).encode())


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Store:
    def __init__(self, rows=()):
        self.rows = {row["id"]: dict(row) for row in rows}

    def put(self, kind, key, body, **_):
        assert kind == "priority"
        self.rows[key] = json.loads(json.dumps(body))

    def get(self, kind, key):
        return self.rows.get(key)

    def list(self, kind, limit=100):
        return [dict(r) for r in list(self.rows.values())[:limit]]

    def retire(self, kind, removable, **_):
        return 0


class Audit:
    def __init__(self):
        self.records, self.fail = [], False

    def append(self, record):
        if self.fail:
            raise OSError("disk full")
        self.records.append(json.loads(json.dumps(record)))

    def events(self, phase=None, status=None):
        return [r for r in self.records if (phase is None or r["phase"] == "priority." + phase)
                and (status is None or r["status"] == status)]


class World:
    """A fake process table: the observer the policy reads it through, and the typed runner the
    policy calls instead of the real service when it changes something."""

    def __init__(self):
        self.registry = ActionRegistry(actor_uid=OWNER)
        self.system_cpu = 95.0
        self.procs = {}
        self.calls = []
        self.observations = 0
        self.list_fails = False
        self.lower_result = None          # override for one call: a callable(request) -> OperationResult

    def add(self, pid, cpu=150.0, *, uid=OWNER, nice=0, comm="worker", cls="background", state="R", start=None, ppid=1):
        self.procs[pid] = {"pid": pid, "start_ticks": start or pid * 10, "uid": uid, "comm": comm, "nice": nice,
                           "state": state, "threads": 1, "class": cls, "cpu_percent": cpu, "ppid": ppid}
        return self.procs[pid]

    def identity(self, pid):
        if pid == AGENT:
            return {"start_ticks": 1, "nice": 0, "uid": OWNER, "ppid": 1}
        p = self.procs.get(pid)
        return None if p is None else {k: p[k] for k in ("start_ticks", "nice", "uid", "ppid")}

    def observe(self, limit):
        """What operations.system.process_inventory returns: read in-process, nothing audited (RB-05)."""
        self.observations += 1
        if self.list_fails:
            raise OSError("process table unreadable")
        rows = [{k: v for k, v in p.items() if k != "ppid"} for p in self.procs.values()]
        rows.sort(key=lambda r: r["cpu_percent"], reverse=True)
        return json.loads(json.dumps({"cpu_percent": self.system_cpu, "processes": rows[:limit]}))

    def run(self, request):
        self.calls.append(json.loads(json.dumps(request)))
        prepared = self.registry.prepare(request["action"], request["parameters"])   # the same typed validation
        # Observation never goes through the audited runner: 16 ledger records per look (RB-05).
        assert request["action"] == "process.priority.lower", request
        if self.lower_result:
            result, self.lower_result = self.lower_result(request), None
            return result
        p = self.procs.get(prepared.parameters.pid)
        if p is None or p["start_ticks"] != prepared.parameters.start_ticks or p["uid"] != OWNER:
            return OperationResult("op-x", "validation_failed", "process identity changed", executed=False)
        if not prepared.parameters.nice > p["nice"]:
            return OperationResult("op-x", "validation_failed", "nice direction", executed=False)
        prior, p["nice"] = p["nice"], prepared.parameters.nice
        out = {"verified": True, "pid": p["pid"], "start_ticks": p["start_ticks"], "prior_nice": prior, "nice": p["nice"]}
        return OperationResult(f"op-{p['pid']}", "succeeded", "ok", executed=True, verified=True, stdout=json.dumps(out))

    def lowers(self):
        return [c for c in self.calls if c["action"] == "process.priority.lower"]


class Harness(unittest.TestCase):
    def setUp(self):
        self.world, self.clock, self.store, self.audit = World(), Clock(), Store(), Audit()
        self.settings = config()
        self.policy = self.make()

    def make(self, store=None):
        return PriorityPolicy(uid=OWNER, runner=self.world.run, config_loader=lambda: self.loader(),
                              store=store or self.store, audit=self.audit, registry=self.world.registry,
                              identity=self.world.identity, protected_pids=(AGENT,), clock=self.clock, wall=self.clock,
                              observer=self.world.observe)

    def loader(self):
        return (self.settings, "enabled", "") if self.settings else (None, "disabled_no_config", "off by default")

    def ticks(self, n, step=10):
        for _ in range(n):
            self.policy.tick()
            self.clock.now += step

    def sustain(self):
        """Window 30 s at 10 s intervals: the fourth sample is the first sustained one."""
        self.ticks(4)


class ConfigTests(unittest.TestCase):
    def test_strict_schema_and_bounds(self):
        self.assertFalse(parse_config(b'{"schema": 1, "enabled": false}')["enabled"])
        good = parse_config(b'{"schema": 1, "enabled": true}')
        self.assertEqual((good["step"], good["max_nice"], good["max_per_tick"]), (5, 10, 2))
        bad = [b"", b"[]", b'{"enabled": true}', b'{"schema": 2, "enabled": true}', b'{"schema": 1, "enabled": "true"}',
               b'{"schema": 1, "enabled": 1}', b'{"schema": true, "enabled": true}',
               b'{"schema": 1, "enabled": true, "auto_restore_as_root": true}',
               b'{"schema": 1, "enabled": true, "enabled": false}',
               b'{"schema": 1, "enabled": true, "step": NaN}', b'{"schema": 1, "enabled": true, "step": 11}',
               b'{"schema": 1, "enabled": true, "step": true}', b'{"schema": 1, "enabled": true, "max_nice": 20}',
               b'{"schema": 1, "enabled": true, "max_nice": 5.0}', b'{"schema": 1, "enabled": true, "max_per_tick": 6}',
               b'{"schema": 1, "enabled": true, "system_cpu_high_percent": 80, "system_cpu_low_percent": 75}',
               b'{"schema": 1, "enabled": true, "window_s": 20, "interval_s": 15}',
               b'{"schema": 1, "enabled": true, "exclude": "make"}',
               b'{"schema": 1, "enabled": true, "exclude": ["a b"]}',
               b'{"schema": 1, "enabled": true, "exclude": ["make", "make"]}',
               b'{"schema": 1, "enabled": true, "exclude": ["0123456789abcdef"]}',
               b'{"schema": 1, "enabled": true}' + b" " * 5000, b"\xff"]
        for data in bad:
            with self.assertRaises(ConfigError, msg=data[:80]):
                parse_config(data)

    def test_config_inside_permitted_workspace_cannot_enable(self):
        # A confirmed file.create in the workspace must not be able to switch the policy on.
        found = load_config("/home/u/.linxai/" + CONFIG_NAME, OWNER, "/home/u")
        self.assertEqual(found[:2], (None, "config_in_workspace"))
        found = load_config("/home/u/.linxai/" + CONFIG_NAME, OWNER, "/home/u/.linxai/")
        self.assertEqual(found[:2], (None, "config_in_workspace"))

    def test_missing_config_is_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            found = load_config(Path(tmp) / "absent" / CONFIG_NAME, OWNER)
        self.assertEqual(found[:2], (None, "disabled_no_config"))

    @unittest.skipUnless(POSIX, "POSIX ownership and permission bits")
    def test_only_private_owner_file_enables(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir(mode=0o700)
            path = state / CONFIG_NAME
            path.write_text('{"schema": 1, "enabled": true}')
            path.chmod(0o644)
            self.assertEqual(load_config(path, os.getuid())[1], "config_unsafe")
            path.chmod(0o600)
            self.assertEqual(load_config(path, os.getuid())[1], "enabled")
            self.assertEqual(load_config(path, os.getuid() + 1)[1], "config_unsafe")
            link = state / "link.json"
            link.symlink_to(path)
            self.assertEqual(load_config(link, os.getuid())[1], "config_unsafe")
            path.write_text('{"schema": 1, "enabled": false}')
            self.assertEqual(load_config(path, os.getuid())[:2], (None, "disabled_by_owner"))
            path.write_text('{"schema": 1, "enabled": true, "extra": 1}')
            self.assertEqual(load_config(path, os.getuid())[:2], (None, "config_invalid"))
            state.chmod(0o755)
            self.assertEqual(load_config(path, os.getuid())[1], "config_unsafe")
            state.chmod(0o700)


class LoweringTests(Harness):
    def test_off_by_default_observes_nothing(self):
        self.settings = None
        self.world.add(4000)
        self.ticks(20)
        self.assertEqual((self.world.calls, self.world.observations), ([], 0))
        self.assertFalse(self.policy.status()["enabled"])
        self.assertEqual(len(self.audit.events("config", "disabled_no_config")), 1)

    def test_lowers_only_after_sustained_window_through_typed_action(self):
        p = self.world.add(4000, cpu=150.0, nice=0)
        self.ticks(3)
        self.assertEqual(self.world.lowers(), [])
        self.ticks(1)
        self.assertEqual(self.world.lowers(), [{"action": "process.priority.lower",
                                                "parameters": {"pid": 4000, "start_ticks": 40000, "nice": 5}}])
        self.assertEqual(p["nice"], 5)
        row = self.store.rows["4000:40000"]
        self.assertEqual((row["state"], row["original_nice"], row["applied_nice"]), ("lowered", 0, 5))
        self.assertEqual(row["restoration"], {"action": "process.priority.restore",
                                              "parameters": {"pid": 4000, "start_ticks": 40000, "nice": 0}})
        phases = [(r["phase"], r["status"]) for r in self.audit.records if r["phase"] == "priority.lower"]
        self.assertEqual(phases, [("priority.lower", "decided"), ("priority.lower", "lowered")])
        self.ticks(10)                     # lowered once; never stepped again
        self.assertEqual(len(self.world.lowers()), 1)

    def test_step_is_capped_and_never_beyond_max_nice(self):
        self.settings = config(step=5, max_nice=10)
        a, b = self.world.add(4000, nice=8), self.world.add(4001, nice=10)
        self.sustain()
        self.assertEqual([c["parameters"]["nice"] for c in self.world.lowers()], [10])
        self.assertEqual((a["nice"], b["nice"]), (10, 10))
        self.assertEqual(self.audit.events("skip")[0]["details"]["reason"], "at_nice_cap")

    def test_process_hot_but_system_not_under_pressure_is_left_alone(self):
        self.world.system_cpu = 60.0
        self.world.add(4000, cpu=100.0)
        self.ticks(10)
        self.assertEqual(self.world.lowers(), [])

    def test_brief_spike_does_not_lower(self):
        self.world.add(4000)
        self.ticks(3)
        self.world.system_cpu = 40.0
        self.ticks(1)
        self.world.system_cpu = 95.0
        self.ticks(3)
        self.assertEqual(self.world.lowers(), [])
        self.ticks(1)
        self.assertEqual(len(self.world.lowers()), 1)

    def test_gap_in_observation_restarts_the_window(self):
        self.world.add(4000)
        self.ticks(3)
        self.clock.now += 100              # missed ticks: sustained is no longer proven
        self.ticks(3)
        self.assertEqual(self.world.lowers(), [])
        self.ticks(1)
        self.assertEqual(len(self.world.lowers()), 1)

    def test_only_owner_background_processes_are_eligible(self):
        self.world.add(4001, uid=OTHER)
        self.world.add(4002, uid=0, cls="system")
        self.world.add(4003, cls="interactive", comm="bash")
        self.world.add(4004, comm="linxai-desktop")
        self.world.add(4005, comm="pipewire")
        self.world.add(4006, comm="make")
        self.world.add(4007, nice=-5)
        self.world.add(4008, state="Z")
        self.world.add(4009, ppid=4010)               # a build the agent itself runs
        self.world.add(4010, cpu=1.0, ppid=AGENT)
        self.world.add(AGENT, comm="python3")
        self.settings = config(exclude=["make"])
        self.sustain()
        self.ticks(5)
        self.assertEqual(self.world.lowers(), [])
        reasons = {r["details"]["pid"]: r["details"]["reason"] for r in self.audit.events("skip")}
        self.assertEqual(reasons, {4001: "not_owner", 4002: "not_owner", 4003: "not_background",
                                   4004: "excluded_builtin", 4005: "excluded_builtin", 4006: "excluded_by_owner",
                                   4007: "priority_raised_by_administrator", 4008: "not_running",
                                   4009: "protected_linxai", AGENT: "protected_linxai"})
        self.assertEqual(len(self.audit.events("skip")), 10)      # each decision audited once, not every tick
        self.assertIn("pipewire", BUILTIN_EXCLUDED)

    def test_bounded_number_per_tick_highest_cpu_first(self):
        for pid, cpu in ((4001, 100.0), (4002, 300.0), (4003, 200.0), (4004, 120.0)):
            self.world.add(pid, cpu=cpu)
        self.sustain()
        self.assertEqual([c["parameters"]["pid"] for c in self.world.lowers()], [4002, 4003])
        deferred = {r["details"]["pid"] for r in self.audit.events("skip") if r["details"]["reason"] == "per_tick_limit"}
        self.assertEqual(deferred, {4001, 4004})
        self.ticks(1)
        self.assertEqual([c["parameters"]["pid"] for c in self.world.lowers()], [4002, 4003, 4004, 4001])

    def test_record_limit_bounds_held_processes(self):
        self.settings = config(max_per_tick=5)
        for pid in range(5000, 5000 + MAX_RECORDS + 3):
            self.world.add(pid)
        self.sustain()
        self.ticks(5)
        self.assertEqual(len(self.world.lowers()), MAX_RECORDS)
        self.assertTrue(any(r["details"]["reason"] == "record_limit" for r in self.audit.events("skip")))

    def test_reused_pid_is_refused_and_never_retried(self):
        p = self.world.add(4000)
        self.ticks(3)
        real_run = self.world.run
        def swap(request):                 # the PID is reused between observation and dispatch
            if request["action"] == "process.priority.lower":
                p["start_ticks"] = 99999
            return real_run(request)
        self.world.run = swap
        self.policy.runner = swap
        self.ticks(1)
        self.world.run = self.policy.runner = real_run
        self.assertEqual(p["nice"], 0)
        self.assertNotIn("4000:40000", self.policy.records)
        self.assertEqual(self.store.rows["4000:40000"]["state"], "refused")
        self.assertEqual(len(self.audit.events("lower", "refused")), 1)
        p["start_ticks"] = 40000           # even if the same identity shows up again: no retry
        self.ticks(5)
        self.assertEqual(len(self.world.lowers()), 1)

    def test_uncertain_dispatch_needs_review_and_is_not_retried(self):
        self.world.add(4000)
        self.world.lower_result = lambda r: OperationResult("op-u", "timed_out", "worker timed out", executed=None)
        self.sustain()
        self.ticks(5)
        self.assertEqual(len(self.world.lowers()), 1)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "review_required")
        self.assertEqual(len(self.audit.events("lower", "review_required")), 1)

    def test_audit_failure_blocks_the_change(self):
        p = self.world.add(4000)
        self.ticks(3)
        self.audit.fail = True
        self.ticks(1)
        self.assertEqual(self.world.lowers(), [])
        self.assertEqual(p["nice"], 0)
        self.assertEqual(self.policy.status()["health"]["state"], "audit_failed")
        self.audit.fail = False
        self.ticks(1)
        self.assertEqual(len(self.world.lowers()), 1)

    def test_observation_failure_is_audited_once_and_changes_nothing(self):
        self.world.add(4000)
        self.world.list_fails = True
        self.ticks(8)
        self.assertEqual(self.world.lowers(), [])
        self.assertEqual(len(self.audit.events("observe", "failed")), 1)
        self.world.list_fails = False
        self.ticks(1)
        self.assertEqual(len(self.audit.events("observe", "recovered")), 1)


class RestorationTests(Harness):
    def lowered(self):
        self.world.add(4000, nice=2)
        self.sustain()
        self.assertEqual(self.world.procs[4000]["nice"], 7)

    def test_restore_waits_for_sustained_low_load_then_needs_authorization(self):
        self.lowered()
        self.world.system_cpu = 70.0       # between low and high: hysteresis holds
        self.ticks(10)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "lowered")
        self.world.system_cpu = 30.0
        self.ticks(3)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "lowered")
        self.ticks(1)
        row = self.policy.records["4000:40000"]
        self.assertEqual((row["state"], row["reason"]), ("restore_pending", "system_load_dropped"))
        request = self.policy.restoration("4000:40000")
        self.assertEqual(request, {"action": "process.priority.restore",
                                   "parameters": {"pid": 4000, "start_ticks": 40000, "nice": 2}})
        self.assertEqual(self.policy.status()["pending_restorations"][0]["request"], request)
        # Never dispatched from the background loop; the broker path is the owner's to start.
        self.assertFalse(any(c["action"] == "process.priority.restore" for c in self.world.calls))
        self.assertEqual(len(self.audit.events("restore", "authorization_required")), 1)
        self.assertEqual(self.audit.events("restore", "authorization_required")[0]["details"]["original_nice"], 2)
        with self.assertRaises(ValueError):
            self.policy.restoration("4001:1")

    def test_owner_restoration_is_observed(self):
        self.lowered()
        self.world.system_cpu = 30.0
        self.ticks(4)
        self.world.procs[4000]["nice"] = 2  # the owner confirmed the restore through the broker
        self.ticks(1)
        self.assertNotIn("4000:40000", self.policy.records)
        self.assertEqual(self.store.rows["4000:40000"]["state"], "restored")
        self.assertEqual(len(self.audit.events("restore", "restored")), 1)

    def test_pending_restore_is_withdrawn_when_pressure_returns(self):
        self.lowered()
        self.world.system_cpu = 30.0
        self.ticks(4)
        self.world.system_cpu = 95.0
        self.ticks(4)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "lowered")
        self.assertEqual(len(self.audit.events("restore", "withdrawn")), 1)
        self.assertEqual(len(self.world.lowers()), 1)

    def test_exited_or_reused_process_needs_nothing(self):
        self.lowered()
        self.world.procs[4000]["start_ticks"] = 123      # PID reused by another process
        self.ticks(1)
        self.assertNotIn("4000:40000", self.policy.records)
        self.assertEqual(self.store.rows["4000:40000"]["state"], "ended")
        self.assertEqual(self.audit.events("restore", "not_needed")[0]["details"]["reason"], "process_exited")

    def test_disabling_the_policy_surfaces_pending_restorations(self):
        self.lowered()
        self.settings = None
        self.ticks(1)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "restore_pending")
        self.assertEqual(self.policy.records["4000:40000"]["reason"], "policy_disabled")
        self.assertEqual(len(self.policy.status()["pending_restorations"]), 1)

    def test_restoration_can_never_raise_priority_above_original(self):
        self.lowered()
        row = self.policy.records["4000:40000"]
        row["restoration"]["parameters"]["nice"] = 0      # tampered: above the recorded original (2)
        self.world.system_cpu = 30.0
        self.ticks(4)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "review_required")
        with self.assertRaises(InvalidParameters):        # and the contract floors restoration at nice 0
            self.world.registry.prepare("process.priority.restore", {"pid": 4000, "start_ticks": 40000, "nice": -1})

    def test_records_survive_restart_and_in_flight_changes_need_review(self):
        store = Store([{"id": "4000:40000", "state": "lowered", "pid": 4000, "start_ticks": 40000, "comm": "w",
                        "original_nice": 0, "applied_nice": 5, "lowered_at": 1.0,
                        "restoration": {"action": "process.priority.restore", "parameters": {"pid": 4000, "start_ticks": 40000, "nice": 0}}},
                       {"id": "4001:40010", "state": "lowering", "pid": 4001, "start_ticks": 40010, "comm": "w",
                        "original_nice": 0, "applied_nice": 5, "lowered_at": 1.0}])
        self.world.add(4000, nice=5)
        self.world.add(4001, nice=5)
        policy = self.make(store)
        self.assertEqual(policy.records["4000:40000"]["state"], "lowered")
        self.assertEqual(policy.records["4001:40010"]["state"], "review_required")
        self.policy = policy
        self.sustain()
        self.assertEqual(self.world.lowers(), [])        # neither is changed again


class WorkerTests(Harness):
    def test_worker_survives_errors_and_stops_promptly(self):
        calls = threading.Event()
        def broken():
            calls.set()
            raise RuntimeError("loader broke")
        self.policy.config_loader = broken
        self.policy.thread.start()
        self.assertTrue(calls.wait(2))
        self.policy.stop.set()
        self.policy.thread.join(2)
        self.assertFalse(self.policy.thread.is_alive())
        self.assertEqual(self.policy.status()["health"], {"state": "degraded", "error": "RuntimeError"})
        self.assertTrue(self.audit.events("worker", "error"))

    def test_policy_never_uses_the_model_desktop_shell_or_broker(self):
        source = Path(__file__).with_name("operations").joinpath("priority_policy.py").read_text(encoding="utf-8")
        for forbidden in ("from ai", "import ai", "from ui", "import ui", "subprocess", "shell=True", "BrokerClient", "interactive"):
            self.assertNotIn(forbidden, source)

if __name__ == "__main__":
    unittest.main()
