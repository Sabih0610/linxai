"""Fix round of 11 December 2026, package RESOURCES: RB-05, RB-06, T-3 and requirements 46, 48, 49.

Offline and deterministic. The /proc reader shared by the `process.list` worker and the agent is
run against a temporary directory laid out like /proc, so the CPU, memory and classification
logic is exercised on any platform. No real process is reniced and the real ~/.linxai is not read.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from operations.priority_policy import DEFAULTS, MAX_RECORDS, PriorityPolicy, parse_config
from operations.registry import ActionRegistry, requirement
from operations.service import Execution, Identity, LocalPolicy, Observation, OperationService
from test_priority_policy import AGENT, OWNER, Audit, Clock, Harness, Store, World, config

USER = "/user.slice/user-1000.slice/user@1000.service"
SESSION = "/user.slice/user-1000.slice/session-3.scope"
GUI = b"HOME=/home/u\0DISPLAY=:0\0XDG_SESSION_TYPE=x11\0"
HEADLESS = b"HOME=/home/u\0PATH=/usr/bin:/bin\0"


class FakeProc:
    """A directory laid out like /proc: stat, meminfo, loadavg and one directory per process."""

    def __init__(self, root):
        self.root = Path(root)
        self.system(total=100000, idle=80000)
        (self.root / "loadavg").write_bytes(b"0.50 0.40 0.30 1/200 4242\n")

    def system(self, *, total, idle, mem_total_kb=8000000, mem_available_kb=6000000):
        busy = total - idle
        (self.root / "stat").write_bytes(f"cpu  {busy} 0 0 {idle - 10} 10 0 0 0 0 0\ncpu0 1 2 3 4 5 6 7 8 9 10\n".encode())
        (self.root / "meminfo").write_bytes(
            f"MemTotal:       {mem_total_kb} kB\nMemFree:         1000 kB\nMemAvailable:   {mem_available_kb} kB\n".encode())

    def process(self, pid, comm, *, uid=1000, ticks=0, ppid=1, tty=0, nice=0, start=None, state="S",
                cgroup=None, environ=None):
        home = self.root / str(pid)
        home.mkdir(exist_ok=True)
        start = pid * 10 if start is None else start
        (home / "stat").write_bytes(
            f"{pid} ({comm}) {state} {ppid} {pid} {pid} {tty} -1 4194304 0 0 0 0 {ticks} 0 0 0 20 {nice} 1 0 {start} "
            f"1000000 100 18446744073709551615\n".encode())
        (home / "status").write_bytes(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n".encode())
        if cgroup is not None:
            (home / "cgroup").write_bytes(f"0::{cgroup}\n".encode())
        if environ is not None:
            (home / "environ").write_bytes(environ)

    def desktop(self, ticks=0):
        """One desktop account's processes; `ticks` is the CPU time each busy one has used."""
        self.process(1, "systemd", uid=0, ppid=0, cgroup="/init.scope")
        self.process(40, "kworker/0:1", uid=0, ppid=2, cgroup="/")
        self.process(900, "bash", tty=34816, cgroup=USER + "/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope",
                     environ=GUI)
        self.process(2000, "Isolated Web Co", ticks=ticks, ppid=1500,
                     cgroup=USER + "/app.slice/app-gnome-firefox-1500.scope", environ=GUI)
        self.process(2100, "vlc", ticks=ticks, ppid=1400, cgroup=SESSION, environ=GUI)      # a desktop without app scopes
        self.process(2200, "soffice.bin", ticks=ticks, ppid=1400, cgroup=SESSION)           # environment unreadable
        self.process(2300, "snapapp", ppid=1400, environ=HEADLESS,
                     cgroup=USER + "/app.slice/snap.thing.thing-0f6c.scope")
        self.process(3000, "tracker-miner-f", ticks=2 * ticks, ppid=1400, environ=GUI,
                     cgroup=USER + "/background.slice/tracker-miner-fs-3.service")
        self.process(3100, "backup.sh", ticks=ticks, ppid=700, cgroup="/system.slice/cron.service", environ=HEADLESS)
        self.process(3200, "train.py", ticks=ticks, ppid=1, cgroup=SESSION, environ=HEADLESS)    # detached from an ssh login


def facts_for(root):
    from operations.system import proc_facts
    return proc_facts(str(root))


class ClassificationTests(unittest.TestCase):
    """RB-06 / requirement 47: a program in use is never "background"."""

    def setUp(self):
        from operations.system import proc_facts
        self.classify = proc_facts()["classify"]

    def case(self, comm, cgroup="", display=None, *, uid=1000, ppid=1500, tty=0):
        return self.classify({"comm": comm, "ppid": ppid, "tty": tty}, uid, cgroup, display)

    def test_system_and_terminal_processes(self):
        self.assertEqual(self.case("systemd", "/init.scope", uid=0, ppid=0), "system")
        self.assertEqual(self.case("kworker/0:1", "/", uid=0, ppid=2), "system")
        self.assertEqual(self.case("postgres", "/system.slice/postgresql.service", False, uid=120), "system")
        self.assertEqual(self.case("bash", SESSION, False, tty=34816), "interactive")
        self.assertEqual(self.case("firefox", "", False), "interactive")             # the name list still counts

    def test_programs_the_owner_is_using_are_never_background(self):
        # The three programs of RB-06, in each way a desktop starts them.
        app = USER + "/app.slice/app-gnome-firefox-1500.scope"
        for comm in ("Isolated Web Co", "Web Content", "vlc", "soffice.bin"):
            self.assertEqual(self.case(comm, app, True), "interactive", comm)
            self.assertEqual(self.case(comm, app, False), "interactive", comm)        # the scope alone is enough
            self.assertEqual(self.case(comm, SESSION, True), "interactive", comm)     # no app scopes: the display decides
            self.assertEqual(self.case(comm, USER + "/gnome-launched-vlc.desktop-9.scope", True), "interactive", comm)
        self.assertEqual(self.case("vlc", USER + "/app.slice/snap.vlc.vlc-0f6c.scope", False), "interactive")
        self.assertEqual(self.case("vlc", USER + "/app.slice/app-flatpak-org.videolan.VLC-77.scope", False), "interactive")
        self.assertEqual(self.case("nautilus", USER + "/app.slice/app-org.gnome.Nautilus.slice/dbus-:1.2-org.gnome.Nautilus@0.service", False),
                         "interactive")
        self.assertEqual(self.case("gnome-calendar", USER + "/session.slice/dbus.service", False), "interactive")
        self.assertEqual(self.case("gnome-calendar", USER + "/dbus.service", True), "interactive")   # spawned by the bus daemon

    def test_missing_evidence_is_not_background(self):
        self.assertEqual(self.case("vlc"), "interactive")                    # no cgroup, environment unknown
        self.assertEqual(self.case("soffice.bin", SESSION, None), "interactive")
        self.assertEqual(self.case("thing", "/user.slice/user-1000.slice/user@1000.service", None), "interactive")

    def test_background_needs_positive_evidence(self):
        self.assertEqual(self.case("tracker-miner-f", USER + "/background.slice/tracker-miner-fs-3.service", True), "background")
        self.assertEqual(self.case("syncthing", USER + "/app.slice/syncthing.service", True), "background")
        self.assertEqual(self.case("backup.sh", "/system.slice/cron.service", False), "background")
        self.assertEqual(self.case("train.py", SESSION, False), "background")       # no terminal, no display
        self.assertEqual(self.case("snapd-thing", "/system.slice/snap.thing.daemon.service", False), "background")

    def test_cgroup_and_environment_readers(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = FakeProc(tmp)
            proc.desktop()
            (proc.root / "2400").mkdir()
            (proc.root / "2400" / "cgroup").write_bytes(b"12:pids:/user.slice\n1:name=systemd:" + SESSION.encode() + b"\n")
            (proc.root / "2400" / "environ").write_bytes(b"A=" + b"x" * 70000 + b"\0")
            (proc.root / "2500").mkdir()
            (proc.root / "2500" / "environ").write_bytes(b"")
            (proc.root / "2600").mkdir()
            (proc.root / "2600" / "environ").write_bytes(b"NOTDISPLAY=:0\0WAYLAND_DISPLAY=wayland-0\0")
            facts = facts_for(tmp)
            self.assertEqual(facts["cgroup_of"](2000), USER + "/app.slice/app-gnome-firefox-1500.scope")
            self.assertEqual(facts["cgroup_of"](2400), SESSION)                 # cgroup v1: the systemd hierarchy
            self.assertEqual(facts["cgroup_of"](2500), "")                      # unreadable is "no evidence"
            self.assertIs(facts["display_of"](2100), True)
            self.assertIs(facts["display_of"](3100), False)
            self.assertIs(facts["display_of"](2200), None)                      # unreadable
            self.assertIs(facts["display_of"](2400), None)                      # cut off before the end: unknown
            self.assertIs(facts["display_of"](2500), None)                      # empty: unknown
            self.assertIs(facts["display_of"](2600), True)


class InventoryTests(unittest.TestCase):
    """Requirements 46 and 47: the CPU, memory and class values of the inventory are asserted."""

    def inventory(self, tmp, limit=50):
        proc = FakeProc(tmp)
        proc.desktop(ticks=1000)
        facts = facts_for(tmp)
        def advance(_seconds):                      # what happens during the worker's half-second pause
            proc.system(total=100200, idle=80050)   # 200 jiffies passed on all CPUs; 150 of them busy
            proc.desktop(ticks=1040)
            proc.process(2100, "vlc", ticks=5000, ppid=1400, cgroup=SESSION, environ=GUI, start=777)   # PID reused
        facts["time"] = types.SimpleNamespace(sleep=advance)
        from operations.system import process_inventory
        return process_inventory(limit, facts=facts)

    def test_values_and_classes(self):
        with tempfile.TemporaryDirectory() as tmp:
            value = self.inventory(tmp)
        ncpu = os.cpu_count() or 1
        self.assertEqual(value["cpu_percent"], 75.0)
        self.assertEqual(value["memory"], {"MemTotal": 8000000 * 1024, "MemAvailable": 6000000 * 1024})
        self.assertEqual(value["load"], [0.5, 0.4, 0.3])
        rows = {row["pid"]: row for row in value["processes"]}
        self.assertNotIn(2100, rows)                                      # identity changed between the samples
        self.assertEqual(value["observed"], 9)
        self.assertEqual({pid: row["class"] for pid, row in rows.items()},
                         {1: "system", 40: "system", 900: "interactive", 2000: "interactive", 2200: "interactive",
                          2300: "interactive", 3000: "background", 3100: "background", 3200: "background"})
        self.assertEqual(rows[2000]["cpu_percent"], round(100.0 * 40 * ncpu / 200, 1))
        self.assertEqual(rows[3000]["cpu_percent"], round(100.0 * 80 * ncpu / 200, 1))
        self.assertEqual(value["processes"][0]["pid"], 3000)              # busiest first
        self.assertEqual((rows[2000]["start_ticks"], rows[2000]["uid"], rows[2000]["comm"], rows[2000]["nice"]),
                         (20000, 1000, "Isolated Web Co", 0))
        from operations.system import LinuxSystemAdapter                  # the typed read's own postcondition accepts it
        ok = LinuxSystemAdapter().verify("op", requirement("process_inventory_observed", limit=50), None,
                                         Execution("op", (), 0, json.dumps(value)), None)
        self.assertTrue(ok.ok, ok.reason)

    def test_limit_keeps_the_busiest(self):
        with tempfile.TemporaryDirectory() as tmp:
            value = self.inventory(tmp, limit=2)
        self.assertEqual([row["pid"] for row in value["processes"]][0], 3000)
        self.assertEqual((len(value["processes"]), value["observed"]), (2, 9))

    def test_worker_program_is_the_same_source(self):
        from operations._resource_program import PROC_FACTS, RESOURCE_PROGRAM
        self.assertIn(PROC_FACTS, RESOURCE_PROGRAM)
        compile(RESOURCE_PROGRAM, "resource-worker", "exec")
        self.assertEqual(RESOURCE_PROGRAM.count('PROC = "/proc"'), 1)
        self.assertLess(len(RESOURCE_PROGRAM.encode()), 32768)            # one argument; the kernel limit is 131072

    def test_worker_program_list_command_end_to_end(self):
        from operations._resource_program import RESOURCE_PROGRAM
        with tempfile.TemporaryDirectory() as tmp:
            FakeProc(tmp).desktop(ticks=1000)
            program = RESOURCE_PROGRAM.replace('PROC = "/proc"', "PROC = " + repr(str(tmp)))
            done = subprocess.run([sys.executable, "-I", "-c", program, "list", "50"], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr[-400:])
        value = json.loads(done.stdout)
        classes = {row["comm"]: row["class"] for row in value["processes"]}
        self.assertEqual((classes["Isolated Web Co"], classes["vlc"], classes["soffice.bin"]), ("interactive",) * 3)
        self.assertEqual((classes["tracker-miner-f"], classes["backup.sh"], classes["systemd"]), ("background", "background", "system"))
        self.assertEqual(value["observed"], 10)


class FakeSystem:
    """Every check passes and the worker's answer is canned: only the audit trail matters here."""

    def __init__(self, world):
        self.world = world

    def resolve_identity(self):
        return Identity(OWNER, OWNER, "owner")

    def check(self, op_id, required, identity):
        return Observation(op_id, required, True, "Required state observed", "")

    def verify(self, op_id, required, prepared, execution, identity):
        return Observation(op_id, required, True, "Postcondition verified")

    def execute(self, op_id, prepared, identity):
        if prepared.contract.identifier == "process.list":
            return Execution(op_id, prepared.argv, 0, json.dumps(self.world.observe(prepared.parameters.limit)), "")
        p = self.world.procs[prepared.parameters.pid]
        prior, p["nice"] = p["nice"], prepared.parameters.nice
        return Execution(op_id, prepared.argv, 0, json.dumps({"verified": True, "prior_nice": prior, "nice": p["nice"]}), "")

    def recovery_request(self, prepared, execution):
        raise ValueError("no restoration offered by this double")


class Ledger(Audit):
    """One list for both writers, as the agent's operations.jsonl is one file for both."""

    def phases(self):
        return [(r["phase"], r["status"]) for r in self.records]


class LedgerVolumeTests(unittest.TestCase):
    """RB-05: watching writes nothing to the audit ledger; decisions and state changes still do."""

    def setUp(self):
        self.world, self.clock, self.ledger = World(), Clock(), Ledger()
        self.service = OperationService(self.world.registry, FakeSystem(self.world), LocalPolicy(OWNER), self.ledger)
        # Wired as operations/agent.py wires it: the runner is the ordinary audited operation service.
        self.policy = PriorityPolicy(uid=OWNER, runner=self.service.run, config_loader=lambda: (config(), "enabled", ""),
                                     store=Store(), audit=self.ledger, registry=self.world.registry,
                                     identity=self.world.identity, protected_pids=(AGENT,), clock=self.clock, wall=self.clock)
        self.policy.observer = self.world.observe

    def ticks(self, n):
        for _ in range(n):
            self.policy.tick()
            self.clock.now += 10

    def test_a_typed_read_is_a_whole_audited_operation(self):
        # The measurement behind RB-05 (16 records on 11 December): what every look cost while the
        # policy observed through the service, 8,640 times a day at the default interval.
        result = self.service.run({"action": "process.list", "parameters": {"limit": 50}})
        self.assertEqual((result.status, result.verified), ("succeeded", True))
        self.assertGreaterEqual(len(self.ledger.records), 10)

    def test_watching_writes_no_record(self):
        self.world.system_cpu = 65.0
        self.world.add(4000, cpu=5.0)
        self.ticks(360)                                            # an hour at the default interval
        self.assertEqual(self.ledger.phases(), [("priority.config", "enabled")])
        self.assertEqual(self.world.observations, 360)
        self.assertEqual(self.policy.status()["health"], {"state": "watching"})

    def test_pressure_without_an_eligible_process_writes_one_record_per_decision(self):
        self.world.add(4000, cls="interactive", comm="Isolated Web Co")
        self.ticks(360)
        self.assertEqual(self.ledger.phases(), [("priority.config", "enabled"), ("priority.skip", "skipped")])
        self.assertEqual(self.ledger.records[1]["details"]["reason"], "not_background")
        self.assertEqual(self.world.procs[4000]["nice"], 0)

    def test_a_lowering_is_recorded_once_with_its_operation_trail(self):
        self.world.add(4000)
        self.ticks(4)
        phases = self.ledger.phases()
        self.assertEqual(self.world.procs[4000]["nice"], 5)
        self.assertEqual([p for p in phases if p[0].startswith("priority.")],
                         [("priority.config", "enabled"), ("priority.lower", "decided"), ("priority.lower", "lowered")])
        trail = [r for r in self.ledger.records if not r["phase"].startswith("priority.")]
        self.assertTrue(trail and all(r["operation_id"] == trail[0]["operation_id"] for r in trail))
        self.assertEqual((trail[0]["phase"], trail[-1]["phase"], trail[-1]["status"]), ("received", "result", "succeeded"))
        size = len(self.ledger.records)
        self.ticks(360)                                            # held: nothing more to say
        self.assertEqual(len(self.ledger.records), size)

    def test_default_observer_reads_in_process_and_never_asks_the_runner(self):
        from operations.system import process_inventory
        calls = []
        policy = PriorityPolicy(uid=OWNER, runner=lambda request: calls.append(request), store=Store(), audit=self.ledger,
                                config_loader=lambda: (config(), "enabled", ""), registry=self.world.registry,
                                identity=self.world.identity, clock=self.clock, wall=self.clock)
        self.assertIs(policy.observer, process_inventory)
        with tempfile.TemporaryDirectory() as tmp:
            proc = FakeProc(tmp)
            proc.desktop(ticks=10)
            facts = facts_for(tmp)
            facts["time"] = types.SimpleNamespace(sleep=lambda _s: proc.system(total=100200, idle=80050))
            policy.observer = lambda limit: process_inventory(limit, facts=facts)
            policy.tick()
        self.assertEqual(calls, [])
        self.assertEqual((policy.status()["system_cpu_percent"], policy.status()["health"]), (75.0, {"state": "watching"}))


class WorkerErrorTests(Harness):
    def test_a_repeating_failure_is_recorded_once_and_its_end_once(self):
        def broken():
            raise RuntimeError("loader broke")
        good, self.policy.config_loader = self.policy.config_loader, broken
        for _ in range(50):
            self.policy.step()
        self.assertEqual(len(self.audit.events("worker", "error")), 1)
        self.assertEqual(self.policy.status()["health"], {"state": "degraded", "error": "RuntimeError"})
        self.policy.config_loader = good
        self.policy.step()
        self.policy.step()
        self.assertEqual(len(self.audit.events("worker", "recovered")), 1)
        self.assertEqual(self.policy.status()["health"], {"state": "watching"})


class ThresholdTests(Harness):
    """Requirement 48: priorities are adjusted when CPU usage exceeds 80 %."""

    def test_default_threshold_is_eighty_percent(self):
        self.assertEqual(DEFAULTS["system_cpu_high_percent"], 80)
        self.assertEqual(parse_config(b'{"schema": 1, "enabled": true}')["system_cpu_high_percent"], 80)

    def test_sustained_load_above_eighty_lowers_and_below_does_not(self):
        self.settings = parse_config(b'{"schema": 1, "enabled": true, "window_s": 30}')
        self.world.system_cpu = 79.0
        self.world.add(4000)
        self.ticks(10)
        self.assertEqual(self.world.lowers(), [])
        self.world.system_cpu = 82.0
        self.sustain()
        self.assertEqual([c["parameters"]["pid"] for c in self.world.lowers()], [4000])

    def test_owner_can_still_choose_another_threshold(self):
        self.settings = config(system_cpu_high_percent=90)
        self.world.system_cpu = 85.0
        self.world.add(4000)
        self.ticks(10)
        self.assertEqual(self.world.lowers(), [])

    def test_a_browser_tab_is_never_lowered(self):
        # RB-06 end to end: the class the real classifier gives a Firefox content process.
        from operations.system import proc_facts
        cls = proc_facts()["classify"]({"comm": "Isolated Web Co", "ppid": 1500, "tty": 0}, OWNER,
                                       USER + "/app.slice/app-gnome-firefox-1500.scope", True)
        self.world.add(4000, comm="Isolated Web Co", cls=cls)
        self.sustain()
        self.ticks(5)
        self.assertEqual(self.world.lowers(), [])
        self.assertEqual(self.audit.events("skip")[0]["details"]["reason"], "not_background")


class OrderedStore(Store):
    """Like the real store: `list` returns the most recently written rows first, up to `limit`."""

    def __init__(self, rows=()):
        super().__init__(rows)
        self.fail = False
        self.limits = []

    def put(self, kind, key, body, **_):
        if self.fail:
            raise OSError("database is locked")
        self.rows.pop(key, None)
        super().put(kind, key, body)

    def list(self, kind, limit=100):
        self.limits.append(limit)
        return [dict(r) for r in list(self.rows.values())[::-1][:min(limit, 1000)]]


class RestoreQueueTests(Harness):
    """Requirement 49: a queued restoration is neither lost nor duplicated, and never dispatched."""

    def setUp(self):
        super().setUp()
        self.store = OrderedStore()
        self.policy = self.make()

    def pending(self):
        self.world.add(4000, nice=2)
        self.sustain()
        self.world.system_cpu = 30.0
        self.ticks(4)
        self.assertEqual(self.policy.records["4000:40000"]["state"], "restore_pending")

    def test_pending_restoration_survives_restart_exactly_once(self):
        self.pending()
        before = self.policy.status()["pending_restorations"]
        self.policy = self.make()                                  # the agent restarts
        self.ticks(20)
        self.assertEqual(self.policy.status()["pending_restorations"], before)
        self.assertEqual(before[0]["request"], {"action": "process.priority.restore",
                                                "parameters": {"pid": 4000, "start_ticks": 40000, "nice": 2}})
        self.assertEqual(len(self.audit.events("restore", "authorization_required")), 1)
        self.assertEqual(len(self.world.lowers()), 1)              # and the process is not lowered a second time
        self.assertFalse(any(c["action"] == "process.priority.restore" for c in self.world.calls))

    def test_old_open_record_is_found_after_many_newer_closed_ones(self):
        self.pending()
        for n in range(300):                                       # later lowerings whose processes have ended
            self.store.put("priority", f"{9000 + n}:1", {"id": f"{9000 + n}:1", "state": "ended", "pid": 9000 + n,
                                                         "start_ticks": 1, "original_nice": 0, "applied_nice": 5})
        self.policy = self.make()
        self.assertEqual([r["id"] for r in self.policy.status()["pending_restorations"]], ["4000:40000"])
        self.assertGreaterEqual(self.store.limits[-1], 1000)

    def test_every_open_record_is_loaded_even_beyond_the_holding_limit(self):
        rows = [{"id": f"{5000 + n}:{50000 + n}", "state": "lowered", "pid": 5000 + n, "start_ticks": 50000 + n, "comm": "w",
                 "original_nice": 0, "applied_nice": 5, "lowered_at": 1.0,
                 "restoration": {"action": "process.priority.restore",
                                 "parameters": {"pid": 5000 + n, "start_ticks": 50000 + n, "nice": 0}}}
                for n in range(MAX_RECORDS + 4)]
        for n in range(MAX_RECORDS + 4):
            self.world.add(5000 + n, nice=5, start=50000 + n, cpu=1.0)
        self.policy = self.make(OrderedStore(rows))
        self.assertEqual(len(self.policy.records), MAX_RECORDS + 4)
        self.world.add(4000)                                       # nothing new is taken while over the limit
        self.sustain()
        self.assertEqual(self.world.lowers(), [])
        self.assertEqual(self.audit.events("skip")[0]["details"]["reason"], "record_limit")

    def test_store_failure_while_queueing_is_retried_not_lost(self):
        self.world.add(4000, nice=2)
        self.sustain()
        self.world.system_cpu = 30.0
        self.ticks(3)
        self.store.fail = True                                     # "database is locked" as the restore is queued
        self.ticks(1)
        self.assertEqual(len(self.policy.status()["pending_restorations"]), 1)      # still shown to the owner
        self.assertEqual(self.policy.status()["unsaved_records"], 1)
        self.assertEqual(self.store.rows["4000:40000"]["state"], "lowered")
        self.assertEqual(len(self.audit.events("restore", "authorization_required")), 1)
        self.store.fail = False
        self.ticks(3)
        self.assertEqual(self.store.rows["4000:40000"]["state"], "restore_pending")
        self.assertEqual(self.policy.status()["unsaved_records"], 0)
        self.assertEqual(len(self.audit.events("restore", "authorization_required")), 1)   # not announced twice
        self.assertEqual(len(self.policy.status()["pending_restorations"]), 1)

    def test_store_failure_after_a_verified_lowering_keeps_the_restoration(self):
        self.world.add(4000, nice=2)
        self.ticks(3)
        real = self.world.run
        def lower_then_lock(request):
            result = real(request)
            self.store.fail = True
            return result
        self.policy.runner = lower_then_lock
        self.ticks(1)
        self.policy.runner = real
        row = self.policy.records["4000:40000"]
        self.assertEqual((row["state"], row["original_nice"], self.world.procs[4000]["nice"]), ("lowered", 2, 7))
        self.assertEqual(len(self.audit.events("lower", "lowered")), 1)
        self.store.fail = False
        self.ticks(1)
        self.assertEqual(self.store.rows["4000:40000"]["state"], "lowered")
        self.assertEqual(self.store.rows["4000:40000"]["restoration"]["parameters"]["nice"], 2)

    def test_a_second_confirmation_cannot_apply_twice(self):
        # After the owner's restore ran, the same request no longer passes its own precondition.
        from operations.system import LinuxSystemAdapter
        prepared = self.world.registry.prepare("process.priority.restore", {"pid": 4000, "start_ticks": 40000, "nice": 2})
        direction = next(c for c in prepared.mandatory_checks if c.identifier == "nice_direction")
        with patch("operations.system.proc_stat", return_value=(40000, 7, OWNER)):
            self.assertTrue(LinuxSystemAdapter().check("op", direction, None).ok)
        with patch("operations.system.proc_stat", return_value=(40000, 2, OWNER)):
            self.assertFalse(LinuxSystemAdapter().check("op", direction, None).ok)
        from operations._resource_program import RESOURCE_PROGRAM
        self.assertIn('if cmd == "restore" and not nice < prior: raise ValueError', RESOURCE_PROGRAM)

    def test_restored_process_leaves_the_queue_and_is_not_offered_again(self):
        self.pending()
        self.world.procs[4000]["nice"] = 2                         # the owner's authorized restore ran
        self.ticks(1)
        self.assertEqual(self.policy.status()["pending_restorations"], [])
        with self.assertRaises(ValueError):
            self.policy.restoration("4000:40000")
        self.policy = self.make()
        self.assertEqual(self.policy.records, {})


class SamplerTests(unittest.TestCase):
    """Requirement 46: CPU and memory sampled at one-second intervals into a fixed window."""

    def make(self, **options):
        from operations.system import ResourceSampler
        self.clock = Clock()
        self.readings = iter(())
        self.sampler = ResourceSampler(read=lambda: next(self.readings), clock=self.clock, wall=self.clock,
                                       euid=lambda: 1000, **options)
        return self.sampler

    def feed(self, *readings):
        self.readings = iter(readings)
        taken = []
        for _ in readings:
            taken.append(self.sampler.sample())
            self.clock.now += 1.0
        return taken

    def test_each_sample_is_the_share_of_the_last_second(self):
        sampler = self.make()
        self.assertEqual(sampler.status()["state"], "starting")
        taken = self.feed((1000, 800, 8000, 6000), (1200, 950, 8000, 6000), (1400, 950, 8000, 2000), (1600, 1150, 8000, 4000))
        self.assertEqual(taken, [False, True, True, True])          # the first reading is only the baseline
        status = sampler.status()
        self.assertEqual((status["state"], status["interval_s"], status["capacity"], status["samples"]), ("sampling", 1.0, 300, 3))
        self.assertEqual(status["series"], [[1001.0, 25.0, 25.0], [1002.0, 100.0, 75.0], [1003.0, 0.0, 50.0]])
        self.assertEqual(status["latest"], {"time": 1003.0, "cpu_percent": 0.0, "memory_percent": 50.0})
        self.assertEqual(status["cpu_percent"], {"mean": 41.7, "min": 0.0, "max": 100.0})
        self.assertEqual(status["memory_percent"], {"mean": 50.0, "min": 25.0, "max": 75.0})
        self.assertEqual((status["span_s"], status["gaps"]), (3.0, 0))

    def test_window_is_fixed_size(self):
        sampler = self.make(window=5)
        self.feed(*[(1000 + 100 * n, 800 + 50 * n, 8000, 4000) for n in range(40)])
        status = sampler.status()
        self.assertEqual((status["samples"], status["capacity"], len(status["series"])), (5, 5, 5))
        self.assertEqual(status["series"][-1][0], 1039.0)
        self.assertEqual(len(sampler.status(last=2)["series"]), 2)
        self.assertEqual(sampler.status(last=2)["cpu_percent"], {"mean": 50.0, "min": 50.0, "max": 50.0})
        from operations.system import ResourceSampler
        for bad in ({"window": 0}, {"window": 100000}, {"interval_s": 0.0}, {"interval_s": 120}):
            with self.assertRaises(ValueError, msg=bad):
                ResourceSampler(**bad)

    def test_a_late_sample_is_counted_as_a_gap_not_hidden(self):
        sampler = self.make()
        self.feed((1000, 800, 8000, 6000), (1200, 900, 8000, 6000))
        self.clock.now += 30.0                                      # the machine was suspended
        self.feed((1400, 1000, 8000, 6000))
        self.assertEqual((sampler.status()["gaps"], sampler.status()["samples"]), (1, 2))

    def test_reader_failure_is_reported_and_recovers(self):
        sampler = self.make()
        def reads():
            yield (1000, 800, 8000, 6000)
            raise OSError("no /proc")
        self.readings = reads()
        self.assertFalse(sampler.sample())
        self.assertFalse(sampler.sample())
        self.assertEqual(sampler.status()["state"], "failed")
        self.assertEqual(sampler.status()["error"], "OSError")
        self.feed((1000, 800, 8000, 6000), (1100, 850, 8000, 6000))
        self.assertEqual((sampler.status()["state"], sampler.status()["samples"]), ("sampling", 1))
        self.feed((1100, 850, 8000, 6000))                          # no time passed on the CPU counters: nothing invented
        self.assertEqual(sampler.status()["samples"], 1)

    def test_default_reader_reads_proc(self):
        from operations.system import ResourceSampler, read_cpu_memory
        with tempfile.TemporaryDirectory() as tmp:
            proc = FakeProc(tmp)
            facts = facts_for(tmp)
            self.assertEqual(read_cpu_memory(facts), (100000, 80000, 8000000 * 1024, 6000000 * 1024))
            sampler = ResourceSampler(read=lambda: read_cpu_memory(facts), euid=lambda: 1000)
            sampler.sample()
            proc.system(total=100100, idle=80010, mem_available_kb=2000000)
            sampler.sample()
        latest = sampler.status()["latest"]
        self.assertEqual((latest["cpu_percent"], latest["memory_percent"]), (90.0, 75.0))

    def test_worker_samples_on_its_own_and_stops(self):
        from operations.system import ResourceSampler
        seen, count = threading.Event(), [0]
        def read():
            count[0] += 1
            if count[0] >= 4:
                seen.set()
            return (1000 + 100 * count[0], 800 + 50 * count[0], 8000, 6000)
        sampler = ResourceSampler(read=read, interval_s=0.01, euid=lambda: 1000)
        sampler.thread.start()
        self.assertTrue(seen.wait(5))
        sampler.stop.set()
        sampler.thread.join(5)
        self.assertFalse(sampler.thread.is_alive())
        self.assertTrue(sampler.thread.daemon)
        self.assertGreaterEqual(sampler.status()["samples"], 3)
        self.assertEqual(sampler.status()["latest"]["cpu_percent"], 50.0)

    def test_never_runs_in_a_root_process(self):
        from operations.system import ResourceSampler
        reads = []
        sampler = ResourceSampler(read=lambda: reads.append(1), interval_s=0.01, euid=lambda: 0)
        sampler.run()                                               # returns at once
        self.assertEqual((reads, sampler.status()["state"]), ([], "refused_root"))


class NicedRunnerTests(unittest.TestCase):
    """T-3: the native priority tests take their targets from the child's real nice value."""

    def test_targets_follow_the_runner(self):
        from test_resources import priority_targets
        self.assertEqual(priority_targets(0), (7, 5))
        self.assertEqual(priority_targets(5), (12, 10))
        self.assertEqual(priority_targets(12), (19, 17))
        self.assertEqual(priority_targets(17), (19, 18))
        for base in (-5, 18, 19):                                   # no room to lower twice, or no restoration is offered
            self.assertIsNone(priority_targets(base), base)
        for base in range(0, 18):
            lowered, raised = priority_targets(base)
            self.assertTrue(base < raised < lowered <= 19, base)
            # both are valid parameters of the typed action, and the restoration target is too
            registry = ActionRegistry(actor_uid=OWNER)
            registry.prepare("process.priority.lower", {"pid": 4321, "start_ticks": 9, "nice": lowered})
            registry.prepare("process.priority.lower", {"pid": 4321, "start_ticks": 9, "nice": raised})
            registry.prepare("process.priority.restore", {"pid": 4321, "start_ticks": 9, "nice": base})


if __name__ == "__main__":
    unittest.main()
