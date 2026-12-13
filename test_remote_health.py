"""Offline tests for the opt-in remote health poller (requirement 56, D6)."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from operations import remote_health as health
from operations.priority_policy import ConfigError
from operations.registry import ActionRegistry

POSIX = os.name == "posix" and hasattr(os, "getuid")
SSH = {"key_path": "/home/owner/.ssh/k", "known_hosts": "/home/owner/.ssh/known_hosts", "port": 22, "username": "ops"}
ASSETS = {
    "web": dict(SSH, platform="linux_agentless", host="192.0.2.30", systemd_scope="system"),
    "win": dict(SSH, platform="windows_agentless", host="192.0.2.40"),
    "lab": dict(SSH, platform="linux_ssh", host="example.invalid", expected_uid=1000,
                python="/home/owner/.local/share/linxai/venv/bin/python"),
    "switch": {"platform": "development_file", "path": "/srv/work/switch.json", "ports": ["port1"]},
    "plc": {"platform": "modbus"},
    "odd": {"platform": "telnet"},
}
READ_ONLY = {"memory.usage", "disk.usage", "service.status", "device.inspect", "iot.inspect"}


def config(**overrides):
    return {**health.DEFAULTS, "enabled": True, "assets": None, "services": {}, **overrides}


def agentless(result):
    return json.dumps({"verified": True, "agentless": True, "result": result})


def peer(stdout):
    return json.dumps({"version": 1, "uid": 1000, "result": {"operation_id": "x", "status": "succeeded", "stdout": stdout}})


FREE = ("               total        used        free      shared  buff/cache   available\n"
        "Mem:      1000000000   600000000   100000000     1000000   300000000   250000000\n")
DF = ("Filesystem 1-blocks Used Available Capacity Mounted on\n"
      "/dev/sda1 100 40 60 40% /\n/dev/sdb1 100 93 7 93% /data\n")


class MemoryStore:
    def __init__(self): self.rows = {}
    def put(self, kind, key, body, **_): self.rows[(kind, key)] = json.loads(json.dumps(body))
    def get(self, kind, key): return self.rows.get((kind, key))
    def list(self, kind, limit=100): return [v for (k, _), v in self.rows.items() if k == kind][:limit]


class Ledger:
    def __init__(self): self.records = []
    def append(self, record): self.records.append(record)
    def phases(self): return [(r["phase"], r["status"]) for r in self.records]


class Clock:
    def __init__(self): self.now = 1000.0
    def __call__(self): return self.now


def outputs(memory=40.0, disk=(("/", 40),), service="active"):
    def runner(request):
        nested = request["parameters"]["action"] if request["action"] == "remote.operation" else request["action"]
        if nested == "memory.usage":
            out = agentless({"total_kb": 100, "available_kb": 60, "used_pct": memory})
        elif nested == "disk.usage":
            out = agentless({"filesystems": [{"mount": m, "use_pct": p} for m, p in disk]})
        elif nested == "service.status":
            out = agentless({"Id": "nginx.service", "ActiveState": service})
        else:
            out = json.dumps({"verified": True})
        return SimpleNamespace(status="succeeded", verified=True, stdout=out, reason="", operation_id="op-" + nested)
    return runner


def poller(runner, cfg=None, state="enabled", assets=ASSETS):
    store, ledger, wall = MemoryStore(), Ledger(), Clock()
    calls = []
    def run(request):
        calls.append(request)
        return runner(request)
    p = health.HealthPoller(runner=run, config_loader=lambda: (cfg, state, ""), assets_loader=lambda: assets,
                            store=store, audit=ledger, clock=Clock(), wall=wall)
    return p, calls, ledger, store, wall


class ConfigTests(unittest.TestCase):
    def parse(self, value): return health.parse_config(json.dumps(value).encode())

    def test_valid_config_and_defaults(self):
        cfg = self.parse({"schema": 1, "enabled": True, "assets": ["web", "win"], "services": {"web": ["nginx"]},
                          "interval_s": 120})
        self.assertEqual(cfg["assets"], ("web", "win"))
        self.assertEqual(cfg["services"], {"web": ("nginx",)})
        self.assertEqual((cfg["interval_s"], cfg["memory_warn_percent"]), (120, 90))
        self.assertIsNone(self.parse({"schema": 1, "enabled": False})["assets"])

    def test_invalid_configs_are_refused(self):
        for bad in ({"schema": 1}, {"schema": 2, "enabled": True}, {"schema": 1, "enabled": "yes"},
                    {"schema": 1, "enabled": True, "interval_s": 10}, {"schema": 1, "enabled": True, "command": "x"},
                    {"schema": 1, "enabled": True, "assets": []}, {"schema": 1, "enabled": True, "assets": ["a", "a"]},
                    {"schema": 1, "enabled": True, "assets": ["web"], "services": {"win": ["x"]}},
                    {"schema": 1, "enabled": True, "services": {"web": ["a b"]}},
                    {"schema": 1, "enabled": True, "services": {"web": ["a", "b", "c", "d", "e"]}}):
            with self.assertRaises(ConfigError, msg=bad):
                self.parse(bad)
        with self.assertRaises(ConfigError):
            health.parse_config(b'{"schema":1,"schema":1,"enabled":true}')

    @unittest.skipUnless(POSIX, "POSIX ownership and permission bits")
    def test_only_a_private_owner_file_enables_polling(self):
        with tempfile.TemporaryDirectory() as root:
            state = Path(root) / "state"; state.mkdir(mode=0o700)
            path = state / health.CONFIG_NAME
            self.assertEqual(health.load_config(path, os.getuid())[1], "disabled_no_config")
            path.write_text(json.dumps({"schema": 1, "enabled": True}))
            path.chmod(0o644)
            self.assertEqual(health.load_config(path, os.getuid())[1], "config_unsafe")
            path.chmod(0o600)
            cfg, status, _ = health.load_config(path, os.getuid())
            self.assertEqual(status, "enabled"); self.assertTrue(cfg["enabled"])
            self.assertEqual(health.load_config(path, os.getuid(), workspace=state)[1], "config_in_workspace")


class PlanTests(unittest.TestCase):
    def test_each_platform_gets_read_only_checks(self):
        self.assertEqual([health.check_name(r) for r in health.plan_checks("web", ASSETS["web"], ("nginx",))],
                         ["memory.usage", "disk.usage", "service.status nginx"])
        self.assertEqual(health.plan_checks("switch", ASSETS["switch"])[0]["action"], "device.inspect")
        self.assertEqual(health.plan_checks("plc", ASSETS["plc"])[0]["action"], "iot.inspect")
        self.assertEqual(health.plan_checks("odd", ASSETS["odd"]), [])
        for name in ASSETS:
            for request in health.plan_checks(name, ASSETS[name], ("a", "b", "c", "d", "e")):
                nested = request["parameters"]["action"] if request["action"] == "remote.operation" else request["action"]
                self.assertIn(nested, READ_ONLY)
        self.assertEqual(len(health.plan_checks("web", ASSETS["web"], ("a", "b", "c", "d", "e"))), 2 + health.MAX_SERVICES)

    def test_planned_requests_pass_the_real_registry(self):
        registry = ActionRegistry("/srv/work", actor_uid=1000, assets_json=json.dumps(
            {k: v for k, v in ASSETS.items() if k in {"web", "win", "lab", "switch"}}))
        for name in ("web", "win", "lab", "switch"):
            for request in health.plan_checks(name, ASSETS[name], ("nginx",)):
                registry.prepare(request["action"], request["parameters"])


class SummaryTests(unittest.TestCase):
    def request(self, nested, **parameters):
        return {"action": "remote.operation", "parameters": {"asset": "x", "action": nested, "parameters": parameters}}

    def test_agentless_and_windows_fields(self):
        self.assertEqual(health.summarize(self.request("memory.usage"), agentless({"used_pct": 71.5})), {"memory_used_percent": 71.5})
        self.assertEqual(health.summarize(self.request("disk.usage"), agentless({"filesystems": [
            {"mount": "C:", "use_pct": 55}, {"mount": "D:", "use_pct": 80}]})), {"disk_max_percent": 80, "disk_max_mount": "D:"})
        self.assertEqual(health.summarize(self.request("service.status", service="Spooler"), agentless({"ActiveState": "Running"})),
                         {"service": "Spooler", "active": "Running"})

    def test_linux_ssh_peer_text(self):
        self.assertEqual(health.summarize(self.request("memory.usage"), peer(FREE)), {"memory_used_percent": 75.0})
        self.assertEqual(health.summarize(self.request("disk.usage"), peer(DF)), {"disk_max_percent": 93, "disk_max_mount": "/data"})
        self.assertEqual(health.summarize(self.request("service.status", service="nginx"),
                                          peer("Id=nginx.service\nActiveState=failed\n")), {"service": "nginx", "active": "failed"})

    def test_unknown_output_gives_no_numbers(self):
        for out in ("not json", json.dumps({"result": {"filesystems": "x"}}), peer("garbage"), ""):
            self.assertEqual(health.summarize(self.request("disk.usage"), out), {})
        self.assertEqual(health.summarize({"action": "device.inspect", "parameters": {"asset": "s"}}, "{}"), {"reachable": True})


class PollerTests(unittest.TestCase):
    def test_disabled_poller_runs_nothing(self):
        p, calls, ledger, _, _ = poller(outputs(), cfg=None, state="disabled_no_config")
        p.tick(); p.tick()
        self.assertEqual(calls, [])
        self.assertEqual(ledger.phases(), [("health.config", "disabled_no_config")])     # audited once
        self.assertFalse(p.status()["enabled"])
        self.assertEqual(p.status()["worker"]["state"], "disabled")

    def test_a_different_config_error_replaces_the_old_reason(self):
        # VM 7 Dec 2026: after fixing "schema must be 1" the owner hit "enabled must be true or
        # false", but status kept showing the first reason because both are config_invalid.
        reasons = iter([(None, "config_invalid", "schema must be 1"), (None, "config_invalid", "enabled must be true or false"),
                        (None, "config_invalid", "enabled must be true or false")])
        p, calls, ledger, _, _ = poller(outputs(), cfg=None, state="config_invalid")
        p.config_loader = lambda: next(reasons)
        p.tick()
        self.assertEqual(p.status()["detail"], "schema must be 1")
        p.tick()
        self.assertEqual(p.status()["detail"], "enabled must be true or false")
        p.tick()                                                  # unchanged: not audited again
        self.assertEqual(ledger.phases(), [("health.config", "config_invalid")] * 2)
        self.assertEqual(calls, [])

    def test_round_polls_supported_assets_and_records_state(self):
        p, calls, ledger, store, _ = poller(outputs(), cfg=config(services={"web": ("nginx",)}))
        p.tick()
        polled = {r["parameters"]["asset"] for r in calls}
        self.assertEqual(polled, {"web", "win", "lab", "switch", "plc"})                # "odd" has no checks
        status = {row["id"]: row for row in p.status()["assets"]}
        self.assertEqual(status["web"]["state"], "ok")
        self.assertEqual([c["check"] for c in status["web"]["checks"]], ["memory.usage", "disk.usage", "service.status nginx"])
        self.assertEqual(status["web"]["checks"][0]["operation_id"], "op-memory.usage")
        self.assertEqual(store.get("health", "web")["state"], "ok")
        self.assertIn(("health.state", "ok"), ledger.phases())
        before = len(ledger.records)
        p.tick()
        self.assertEqual(len(ledger.records), before)                                 # unchanged state: no new audit

    def test_thresholds_and_stopped_services_warn(self):
        p, _, ledger, _, _ = poller(outputs(memory=95.0, disk=(("/", 40), ("/var", 92)), service="inactive"),
                                    cfg=config(assets=("web",), services={"web": ("nginx",)}))
        p.tick()
        row = p.status()["assets"][0]
        self.assertEqual(row["state"], "warning")
        self.assertEqual(len(row["warnings"]), 3)
        self.assertIn("/var 92%", row["warnings"][1])
        record = ledger.records[-1]
        self.assertEqual((record["phase"], record["level"]), ("health.state", "warning"))

    def test_partial_and_total_failures(self):
        def partial(request):
            if request["parameters"].get("action") == "disk.usage":
                return SimpleNamespace(status="failed", verified=False, stdout="", reason="df failed", operation_id="")
            return outputs()(request)
        p, _, _, _, _ = poller(partial, cfg=config(assets=("web",)))
        p.tick()
        self.assertEqual(p.status()["assets"][0]["state"], "degraded")

        def down(request): raise TimeoutError("ssh timed out")
        p, _, ledger, _, _ = poller(down, cfg=config(assets=("web", "missing")))
        p.tick(); p.tick()
        rows = {row["id"]: row for row in p.status()["assets"]}
        self.assertEqual(rows["web"]["state"], "failed")
        self.assertEqual(rows["web"]["failures"], 2)
        self.assertIn("TimeoutError", rows["web"]["checks"][0]["reason"])
        self.assertEqual(rows["missing"]["note"], "asset is not configured")
        self.assertEqual(ledger.records[-1]["level"], "error")

    def test_stale_results_are_marked(self):
        p, _, _, _, wall = poller(outputs(), cfg=config(assets=("web",), interval_s=60))
        p.tick()
        self.assertFalse(p.status()["assets"][0]["stale"])
        wall.now += 181
        self.assertTrue(p.status()["assets"][0]["stale"])

    def test_owner_check_now(self):
        p, calls, _, _, _ = poller(outputs(), cfg=None, state="disabled_no_config")
        row = p.check("win")                                     # works with polling off: read-only
        self.assertEqual((row["state"], row["origin"]), ("ok", "owner"))
        self.assertEqual(len(calls), 2)
        with self.assertRaisesRegex(ValueError, "No configured asset"):
            p.check("nope")
        with self.assertRaisesRegex(ValueError, "No health checks"):
            p.check("odd")

    def test_restart_keeps_last_results(self):
        p, _, _, store, _ = poller(outputs(), cfg=config(assets=("web",)))
        p.tick()
        again = health.HealthPoller(runner=None, config_loader=lambda: (None, "disabled_no_config", ""),
                                    assets_loader=lambda: ASSETS, store=store, audit=Ledger())
        self.assertEqual(again.status()["assets"][0]["id"], "web")


class CliTests(unittest.TestCase):
    def test_health_lines_and_exit_codes(self):
        import contextlib, io
        from operations.cli import show_health
        p, _, _, _, _ = poller(outputs(), cfg=config(assets=("web",)))
        p.tick()
        calls = []
        class Client:
            def call(self, method, **fields):
                calls.append((method, fields))
                return p.check(fields["asset"]) if method == "health_check" else p.status()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(show_health(client=Client()), 0)
            self.assertEqual(show_health("win", client=Client()), 0)
        self.assertIn("web", out.getvalue()); self.assertIn("memory 40%", out.getvalue())
        self.assertIn(("health_check", {"asset": "win"}), calls)
        class Broken:
            def call(self, method, **fields): raise ValueError("agent not running")
        with contextlib.redirect_stdout(io.StringIO()) as failed:
            self.assertEqual(show_health(client=Broken()), 2)
        self.assertIn("agent_request_failed", failed.getvalue())


class MultiHostScriptTests(unittest.TestCase):
    """scripts/accept_multi_host.py (requirement 57): planning and timing, without SSH."""
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("accept_multi_host", Path(__file__).parent / "scripts" / "accept_multi_host.py")
        cls.script = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.script)

    def test_ten_read_only_commands_spread_over_hosts(self):
        plan = self.script.plan_commands(["web", "win"], {"win": "Spooler"})
        self.assertEqual(len(plan), 10)
        self.assertEqual(sum(r["parameters"]["asset"] == "web" for r in plan), 5)
        actions = {r["parameters"]["action"] for r in plan}
        self.assertEqual(actions, {"memory.usage", "disk.usage", "ports.listen", "service.status"})
        self.assertTrue(all(r["parameters"]["action"] in READ_ONLY | {"ports.listen"} for r in plan))
        self.assertFalse(any(r["parameters"]["asset"] == "web" and r["parameters"]["action"] == "service.status" for r in plan))
        with self.assertRaises(ValueError):
            self.script.plan_commands(["web"], {})
        registry = ActionRegistry("/srv/work", actor_uid=1000, assets_json=json.dumps({"web": ASSETS["web"], "win": ASSETS["win"]}))
        for request in plan:
            registry.prepare(request["action"], request["parameters"])

    def test_sequential_and_parallel_runs_are_timed(self):
        plan = self.script.plan_commands(["web", "win", "lab"], {})
        def run(request):
            if request["parameters"]["asset"] == "lab" and request["parameters"]["action"] == "disk.usage":
                raise TimeoutError("ssh")
            return SimpleNamespace(status="succeeded", verified=True, reason="", operation_id="op")
        for parallel in (False, True):
            results, wall = self.script.run_all(plan, run, parallel=parallel)
            summary = self.script.report(results, wall)
            self.assertEqual(len(summary["commands"]), 10)
            self.assertFalse(summary["all_verified"])
            failed = [r for r in summary["commands"] if not r["ok"]]
            self.assertTrue(failed and all("TimeoutError" in r["reason"] for r in failed))
            self.assertEqual(summary["latency"]["count"], 10)
        self.assertEqual(self.script.timing_summary([1.0, 2.0, 3.0, 4.0])["p50_s"], 2.5)
        self.assertEqual(self.script.timing_summary([])["count"], 0)

    def test_needs_explicit_opt_in(self):
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.script.main(["--assets", "x", "--host", "a", "--host", "b"]), 3)


if __name__ == "__main__":
    unittest.main()
