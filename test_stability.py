"""Week-1 stability fixes from the 6 Dec 2026 analysis: retention, timeouts and bounded inputs.

Offline only: no process is launched, no network is used and no model is called."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from operations.registry import ActionRegistry
from test_application import MemoryStore


def asset_registry(**changes):
    asset = {"platform": "linux_ssh", "host": "peer.lab", "port": 22, "username": "ops", "expected_uid": 1000,
             "key_path": "/home/owner/.ssh/id", "known_hosts": "/home/owner/.ssh/known_hosts", "python": "/usr/bin/python3"}
    asset.update(changes)
    for key in [k for k, v in asset.items() if v is None]: del asset[key]
    return ActionRegistry("/srv/work", actor_uid=1000, assets_json=json.dumps({"peer": asset}))


class RetentionTests(unittest.TestCase):
    def test_progress_tails_are_retired_with_jobs(self):
        # Item 11: progress rows were never retired; at 1000 every later write failed silently.
        from operations.jobs import Jobs
        store = MemoryStore()
        for n in range(950): store.put("progress", f"p{n}", {"tail": n})
        jobs = Jobs(store, ActionRegistry("/srv/work", actor_uid=1000), 1000, lambda event: None, Mock())
        jobs.preview({"action": "memory.usage", "parameters": {}})
        self.assertLessEqual(store.count("progress"), 500)

    def test_device_transactions_are_pruned_instead_of_stopping_all_changes(self):
        # Item 11: NETCONF, IoT and the development device refused every change after 1000
        # transactions. Old snapshots (restore expires at 300 s) are pruned down to 500.
        from operations._workflow_program import WORKFLOW_PROGRAM
        for module in ("_iot_program", "_netconf_program", "_netconf_config_program"):
            source = Path(__file__).with_name("operations").joinpath(module + ".py").read_text()
            self.assertIn("prune_transactions(transactions)", source, module)
        start = WORKFLOW_PROGRAM.index("def prune_transactions")
        end = WORKFLOW_PROGRAM.index("\ndef ", start + 1)
        namespace = {"os": os, "time": time}
        exec(WORKFLOW_PROGRAM[start:end], namespace)
        with tempfile.TemporaryDirectory() as folder:
            transactions = Path(folder)
            now = time.time()
            for n in range(1000):
                path = transactions / f"{n:04d}.json"
                path.write_text("{}")
                age = 7200 if n < 700 else 60          # 700 old snapshots, 300 recent ones
                os.utime(path, (now - age, now - age))
            namespace["prune_transactions"](transactions)
            left = sorted(p.name for p in transactions.iterdir())
            self.assertEqual(len(left), 500)
            self.assertTrue(all(f"{n:04d}.json" in left for n in range(700, 1000)))   # recent ones kept
            namespace["prune_transactions"](transactions)                              # under 1000: untouched
            self.assertEqual(len(list(transactions.iterdir())), 500)

    def test_remote_peer_retires_replay_ids_and_truncates_before_storing(self):
        source = Path(__file__).with_name("operations").joinpath("remote_peer.py").read_text()
        self.assertIn("store.retire('remote_request'", source)
        self.assertLess(source.index("value[key]=value[key][:8192]"), source.index("store.put('remote_request',operation_id,value"))


class TimeoutTests(unittest.TestCase):
    def test_agentless_workers_keep_one_budget_inside_the_contract(self):
        # Item 12: ssh 60-90 s plus confirming reads ran past the 30 s outer kill.
        from operations._agentless_program import AGENTLESS_CODE
        from operations._windows_program import WINDOWS_CODE
        for code in (AGENTLESS_CODE, WINDOWS_CODE):
            self.assertIn("BUDGET_END = time.monotonic() + (95 if mode == 'apply' else 23)", code)
            self.assertIn("timeout=remaining(timeout)", code)
            self.assertIn("BUDGET_END - 1", code)
            compile(code, "worker", "exec")
        prepared = asset_registry(platform="linux_agentless", systemd_scope="system", python=None, expected_uid=None).prepare(
            "remote.operation", {"asset": "peer", "action": "service.restart", "parameters": {"service": "nginx"}})
        self.assertEqual(prepared.contract.timeout_s, 100)
        self.assertGreater(prepared.contract.timeout_s, 95)          # outer limit above the worker budget
        self.assertLessEqual(prepared.contract.timeout_s, 120)       # supervisor maximum

    def test_timed_out_remote_service_jobs_can_be_reconciled_and_remote_reads_are_reads(self):
        from operations.jobs import Jobs, is_read
        self.assertTrue(is_read({"action": "device.inspect", "parameters": {"asset": "dev"}}))
        self.assertTrue(is_read({"action": "remote.operation", "parameters": {"asset": "peer", "action": "service.status", "parameters": {}}}))
        self.assertFalse(is_read({"action": "remote.operation", "parameters": {"asset": "peer", "action": "service.restart", "parameters": {}}}))
        store = MemoryStore()
        service = Mock(); service.run.return_value = Mock()
        with patch("operations.jobs.asdict", lambda value: {"status": "succeeded"}):
            jobs = Jobs(store, ActionRegistry("/srv/work", actor_uid=1000), 1000, lambda event: service, Mock())
            store.put("job", "j1", {"id": "j1", "state": "review_required", "request": {"action": "remote.operation",
                      "parameters": {"asset": "peer", "action": "service.restart", "parameters": {"service": "nginx.service"}}}})
            row = jobs.reconcile("j1")
        service.run.assert_called_once_with({"action": "remote.operation", "parameters": {"asset": "peer",
                                             "action": "service.status", "parameters": {"service": "nginx.service"}}})
        self.assertIn("unknown", row["reconciliation"]["original_dispatch"])

    def test_chat_client_waits_longer_than_the_agent_can_take(self):
        # Item 13: two 30 s model calls plus a 15+30+15 s device read, against a 40 s client wait.
        from operations.agent import CALL_TIMEOUTS, DEFAULT_CALL_TIMEOUT
        self.assertGreaterEqual(CALL_TIMEOUTS["preview"], 2 * 30 + 15 + 30 + 15)
        self.assertGreaterEqual(CALL_TIMEOUTS["reconcile"], 100)
        self.assertEqual(DEFAULT_CALL_TIMEOUT, 40)


class LabKitTests(unittest.TestCase):
    def test_lab_kit_uses_its_own_bundle_and_no_stale_paths(self):
        # The Nov lab scripts always extracted older tar names and hard-coded /mnt/e and /home/sabih.
        kit = Path(__file__).parent / "scripts" / "lab"
        scripts = {p.name: p.read_text(encoding="utf-8") for p in kit.rglob("*.sh")}
        self.assertEqual(set(scripts), {"deploy.sh", "status.sh", "console-run.sh", "qualify.sh", "uninstall.sh",
                                        "sync-src.sh", "netconf-root-prep.sh", "iot-root-prep.sh", "probe-compile-check.sh",
                                        "lsm-observe-check.sh", "bypass-run.sh", "rules-run.sh", "atomic-run.sh", "resume-after-root.sh",
                                        "priority-run.sh", "root-final.sh", "rules-owner-run.sh", "voice-live-run.sh",
                                        "face-root-setup.sh", "face-console-enroll.sh", "face-qualify.sh", "face-primary.sh",
                                        "face-rehearse.sh", "desktop-root-setup.sh", "start-desktop.sh", "user-switch.sh",
                                        "ingress-observe-check.sh", "ingress-live-trial.sh", "autoblock-console.sh"})
        for name, text in scripts.items():
            self.assertNotIn("\r", text, name)
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            for stale in ("/mnt/e", "/home/sabih", "linxai-trusted-lf.tar", "linxai-trusted-dev.tar", "src-dev"):
                self.assertNotIn(stale, code, (name, stale))
        self.assertIn('"$HERE/linxai-trusted.tar"', scripts["deploy.sh"])
        self.assertIn("for u in linxai-policy linxai-sensor linxai-broker linxai-face", scripts["uninstall.sh"])
        self.assertIn("/etc/linxai/response.json", scripts["uninstall.sh"])
        self.assertIn("pkttyagent --process $$", scripts["console-run.sh"])

    def test_deploy_refuses_a_bundle_others_can_change(self):
        # scp -r from Windows created the bundle folder mode 0707 on the VM (7 Dec 2026). Root
        # must not install from a folder or file anyone else can rewrite after the hash check.
        deploy = (Path(__file__).parent / "scripts" / "lab" / "vm" / "deploy.sh").read_text(encoding="utf-8")
        guard = deploy.index("8#022")
        self.assertIn('"$HERE" "$(dirname "$HERE")" "$HERE"/*.tar "$HERE"/*.sh "$HERE"/BUNDLE.json', deploy)
        self.assertLess(guard, deploy.index("BUNDLE.json mismatch"))
        self.assertLess(guard, deploy.index("tar -xf"))


    def test_root_final_checks_the_probes_before_it_deploys_anything(self):
        vm = Path(__file__).parent / "scripts" / "lab" / "vm"
        text = (vm / "root-final.sh").read_text(encoding="utf-8")
        self.assertIn('H="$(cd "$(dirname "$0")" && pwd)"', text)
        self.assertNotIn("/home/linxai", text)
        check, deploy = text.index("probe-compile-check.sh\" \"$PROBES\""), text.index('bash "$H/deploy.sh"')
        self.assertLess(check, deploy)
        self.assertLess(text.index("LINXAI_CHECK_LOAD=1"), deploy)
        self.assertLess(text.index("tar -xf"), deploy)
        failure = text[check:deploy]
        self.assertIn("NOTHING DEPLOYED", failure)
        self.assertIn("exit 2", failure)
        self.assertNotIn("systemctl", text[:deploy].replace("running services", ""))      # the pre-check never touches a unit
        self.assertLess(text.index("systemctl enable"), text.index("=== 6 final"))
        self.assertIn("LINXAI_CHECK_LOAD", (vm / "probe-compile-check.sh").read_text(encoding="utf-8"))

class KernelCostTests(unittest.TestCase):
    # Requirement 44: in-kernel probe cost from bpftool run_cnt/run_time_ns, as a share of CPU.
    def test_cost_counts_only_daemon_programs_present_in_both_snapshots(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("bench_ebpf_kernel", Path(__file__).parent / "scripts" / "bench_ebpf_kernel.py")
        bench = importlib.util.module_from_spec(spec); spec.loader.exec_module(bench)
        pids = {100: "linxai-sensor.service", 200: "linxai-policy.service"}
        listing = [
            {"id": 1, "name": "syscall__execve", "type": "kprobe", "pids": [{"pid": 100}], "run_cnt": 10, "run_time_ns": 5000},
            {"id": 2, "name": "socket_connect", "type": "lsm", "pids": [{"pid": 200}], "run_cnt": 4, "run_time_ns": 800},
            {"id": 3, "name": "other_tool", "type": "kprobe", "pids": [{"pid": 999}], "run_cnt": 50, "run_time_ns": 99999},
        ]
        before = bench.select_programs(listing, pids)
        self.assertEqual(sorted(before), [1, 2])                         # another tool's program is not ours
        after = {1: dict(before[1], run_cnt=1010, run_time_ns=505000), 2: dict(before[2], run_cnt=104, run_time_ns=20800),
                 4: {"name": "new", "type": "kprobe", "unit": "linxai-sensor.service", "run_cnt": 5, "run_time_ns": 10**9}}
        result = bench.cost(before, after, wall_s=10, cpus=2)
        self.assertEqual(result["runs"], 1100)
        self.assertEqual(result["run_time_ns"], 520000)                  # program 4 loaded mid-window is excluded
        self.assertAlmostEqual(result["share_of_cpu_capacity_pct"], 100 * 520000 / 20e9, places=4)
        self.assertEqual(result["ns_per_run"], round(520000 / 1100, 1))
        self.assertEqual({row["id"]: row["ns_per_run"] for row in result["programs"]}, {1: 500.0, 2: 200.0})

    def test_programs_are_attributed_from_fdinfo_when_bpftool_has_no_pids(self):
        # VM 7 Dec 2026: Ubuntu's bpftool lists no "pids", so the benchmark stopped. The kernel's
        # /proc/<pid>/fdinfo names the program id of every BPF program or link descriptor.
        import importlib.util, tempfile
        spec = importlib.util.spec_from_file_location("bench_ebpf_kernel", Path(__file__).parent / "scripts" / "bench_ebpf_kernel.py")
        bench = importlib.util.module_from_spec(spec); spec.loader.exec_module(bench)
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp)
            for pid, files in {100: {"3": "pos:\t0\nflags:\t02000002\nprog_type:\t2\nprog_id:\t41\n", "4": "pos:\t0\n"},
                               200: {"7": "link_type:\ttracing\nlink_id:\t9\nprog_tag:\tab\nprog_id:\t52\n"}}.items():
                (proc / str(pid) / "fdinfo").mkdir(parents=True)
                for fd, text in files.items():
                    (proc / str(pid) / "fdinfo" / fd).write_text(text)
            pids = {100: "linxai-sensor.service", 200: "linxai-policy.service", 300: "gone.service"}
            owners = bench.fdinfo_owners(pids, proc)
        self.assertEqual(owners, {41: "linxai-sensor.service", 52: "linxai-policy.service"})
        listing = [{"id": 41, "name": "kprobe_exec", "type": "kprobe", "run_cnt": 1, "run_time_ns": 2},
                   {"id": 52, "name": "socket_connect", "type": "lsm", "run_cnt": 3, "run_time_ns": 4},
                   {"id": 77, "name": "other_tool", "type": "kprobe", "run_cnt": 5, "run_time_ns": 6}]
        chosen = bench.select_programs(listing, pids, owners)
        self.assertEqual({k: v["unit"] for k, v in chosen.items()}, {41: "linxai-sensor.service", 52: "linxai-policy.service"})

    def test_benchmark_is_opt_in_root_only_and_restores_the_sysctl(self):
        source = (Path(__file__).parent / "scripts" / "bench_ebpf_kernel.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("LINXAI_TEST_KERNEL") != "1"', source)
        self.assertIn("os.geteuid() != 0", source)
        self.assertIn("finally:\n        SYSCTL.write_text(original)", source)


class IntentLabelEvalTests(unittest.TestCase):
    # Requirement 3: at least 30 intent categories, scored per label.
    def load(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("eval_intents", Path(__file__).parent / "scripts" / "eval_intents.py")
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        return module

    def test_corpus_covers_at_least_thirty_schema_labels(self):
        from ai.plan_schema import SUPPORTED_INTENTS
        evaluation = self.load()
        self.assertGreaterEqual(len(evaluation.LABELLED), 30)
        self.assertLessEqual(set(evaluation.LABELLED), SUPPORTED_INTENTS)
        self.assertTrue(all(len(texts) >= 3 for texts in evaluation.LABELLED.values()))

    def test_scoring_reports_per_label_accuracy_and_confusions(self):
        evaluation = self.load()
        rows = [{"expected": "disk_usage", "got": "disk_usage", "route": "fast_path"},
                {"expected": "disk_usage", "got": "memory_usage", "route": "model"},
                {"expected": "kernel_info", "got": "kernel_info", "route": "model"}]
        summary = evaluation.score_labels(rows)
        self.assertEqual(summary["accuracy_pct"], 66.7)
        self.assertEqual(summary["per_label"]["disk_usage"]["accuracy_pct"], 50.0)
        self.assertEqual(summary["labels_below_67_pct"], ["disk_usage"])
        self.assertEqual(summary["top_confusions"], [{"expected": "disk_usage", "got": "memory_usage", "count": 1}])

    def test_classification_uses_the_fast_path_before_the_model(self):
        evaluation = self.load()
        class Model:
            calls = 0
            def generate(self, text, context):
                Model.calls += 1
                return {"intent": "kernel_info", "target": "", "command": ""}
        self.assertEqual(evaluation.classify("disk usage", Model()), ("disk_usage", "fast_path"))
        self.assertEqual(Model.calls, 0)
        self.assertEqual(evaluation.classify("which kernel do i have", Model())[1], "model")


class BoundedInputTests(unittest.TestCase):
    def test_model_request_drops_oldest_history_to_stay_under_the_cap(self):
        # Item 14: long earlier turns pushed every later request over the 64 KiB cap.
        from ai.local_planner import OllamaPlanner, REQUEST_BUDGET
        sent = []
        def chat(body, **_):
            sent.append(body)
            return {"message": {"content": '{"intent": "unknown", "target": "", "port": ""}'}}   # a readable answer (planner H-1)
        context = [{"text": "é" * 4096, "plan": {"n": n, "pad": "x" * 8000}} for n in range(5)]
        with patch("ai.local_planner.chat", chat):
            OllamaPlanner().generate("restart nginx", context)
        body = sent[0]
        self.assertLessEqual(len(json.dumps({**body, "keep_alive": "30m"}).encode()), REQUEST_BUDGET)
        self.assertEqual(body["messages"][-1]["content"], "restart nginx")
        plans = [json.loads(m["content"])["n"] for m in body["messages"] if m["role"] == "assistant"]
        self.assertTrue(plans and plans == sorted(plans) and plans[-1] == 4)      # newest turns kept
        with patch("ai.local_planner.chat", chat):
            OllamaPlanner().generate("ü" * 20000, [])
        self.assertLessEqual(len(json.dumps({**sent[-1], "keep_alive": "30m"}).encode()), REQUEST_BUDGET)

    def test_follow_ups_use_only_jobs_the_owner_confirmed(self):
        # Item 16: "do it again" could repeat an unconfirmed preview or an automatic response job.
        from operations.agent import follow_up_history
        rows = [{"state": "preview", "request": {"action": "service.stop"}},
                {"state": "succeeded", "interactive": False, "request": {"action": "response.network.block"}},
                {"state": "cancelled", "request": {"action": "service.restart"}},
                {"state": "failed", "request": {"action": "service.status"}},
                {"state": "succeeded", "request": {"action": "memory.usage"}}]
        history = follow_up_history(rows)                       # rows are newest first
        self.assertNotIn("response.network.block", [turn["request"]["action"] for turn in history])   # automatic: never
        confirmed = [turn["request"]["action"] for turn in history if turn["confirmed"]]
        self.assertEqual(confirmed, ["memory.usage", "service.status"])
        from ai.local_planner import follow_up
        # "again" repeats only what the owner confirmed, even though newer previews exist.
        self.assertEqual(follow_up("do it again", [{**t, "request": {**t["request"], "parameters": {}}} for t in history]),
                         {"action": "service.status", "parameters": {}})

    def test_missing_ssh_asset_fields_are_invalid_parameters(self):
        for missing in ("python", "expected_uid"):
            with self.assertRaises(ValueError, msg=missing) as caught:
                asset_registry(**{missing: None}).prepare("remote.operation", {"asset": "peer", "action": "memory.usage", "parameters": {}})
            self.assertNotIsInstance(caught.exception, KeyError)

    def test_discover_default_state_is_where_the_agent_reads(self):
        source = Path(__file__).with_name("scripts").joinpath("discover.py").read_text()
        self.assertNotIn("~/.linxai/discovery \\", source)
        self.assertIn('parser.add_argument("--state", default="~/.linxai")', source)


if __name__ == "__main__":
    unittest.main()
