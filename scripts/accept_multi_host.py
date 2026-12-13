"""Multi-server acceptance (original requirement 57): time 10 typed commands across 2+ real hosts.

Ordinary owner. `--assets` is the private assets JSON; name two or more configured hosts
(`linux_ssh`, `linux_agentless` or `windows_agentless`) with `--host`, ideally separate machines
(for example the lab VM and the Windows PC, or the VM and the WSL instance). Every command is a
read-only typed `remote.operation` through the ordinary operation service, so it gets the same
validation, pinned-SSH checks, postconditions and audit records as an owner's request.

The run does the 10 commands one after another, then the same 10 at once (one thread per
command), and records each command's wall time, the totals and the p50/p95/max latencies.
It never changes a target.

    LINXAI_TEST_MULTIHOST_LAB=1 python3 -B scripts/accept_multi_host.py --assets ~/.linxai/assets.json \\
        --host vm --host winpc --service vm=ssh --service winpc=Spooler --out multi-host.json
"""
import argparse
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
HOSTS = frozenset({"linux_ssh", "linux_agentless", "windows_agentless"})
COMMANDS = 10


def plan_commands(hosts, services, count=COMMANDS):
    """`count` read-only requests, round-robin over the hosts and over four read actions."""
    if len(hosts) < 2:
        raise ValueError("at least two hosts are needed")
    plan, per_host = [], {name: 0 for name in hosts}
    for index in range(count):
        name = hosts[index % len(hosts)]
        turn = per_host[name]
        per_host[name] += 1
        choices = [("memory.usage", {}), ("disk.usage", {}), ("ports.listen", {"port": 22})]
        if services.get(name):
            choices.append(("service.status", {"service": services[name]}))
        action, parameters = choices[turn % len(choices)]
        plan.append({"action": "remote.operation", "parameters": {"asset": name, "action": action, "parameters": parameters}})
    return plan


def timing_summary(seconds):
    ordered = sorted(seconds)
    if not ordered:
        return {"count": 0}
    p95 = ordered[min(len(ordered) - 1, max(0, round(0.95 * len(ordered)) - 1))]
    return {"count": len(ordered), "total_s": round(sum(ordered), 3), "p50_s": round(statistics.median(ordered), 3),
            "p95_s": round(p95, 3), "max_s": round(ordered[-1], 3), "min_s": round(ordered[0], 3)}


def run_all(plan, run, parallel=False, clock=time.monotonic):
    """[(request, result, seconds)] in plan order; `parallel` starts one thread per command."""
    results = [None] * len(plan)
    def one(index):
        began = clock()
        try:
            result = run(plan[index])
        except Exception as exc:                       # a crashed command is a failed command
            result = exc
        results[index] = (plan[index], result, clock() - began)
    began = clock()
    if parallel:
        threads = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(len(plan))]
        for thread in threads: thread.start()
        for thread in threads: thread.join(300)
    else:
        for index in range(len(plan)):
            one(index)
    return results, clock() - began


def ok(result):
    return not isinstance(result, Exception) and result.status == "succeeded" and result.verified is True


def report(results, wall_s):
    rows = []
    for request, result, seconds in results:
        nested = request["parameters"]
        rows.append({"asset": nested["asset"], "action": nested["action"], "ok": ok(result), "seconds": round(seconds, 3),
                     "operation_id": getattr(result, "operation_id", ""),
                     "reason": "" if ok(result) else (f"{type(result).__name__}: {result}" if isinstance(result, Exception)
                                                      else str(result.reason or result.status))[:200]})
    return {"commands": rows, "wall_s": round(wall_s, 3), "latency": timing_summary([r["seconds"] for r in rows]),
            "all_verified": all(r["ok"] for r in rows) and len(rows) == COMMANDS}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--assets", required=True)
    parser.add_argument("--host", action="append", required=True, help="configured host asset; give two or more")
    parser.add_argument("--service", action="append", default=[], help="NAME=service to include service.status")
    parser.add_argument("--out", default="multi-host-acceptance.json")
    args = parser.parse_args(argv)
    if os.environ.get("LINXAI_TEST_MULTIHOST_LAB") != "1":
        print("PENDING: opt in with LINXAI_TEST_MULTIHOST_LAB=1 against lab hosts"); return 3
    from operations.audit import JsonlAudit
    from operations.registry import ActionRegistry
    from operations.service import LocalPolicy, OperationService
    from operations.workflows import WorkflowSystem
    assets = json.loads(Path(args.assets).read_text())
    hosts = list(dict.fromkeys(args.host))
    for name in hosts:
        if not isinstance(assets.get(name), dict) or assets[name].get("platform") not in HOSTS:
            parser.error(f"{name} is not a configured host asset ({', '.join(sorted(HOSTS))})")
    services = dict(item.split("=", 1) for item in args.service if "=" in item)
    targets = {name: {"platform": assets[name]["platform"], "host": assets[name]["host"], "port": assets[name]["port"]} for name in hosts}
    distinct = len({(t["host"], t["port"]) for t in targets.values()}) == len(targets)
    plan = plan_commands(hosts, services)
    uid = os.getuid()
    with tempfile.TemporaryDirectory(prefix="linxai-multihost-", dir=Path.home()) as temp:
        os.chmod(temp, 0o700)
        registry = ActionRegistry(temp, actor_uid=uid, assets_json=json.dumps({n: assets[n] for n in hosts}))
        service = OperationService(registry, WorkflowSystem(), LocalPolicy(uid), JsonlAudit(Path(temp) / "audit.jsonl"))
        sequential = report(*run_all(plan, service.run))
        concurrent = report(*run_all(plan, service.run, parallel=True))
    passed = distinct and sequential["all_verified"] and concurrent["all_verified"]
    value = {"requirement": 57, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "hosts": targets,
             "distinct_endpoints": distinct, "sequential": sequential, "concurrent": concurrent,
             "result": "PASS" if passed else "FAIL",
             "note": "Distinct endpoints do not by themselves prove separate machines; record which machines these were."}
    Path(args.out).write_text(json.dumps(value, indent=2) + "\n")
    for label, part in (("sequential", sequential), ("concurrent", concurrent)):
        print(f"{label}: {sum(r['ok'] for r in part['commands'])}/{len(part['commands'])} verified, "
              f"wall {part['wall_s']} s, p50 {part['latency'].get('p50_s')} s, p95 {part['latency'].get('p95_s')} s")
    print(value["result"], "->", args.out)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
