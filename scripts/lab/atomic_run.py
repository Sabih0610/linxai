"""Run the hand-reviewed Atomic Red Team allow-list as the ORDINARY user and measure which tests LINxAI detected.

Called by scripts/lab/vm/atomic-run.sh (which refuses to start unless the root sensor and the monitor are active).
    python3 -B scripts/lab/atomic_run.py --list                       # print the allow-list and exact commands, run nothing
    python3 -B scripts/lab/atomic_run.py --out-dir RUNS [--settle 6]   # run, then write atomic-run-<stamp>.json and .md

Each test: a private 0700 directory made with mktemp -d under /tmp (the private HOME is inside it), an optional setup,
the test command as `sh -c` / `bash -c` with stdin and output discarded and a timeout, the cleanup command, then the
private directory is removed and the test's process group is killed (only the group this script started). After a settle
delay the incident store of the monitor (~/.linxai/security.sqlite) is read. A test counts as DETECTED only if an incident
in its window is attributable to it: its process tree (the incident's pid or lineage contains a pid this script started)
its private directory name in the incident's target or captured command line, or a direct-child (ppid) relation to a shell it started. Anything else in the window is listed as "unattributed" and is
never counted. No network, no root, nothing installed, nothing outside the private directory is written.
"""
import argparse
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))
import atomic_select as select


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def argv_for(test, script):
    return ["/bin/bash" if test["executor"] == "bash" else "/bin/sh", "-c", script]


def environment(work):
    return {"HOME": f"{work}/home", "ATOMIC_WORK": work, "TMPDIR": work, "PATH": "/usr/local/bin:/usr/bin:/bin",
            "SHELL": "/bin/bash", "LANG": "C.UTF-8", "USER": os.environ.get("USER", "linxai"), "LOGNAME": os.environ.get("USER", "linxai")}


def run_script(test, script, work, pids, timeout):
    """(exit code or None, timed_out). Output is discarded: it can hold environment values."""
    child = subprocess.Popen(argv_for(test, script), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             cwd=work, env=environment(work), start_new_session=True)
    pids.add(child.pid)
    try:
        code, timed_out = child.wait(timeout), False
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        code = child.wait()
    try:                                   # background children of this group only (the pgid is the pid we started)
        os.killpg(child.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return code, timed_out


def monitor_status(store_path):
    from operations.store import Store
    store = Store(store_path)
    try:
        status = store.get("monitor", "status") or {}
    finally:
        store.close()
    loss = status.get("loss") or {}
    return {"state": status.get("state"), "age_s": round(time.time() - status.get("updated", 0), 1), "events": status.get("events"),
            "incidents": status.get("incidents"), "invalid": status.get("invalid"), "gaps": status.get("gaps"),
            "suppressed": status.get("suppressed"), "loss": {k: loss.get(k) for k in ("total", "kernel_lost", "queue_dropped", "buffer_evicted")},
            "health": (status.get("health") or {}).get("state")}


def unit(args):
    out = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=15).stdout.strip()
    return out


def health():
    props = [arg for name in ("ActiveState", "NRestarts", "ActiveEnterTimestamp") for arg in ("-p", name)]     # one -p per property
    show = lambda extra, name: dict(line.split("=", 1) for line in unit([*extra, "show", name, *props]).splitlines() if "=" in line)
    return {"sensor": show([], "linxai-sensor"), "policy": show([], "linxai-policy"), "broker": show([], "linxai-broker"),
            "monitor_unit": show(["--user"], "linxai-monitor-lab"), "agent_unit": show(["--user"], "linxai-agent-lab")}


def print_plan(plan, dropped):
    for t in plan:
        env = environment("<WORK>")
        print(f"== {t['id']}  {t['name']}\n   guid {t['guid']}  executor {t['executor']}  timeout {t['timeout_s']} s\n   why: {t['reason']}")
        print(f"   run as: {' '.join(argv_for(t, '<script>')[:2])} -c  (cwd <WORK> = mktemp -d /tmp/linxai-atomic.XXXXXX, HOME <WORK>/home, stdin and output discarded)")
        if t.get("setup"):
            print("   setup:\n" + "\n".join("      " + ln for ln in t["setup"].splitlines()))
        print("   command:\n" + "\n".join("      " + ln for ln in t["command"].rstrip().splitlines()))
        if t["cleanup"].strip():
            print("   cleanup:\n" + "\n".join("      " + ln for ln in t["cleanup"].rstrip().splitlines()))
    print(f"{len(plan)} tests on the allow-list; {len(dropped)} allow-list entries dropped (changed upstream or failing the screen)")
    for d in dropped:
        print("   dropped:", json.dumps(d))


def attributable(base, incident, pids, marker, started):
    """The coverage runner's attribution (pid or process lineage, or the private directory in the incident's target) plus two
    more signals that name THIS test and nothing else: the incident's process is a direct child (ppid) of a shell this script
    started, or its captured command line names the test's private directory (a short-lived `rm` has no lineage left)."""
    if incident.get("created", 0) < started:
        return False
    if base(incident, pids, marker, set(), started):
        return True
    evidence = incident.get("evidence") or {}
    if evidence.get("ppid") in pids:
        return True
    args = (evidence.get("cmdline") or {}).get("args") or []
    return bool(marker) and any(marker in str(arg) for arg in args)


def split_window(window, attributed, pids, marker, started):
    """(incidents attributable to this test, summaries of the other incidents in its window). Only the first count as detection."""
    mine = [r for r in window if attributable(attributed, r, pids, marker, started)]
    mine_ids = {r.get("id") for r in mine}
    other = [{"rule": r.get("rule"), "id": r.get("id"), "created": round(r.get("created", 0) - started, 1)}
             for r in window if r.get("id") not in mine_ids]
    return mine, other


def markdown(report):
    s = report["summary"]
    lines = ["# Atomic Red Team coverage (ordinary-user allow-list)", "",
             f"Atomics commit: `{report['meta'].get('atomics_commit')}`. Started {report['meta']['started_iso']}. Host kernel {report['meta'].get('kernel')}.", "",
             f"**{s['executed']} executed, {s['detected']} detected, {s['not_detected']} not detected, {s['not_executed']} not executed** "
             f"({s['allowlist']} on the allow-list). Unattributed incidents during the run: {s['unattributed_incidents']} (not counted).", "",
             "| Technique | Test | Executed | Exit | Detected | Rules (attributed incidents) |", "| --- | --- | --- | --- | --- | --- |"]
    for r in report["results"]:
        name = r["name"].replace("|", "\\|")
        lines.append(f"| {r['technique']} | {name} | {'y' if r['executed'] else 'n'} | {r['exit_code'] if r['executed'] else '-'}"
                     f"{' (timeout)' if r.get('timed_out') else ''} | {'DETECTED' if r['detected'] else 'not detected'} | "
                     f"{', '.join(r['rules']) if r['rules'] else '-'} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--atomics", default=str(Path.home() / "linxai-lab" / "atomic-red-team" / "atomics"))
    p.add_argument("--allowlist", default=str(select.ALLOWLIST))
    p.add_argument("--state", default=str(Path.home() / ".linxai"))
    p.add_argument("--out-dir", default=".")
    p.add_argument("--settle", type=float, default=6.0, help="seconds to wait after a test before reading incidents")
    p.add_argument("--only", action="append", default=[], help="run only this test id (e.g. T1033-2); repeatable")
    p.add_argument("--list", "--dry-run", dest="list", action="store_true", help="print the allow-list and exact commands; run nothing")
    args = p.parse_args(argv)
    tests, problems = select.read_tests(args.atomics)
    plan, dropped = select.build_plan(tests, select.load_allowlist(args.allowlist))
    if args.only:
        plan = [t for t in plan if t["id"] in args.only]
    if args.list:
        print_plan(plan, dropped)
        return 0
    if os.getuid() == 0:
        print("run as the ordinary user, not root")
        return 1
    if not plan:
        print("nothing on the allow-list could be resolved; nothing was run")
        return 1
    store_path = Path(args.state) / "security.sqlite"
    before = monitor_status(store_path)
    if before["state"] != "ready" or before["age_s"] >= 15:
        print(f"the monitor is not ready and fresh (state {before['state']}, age {before['age_s']} s); nothing was run")
        return 1
    coverage = _load(HERE / "attack_coverage.py", "attack_coverage")
    accept = _load(ROOT / "scripts" / "accept_detection.py", "accept_detection")
    commit = ""
    try:
        commit = subprocess.run(["git", "-C", str(Path(args.atomics).parent), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        pass
    started = time.time()
    report = {"meta": {"atomics_commit": commit, "started": started, "started_iso": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
                       "kernel": os.uname().release, "settle_s": args.settle, "state_dir": args.state,
                       "monitor_before": before, "health_before": health(), "dropped": dropped, "unreadable_atomics_files": problems},
              "results": []}
    all_unattributed = {}
    for test in plan:
        work = tempfile.mkdtemp(prefix="linxai-atomic.", dir="/tmp")           # mktemp -d: private, mode 0700
        os.makedirs(os.path.join(work, "home"))
        pids, row = set(), {"id": test["id"], "technique": test["technique"], "name": test["name"], "guid": test["guid"],
                            "executed": False, "exit_code": None, "timed_out": False, "setup_exit": None, "cleanup_exit": None}
        t0 = time.time()
        try:
            if test.get("setup"):
                row["setup_exit"], _ = run_script(test, test["setup"], work, pids, 20)
            row["exit_code"], row["timed_out"] = run_script(test, test["command"], work, pids, test["timeout_s"])
            row["executed"] = True
            if test["cleanup"].strip():
                row["cleanup_exit"], _ = run_script(test, test["cleanup"], work, pids, 20)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        t1 = time.time()
        time.sleep(args.settle)
        marker = os.path.basename(work)
        window = [r for r in accept.incidents_since(store_path, t0, slack=0)]
        mine, other = split_window(window, coverage.attributed, pids, marker, t0)
        for o in other:
            all_unattributed[o["id"]] = o["rule"]
        row.update(started=round(t0, 2), run_seconds=round(t1 - t0, 2), detected=bool(mine), rules=sorted({r["rule"] for r in mine}),
                   incident_ids=sorted(str(r.get("id")) for r in mine), unattributed_in_window=other)
        report["results"].append(row)
        print(f"{test['id']:<14} exit={row['exit_code']!s:<5} {'DETECTED ' + ','.join(row['rules']) if row['detected'] else 'not detected'}"
              f"{'  +' + str(len(other)) + ' unattributed' if other else ''}", flush=True)
    time.sleep(args.settle)
    report["meta"].update(monitor_after=monitor_status(store_path), health_after=health(), finished=time.time())
    results = report["results"]
    report["summary"] = {"allowlist": len(plan) + len(dropped), "planned": len(plan), "executed": sum(r["executed"] for r in results),
                         "not_executed": sum(not r["executed"] for r in results) + len(dropped), "detected": sum(r["detected"] for r in results),
                         "not_detected": sum(r["executed"] and not r["detected"] for r in results),
                         "unattributed_incidents": len(all_unattributed), "unattributed_rules": sorted(set(all_unattributed.values()))}
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (out / f"atomic-run-{stamp}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    (out / f"atomic-run-{stamp}.md").write_text(markdown(report), encoding="utf-8")
    print(json.dumps(report["summary"]))
    print(f"result files: {out}/atomic-run-{stamp}.json and .md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
