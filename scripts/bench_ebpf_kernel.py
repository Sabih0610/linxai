"""In-kernel cost of the LINxAI eBPF programs (requirement 44, target <= 2 % CPU).

bench_resources.py measures the sensor's user-space CPU; the probe code itself runs inside
the traced tasks and is invisible there. The kernel can count it: with the sysctl
kernel.bpf_stats_enabled=1, `bpftool prog show --json` reports run_cnt and run_time_ns for
every program. This script:

1. records the sysctl, enables it for the measurement only, and always restores it;
2. snapshots the programs owned by the running linxai-sensor and linxai-policy daemons;
3. runs an idle window, then a workload window that fires every hook (exec, connect, open);
4. snapshots again and reports, per window, probe time as a share of total CPU capacity
   (all CPUs x wall time) and nanoseconds per program invocation.

Lab VM only, as root, with the daemons deployed (docs/VM_LAB.md "Lab kit"):
    sudo LINXAI_TEST_KERNEL=1 python3 -I -B scripts/bench_ebpf_kernel.py --out runs/ebpf-kernel.json
Nothing is installed; the only change is the stats sysctl, restored on exit.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

SYSCTL = Path("/proc/sys/kernel/bpf_stats_enabled")
UNITS = ("linxai-sensor.service", "linxai-policy.service")
BPFTOOL = ("/usr/sbin/bpftool", "/usr/bin/bpftool")


def daemon_pids(units=UNITS):
    pids = {}
    for unit in units:
        out = subprocess.run(["/usr/bin/systemctl", "show", "-p", "MainPID", "--value", unit],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        if out.isdigit() and int(out) > 0:
            pids[int(out)] = unit
    return pids


def snapshot(pids):
    """{prog id: {name, type, unit, run_cnt, run_time_ns}} for programs held by the daemons."""
    tool = next((path for path in BPFTOOL if os.path.exists(path)), None)
    if tool is None:
        raise RuntimeError("bpftool not found")
    programs = json.loads(subprocess.run([tool, "prog", "show", "--json"], capture_output=True, text=True,
                                         timeout=30, check=True).stdout)
    chosen = select_programs(programs, pids, fdinfo_owners(pids))
    if not chosen:
        raise RuntimeError("no BPF programs held by the daemons were found (bpftool pids or /proc fdinfo)")
    return chosen


def fdinfo_owners(pids, proc=Path("/proc")):
    """{prog id: unit} from the daemons' open BPF program/link file descriptors.

    VM 7 Dec 2026: Ubuntu's bpftool (linux-tools 6.8) is built without the pid iterator, so
    `prog show` has no "pids". The kernel lists `prog_id:` in /proc/<pid>/fdinfo/<fd> for every
    BPF program and link descriptor, which is enough to attribute the daemon's programs."""
    owners = {}
    for pid, unit in pids.items():
        try:
            entries = list((proc / str(pid) / "fdinfo").iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                text = entry.read_text()
            except OSError:
                continue                  # descriptor closed while reading
            for line in text.splitlines():
                key, _, value = line.partition(":")
                if key.strip() == "prog_id" and value.strip().isdigit():
                    owners.setdefault(int(value.strip()), unit)
    return owners


def select_programs(programs, pids, owners_by_id=None):
    chosen = {}
    for program in programs:
        owners = [pids[p["pid"]] for p in program.get("pids", []) if p.get("pid") in pids]
        if not owners and (owners_by_id or {}).get(program.get("id")):
            owners = [owners_by_id[program["id"]]]
        if owners:
            chosen[program["id"]] = {"name": program.get("name", ""), "type": program.get("type", ""), "unit": owners[0],
                                     "run_cnt": int(program.get("run_cnt", 0)), "run_time_ns": int(program.get("run_time_ns", 0))}
    return chosen


SENSOR_UNIT = "linxai-sensor.service"
SENSOR_KPROBES = ("trace_execve", "trace_connect", "trace_tcp_connect")


def missing_sensor_programs(programs):
    """Sensor hooks absent from a snapshot. RB-08: on 8 Dec 2026 the sensor had restarted seconds
    before the run, the openat tracepoint (its busiest program) loaded after the first snapshot,
    and the idle figure left it out. The measurement now refuses to start without every hook."""
    ours = [p for p in programs.values() if p.get("unit") == SENSOR_UNIT]
    names = {p.get("name", "") for p in ours}
    missing = [name for name in SENSOR_KPROBES if name not in names]
    if not any(p.get("type") == "tracepoint" for p in ours):
        missing.append("openat tracepoint")
    return missing


def settle(pids, snap=None, pause=2.0, tries=30, sleep=time.sleep):
    """A snapshot taken once the daemons' program set has stopped changing and is complete."""
    snap = snap or snapshot
    previous = snap(pids)
    for _ in range(tries):
        sleep(pause)
        current = snap(pids)
        if set(current) == set(previous) and not missing_sensor_programs(current):
            return current
        previous = current
    missing = missing_sensor_programs(previous)
    raise RuntimeError("the daemons' BPF programs are not all loaded and stable"
                       + (": missing " + ", ".join(missing) if missing else " (a service is restarting?)"))


def cost(before, after, wall_s, cpus):
    """Probe time between two snapshots as a share of CPU capacity, plus per-call cost."""
    rows, total_ns, total_runs, appeared = [], 0, 0, []
    for prog_id, end in sorted(after.items()):
        start = before.get(prog_id)
        if start is None:
            appeared.append(end["name"])   # loaded mid-window (daemon restart): not comparable
            continue
        runs, ns = end["run_cnt"] - start["run_cnt"], end["run_time_ns"] - start["run_time_ns"]
        if runs < 0 or ns < 0:
            continue
        total_ns += ns
        total_runs += runs
        rows.append({"id": prog_id, "name": end["name"], "type": end["type"], "unit": end["unit"], "runs": runs,
                     "run_time_ns": ns, "ns_per_run": round(ns / runs, 1) if runs else None})
    capacity_ns = wall_s * cpus * 1e9
    gone = [start["name"] for prog_id, start in sorted(before.items()) if prog_id not in after]
    return {"wall_s": round(wall_s, 3), "cpus": cpus, "programs": rows, "runs": total_runs, "run_time_ns": total_ns,
            "programs_appeared": appeared, "programs_gone": gone, "like_for_like": not appeared and not gone,
            "share_of_cpu_capacity_pct": round(100 * total_ns / capacity_ns, 4) if capacity_ns else None,
            "ns_per_run": round(total_ns / total_runs, 1) if total_runs else None}


def workload(seconds):
    """Fire the exec, connect and openat hooks repeatedly; return how many of each ran."""
    server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(256)
    port, counts, end = server.getsockname()[1], {"exec": 0, "connect": 0, "open": 0}, time.monotonic() + seconds
    try:
        while time.monotonic() < end:
            subprocess.run(["/bin/true"], check=False); counts["exec"] += 1
            with socket.create_connection(("127.0.0.1", port), timeout=1): counts["connect"] += 1
            server.accept()[0].close()
            with open("/etc/hostname", "rb"): counts["open"] += 1
    finally:
        server.close()
    return counts


def measure(window_s=30):
    pids = daemon_pids()
    if not pids:
        raise RuntimeError("linxai-sensor/linxai-policy are not running (deploy the lab bundle first)")
    cpus = os.cpu_count() or 1
    result = {"kernel": os.uname().release, "cpus": cpus, "daemons": sorted(set(pids.values()))}
    first = settle(pids); start = time.monotonic(); time.sleep(window_s)
    idle = snapshot(pids); result["idle"] = cost(first, idle, time.monotonic() - start, cpus)
    start = time.monotonic(); result["workload_events"] = workload(window_s)
    busy = snapshot(pids); result["workload"] = cost(idle, busy, time.monotonic() - start, cpus)
    worst = max(result["idle"]["share_of_cpu_capacity_pct"] or 0, result["workload"]["share_of_cpu_capacity_pct"] or 0)
    result["target_pct"], result["within_target"] = 2.0, worst <= 2.0
    # Both windows must cover the same, complete set of programs, or the figures are not comparable.
    result["like_for_like"] = result["idle"]["like_for_like"] and result["workload"]["like_for_like"]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="ebpf-kernel-cost.json")
    parser.add_argument("--window", type=int, default=30, help="seconds per window (idle, then workload)")
    args = parser.parse_args(argv)
    if os.environ.get("LINXAI_TEST_KERNEL") != "1":
        print("Opt-in only: set LINXAI_TEST_KERNEL=1 on the lab VM"); return 2
    if os.geteuid() != 0:
        print("Run as root: the stats sysctl and bpftool need it"); return 2
    original = SYSCTL.read_text().strip()
    try:
        SYSCTL.write_text("1")
        result = measure(max(5, min(args.window, 600)))
    finally:
        SYSCTL.write_text(original)          # always restore the owner's setting
    result["bpf_stats_enabled_restored_to"] = original
    Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True))
    print(json.dumps({k: result[k] for k in ("kernel", "within_target", "like_for_like")} |
                     {w: result[w]["share_of_cpu_capacity_pct"] for w in ("idle", "workload")}, sort_keys=True))
    if not result["like_for_like"]:
        print("NOT COMPARABLE: a daemon's programs changed during a window; run again when the services are stable")
    return 0 if result["within_target"] and result["like_for_like"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
