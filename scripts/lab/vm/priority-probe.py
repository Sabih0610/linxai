#!/usr/bin/env python3
"""Monitor detection latency for one kind of probe event, as the ordinary user (no root, no network).

    python3 -B priority-probe.py LABEL N SPACING_S OUT.json

Each trial copies /bin/true to a new file under a private directory in /tmp and runs it once. That is a
`temporary_executable_attempt` for the sensor and the monitor. The latency is read afterwards from the stored incident:
    total_s   = incident["created"] (monitor clock, CLOCK_REALTIME)  minus  time.time() taken just before the exec
    kernel_s  = incident["created"] minus the kernel event time (evidence.monotonic_ns converted with a realtime/monotonic offset
                read in this process), so it excludes the time this script needed to get from time.time() to the exec
A trial with no incident within WAIT_S (default 90, argument 5) after the last probe is recorded as null (not detected in time).
Nothing is written outside the private directory, which is removed at the end. The security database is opened read-only.
"""
import json, os, shutil, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path

WAIT_S = 90.0


def incidents_since(db, since):
    con = sqlite3.connect("file:" + str(db) + "?mode=ro", uri=True, timeout=30)
    try:
        rows = con.execute("select body from records where kind='incident' and updated >= ? order by updated", (since - 5,)).fetchall()
    finally:
        con.close()
    out = []
    for (body,) in rows:
        try:
            out.append(json.loads(body))
        except ValueError:
            pass
    return out


def main():
    label, n, spacing, out = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
    wait_s = float(sys.argv[5]) if len(sys.argv) > 5 else WAIT_S
    db = Path.home() / ".linxai" / "security.sqlite"
    work = tempfile.mkdtemp(prefix="linxai-prio.", dir="/tmp")
    offset = time.time() - time.monotonic()
    trials, started = [], time.time()
    try:
        for i in range(n):
            name = f"probe-{label}-{i:02d}-{os.getpid()}"
            path = os.path.join(work, name)
            shutil.copy("/bin/true", path)
            os.chmod(path, 0o755)
            t0 = time.time()
            subprocess.run([path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            trials.append({"name": name, "t0": t0, "exec_returned": time.time() - t0})
            time.sleep(spacing)
        deadline = time.time() + wait_s
        pending = {t["name"]: t for t in trials}
        found = {}
        while pending and time.time() < deadline:
            for inc in incidents_since(db, started):
                text = json.dumps(inc)
                for name in list(pending):
                    if name in text and inc.get("rule") == "temporary_executable_attempt":
                        found[name] = inc
                        pending.pop(name)
            if pending:
                time.sleep(2)
        rows = []
        for t in trials:
            inc = found.get(t["name"])
            if inc is None:
                rows.append({"name": t["name"], "total_s": None, "kernel_s": None})
                continue
            created = inc["created"]
            mono = (inc.get("evidence") or {}).get("monotonic_ns")
            rows.append({"name": t["name"], "rule": inc.get("rule"), "total_s": round(created - t["t0"], 3),
                         "kernel_s": round(created - (mono / 1e9 + offset), 3) if isinstance(mono, int) else None})
    finally:
        shutil.rmtree(work, ignore_errors=True)
    json.dump({"label": label, "n": n, "spacing_s": spacing, "started": started, "load_avg_at_end": os.getloadavg(), "trials": rows},
              open(out, "w"), indent=1)
    tot = sorted(r["total_s"] for r in rows if r["total_s"] is not None)
    print(label, "detected", len(tot), "of", n, "total_s", tot)


if __name__ == "__main__":
    main()
