"""Permanent bypass regression list (12 Dec 2026).

Data: tests/bypass_regressions.json. Every bypass ever found against the sensor or the rules has a
row there with id, date, reproduction command, expected incident and current status. Add a row
FIRST when a new bypass is found; the test then documents the miss, and the fix flips it.

Offline (run by scripts/test.py offline): every variant's synthetic sensor records go through the
real rules (security.events admit, normalize, detect; for `stage: sensor_filter` also the root
sensor's noise filter) and the outcome must equal the row's `expect`. A recorded miss (expect
null) that starts to detect fails the test, so a row's status cannot go stale in either direction.

Lab (Linux, ordinary user, the sensor and the monitor running; opt in with LINXAI_TEST_BYPASS=1):
    python3 -B -m tests.bypass_regressions --lab [--out FILE] [--wait 8] [--require-kernel]
runs each row's `lab` command for real in a temporary directory under /tmp, reads the incident
timeline and prints, per row, whether the expected incident appeared. Nothing is run as root, no
file outside the temporary directory is written, the only network traffic is loopback.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
DATA = Path(__file__).with_name("bypass_regressions.json")
REQUIRED = ("id", "date", "title", "reproduction", "lab", "expected_incident", "status", "found_in", "history", "variants")


def load():
    return json.loads(DATA.read_text(encoding="utf-8"))


def judge(variant, defaults, target=False):
    """The rule the real code raises for one variant's records, or None (with `target`: (rule, evidence path))."""
    from ebpf.daemon import eBPFDaemon
    from security.events import admit, detect, normalize
    daemon = object.__new__(eBPFDaemon)
    daemon._init_state()
    for record in variant["records"]:
        payload = {**defaults, **record["payload"]}
        if variant.get("stage") == "sensor_filter" and not daemon._keep_open(payload):
            continue
        raw = {"event_type": record["type"], "payload": payload}
        if not admit(raw):
            continue
        event = normalize(raw, "lab", "boot", source="kernel")
        if variant.get("facts"):
            event["facts"] = variant["facts"]
        incident = detect(event)
        if incident:
            return (incident["rule"], incident["evidence"]["target"]["path"]) if target else incident["rule"]
    return (None, None) if target else None


class BypassRegressionTests(unittest.TestCase):
    data = load()

    def test_every_row_is_complete_and_ids_are_unique(self):
        ids = [case["id"] for case in self.data["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        for case in self.data["cases"]:
            for key in REQUIRED:
                self.assertIn(key, case, f"{case.get('id')} lacks {key}")
            self.assertRegex(case["id"], r"^BP-\d{3}$")
            self.assertRegex(case["date"], r"^\d{4}-\d{2}-\d{2}$")
            self.assertIn(case["status"], self.data["statuses"])
            self.assertTrue(case["variants"], case["id"])

    def test_the_bypasses_named_when_the_list_was_made_are_all_listed(self):
        text = " ".join(case["title"].lower() + " " + case["reproduction"].lower() for case in self.data["cases"])
        for needle in ("cd /etc", "./rt-x", "/proc/self/root", "..", "ln -s", "mv /tmp/e", "kw", "execveat", "openat2"):
            self.assertIn(needle, text)

    def test_each_variant_gives_the_recorded_outcome(self):
        for case in self.data["cases"]:
            for variant in case["variants"]:
                with self.subTest(case=case["id"], variant=variant["name"]):
                    self.assertEqual(judge(variant, self.data["defaults"]), variant["expect"],
                                     f"{case['id']} {variant['name']}: update the row (status, history) if this is a fix or a regression")

    def test_incident_names_the_path_the_variant_says(self):
        """VM 2026-12-12: the incident for `cd /etc && cat shadow` named <start dir>/shadow."""
        for case in self.data["cases"]:
            for variant in case["variants"]:
                if "expect_target" in variant:
                    with self.subTest(case=case["id"], variant=variant["name"]):
                        self.assertEqual(judge(variant, self.data["defaults"], target=True), (variant["expect"], variant["expect_target"]))

    def test_status_agrees_with_the_variants(self):
        """`installed` rows describe the older sensor; controls must stay quiet; the rest decide the status."""
        for case in self.data["cases"]:
            current = [v for v in case["variants"] if v["sensor"] != "installed" and not v["name"].startswith("control")]
            kernel = [v for v in current if v["sensor"] == "kernel"]
            reconstructed = [v for v in current if v["sensor"] != "kernel"]
            with self.subTest(case=case["id"], status=case["status"]):
                if case["status"] == "fixed":
                    self.assertTrue(all(v["expect"] for v in current), "fixed: every current variant is detected")
                elif case["status"] == "fixed_needs_kernel_probe":
                    self.assertTrue(kernel and all(v["expect"] for v in kernel), "the kernel record must be detected")
                    self.assertTrue(any(v["expect"] is None for v in reconstructed), "and a reconstructed one must still miss")
                else:
                    self.assertTrue(any(v["expect"] is None for v in current), "an open row has a recorded miss")

    def test_no_reproduction_needs_privilege_or_leaves_anything_behind(self):
        for case in self.data["cases"]:
            lab = case["lab"]
            self.assertNotIn("sudo", lab, case["id"])
            for forbidden in ("curl ", "wget ", "rm -rf", "chmod u+s", "/etc/cron", "crontab"):
                self.assertNotIn(forbidden, lab, case["id"])


# ── lab run ──────────────────────────────────────────────────────────────────

def lab_command(text, temp, port):
    """A row's `lab` text with {tmp} and {port} filled in. Not str.format: a row may hold a literal {} (BP-008)."""
    return text.replace("{tmp}", temp).replace("{port}", str(port))


def listen():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.close()
    threading.Thread(target=serve, daemon=True).start()
    return server, server.getsockname()[1]


def lab(argv=None):
    parser = argparse.ArgumentParser(description="Run the bypass list for real as the ordinary user")
    parser.add_argument("--state", default=str(Path.home() / ".linxai"))
    parser.add_argument("--out", default="bypass-run.json")
    parser.add_argument("--wait", type=float, default=8.0, help="seconds to wait for each incident")
    parser.add_argument("--require-kernel", action="store_true", help="a fixed_needs_kernel_probe row that is missed counts as a failure")
    parser.add_argument("--only", action="append", help="run only this id (repeatable)")
    args = parser.parse_args(argv)
    if os.environ.get("LINXAI_TEST_BYPASS") != "1":
        print("PENDING: opt in with LINXAI_TEST_BYPASS=1 on the prepared isolated Linux target"); return 3
    if not sys.platform.startswith("linux") or os.getuid() == 0:
        print("FAIL: run on Linux as the ordinary user (an attacker's shell), not as root"); return 2
    store = Path(args.state) / "security.sqlite"
    if not store.exists():
        print("FAIL: no monitor store; start the sensor and the monitor first"); return 2
    from scripts.accept_detection import incidents_since
    data = load()
    server, port = listen()
    results, failures = [], 0
    for case in data["cases"]:
        if args.only and case["id"] not in args.only:
            continue
        if not case["expected_incident"].isidentifier():
            results.append({"id": case["id"], "verdict": "SKIPPED (no incident defined yet)", "status": case["status"]})
            print(f"{'SKIPPED':36} {case['id']} {case['title'][:60]}")
            continue
        temp = tempfile.mkdtemp(prefix="bypass-", dir="/tmp")
        started = time.time()
        try:
            subprocess.run(["/bin/sh", "-c", lab_command(case["lab"], temp, port)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, cwd="/")
            deadline, found = time.monotonic() + args.wait, []
            while time.monotonic() < deadline:
                found = [r for r in incidents_since(store, started, slack=0) if r["rule"] == case["expected_incident"]]
                if found:
                    break
                time.sleep(0.5)
        finally:
            shutil.rmtree(temp, ignore_errors=True)
        detected, status = bool(found), case["status"]
        if status == "fixed":
            verdict = "DETECTED" if detected else "MISSED: REGRESSION"
        elif status == "fixed_needs_kernel_probe":
            verdict = "DETECTED (kernel path works)" if detected else "MISSED (needs the LSM redeploy)"
        else:
            verdict = "DETECTED (better than recorded: update the row)" if detected else "MISSED (known open gap)"
        if verdict.startswith("MISSED: REGRESSION") or (args.require_kernel and verdict.startswith("MISSED (needs")):
            failures += 1
        paths = sorted({r["evidence"]["target"].get("path", "") for r in found})
        results.append({"id": case["id"], "title": case["title"], "status": status, "expected_incident": case["expected_incident"],
                        "verdict": verdict, "incidents": len(found), "paths": paths,
                        "resolutions": sorted({r["evidence"]["target"].get("resolution") or "-" for r in found})})
        print(f"{verdict:46} {case['id']} {case['title'][:60]}  {paths}", flush=True)
        time.sleep(1.0)
    server.close()
    Path(args.out).write_text(json.dumps({"results": results, "failures": failures}, indent=2) + "\n")
    print(f"{len(results)} rows run, {failures} failure(s); written to {args.out}")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--lab" in sys.argv:
        sys.argv.remove("--lab")
        raise SystemExit(lab())
    unittest.main()
