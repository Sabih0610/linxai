"""Detection follow-ups found on the lab VM on 11 Dec 2026: connect probe compile error, inherited
loss total shown as recent, relative exec after cd. Offline: no BCC, no root, no real /proc."""
import logging
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import ebpf.daemon as daemon_module
from operations import status as op_status
from security.monitor import Monitor, describe
from security.procfacts import resolve_path
from test_fix_sensor import MemoryStore, Source, exec_record

PROBES = Path(__file__).resolve().parent / "ebpf" / "probes"


def links(table):
    def readlink(path):
        if path not in table:
            raise FileNotFoundError(path)
        return table[path]
    return readlink


class ConnectProbeSourceTests(unittest.TestCase):
    def test_full_struct_sock_is_included_only_in_the_current_variant(self):
        # BCC 0.29.1 / kernel 6.8: "incomplete definition of type 'struct sock'" for sk->sk_protocol.
        text = (PROBES / "connect.c").read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertIn("sk->sk_protocol", text)
        include = text.index("#include <net/sock.h>")
        self.assertLess(include, text.index("sk->sk_protocol"))
        block = text.rindex("#ifndef LINXAI_BASELINE", 0, include)           # the include sits in the last conditional
        self.assertEqual(block, text.rindex("#ifndef LINXAI_BASELINE", 0, text.index("int trace_dgram_connect")))
        self.assertNotIn("net/sock.h", text[:text.index("int trace_connect")])

    def test_compiler_text_is_kept_bounded_and_logged_on_fallback(self):
        calls = []

        def fake_bpf(text=None, cflags=()):
            calls.append(list(cflags))
            if not cflags:
                os.write(2, b"/virtual/main.c:140:24: error: incomplete definition of type 'struct sock'\nnote: x\n")
                raise Exception("Failed to compile BPF module <text>")
            return object()

        made = object.__new__(daemon_module.eBPFDaemon)
        made._init_state()
        with patch.object(daemon_module, "BPF", fake_bpf), self.assertLogs(daemon_module.logger, logging.WARNING) as logged:
            made._build("connect", lambda bpf: None)
        self.assertEqual(calls, [[], ["-DLINXAI_BASELINE=1"]])
        self.assertEqual(made.variants["connect"], "baseline")
        line = logged.output[0]
        self.assertIn("incomplete definition of type 'struct sock'", line)
        self.assertNotIn("\n", line)
        self.assertLessEqual(len(daemon_module.compiler_errors("error: x\n" * 5000)), daemon_module.MAX_COMPILER_TEXT)


class InheritedLossTests(unittest.TestCase):
    def legacy_row(self, gaps=28049):
        return {"cursor": 5, "epoch": "old-epoch", "events": 10, "incidents": 1, "invalid": 0, "gaps": gaps, "state": "ready",
                "health": {"state": "ready", "kernel_lost": 0, "queue_dropped": 0, "buffer_evicted": 300000}}

    def buffer(self, now):
        from security.sensor import Buffer
        buffer = Buffer("h", "b", None, source="kernel", clock=lambda: now[0])
        buffer.status.update(state="ready", last_poll=now[0])
        return buffer

    def test_a_gap_total_from_an_older_row_is_history_not_a_recent_loss(self):
        now, wall = [100.0], [5000.0]
        store, buffer = MemoryStore(), self.buffer(now)
        store.put("monitor", "status", self.legacy_row())
        buffer.status["buffer_evicted"] = 0
        monitor = Monitor(store, Source(buffer), clock=lambda: wall[0])
        status = monitor.tick()                      # the sensor has another epoch: counted as a restart
        self.assertEqual(status["loss"]["inherited"], 28049)
        self.assertEqual(status["loss"]["total"], 28049)
        self.assertNotIn("last_events", status["loss"])
        self.assertIn("were lost earlier", status["reason"] if status["state"] != "ready" else describe(dict(status, state="degraded")))
        self.assertNotIn("have been lost before being checked", describe(dict(status, state="degraded")))
        # same epoch afterwards: nothing recent, so ready again once the restart hold ends
        wall[0] += 901
        self.assertEqual(monitor.tick()["state"], "ready")

    def test_a_real_new_loss_still_degrades(self):
        now, wall = [100.0], [5000.0]
        store, buffer = MemoryStore(), self.buffer(now)
        row = self.legacy_row()
        row["epoch"] = buffer.epoch
        store.put("monitor", "status", row)
        monitor = Monitor(store, Source(buffer), clock=lambda: wall[0])
        self.assertEqual(monitor.tick()["state"], "ready")
        buffer.loss("kernel_lost", 3)
        status = monitor.tick()
        self.assertEqual(status["state"], "degraded")
        self.assertEqual(status["loss"]["total"], 28052)
        self.assertEqual(status["loss"]["last_events"], 5000.0)
        self.assertIn("28052 events have been lost", status["reason"])

    def test_status_line_marks_the_inherited_part(self):
        now = 10_000.0
        row = {"state": "ready", "updated": now, "gaps": 28049, "health": {},
               "loss": {"total": 28049, "inherited": 28049, "sensor_restarts": 1, "last_restart": now - 60, "last": now - 60}}
        detail = op_status.ebpf_verdict(row, now)[1]
        self.assertIn("28049 events lost in total", detail)
        self.assertIn("earlier release and are history", detail)
        self.assertIn("last sensor restart", detail)
        self.assertNotIn("last event loss", detail)


class ExecEvidenceOrderTests(unittest.TestCase):
    def test_exe_link_beats_the_parent_shells_directory(self):
        # cp /usr/bin/true /tmp/rt-x && (cd /tmp && ./rt-x): the parent shell sits in the source tree.
        table = {"/proc/9/exe": "/tmp/rt-x", "/proc/4/cwd": "/home/linxai/src"}
        self.assertEqual(resolve_path("./rt-x", 9, parent=4, exe=True, readlink=links(table)), ("/tmp/rt-x", "exe"))

    def test_exe_wins_over_cwd_when_the_name_matches(self):
        table = {"/proc/9/exe": "/tmp/rt-x (deleted)", "/proc/9/cwd": "/home/linxai"}
        self.assertEqual(resolve_path("./rt-x", 9, exe=True, readlink=links(table)), ("/tmp/rt-x", "exe"))

    def test_a_read_before_the_exec_finished_is_not_trusted(self):
        table = {"/proc/9/exe": "/usr/bin/bash", "/proc/9/cwd": "/tmp"}
        self.assertEqual(resolve_path("./rt-x", 9, exe=True, readlink=links(table)), ("/tmp/rt-x", "cwd"))

    def test_a_symlinked_name_falls_back_to_the_cwd(self):
        table = {"/proc/9/exe": "/usr/bin/true", "/proc/9/cwd": "/tmp"}
        self.assertEqual(resolve_path("./link", 9, exe=True, readlink=links(table)), ("/tmp/link", "cwd"))

    def test_exited_process_is_a_guess_or_unresolved_never_safe(self):
        gone = links({"/proc/4/cwd": "/home/linxai/src"})
        self.assertEqual(resolve_path("./rt-x", 9, parent=4, exe=True, readlink=gone), ("/home/linxai/src/rt-x", "parent_cwd"))
        self.assertEqual(resolve_path("./rt-x", 9, exe=True, readlink=links({})), ("./rt-x", "unresolved"))

    def test_file_opens_do_not_use_the_exe_link(self):
        table = {"/proc/9/exe": "/usr/bin/cat", "/proc/9/cwd": "/etc"}
        self.assertEqual(resolve_path("shadow", 9, readlink=links(table)), ("/etc/shadow", "cwd"))

    def test_sensor_decoder_records_the_exe_path_and_the_incident_follows(self):
        from test_fix_detect import daemon, executed, judged
        made = daemon({"/proc/9/exe": "/tmp/rt-x", "/proc/4/cwd": "/home/linxai/src"})
        made._parents[9] = (5, 4)
        payload = made._exec_payload(executed("./rt-x", pid=9, ppid=4))
        self.assertEqual((payload["path"], payload["path_how"]), ("/tmp/rt-x", "exe"))
        self.assertEqual(judged("process_exec", payload)[0], "temporary_executable_attempt")


if __name__ == "__main__":
    unittest.main()
