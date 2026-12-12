"""Detection fixes of 12 Dec 2026 (VM run on cee6d7c). Offline: no BCC, no root, no kernel, no network, no
fixed paths. What these tests cannot show: that the changed eBPF drain order and the pairer behave the same
against the real ring buffers (kernel timing); the lab re-run on the VM measures that.

A  the kernel-resolved exec record carries the masked argv of its typed twin; a failed PATH candidate does not
B  a connect of a process whose kernel exec record marked a copied shell (exe_shell) is judged as a shell
C  the bypass runner fills {tmp} and {port} without str.format
D  bundle-root bypass-run.sh resolves ./src
E  the per-CPU read in lsm-observe-check.sh sums every CPU
F  openssl password arguments are masked"""
import json
from pathlib import Path
import re
import types
import unittest

import ebpf.daemon as daemon_module
from ebpf.daemon import KernelPathPairer
from security import cmdline
from security.events import detect, normalize
from security.monitor import Monitor
from security.sensor import Buffer
from test_application import MemoryStore
from tests.bypass_regressions import lab_command, load

ROOT = Path(__file__).resolve().parent
HOST, BOOT = "h", "b"
START = 5_000_000_000


class Fake(types.SimpleNamespace):
    pass


def typed_event(path, *args, pid=9, ns=1_000):
    width = daemon_module.ARG_BYTES
    buffer = bytearray(daemon_module.ARG_SLOTS * width)
    for index, item in enumerate(args[:daemon_module.ARG_SLOTS]):
        raw = item.encode()[:width - 1]
        buffer[index * width:index * width + len(raw)] = raw
    return Fake(pid=pid, ppid=4, uid=1000, start_ns=START, monotonic_ns=ns, comm=b"x", filename=path.encode(),
                argc=min(len(args), daemon_module.ARG_SLOTS), argflags=0, args=bytes(buffer))


def lsm_event(path, size=0, pid=9, ns=1_200):
    return Fake(path=path.encode(), kind=1, flags=0, size=size, pid=pid, ppid=4, uid=1000, start_ns=START, monotonic_ns=ns, comm=b"x")


def made_daemon():
    made = object.__new__(daemon_module.eBPFDaemon)
    made._init_state()
    made.variants = {"execve": "current"}
    written = []
    made._write_event = lambda kind, payload: written.append((kind, payload))
    made._pairer.active = True
    return made, written


def stored(written):
    """What the monitor would keep for each record the sensor sent: normalize, then the rules."""
    out = []
    for kind, payload in written:
        event = normalize({"event_type": kind, "payload": payload}, HOST, BOOT, source="kernel")
        out.append((event, detect(event)))
    return out


class ResolvedExecCarriesArgvTests(unittest.TestCase):
    def feed(self, made, typed, kernel):
        for item in typed:
            made._pairer.fallback("process_exec", made._exec_payload(item))
        for item in kernel:
            made._pairer.observed(*made._kernel_record(item, "lsm"))
        made._pairer.flush()
        made._pairer.flush()

    def test_typed_exec_with_argv_and_its_kernel_twin_give_one_event_with_the_command_line(self):
        made, written = made_daemon()
        self.feed(made, [typed_event("rm", "rm", "-f", "/home/u/.bash_history")], [lsm_event("/usr/bin/rm")])
        results = stored(written)
        self.assertEqual(len(results), 1)
        event, incident = results[0]
        self.assertEqual(event["target"]["path"], "/usr/bin/rm")
        self.assertEqual(event["target"]["resolution"], "kernel")
        self.assertEqual(event["cmdline"]["args"], ["rm", "-f", "/home/u/.bash_history"])
        self.assertTrue(event["cmdline"]["masked"])
        self.assertEqual(incident["rule"], "history_file_deletion")

    def test_the_failed_path_candidate_is_not_the_only_carrier(self):
        made, written = made_daemon()
        typed = [typed_event("/usr/local/bin/rm", "rm", "-f", "/home/u/.bash_history", ns=1_000),     # execve failed: ENOENT
                 typed_event("/usr/bin/rm", "rm", "-f", "/home/u/.bash_history", ns=1_100)]            # the one that ran
        self.feed(made, typed, [lsm_event("/usr/bin/rm", ns=1_200)])
        results = stored(written)
        carriers = [(e["target"]["path"], e["target"]["resolution"]) for e, _ in results if "cmdline" in e]
        self.assertEqual(carriers, [("/usr/bin/rm", "kernel")])
        self.assertEqual([i["rule"] for _, i in results if i], ["history_file_deletion"])
        self.assertEqual(len(results), 2)                                # the candidate is still recorded, without argv

    def test_a_kernel_record_read_before_its_twin_waits_one_drain_for_it(self):
        made, written = made_daemon()
        made._pairer.observed(*made._kernel_record(lsm_event("/usr/bin/rm"), "lsm"))
        self.assertEqual(written, [])
        made._pairer.fallback("process_exec", made._exec_payload(typed_event("rm", "rm", "-f", "/home/u/.bash_history")))
        made._pairer.flush()
        (event, incident), = stored(written)
        self.assertEqual(event["cmdline"]["args"][:2], ["rm", "-f"])
        self.assertEqual(incident["rule"], "history_file_deletion")

    def test_without_a_twin_the_kernel_record_is_still_sent(self):
        made, written = made_daemon()
        made._pairer.observed(*made._kernel_record(lsm_event("/usr/bin/true"), "lsm"))
        made._pairer.flush()
        made._pairer.flush()
        (event, incident), = stored(written)
        self.assertNotIn("cmdline", event)
        self.assertIsNone(incident)

    def test_an_unpaired_candidate_with_no_kernel_record_keeps_its_command_line(self):
        made, written = made_daemon()
        self.feed(made, [typed_event("/usr/bin/rm", "rm", "-f", "/home/u/.bash_history")], [])
        (event, incident), = stored(written)
        self.assertIn("cmdline", event)

    def test_two_execs_of_one_process_each_get_their_own_argv(self):
        made, written = made_daemon()
        self.feed(made, [typed_event("/usr/bin/rm", "rm", "-f", "/home/u/.bash_history", ns=1_000),
                         typed_event("/usr/bin/ufw", "ufw", "disable", ns=300_000_000)],
                  [lsm_event("/usr/bin/rm", ns=1_100), lsm_event("/usr/bin/ufw", ns=300_000_100)])
        lines = {e["target"]["path"]: e["cmdline"]["args"] for e, _ in stored(written)}
        self.assertEqual(lines, {"/usr/bin/rm": ["rm", "-f", "/home/u/.bash_history"], "/usr/bin/ufw": ["ufw", "disable"]})

    def test_the_carried_command_line_is_masked_and_capture_off_carries_nothing(self):
        made, written = made_daemon()
        self.feed(made, [typed_event("mysql", "mysql", "-p", "s3cr3t-pw", "db")], [lsm_event("/usr/bin/mysql")])
        text = json.dumps(written, default=str)
        self.assertNotIn("s3cr3t-pw", text)
        self.assertIn(cmdline.MASK, text)
        off, written = made_daemon()
        off.capture_args = False
        self.feed(off, [typed_event("rm", "rm", "-f", "x")], [lsm_event("/usr/bin/rm")])
        self.assertNotIn("args", json.dumps(written, default=str))

    def test_every_argv_rule_fires_on_the_resolved_record(self):
        cases = {"miner_command_line": ("/bin/sh", ["sh", "-c", ": --donate-level=0"]),
                 "ufw_disable": ("/usr/sbin/ufw", ["ufw", "disable"]),
                 "setuid_capability_set": ("/usr/sbin/setcap", ["setcap", "cap_setuid+ep", "x"]),
                 "immutable_attribute_removed": ("/usr/bin/chattr", ["chattr", "-i", "x"]),
                 "log_clearing_command": ("/usr/bin/rm", ["rm", "-f", "/var/log/x"]),
                 "base64_pipe_to_shell": ("/bin/sh", ["sh", "-c", ": base64 -d | sh "])}
        for rule, (path, argv) in cases.items():
            with self.subTest(rule=rule):
                made, written = made_daemon()
                self.feed(made, [typed_event(argv[0], *argv)], [lsm_event(path)])
                (event, incident), = stored(written)
                self.assertEqual(incident and incident["rule"], rule)

    def test_the_sensor_drains_the_exec_probe_then_the_lsm_programs_then_connect(self):
        text = (ROOT / "security" / "sensor.py").read_text(encoding="utf-8")
        self.assertIn("order = probes[:1] + lsm + probes[1:3]", text)
        self.assertIn("drain(order)", text)


class ShellMarkingTests(unittest.TestCase):
    def monitor(self):
        buffer, store = Buffer("host", "boot", capacity=64, source="kernel"), MemoryStore()

        class Trusted:
            trusted = True
            def poll(self, cursor, epoch): return buffer.poll(cursor, epoch)
        return buffer, store, Monitor(store, Trusted(), facts=lambda event: None, lineage=lambda event: {"identity": "x", "chain": []})

    @staticmethod
    def connect(pid=50):
        return {"event_type": "network_connect", "payload": {"uid": 1000, "pid": pid, "start_ns": 9, "monotonic_ns": 20, "process": "kw",
                "dest_ip": "127.0.0.1", "dest_port": 8080, "family": 2, "protocol": 6}}

    @staticmethod
    def exec_record(pid=50, mark=True):
        payload = {"uid": 1000, "pid": pid, "start_ns": 9, "monotonic_ns": 10, "process": "kw", "filename": "/home/u/kw", "path": "/home/u/kw", "path_how": "kernel"}
        if mark: payload["exe_shell"] = "size"
        return {"event_type": "process_exec", "payload": payload}

    def rules(self, store):
        return [i["rule"] for i in store.list("incident")]

    def test_connect_read_before_the_exec_record_in_the_same_batch_is_judged_as_a_shell(self):
        buffer, store, monitor = self.monitor()
        buffer.publish_many([self.connect(), self.exec_record()])
        monitor.tick()
        self.assertIn("shell_network_connection", self.rules(store))

    def test_connect_in_a_later_batch_is_judged_as_a_shell(self):
        buffer, store, monitor = self.monitor()
        buffer.publish(self.exec_record())
        monitor.tick()
        buffer.publish(self.connect())
        monitor.tick()
        self.assertIn("shell_network_connection", self.rules(store))

    def test_unmarked_process_and_other_process_stay_quiet(self):
        buffer, store, monitor = self.monitor()
        buffer.publish_many([self.exec_record(pid=51, mark=False), self.connect(pid=51), self.exec_record(pid=52), self.connect(pid=53)])
        monitor.tick()
        self.assertNotIn("shell_network_connection", self.rules(store))

    def test_an_untrusted_source_cannot_mark_a_shell(self):
        buffer, store, monitor = self.monitor()
        monitor.source.trusted = False
        buffer.publish_many([self.exec_record(), self.connect()])
        monitor.tick()
        self.assertNotIn("shell_network_connection", self.rules(store))

    def test_the_kernel_record_marks_a_copied_shell_by_size(self):
        made, written = made_daemon()
        made._shell_sizes = {1234}
        payload = made._kernel_record(lsm_event("/home/u/kw", size=1234), "lsm")[1]
        self.assertEqual(payload.get("exe_shell"), "size")
        self.assertEqual(made._connect_payload(Fake(family=2, dest_ip=16777343, pid=9, start_ns=START, monotonic_ns=1, uid=1000, comm=b"kw",
                                                    dest_port=80, protocol=6)).get("exe_shell"), "size")


class RunnerAndScriptTests(unittest.TestCase):
    def test_lab_text_with_a_literal_brace_pair_is_filled_without_str_format(self):
        row = next(c for c in load()["cases"] if c["id"] == "BP-008")
        self.assertIn("{}", row["lab"])
        command = lab_command(row["lab"], "TMPDIR", 4242)
        self.assertIn("TMPDIR/xt", command)
        self.assertIn("{}", command)
        self.assertNotIn("{tmp}", command)
        for case in load()["cases"]:
            self.assertNotIn("{tmp}", lab_command(case["lab"], "t", 1))
            self.assertNotIn("{port}", lab_command(case["lab"], "t", 1))

    def test_bypass_script_handles_the_bundle_root_and_the_src_location(self):
        text = (ROOT / "scripts" / "lab" / "vm" / "bypass-run.sh").read_text(encoding="utf-8")
        self.assertIn('[ -d "$HERE/src/tests" ]', text)
        self.assertIn('ROOT="$HERE/src"', text)
        self.assertIn('ROOT="$(cd "$HERE/../../.." && pwd)"', text)
        rules = (ROOT / "scripts" / "lab" / "vm" / "rules-run.sh").read_text(encoding="utf-8")
        self.assertNotIn("$HERE", rules)                       # no path of its own: works from either place

    def test_per_cpu_counter_is_summed_over_every_cpu(self):
        text = (ROOT / "scripts" / "lab" / "vm" / "lsm-observe-check.sh").read_text(encoding="utf-8")
        line = next(l for l in text.splitlines() if "attempt_limited" in l)
        self.assertNotIn("int(v.value) for v in", line)
        expression = re.search(r"sum\(sum\(.*\.values\(\)\)\)", line).group(0)[:-1]       # the last ")" closes print(
        per_cpu = lambda *counts: [types.SimpleNamespace(value=c) for c in counts]
        table = {0: per_cpu(1, 2, 3), 1: per_cpu(4, 0)}
        namespace = {"made": types.SimpleNamespace(_lsm={"inode_attempt": {"attempt_limited": types.SimpleNamespace(values=lambda: table.values())}})}
        self.assertEqual(eval(expression, namespace), 10)


class OpensslMaskingTests(unittest.TestCase):
    def mask(self, *args):
        return cmdline.mask_argv(list(args), exe="/usr/bin/openssl")[0]

    def test_k_and_pass_forms_are_masked_in_argv(self):
        self.assertEqual(self.mask("openssl", "enc", "-aes-256-cbc", "-k", "hunter2", "-in", "f"), ["openssl", "enc", "-aes-256-cbc", "-k", cmdline.MASK, "-in", "f"])
        for flag in ("-pass", "-passin", "-passout", "-password"):
            self.assertEqual(self.mask("openssl", "rsa", flag, "pass:hunter2"), ["openssl", "rsa", flag, "pass:" + cmdline.MASK])
        self.assertEqual(self.mask("openssl", "enc", "-pass=pass:hunter2")[2], "-pass=" + cmdline.MASK)

    def test_references_to_a_secret_are_kept_and_masking_is_idempotent(self):
        self.assertEqual(self.mask("openssl", "rsa", "-passin", "env:KEYPASS", "-passout", "file:/x", "-pass", "stdin"),
                         ["openssl", "rsa", "-passin", "env:KEYPASS", "-passout", "file:/x", "-pass", "stdin"])
        once = self.mask("openssl", "enc", "-k", "hunter2", "-passin", "pass:abc")
        self.assertEqual(cmdline.mask_argv(once, exe="openssl")[0], once)

    def test_the_forms_are_masked_inside_a_shell_command_text(self):
        for text in ("sh -c 'openssl enc -k hunter2 -in a'", "sh -c 'openssl rsa -passin pass:hunter2'", "x -passout pass:hunter2 y"):
            self.assertNotIn("hunter2", cmdline.mask_text(text))
        self.assertEqual(cmdline.mask_text("echo -k hunter2"), "echo -k hunter2")           # -k of another program is not touched

    def test_a_stored_event_never_holds_the_secret(self):
        event = normalize({"event_type": "process_exec", "payload": {"uid": 1, "pid": 5, "start_ns": 9, "monotonic_ns": 10, "process": "openssl",
                           "filename": "/usr/bin/openssl", "path": "/usr/bin/openssl", "path_how": "kernel",
                           "args": ["openssl", "enc", "-k", "hunter2", "-pass", "pass:hunter3"], "args_source": "kernel"}}, HOST, BOOT, source="kernel")
        self.assertNotIn("hunter", json.dumps(event))


if __name__ == "__main__":
    unittest.main()
