"""Kernel-resolved observation through BPF LSM hooks (12 Dec 2026). Offline: no BCC, no root, no
kernel. What these tests cannot show: that the programs pass the verifier and attach on the lab
kernel; that is scripts/lab/vm/lsm-observe-check.sh, run once by the owner with sudo."""
import logging
from pathlib import Path
import re
import types
import unittest
from unittest.mock import patch

import ebpf.daemon as daemon_module
from ebpf.daemon import KernelPathPairer
from security.events import admit, detect, file_target, normalize, validate

PROBES = Path(__file__).resolve().parent / "ebpf" / "probes"
HOST, BOOT = "h", "b"


def source(name):
    return (PROBES / name).read_text(encoding="utf-8").replace("\r\n", "\n")


def code_of(text):
    """The program without comments and string literals, for what it may call and return."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r'"[^"\n]*"', '""', re.sub(r"//[^\n]*", "", text))


class Fake(types.SimpleNamespace):
    """A ctypes-like event record."""


def kernel_event(kind, path, pid=4242, uid=1000, ns=1_000, flags=0, comm=b"cat", leaf=None, ident=None, mask=4):
    if ident is not None:
        return Fake(id=ident, mask=mask, pid=pid, ppid=1, uid=uid, start_ns=77, monotonic_ns=ns, comm=comm)
    if leaf is not None:
        return Fake(dir=path.encode(), leaf=leaf.encode(), pid=pid, ppid=1, uid=uid, start_ns=77, monotonic_ns=ns, comm=comm)
    return Fake(path=path.encode(), kind=kind, flags=flags, pid=pid, ppid=1, uid=uid, start_ns=77, monotonic_ns=ns, comm=comm)


def made_daemon():
    made = object.__new__(daemon_module.eBPFDaemon)
    made._init_state()
    written = []
    made._write_event = lambda kind, payload: written.append((kind, payload))
    return made, written


def judged(kind, payload, uid=1000):
    event = normalize({"event_type": kind, "payload": payload}, HOST, BOOT, source="kernel")
    return event, detect(event)


class LsmSourceTests(unittest.TestCase):
    def test_hooks_are_present_and_observe_only(self):
        for name in ("lsm.c", "lsm_rename.c", "lsm_inode.c"):
            text = source(name)
            code = code_of(text)
            self.assertIn("#ifndef LINXAI_BASELINE", text)
            self.assertTrue(text.rstrip().endswith("#endif"), name)
            self.assertLess(text.index("#ifndef LINXAI_BASELINE"), text.index("LSM_PROBE"))
            for call in ("bpf_override_return", "bpf_send_signal", "bpf_signal", "bpf_probe_write_user", "-EPERM", "-EACCES"):
                self.assertNotIn(call, code, f"{name} must not alter or deny anything")
            returns = re.findall(r"return\s+([^;]*);", code[code.index("LSM_PROBE("):])
            self.assertTrue(returns)
            self.assertTrue(set(returns) <= {"0", "ret"}, f"{name} returns {set(returns)}")
            # a hook returns 0 or the previous decision it was handed, only after it was told 0 or returned it unchanged
            for match in re.finditer(r"return\s+ret\s*;", code):
                self.assertIn("if (ret)", code[max(0, match.start() - 20):match.start()])
        self.assertIn("LSM_PROBE(bprm_check_security", source("lsm.c"))
        self.assertIn("LSM_PROBE(file_open", source("lsm.c"))
        self.assertIn("LSM_PROBE(path_rename", source("lsm_rename.c"))
        self.assertIn("LSM_PROBE(inode_permission", source("lsm_inode.c"))

    def test_inode_hook_filters_before_it_does_any_work(self):
        body = source("lsm_inode.c")
        body = body[body.index("LSM_PROBE(inode_permission"):]
        self.assertLess(body.index("MAY_READ_BIT | MAY_WRITE_BIT"), body.index("watched_inodes.lookup"))
        self.assertLess(body.index("S_IFREG_BITS"), body.index("watched_inodes.lookup"))
        self.assertLess(body.index("watched_inodes.lookup"), body.index("bpf_get_current_comm"))

    def test_resolved_path_comes_from_the_kernel_object_through_a_per_cpu_buffer(self):
        text = source("lsm.c")
        self.assertIn("bpf_d_path(path, event->path", text)
        self.assertIn("&bprm->file->f_path", text)
        self.assertIn("&file->f_path", text)
        self.assertIn("BPF_PERCPU_ARRAY(lsm_scratch", text)             # 512-byte stack limit
        self.assertIn("bpf_get_current_task_btf()", text)               # d_path needs BTF pointers
        self.assertIn("BPF_RB_NO_WAKEUP", text)
        self.assertIn("lsm_dropped", text)                              # a full ring is loss, not silence
        self.assertNotIn("bpf_probe_read_user", text)                   # nothing the process typed

    def test_file_open_is_filtered_in_the_kernel(self):
        text = source("lsm.c")
        body = text[text.index("LSM_PROBE(file_open"):]
        self.assertLess(body.index("if (!watched) return 0;"), body.index("lsm_begin(KIND_OPEN"))
        for name in ("shadow", "gshadow", "sudoers", "sudoers.d", "authorized_keys", ".bashrc", "cron.d", "ld.so.preload"):
            self.assertIn(f'"{name}"', body)
        self.assertIn("FMODE_WRITE_BIT", body)

    def test_the_other_probes_were_not_touched(self):
        # execve.c, connect.c and openat.c are the fallback; their baseline hashes are tested in test_fix_detect.
        for name in ("execve.c", "connect.c", "openat.c"):
            self.assertNotIn("bpf_d_path", source(name))


class PairerTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.pairer = KernelPathPairer(lambda kind, payload: self.sent.append((kind, payload)), active=True)

    def record(self, ns, pid=1, name="x"):
        return {"pid": pid, "start_ns": 5, "monotonic_ns": ns, "filename": name}

    def drain(self, times=2):
        for _ in range(times):
            self.pairer.flush()

    def test_an_exec_reported_twice_is_sent_once_with_the_kernel_path(self):
        self.pairer.fallback("process_exec", self.record(1000, name="./x"))
        self.pairer.observed("process_exec", {**self.record(1500, name="/tmp/x"), "path_how": "kernel"})
        self.drain()
        self.assertEqual([p["filename"] for _, p in self.sent], ["/tmp/x"])
        self.assertEqual(self.pairer.superseded, 1)

    def test_kernel_record_arriving_a_drain_before_its_twin_still_pairs(self):
        self.pairer.observed("process_exec", self.record(1500, name="/tmp/x"))
        self.pairer.flush()
        self.pairer.fallback("process_exec", self.record(1000, name="./x"))
        self.drain()
        self.assertEqual(len(self.sent), 1)

    def test_a_record_without_a_twin_is_sent_unchanged_after_one_drain(self):
        self.pairer.fallback("file_open", self.record(1000, name="/home/u/a"))
        self.pairer.flush()
        self.assertEqual(self.sent, [])                                   # held while a twin may still arrive
        self.pairer.flush()
        self.assertEqual([p["filename"] for _, p in self.sent], ["/home/u/a"])

    def test_failed_execs_before_the_real_one_keep_their_records(self):
        # a shell searching PATH: two failed execs (no kernel record), then the one that ran
        self.pairer.fallback("process_exec", self.record(1000, name="/usr/local/bin/ls"))
        self.pairer.fallback("process_exec", self.record(2000, name="/usr/bin/ls"))
        self.pairer.observed("process_exec", self.record(2500, name="/usr/bin/ls"))
        self.drain()
        self.assertEqual(sorted(p["monotonic_ns"] for k, p in self.sent if p["filename"] == "/usr/local/bin/ls"), [1000])
        self.assertEqual(len([1 for _, p in self.sent if p["monotonic_ns"] == 2000]), 0)     # the twin was superseded

    def test_other_process_kind_or_a_late_kernel_record_do_not_pair(self):
        self.pairer.fallback("process_exec", self.record(1000, pid=1))
        self.pairer.observed("process_exec", self.record(1500, pid=2))
        self.pairer.observed("file_open", self.record(1500, pid=1))
        self.pairer.observed("process_exec", self.record(1000 + KernelPathPairer.WINDOW_NS + 1, pid=1))
        self.drain()
        self.assertEqual(len([1 for k, p in self.sent if p["monotonic_ns"] == 1000]), 1)

    def test_without_kernel_hooks_records_pass_straight_through(self):
        plain = KernelPathPairer(lambda kind, payload: self.sent.append((kind, payload)))
        plain.fallback("process_exec", self.record(1))
        self.assertEqual(len(self.sent), 1)

    def test_one_object_reported_by_two_hooks_is_sent_once(self):
        # an open of /etc/shadow that passes permission reaches inode_permission and file_open
        first = {**self.record(1000, name="/etc/shadow"), "path": "/etc/shadow"}
        second = {**self.record(1400, name="/etc/shadow"), "path": "/etc/shadow"}
        other = {**self.record(1500, name="/etc/gshadow"), "path": "/etc/gshadow"}
        for record in (first, second, other):
            self.pairer.observed("file_open", record)
        self.assertEqual([p["path"] for _, p in self.sent], ["/etc/shadow", "/etc/gshadow"])
        later = {**second, "monotonic_ns": 1400 + KernelPathPairer.WINDOW_NS + 1}
        self.pairer.observed("file_open", later)
        self.assertEqual(len(self.sent), 3)                               # a new attempt later is a new record

    def test_holding_is_bounded(self):
        small = KernelPathPairer(lambda kind, payload: self.sent.append((kind, payload)), active=True, limit=4)
        for n in range(10):
            small.fallback("file_open", self.record(n))
        self.assertEqual(len(self.sent), 6)
        self.assertLessEqual(len(small.waiting), 4)


class KernelRecordTests(unittest.TestCase):
    """The user-space rules judge the kernel's path as it stands and prefer it to the typed name."""

    def setUp(self):
        self.made, self.written = made_daemon()

    def payload(self, event, kind):
        spec = {"exec": "lsm", "open": "lsm", "rename": "rename", "inode": "inode"}[kind]
        return self.made._kernel_record(event, spec)[1]

    def test_exec_of_a_file_run_as_dot_slash_name_is_judged_by_its_real_directory(self):
        payload = self.payload(kernel_event(1, "/tmp/rt-x", comm=b"rt-x"), "exec")
        event, incident = judged("process_exec", payload)
        self.assertEqual(event["target"], {"path": "/tmp/rt-x", "resolution": "kernel"})
        self.assertEqual(incident["rule"], "temporary_executable_attempt")
        self.assertEqual(event["identity_quality"], "kernel_start_identity")

    def test_a_symlink_to_shadow_is_reported_as_shadow(self):
        payload = self.payload(kernel_event(2, "/etc/shadow", flags=0), "open")      # `cat ./innocent-looking-link`
        self.assertTrue(admit({"event_type": "file_open", "payload": payload}))
        event, incident = judged("file_open", payload)
        self.assertEqual(incident["rule"], "sensitive_file_attempt")
        self.assertEqual(event["target"]["path"], "/etc/shadow")

    def test_kernel_paths_need_no_typed_name_and_relative_ones_are_not_trusted(self):
        self.assertNotIn("typed", file_target({"filename": "/etc/shadow", "path": "/etc/shadow", "path_how": "kernel"}))
        weak = file_target({"filename": "x", "path": "x", "path_how": "kernel"})
        self.assertEqual(weak["resolution"], "unresolved")                # a kernel path is absolute or it is not one

    def test_a_deleted_executable_keeps_its_name_for_the_rule(self):
        payload = self.payload(kernel_event(1, "/tmp/payload (deleted)"), "exec")
        self.assertEqual(payload["path"], "/tmp/payload")

    def test_rename_into_a_startup_file_is_a_write_to_the_destination(self):
        payload = self.payload(kernel_event(0, "/home/u", leaf=".bashrc"), "rename")
        self.assertEqual(payload["path"], "/home/u/.bashrc")
        event, incident = judged("file_open", payload)
        self.assertEqual(incident["rule"], "persistence_write_attempt")
        self.assertEqual(event["target"]["via"], "rename")
        validate(event)

    def test_a_refused_attempt_on_a_watched_inode_is_reported_by_its_real_name(self):
        # `ln -s /etc/shadow x; cat x` as an ordinary user: the open is refused before file_open, but
        # inode_permission sees the file itself.
        payload = self.payload(kernel_event(0, "", ident=1, mask=4, comm=b"cat"), "inode")
        self.assertEqual((payload["path"], payload["flags"], payload["path_how"]), ("/etc/shadow", 0, "kernel"))
        event, incident = judged("file_open", payload)
        self.assertEqual(incident["rule"], "sensitive_file_attempt")
        self.assertEqual(self.made._kernel_record(kernel_event(0, "", ident=3, mask=2), "inode")[1]["flags"], 1)
        self.assertEqual(self.payload(kernel_event(0, "", ident=99), "inode")["path"], "/unknown-watched-object")

    def test_rename_into_the_root_directory_has_one_slash(self):
        self.assertEqual(self.payload(kernel_event(0, "/", leaf="shadow"), "rename")["path"], "/shadow")

    def test_a_benign_kernel_open_raises_nothing(self):
        _, incident = judged("file_open", self.payload(kernel_event(2, "/home/u/notes.txt"), "open"))
        self.assertIsNone(incident)
        self.assertFalse(admit({"event_type": "file_open", "payload": self.payload(kernel_event(2, "/home/u/notes.txt"), "open")}))

    def test_root_reading_shadow_is_still_not_a_user_incident(self):
        _, incident = judged("file_open", self.payload(kernel_event(2, "/etc/shadow", uid=0), "open"))
        self.assertIsNone(incident)

    def test_unknown_origin_is_rejected(self):
        event, _ = judged("file_open", self.payload(kernel_event(0, "/home/u", leaf=".bashrc"), "rename"))
        event["target"]["via"] = "typed"
        with self.assertRaises(ValueError):
            validate(event)


class FakeTable(dict):
    """A BCC hash table: Key/Leaf constructors, items() of key/value objects, del."""
    Key = staticmethod(lambda ino, dev, pad: (ino, dev))
    Leaf = staticmethod(lambda value: Fake(value=value))

    def items(self):
        return [(Fake(ino=k[0], dev=k[1]), v) for k, v in super().items()]


class FakeBpf:
    def __init__(self, events=None):
        self.handlers, self.events, self.maps = {}, events or {}, {"watched_inodes": FakeTable()}

    def __getitem__(self, table):
        if table in self.maps:
            return self.maps[table]
        owner = self

        class Ring:
            def open_ring_buffer(self, handler): owner.handlers[table] = handler
            def event(self, data): return owner.events[data]
        return Ring()


def program_of(text):
    for marker, name in (("LSM_PROBE(path_rename", "lsm_rename"), ("LSM_PROBE(inode_permission", "lsm_inode")):
        if marker in text:
            return name
    return "lsm"


class DaemonLsmLoaderTests(unittest.TestCase):
    def load(self, outcome, events=None):
        made, written = made_daemon()
        fakes = {}

        def fake_load(text, cflags=()):
            name = program_of(text)
            if outcome.get(name) is not None:
                error = RuntimeError(outcome[name])
                error.compiler_text = "error: boom"
                raise error
            fakes[name] = FakeBpf(events if name == "lsm" else None)
            return fakes[name]

        with patch.object(daemon_module, "_bpf_load_silent", fake_load):
            made._load_lsm()
        return made, written, fakes

    def test_the_three_programs_attach(self):
        made, _, fakes = self.load({})
        self.assertTrue(made._pairer.active)
        self.assertEqual(made.hooks["lsm_kernel_paths"], ["bprm_check_security", "file_open"])
        self.assertEqual(made.hooks["lsm_rename"], ["path_rename"])
        self.assertEqual(made.hooks["lsm_inode"], ["inode_permission"])
        self.assertTrue(made.report()["kernel_paths"])
        self.assertEqual(set(fakes), {"lsm", "lsm_rename", "lsm_inode"})
        self.assertEqual(set(made._lsm), set(daemon_module.LSM_PROGRAMS))

    def test_a_program_that_does_not_load_costs_only_itself_and_says_so(self):
        with self.assertLogs(daemon_module.logger, logging.WARNING) as logged:
            made, _, fakes = self.load({"lsm": "verifier: R1 type=scalar expected=ptr_to_btf_id"})
        self.assertTrue(made._pairer.active)                         # the other two still report
        self.assertNotIn("lsm_kernel_paths", made.hooks)
        self.assertIn("lsm_inode", made.hooks)
        self.assertTrue(any(note.startswith("lsm: not loaded") and "ptr_to_btf_id" in note for note in made.notes))
        self.assertIn("error: boom", logged.output[0])

    def test_no_program_loading_leaves_the_sensor_exactly_as_before(self):
        every = {name: "x" for name in daemon_module.LSM_PROGRAMS}
        with self.assertLogs(daemon_module.logger, logging.WARNING):
            made, written, _ = self.load(every)
        self.assertFalse(made.report()["kernel_paths"])
        self.assertTrue(any("is off" in note for note in made.notes))
        made._pairer.fallback("process_exec", {"pid": 1, "start_ns": 1, "monotonic_ns": 1, "filename": "/bin/true"})
        self.assertEqual(len(written), 1)                            # straight through, no holding
        self.assertEqual(made.refresh_watched_inodes(), 0)

    def test_hook_handler_emits_the_kernel_record_and_supersedes_the_typed_twin(self):
        made, written = made_daemon()
        ring = FakeBpf({"k": kernel_event(1, "/tmp/rt-x", ns=2_000, comm=b"rt-x")})
        with patch.object(daemon_module, "_bpf_load_silent", lambda text, cflags=(): ring if program_of(text) == "lsm" else (_ for _ in ()).throw(RuntimeError("no hook"))), \
                self.assertLogs(daemon_module.logger, logging.WARNING):
            made._load_lsm()
        made._pairer.fallback("process_exec", {"pid": 4242, "start_ns": 77, "monotonic_ns": 1_000, "filename": "./rt-x"})
        ring.handlers["lsm_events"](0, "k", 0)
        made._pairer.flush()
        made._pairer.flush()
        self.assertEqual([(k, p["path"]) for k, p in written], [("process_exec", "/tmp/rt-x")])
        self.assertEqual(made._event_count["execve"], 1)             # one process, one record
        self.assertEqual(made._lsm_seen, 1)

    def test_watched_inodes_are_kept_current_without_touching_other_entries(self):
        made, _, fakes = self.load({})
        table = fakes["lsm_inode"].maps["watched_inodes"]
        stats = {"/etc/shadow": (11, 8 * 256 + 1), "/etc/gshadow": (12, 8 * 256 + 1), "/etc/sudoers": (13, 8 * 256 + 1)}
        table[(99, 5)] = Fake(value=1)                                # a stale entry: the file was replaced
        with patch.object(daemon_module.os, "stat", lambda path: types.SimpleNamespace(st_ino=stats[path][0], st_dev=stats[path][1])), \
                patch.object(daemon_module.os, "major", lambda dev: dev >> 8, create=True), \
                patch.object(daemon_module.os, "minor", lambda dev: dev & 255, create=True):
            self.assertEqual(made.refresh_watched_inodes(), 3)
        self.assertEqual({(k.ino, k.dev): v.value for k, v in table.items()}, {(11, (8 << 20) | 1): 1, (12, (8 << 20) | 1): 2, (13, (8 << 20) | 1): 3})

    def test_a_missing_watched_file_is_skipped(self):
        made, _, fakes = self.load({})
        with patch.object(daemon_module.os, "stat", side_effect=FileNotFoundError):
            self.assertEqual(made.refresh_watched_inodes(), 0)


class AttackCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from scripts.lab import attack_coverage
        cls.module, cls.table = attack_coverage, attack_coverage.specs()

    def test_table_is_well_formed(self):
        ids = [item["id"] for item in self.table]
        self.assertEqual(len(ids), len(set(ids)))
        for item in self.table:
            self.assertLessEqual(set(item), self.module.FIELDS, item["id"])
            self.assertRegex(item["technique"], self.module.ID_FORMAT)
            self.assertTrue(item["name"] and item["tactic"] and item["run"])
            # every placeholder is one the runner fills (the reproduction is formatted before it is run)
            item["run"].format(tmp="/tmp/x", home="/tmp/x/home", port=1, c2port=2)

    def test_expected_rules_exist(self):
        import security.events as events
        source = (Path(events.__file__)).read_text(encoding="utf-8")
        known = set(re.findall(r'rule(?:, severity)? = "([a-z_]+)"', source)) | set(re.findall(r'else "([a-z_]+)"', source))
        for item in self.table:
            for rule in item["expected"]:
                self.assertIn(rule, known | {"possible_data_exfiltration"}, f"{item['id']} expects unknown rule {rule}")

    def test_reproductions_are_harmless(self):
        for item in self.table:
            run = item["run"]
            if not run.startswith("(not run)"):                       # documentation of root techniques is not executed
                for word in self.module.FORBIDDEN_IN_RUN:
                    self.assertNotIn(word, run, item["id"])
            for url in re.findall(r"https?://[^/\s'\"]+", run):
                self.assertTrue(url.split("://")[1].startswith(("127.0.0.1", "{")), f"{item['id']} reaches {url}")
            if item["needs_root"] or item["unreproducible"]:
                self.assertTrue(run.startswith("(not run)"), f"{item['id']} would be run")
            else:
                self.assertFalse(run.startswith("(not run)"))
                for path in re.findall(r"(?:>|>>|rm|touch|chmod[^/]*)\s+(/[^\s;&|]*)", run) + re.findall(r"\bcp\s+\S+\s+(/[^\s;&|]*)", run):
                    self.assertTrue(path.startswith(("/dev/null", "/tmp/")) or path == "/dev/null", f"{item['id']} writes {path}")

    def test_the_gaps_named_in_the_brief_are_in_the_table(self):
        text = " ".join(f"{item['technique']} {item['name']} {item['run']}".lower() for item in self.table)
        for needle in ("ptrace", "kernel modules", "setuid", "cron", "ld_preload"):
            self.assertIn(needle, text)
        misses = [item for item in self.table if not item["expected"] and not item["needs_root"]]
        self.assertGreaterEqual(len(misses), 8)                      # the report must be able to show real gaps
        self.assertTrue(any(item["needs_root"] for item in self.table))

    def test_classification_and_summary_count_only_what_was_run(self):
        spec = {**self.module.DEFAULTS, **{"id": "X", "technique": "T1003.008", "name": "n", "tactic": "t", "run": "r", "expected": ("sensitive_file_attempt",)}}
        hit = self.module.classify(spec, ["sensitive_file_attempt"], True)
        miss = self.module.classify(spec, [], True)
        other = self.module.classify({**spec, "expected": ()}, ["unusual_connection_attempt"], True)
        quiet = self.module.classify({**spec, "expected": ()}, [], True)
        skipped = self.module.classify({**spec, "needs_root": True}, [], False, "needs root")
        self.assertEqual((hit["status"], hit["prediction"]), ("detected", "agreed"))
        self.assertEqual((miss["status"], miss["prediction"]), ("missed", "disagreed (expected detection)"))
        self.assertEqual((other["status"], other["prediction"]), ("detected", "disagreed (detected, predicted miss)"))
        self.assertEqual((quiet["status"], quiet["prediction"]), ("missed", "agreed"))
        self.assertEqual(skipped["status"], "not_applicable")
        summary = self.module.summarize([hit, miss, other, quiet, skipped])
        self.assertEqual((summary["detected"], summary["missed"], summary["not_applicable"], summary["measured"]), (2, 2, 1, 4))
        self.assertEqual(summary["coverage"], "2 of 4 measured techniques detected")
        self.assertEqual(self.module.summarize([skipped])["coverage"], "nothing measured")

    def test_report_markdown_lists_the_three_outcomes(self):
        rows = [self.module.classify({**self.table[0]}, ["sensitive_file_attempt"], True),
                self.module.classify({**self.table[-12]}, [], True),
                self.module.classify({**self.table[-1]}, [], False, "needs a routable destination")]
        report = {"generated": "g", "platform": "Linux", "kernel": "k", "uid": 1000, "summary": self.module.summarize(rows), "techniques": rows}
        text = self.module.markdown(report)
        for heading in ("## Detected (1)", "## Missed (gaps) (1)", "## Not applicable (1)"):
            self.assertIn(heading, text)
        self.assertIn("1 of 2 measured techniques detected", text)

    def test_attribution_uses_the_process_tree_the_directory_or_the_port(self):
        incident = {"evidence": {"pid": 9, "target": {"path": "/tmp/cov-abc/payload"}}, "lineage": {"chain": [{"pid": 7}]}, "created": 10}
        attributed = self.module.attributed
        self.assertTrue(attributed(incident, {9}, "", set(), 0))
        self.assertTrue(attributed(incident, {7}, "", set(), 0))                    # a parent in the chain
        self.assertTrue(attributed(incident, {1}, "cov-abc", set(), 0))
        self.assertFalse(attributed(incident, {1}, "cov-other", set(), 0))
        port = {"evidence": {"pid": 5, "target": {"port": 4444}}, "created": 10}
        self.assertTrue(attributed(port, {1}, "x", {4444}, 5))
        self.assertFalse(attributed(port, {1}, "x", {4444}, 11))                    # before the run began

    def test_it_runs_nothing_without_opt_in_and_lists_without_running(self):
        import contextlib
        import io
        with patch.dict("os.environ", {}, clear=False), contextlib.redirect_stdout(io.StringIO()) as out:
            os_environ = __import__("os").environ
            os_environ.pop("LINXAI_TEST_COVERAGE", None)
            self.assertEqual(self.module.main([]), 3)
            self.assertIn("PENDING", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.module.main(["--list"]), 0)
        self.assertIn("T1055.008", out.getvalue())


class ProbeCheckScriptTests(unittest.TestCase):
    def test_root_check_covers_every_hook_and_the_fallback(self):
        text = (Path(__file__).resolve().parent / "scripts" / "lab" / "vm" / "lsm-observe-check.sh").read_text(encoding="utf-8")
        for needle in ("lsm.c", "lsm_rename.c", "lsm_inode.c", "-DLINXAI_BASELINE=1", "bprm_check_security", "file_open", "path_rename", "inode_permission",
                       "PASS", "FAIL", "id -u", "/sys/kernel/security/lsm"):
            self.assertIn(needle, text)
        self.assertNotIn("systemctl", text.replace("# systemctl", ""))


if __name__ == "__main__":
    unittest.main()
