"""Detection fixes of 12 Dec 2026 (VM run on 0f60f7f). Offline: no BCC, no root, no kernel, no network; no syscall is made.
What these tests cannot show: the kernel's real kmod resolution, the raw execveat on the VM, BCC's real per-CPU value
types and the rules-run.sh case on a VM; the lab re-run measures those.

1  insmod_execution matches argv[0]'s name when the executed file is kmod (insmod, modprobe, rmmod are kmod symlinks)
2  rules-run.sh copies a dummy passwd under a mktemp -d in /tmp (the rule needs /tmp/ in the arguments)
3  BP-008 uses a raw execveat syscall (322, AT_EMPTY_PATH) through ctypes, not os.execveat
4  lsm-observe-check.sh reads the per-CPU counter without int() on bytes"""
import ast
import json
from pathlib import Path
import re
import types
import unittest

from security import events, rules

ROOT = Path(__file__).resolve().parent


def exec_event(path, args=None):
    event = {"kind": "process_exec", "uid": 1000, "process": "x", "target": {"path": path, "resolution": "kernel"}}
    if args is not None:
        event["cmdline"] = {"args": args, "source": "kernel", "masked": True}
    return event


def view(path, args=None):
    return events.rule_view(exec_event(path, args), path, "kernel", path, False)


def fired(path, args=None):
    result = rules.evaluate(view(path, args))
    return result["rule"] if result else None


class InsmodTests(unittest.TestCase):
    def test_kmod_run_as_insmod_matches_and_keeps_attribution(self):
        result = rules.evaluate(view("/usr/bin/kmod", ["/usr/sbin/insmod", "--version"]))
        self.assertEqual(result["rule"], "insmod_execution")
        self.assertEqual(result["source"]["rule_id"], "106d7cbd-80ff-4985-b682-a7043e5acb72")
        self.assertEqual(result["source"]["author"], "Pawel Mazur")
        self.assertTrue(result["source"]["modified"])
        self.assertEqual(fired("/usr/bin/kmod", ["insmod", "x.ko"]), "insmod_execution")

    def test_other_kmod_names_and_other_programs_do_not_match(self):
        for argv0 in ("/usr/sbin/modprobe", "/usr/sbin/rmmod", "kmod", "/usr/sbin/lsmod"):
            self.assertIsNone(fired("/usr/bin/kmod", [argv0, "--version"]), argv0)
        self.assertIsNone(fired("/usr/bin/true", ["insmod"]))          # argv[0] counts only for the multi-call binary
        self.assertIsNone(fired("/usr/bin/kmod"))                       # no command line: nothing says which tool

    def test_executed_file_named_insmod_still_matches(self):
        self.assertEqual(fired("/usr/sbin/insmod"), "insmod_execution")
        self.assertEqual(fired("/usr/sbin/insmod", ["insmod", "x.ko"]), "insmod_execution")

    def test_catalogue_loads_and_no_other_rule_is_multicall_exposed(self):
        loaded = rules.load(force=True)
        self.assertIn("insmod_execution", [r["name"] for r in loaded])
        for rule in loaded:        # only insmod names a kmod tool; a rule on the file name kmod itself would be a different, wider rule
            for predicate in rule["all"] + rule["any"]:
                if "both" not in predicate and predicate["field"] == "basename":
                    values = predicate["value"] if isinstance(predicate["value"], list) else [predicate["value"]]
                    self.assertFalse({"insmod", "modprobe", "rmmod", "kmod"} & set(values), rule["name"])


class RulesRunTests(unittest.TestCase):
    def test_credential_copy_case_uses_a_tmp_directory(self):
        text = (ROOT / "scripts" / "lab" / "vm" / "rules-run.sh").read_text(encoding="utf-8")
        line = next(l for l in text.splitlines() if "mktemp" in l and "CREDTMP" in l)
        self.assertIn("mktemp -d /tmp/", line)
        self.assertIn('case_run credential_file_copy_from_temp cp "$CREDTMP/passwd" "$CREDTMP/copy"', text)
        self.assertNotIn('mkdir "$WORK/etc"', text)
        self.assertIn('rm -r "$CREDTMP"', text)
        self.assertNotRegex(text, r"(^|[ \"'])/etc/(passwd|shadow)")        # no real credential file is named

    def test_the_command_that_case_produces_matches_the_rule(self):
        args = ["cp", "/tmp/linxai-rules-cred.AbCdEf/passwd", "/tmp/linxai-rules-cred.AbCdEf/copy"]
        self.assertEqual(fired("/usr/bin/cp", args), "credential_file_copy_from_temp")
        self.assertIsNone(fired("/usr/bin/cp", ["cp", "/run/user/1000/linxai-rules.x/etc/passwd", "/run/user/1000/linxai-rules.x/etc/copy"]))


class Bp008Tests(unittest.TestCase):
    def row(self):
        data = json.loads((ROOT / "tests" / "bypass_regressions.json").read_text(encoding="utf-8"))
        return next(r for r in data["cases"] if r["id"] == "BP-008")

    def test_lab_command_is_a_raw_execveat_syscall_and_parses(self):
        for key in ("lab", "reproduction"):
            text = self.row()[key]
            self.assertNotIn("os.execveat", text)
            self.assertIn("ctypes", text)
            self.assertIn("syscall(322,fd,b'',", text)                  # x86_64 execveat
            self.assertIn("0x1000", text)                               # AT_EMPTY_PATH
            code = re.search(r'python3 -c "(.*)"$', text).group(1)
            ast.parse(code)                                             # parse only: nothing is executed here
        lab = self.row()["lab"]
        self.assertTrue(lab.startswith("cp /usr/bin/true {tmp}/xt && "))     # harmless: a copy of true
        self.assertIn("{tmp}/xt", lab)
        self.assertEqual(self.row()["expected_incident"], "temporary_executable_attempt")


class PerCpuReadTests(unittest.TestCase):
    @staticmethod
    def cpu_total():
        text = (ROOT / "scripts" / "lab" / "vm" / "lsm-observe-check.sh").read_text(encoding="utf-8")
        source = text.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "cpu_total")
        namespace = {}
        exec(compile(ast.Module([node], []), "cpu_total", "exec"), namespace)
        return namespace["cpu_total"]

    def test_reads_bytes_values_and_ctypes_like_values(self):
        total = self.cpu_total()
        eight = lambda n: n.to_bytes(8, "little")
        zero_bytes = b"\x00" * 16
        self.assertEqual(total(zero_bytes), 0)                           # the failing case: raw zero bytes
        self.assertEqual(total(eight(5) + eight(300) + eight(0)), 305)   # one buffer, one u64 per CPU
        self.assertEqual(total([eight(1), eight(2), eight(3)]), 6)       # an iterable of per-CPU byte values
        self.assertEqual(total([types.SimpleNamespace(value=4), types.SimpleNamespace(value=6)]), 10)
        self.assertEqual(total([1, 2, 3]), 6)
        self.assertEqual(total(bytearray(eight(7))), 7)

    def test_sums_the_whole_table(self):
        total = self.cpu_total()
        table = {0: [b"\x00" * 8, (3).to_bytes(8, "little")], 1: [types.SimpleNamespace(value=4)], 2: (9).to_bytes(8, "little") * 2}
        self.assertEqual(sum(total(v) for v in table.values()), 3 + 4 + 18)
        text = (ROOT / "scripts" / "lab" / "vm" / "lsm-observe-check.sh").read_text(encoding="utf-8")
        self.assertNotIn("int(c)", text)


if __name__ == "__main__":
    unittest.main()
