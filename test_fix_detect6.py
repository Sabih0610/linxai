"""Detection gaps of the 13 Dec 2026 Atomic Red Team run. Offline: no BCC, no root, no kernel, no network.

What these tests cannot show: that the real sensor delivers the write opens (the admit() change only lets them through
the root sensor's filter; the VM re-run measures it), the real argv capture limits on a VM, and whether a shell's
redirect really is opened under the shell's comm. They run synthetic records through the real normalize/detect/Monitor.

1  history_file_tampering (open of a history file by a non-shell; truncate/ln/cp/tee/dd/sh -c forms) with the benign
   shell-saves-its-history false positive tested explicitly
2  more shell start-up files in persistence_write_attempt
3  history_logging_disabled (argv only) and what it cannot see
4  discovery_burst (bounded) and the setuid_file_sweep advisory
6  BP-007 cross-batch ordering"""
import unittest

from security.discovery import DiscoveryBurst, MAX_PARENTS, MAX_TOOLS
from security.events import admit, detect, normalize
from security.monitor import Monitor, PENDING_LIMIT
from security.sensor import Buffer
from test_application import MemoryStore

O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND = 0o1, 0o2, 0o100, 0o1000, 0o2000


def open_record(path, flags, process="cat", uid=1000, **more):
    return {"event_type": "file_open", "payload": {"filename": path, "path": path, "path_how": "kernel", "flags": flags, "uid": uid, "pid": 50,
                                                   "start_ns": 5, "monotonic_ns": 6, "process": process, **more}}


def exec_record(path, args=None, process=None, uid=1000, pid=60, ppid=40, **more):
    payload = {"filename": path, "path": path, "path_how": "kernel", "uid": uid, "pid": pid, "ppid": ppid, "start_ns": pid, "monotonic_ns": pid + 1,
               "process": process or path.rsplit("/", 1)[-1], **more}
    if args is not None:
        payload.update(args=args, args_source="kernel")
    return {"event_type": "process_exec", "payload": payload}


def judge(record):
    if not admit(record):
        return None
    incident = detect(normalize(record, "h", "b", source="kernel"))
    return incident["rule"] if incident else None


class HistoryOpenTests(unittest.TestCase):
    H = "/home/u/.bash_history"

    def test_truncating_or_overwriting_programs_fire(self):
        for flags in (O_WRONLY | O_TRUNC, O_WRONLY | O_CREAT | O_TRUNC, O_WRONLY, O_RDWR):
            for process in ("truncate", "cat", "python3", "tee", "vim"):
                self.assertEqual(judge(open_record(self.H, flags, process)), "history_file_tampering", (flags, process))
        for name in ("/home/u/.zsh_history", "/home/u/.sh_history", "/root/.history", "/home/u/.local/share/fish/fish_history"):
            self.assertEqual(judge(open_record(name, O_WRONLY | O_TRUNC, "truncate")), "history_file_tampering", name)

    def test_a_shell_saving_its_own_history_never_fires(self):
        for process in ("bash", "sh", "zsh", "fish", "dash"):
            for flags in (O_WRONLY | O_APPEND | O_CREAT, O_WRONLY | O_CREAT | O_TRUNC, O_WRONLY):
                self.assertIsNone(judge(open_record(self.H, flags, process)), (process, flags))

    def test_an_append_by_another_program_and_every_read_are_quiet(self):
        self.assertIsNone(judge(open_record(self.H, O_WRONLY | O_APPEND, "tee")))          # tee -a: nothing is erased
        self.assertIsNone(judge(open_record(self.H, O_RDWR | O_APPEND, "python3")))
        self.assertFalse(admit(open_record(self.H, 0, "cat")))                              # a read is not even queued
        self.assertFalse(admit(open_record("/home/u/.bash_history.bak2", O_WRONLY, "cat")))  # look-alike names
        self.assertFalse(admit(open_record("/home/u/notes/bash_history", O_WRONLY, "cat")))

    def test_the_known_limit_a_redirect_typed_into_a_shell_is_a_shell_open(self):
        # `: > ~/.bash_history` and `cat /dev/null > ~/.bash_history` are opened by the shell (comm bash/sh) before the
        # program starts: the same record as the shell saving its history. Not detectable by this rule; documented.
        self.assertIsNone(judge(open_record(self.H, O_WRONLY | O_CREAT | O_TRUNC, "bash")))

    def test_an_unresolved_or_guessed_name_is_judged_by_its_tail(self):
        self.assertEqual(judge(open_record(".bash_history", O_WRONLY | O_TRUNC, "truncate", path_how="unresolved")), "history_file_tampering")
        self.assertEqual(judge(open_record("/lab/dir/.bash_history", O_WRONLY | O_TRUNC, "truncate", path_how="parent_cwd")), "history_file_tampering")

    def test_normalized_target_marks_truncate_and_append(self):
        event = normalize(open_record(self.H, O_WRONLY | O_TRUNC), "h", "b", source="kernel")
        self.assertTrue(event["target"]["write"] and event["target"]["truncate"] and "append" not in event["target"])
        event = normalize(open_record(self.H, O_WRONLY | O_APPEND), "h", "b", source="kernel")
        self.assertTrue(event["target"]["append"] and "truncate" not in event["target"])


class HistoryCommandTests(unittest.TestCase):
    def rule(self, exe, *args):
        return judge(exec_record(exe, [exe.rsplit("/", 1)[-1], *args]))

    def test_tools_named_with_a_history_file(self):
        self.assertEqual(self.rule("/usr/bin/truncate", "-s", "0", "/h/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/usr/bin/ln", "-sf", "/dev/null", "/h/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/usr/bin/cp", "/dev/null", "/h/.zsh_history"), "history_file_tampering")
        self.assertEqual(self.rule("/usr/bin/tee", "/h/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/usr/bin/dd", "if=/dev/null", "of=/h/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/usr/bin/mv", "/tmp/x", "/h/.bash_history"), "history_file_tampering")

    def test_one_line_shell_forms(self):
        self.assertEqual(self.rule("/bin/sh", "-c", "cat /dev/null > ~/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/bin/bash", "-c", ">~/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/bin/bash", "-c", ": >| /h/.zsh_history"), "history_file_tampering")
        self.assertEqual(self.rule("/bin/sh", "-c", "truncate -s0 /h/.bash_history"), "history_file_tampering")
        self.assertEqual(self.rule("/bin/sh", "-c", "ln -sf /dev/null /h/.bash_history"), "history_file_tampering")

    def test_benign_near_matches(self):
        for exe, args in (("/usr/bin/tee", ("-a", "/h/.bash_history")), ("/usr/bin/cp", ("/h/.bash_history", "/backup/x")),
                          ("/usr/bin/ln", ("-s", "/etc/hosts", "/h/hosts")), ("/usr/bin/truncate", ("-s", "0", "/h/log")),
                          ("/usr/bin/cat", ("/h/.bash_history",)), ("/usr/bin/grep", ("ssh", "/h/.bash_history")),
                          ("/bin/sh", ("-c", "grep ssh ~/.bash_history 2>/dev/null")),     # 2> is a descriptor redirect, not a write
                          ("/bin/sh", ("-c", "cat ~/.bash_history >> /tmp/x")),
                          ("/bin/sh", ("-c", "echo hi >> ~/.bash_history")),               # an append
                          ("/bin/sh", ("-c", "cat ~/.bash_history > /tmp/copy"))):         # reads it, writes elsewhere
            self.assertIsNone(self.rule(exe, *args), (exe, args))

    def test_no_command_line_means_no_judgement(self):
        self.assertIsNone(judge(exec_record("/usr/bin/truncate")))

    def test_rm_stays_with_the_adapted_deletion_rule(self):
        from security import rules
        incident = detect(normalize(exec_record("/usr/bin/rm", ["rm", "-f", "/h/.bash_history"]), "h", "b", source="kernel"))
        self.assertEqual(incident["rule"], "history_file_deletion")
        self.assertTrue(rules.load())


class ShellStartupTests(unittest.TestCase):
    def test_the_missing_startup_files_are_persistence_writes(self):
        for name in (".shrc", ".zshenv", ".zlogin", ".zlogout", ".kshrc", ".cshrc", ".tcshrc", ".login", ".bash_logout", ".config/fish/config.fish",
                     ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile"):
            self.assertEqual(judge(open_record(f"/home/u/{name}", O_WRONLY | O_APPEND, "sh")), "persistence_write_attempt", name)
            self.assertIsNone(judge(open_record(f"/home/u/{name}", 0, "sh")), name)          # reading at start-up is not an incident
        self.assertIsNone(judge(open_record("/home/u/.shrc.bak", O_WRONLY, "sh")))
        self.assertEqual(judge(open_record(".shrc", O_WRONLY, "sh", path_how="unresolved")), "persistence_write_attempt")


class HistoryLoggingTests(unittest.TestCase):
    def rule(self, exe, *args):
        return judge(exec_record(exe, [exe.rsplit("/", 1)[-1], *args]))

    def test_visible_forms_fire(self):
        for text in ("export HISTFILE=/dev/null", "unset HISTFILE", "HISTSIZE=0 ; ls", "export HISTFILESIZE=0", "set +o history; id",
                     "HISTCONTROL=ignorespace", "export HISTIGNORE='*'", "history -c", "HISTFILE= ; true"):
            self.assertEqual(self.rule("/bin/bash", "-c", text), "history_logging_disabled", text)
        self.assertEqual(self.rule("/usr/bin/env", "HISTFILE=/dev/null", "bash"), "history_logging_disabled")
        self.assertEqual(self.rule("/usr/bin/env", "HISTSIZE=0", "bash"), "history_logging_disabled")

    def test_multi_line_script_as_the_sensor_captures_it(self):
        # The captured vector writes a newline as the four characters \x0a, and the kernel copy used to stop at 96 bytes, now 256 (13 Dec 2026, VM).
        bad = "echo $HISTSIZE\\x0aexport HISTSIZE=0\\x0aecho \"runnning some commands to populate the history\"\\x0awhoami\\x0ag"
        self.assertEqual(self.rule("/bin/sh", "-c", bad), "history_logging_disabled")
        self.assertEqual(self.rule("/bin/sh", "-c", "export HISTCONTROL=ignoreboth\\x0a#x"), "history_logging_disabled")
        self.assertEqual(self.rule("/bin/sh", "-c", "echo $HISTSIZE\\x0aexport HISTSIZE=10\\x0awhoami"), None)
        self.assertEqual(self.rule("/bin/sh", "-c", 'echo "" > /tmp/h/.bash_history\\x0a'), "history_file_tampering")
        self.assertEqual(self.rule("/bin/sh", "-c", "cat /dev/null > /tmp/h/.bash_history\\x0a"), "history_file_tampering")
        self.assertIsNone(self.rule("/bin/sh", "-c", "echo ok > /tmp/h/notes.txt\\x0a"))

    def test_ordinary_use_and_unobservable_forms_stay_quiet(self):
        for text in ("export HISTSIZE=10000", "HISTFILE=~/.my_history", "echo HISTFILE", "HISTCONTROL=ignoredups"):
            self.assertIsNone(self.rule("/bin/bash", "-c", text), text)
        self.assertIsNone(self.rule("/bin/bash"))                                   # an interactive shell: built-ins typed into it are not seen
        self.assertIsNone(self.rule("/bin/bash", "/tmp/script.sh"))                 # a script file: its lines are not seen
        self.assertIsNone(self.rule("/usr/bin/env", "LANG=C", "bash"))
        self.assertIsNone(self.rule("/usr/bin/printf", "HISTFILE=/dev/null"))       # only shells and env are judged


class MemfdTests(unittest.TestCase):
    def test_memfd_exec_is_high(self):
        incident = detect(normalize(exec_record("/memfd:x"), "h", "b", source="kernel"))
        self.assertEqual((incident["rule"], incident["severity"]), ("memfd_executable_attempt", "high"))
        self.assertIsNone(judge(exec_record("/usr/bin/memfd-tool")))


class SweepAdvisoryTests(unittest.TestCase):
    def test_setuid_sweep_is_an_advisory_not_an_incident(self):
        for mode in ("-4000", "/4000", "-2000", "-u=s", "-6000"):
            event = normalize(exec_record("/usr/bin/find", ["find", "/usr/bin", "-perm", mode]), "h", "b", source="kernel")
            self.assertIsNone(detect(event), mode)
            self.assertEqual(event["advisory"]["rule"], "setuid_file_sweep")
            self.assertEqual(event["advisory"]["severity"], "info")
        for args in (["find", ".", "-name", "x"], ["find", ".", "-perm", "644"], ["find", ".", "-perm", "-0100"]):
            event = normalize(exec_record("/usr/bin/find", args), "h", "b", source="kernel")
            self.assertIsNone(detect(event))
            self.assertNotIn("advisory", event)


def tool_event(name, ppid=40, uid=1000, at=1.0, n=[0], args=None):
    n[0] += 1
    return {"kind": "process_exec", "uid": uid, "ppid": ppid, "boot": "b", "id": f"00000000-0000-4000-8000-{n[0]:012d}", "source": "kernel",
            "received_ns": int(at * 1e9), "target": {"path": f"/usr/bin/{name}"}, **({"cmdline": {"args": args}} if args else {})}


class DiscoveryBurstTests(unittest.TestCase):
    TOOLS = ("whoami", "id", "uname", "hostname", "ps", "ss", "lsmod", "uptime")

    def test_six_different_tools_in_a_minute_give_one_low_advisory(self):
        burst, found = DiscoveryBurst(), []
        for i, name in enumerate(self.TOOLS):
            found.append(burst.observe(tool_event(name, at=1 + i)))
        raised = [f for f in found if f]
        self.assertEqual(len(raised), 1)
        self.assertEqual(found.index(raised[0]), 5)
        incident = raised[0]
        self.assertEqual((incident["rule"], incident["severity"], incident["response"]), ("discovery_burst", "low", "advisory"))
        self.assertEqual(len(incident["correlation"]["tools"]), 6)

    def test_repeats_other_parents_root_slow_and_non_tools_do_not_count(self):
        burst = DiscoveryBurst()
        self.assertFalse(any(burst.observe(tool_event("id", at=i)) for i in range(40)))                       # one tool, many times
        self.assertFalse(any(burst.observe(tool_event(n, ppid=100 + i, at=50 + i)) for i, n in enumerate(self.TOOLS)))   # different parents
        self.assertFalse(any(burst.observe(tool_event(n, uid=0, ppid=7, at=60 + i)) for i, n in enumerate(self.TOOLS)))  # root
        self.assertFalse(any(burst.observe(tool_event(n, ppid=8, at=100 + 20 * i)) for i, n in enumerate(self.TOOLS)))   # 20 s apart: the window expires
        self.assertFalse(any(burst.observe(tool_event(n, ppid=9, at=300 + i)) for i, n in enumerate(("ls", "cat", "grep", "sed", "awk", "sort", "cp"))))
        self.assertFalse(burst.observe(tool_event("id", ppid=1, at=900)))                                       # no usable parent

    def test_conditional_tools_and_the_setuid_sweep_count_only_in_their_discovery_form(self):
        burst = DiscoveryBurst()
        names = [("sudo", ["sudo", "-l"]), ("find", ["find", "/", "-perm", "-4000"]), ("crontab", ["crontab", "-l"]), ("docker", ["docker", "ps"]), ("whoami", None), ("id", None)]
        found = [burst.observe(tool_event(n, ppid=5, at=1 + i, args=a)) for i, (n, a) in enumerate(names)]
        self.assertTrue(found[-1])
        burst = DiscoveryBurst()
        plain = [("sudo", ["sudo", "apt"]), ("find", ["find", "."]), ("crontab", ["crontab", "-e"]), ("docker", ["docker", "run"]), ("whoami", None), ("id", None)]
        self.assertFalse(any(burst.observe(tool_event(n, ppid=5, at=1 + i, args=a)) for i, (n, a) in enumerate(plain)))

    def test_memory_is_bounded(self):
        burst = DiscoveryBurst()
        for i in range(MAX_PARENTS * 3):
            burst.observe(tool_event("id", ppid=2 + i, at=1))
        self.assertLessEqual(len(burst.parents), MAX_PARENTS)
        for i in range(200):
            burst.observe(tool_event(f"whoami{i}", ppid=3, at=2))
        self.assertTrue(all(len(v["tools"]) <= MAX_TOOLS for v in burst.parents.values()))

    def test_snapshot_restore(self):
        burst = DiscoveryBurst()
        for i, name in enumerate(self.TOOLS[:3]):
            burst.observe(tool_event(name, at=1 + i))
        mark = burst.snapshot()
        for i, name in enumerate(self.TOOLS[3:]):
            burst.observe(tool_event(name, at=5 + i))
        burst.restore(mark)
        self.assertEqual(sum(len(v["tools"]) for v in burst.parents.values()), 3)

    def test_the_monitor_stores_the_advisory_through_the_sensor_path(self):
        buffer, store = Buffer("host", "boot", capacity=64, source="kernel"), MemoryStore()

        class Trusted:
            trusted = True
            def poll(self, cursor, epoch): return buffer.poll(cursor, epoch)
        monitor = Monitor(store, Trusted(), facts=lambda event: None, lineage=lambda event: {"identity": "x", "chain": []})
        for i, name in enumerate(self.TOOLS):
            buffer.publish(exec_record(f"/usr/bin/{name}", [name], pid=70 + i))
        monitor.tick()
        rules_seen = [i["rule"] for i in store.list("incident")]
        self.assertEqual(rules_seen, ["discovery_burst"])
        self.assertEqual(len(store.list("event")), len(self.TOOLS))


class CrossBatchTests(unittest.TestCase):
    """BP-007: the connect of a copied shell is processed before the exec record that marks the copy."""

    def setUp(self):
        self.buffer, self.store, self.clock = Buffer("host", "boot", capacity=64, source="kernel"), MemoryStore(), [100.0]
        buffer = self.buffer

        class Trusted:
            trusted = True
            def poll(self, cursor, epoch): return buffer.poll(cursor, epoch)
        self.monitor = Monitor(self.store, Trusted(), facts=lambda event: None, lineage=lambda event: {"identity": "x", "chain": []},
                               monotonic=lambda: self.clock[0])

    def connect(self, pid=300, process="kw"):
        return {"event_type": "network_connect", "payload": {"dest_ip": "203.0.113.5", "dest_port": 8080, "family": 2, "protocol": 6, "uid": 1000, "pid": pid,
                                                              "start_ns": 9000 + pid, "monotonic_ns": 5, "process": process}}

    def mark(self, pid=300):
        return exec_record("/home/u/kw", ["kw"], process="kw", pid=pid, ppid=40, exe_shell="size") | {}

    def rules(self):
        return [i["rule"] for i in self.store.list("incident")]

    def test_the_connect_first_then_the_mark_in_a_later_batch_is_detected(self):
        self.buffer.publish(self.connect())
        self.monitor.tick()
        self.assertEqual(self.rules(), [])                       # nothing is known yet
        self.clock[0] += 2
        record = self.mark()
        record["payload"]["start_ns"] = 9300
        self.buffer.publish(record)
        self.monitor.tick()
        found = [i for i in self.store.list("incident") if i["rule"] == "shell_network_connection"]
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["late_mark"])
        self.assertEqual(found[0]["evidence"]["exe_shell"], "size")

    def test_a_different_process_or_a_late_mark_is_not_matched(self):
        self.buffer.publish(self.connect(pid=300))
        self.monitor.tick()
        record = self.mark(pid=301)
        record["payload"]["start_ns"] = 9301
        self.buffer.publish(record)
        self.monitor.tick()
        self.assertEqual(self.rules(), [])
        self.buffer.publish(self.connect(pid=310))
        self.monitor.tick()
        self.clock[0] += 60                                      # the remembered connect has expired
        record = self.mark(pid=310)
        record["payload"]["start_ns"] = 9310
        self.buffer.publish(record)
        self.monitor.tick()
        self.assertEqual(self.rules(), [])

    def test_same_batch_order_still_works_and_no_double_incident(self):
        record = self.mark()
        record["payload"]["start_ns"] = 9300
        self.buffer.publish(self.connect())
        self.buffer.publish(record)
        self.monitor.tick()
        self.assertEqual(self.rules().count("shell_network_connection"), 1)
        self.monitor.tick()
        self.assertEqual(self.rules().count("shell_network_connection"), 1)

    def test_ordinary_connects_do_not_grow_the_pending_list_past_its_bound(self):
        for i in range(PENDING_LIMIT + 50):
            self.buffer.publish(self.connect(pid=1000 + i, process="curl"))
            if i % 30 == 29:
                self.monitor.drain()
        self.monitor.drain()
        self.assertLessEqual(len(self.monitor.pending), PENDING_LIMIT)

    def test_shell_connects_are_not_remembered(self):
        self.buffer.publish(self.connect(process="bash"))
        self.monitor.tick()
        self.assertEqual(len(self.monitor.pending), 0)


class LabScriptTests(unittest.TestCase):
    """The new rules-run.sh cases. Not run here (no VM, no sensor); only their shape is checked."""

    def test_new_cases_exist_stay_ordinary_user_and_use_standins_for_the_two_tools(self):
        from pathlib import Path
        import re
        raw = (Path(__file__).resolve().parent / "scripts" / "lab" / "vm" / "rules-run.sh").read_bytes()
        self.assertNotIn(b"\r", raw)
        script = raw.decode("utf-8")
        for rule in ("history_file_tampering", "history_logging_disabled", "setuid_file_sweep", "discovery_burst", "memfd_executable_attempt",
                     "persistence_write_attempt"):
            self.assertIn(f"# rule: {rule}", script)
        self.assertIn("standin 'wget' -O /tmp/", script)
        self.assertIn("standin 'dd' 'of=/proc/1/mem'", script)
        for left in ("ssh_unusual_port", "web_account_command_execution", "sudoers_write", "malware_callback_port"):
            self.assertRegex(script, rf'echo "{left} +not reproduced on the lab"')
        code = re.sub(r"'[^']*'", "''", "\n".join(l for l in script.splitlines() if not l.lstrip().startswith("#")))
        self.assertNotRegex(code, r"\bsudo\b")
        self.assertNotIn("rm -rf", code)

    def test_owner_rules_script_is_root_only_restores_and_never_touches_sudoers_itself(self):
        from pathlib import Path
        import re
        raw = (Path(__file__).resolve().parent / "scripts" / "lab" / "vm" / "rules-owner-run.sh").read_bytes()
        self.assertNotIn(b"\r", raw)
        script = raw.decode("utf-8")
        self.assertIn("set -u", script)
        self.assertIn('[ "$(id -u)" = 0 ]', script)
        self.assertIn("trap cleanup EXIT", script)
        self.assertIn('rm -f -- "$SUDOERS_TEST"', script)
        code = "\n".join(l for l in script.splitlines() if not l.lstrip().startswith("#"))
        self.assertIn('SUDOERS_TEST="/etc/sudoers.d/zz-linxai.rule-test"', code)       # a dot in the name: sudo never reads it
        self.assertNotRegex(code, r"/etc/sudoers(?!\.d/zz-linxai\.rule-test)[\"' ]")        # /etc/sudoers itself is never named
        self.assertNotRegex(code, r"\b(rm -rf|usermod|useradd|iptables|systemctl (stop|start|restart|enable|disable))\b")
        self.assertIn("203.0.113.7", code)                                               # TEST-NET-3 only
        for rule in ("web_account_command_execution", "sudoers_write", "malware_callback_port", "ssh_unusual_port"):
            self.assertIn(rule, script)

    def test_the_script_parses_with_bash_when_bash_exists(self):
        import shutil, subprocess
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("no bash")
        from pathlib import Path
        result = subprocess.run([bash, "-n", str(Path(__file__).resolve().parent / "scripts" / "lab" / "vm" / "rules-run.sh")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
