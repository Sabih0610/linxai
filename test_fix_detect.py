"""Fix round 11 Dec 2026, package DETECT (audit ids CS-01/RB-02, CS-02/RB-04, CS-03, CS-04,
RB-03/CS-12, T-1/RB-09, RB-08). Offline: no BCC, no root, no real /proc."""
import hashlib
import importlib.util
import logging
import os
from pathlib import Path
import tempfile
import types
import unittest

import ebpf.daemon as daemon_module
from security.events import admit, detect, normalize, redundant_connect, validate, watched
from security.lineage import lineage, same_process
from security.procfacts import ToolCatalog, facts, resolve_path

ROOT = Path(__file__).resolve().parent
PROBES = ROOT / "ebpf" / "probes"
# SHA-256 of each probe as verified on the lab VM on 8 Dec 2026 (LF line endings).
VERIFIED_PROBES = {"execve.c": "8a93adf4b66557eaa680e6e6c2c59c8e43ad1c81bd104530b2d5995f102dcff6", "connect.c": "49594b28d315a709b5e5c45cd4eb1c31cf16c045c1613f65a05424a1dfafe530", "openat.c": "08d5c6dd168698f62ce0ca35b89c05c3fedaf518c5b66bed55cfa60daa9fc33c"}


def links(table):
    def readlink(path):
        if path not in table:
            raise FileNotFoundError(path)
        return table[path]
    return readlink


def daemon(table=None):
    made = object.__new__(daemon_module.eBPFDaemon)
    made._init_state()
    made._readlink = links(table or {})
    made.variants = {"execve": "current", "connect": "current", "openat": "current"}
    return made


def opened(name, pid=9, uid=1000, flags=0, start=5, **more):
    return types.SimpleNamespace(pid=pid, uid=uid, flags=flags, start_ns=start, monotonic_ns=6, comm=b"cat",
                                 filename=name.encode(), **more)


def executed(name, pid=9, ppid=4, uid=1000, start=5):
    return types.SimpleNamespace(pid=pid, ppid=ppid, uid=uid, start_ns=start, monotonic_ns=6, comm=b"bash", filename=name.encode())


def judged(kind, payload):
    """A decoded record through the sensor's filter, normalization and the rules."""
    record = {"event_type": kind, "payload": payload}
    if not admit(record):
        return "not admitted", None
    event = normalize(record, "h", "b", source="kernel")
    incident = detect(event)
    return (incident["rule"] if incident else None), event


class PathResolutionTests(unittest.TestCase):
    """CS-01 / RB-02: a relative name or a /proc/<pid>/root path stepped around the path rules."""

    def test_relative_names_are_joined_with_the_working_directory(self):
        table = links({"/proc/9/cwd": "/etc", "/proc/9/fd/7": "/etc/sudoers.d", "/proc/8/cwd": "/tmp"})
        self.assertEqual(resolve_path("shadow", 9, readlink=table), ("/etc/shadow", "cwd"))
        self.assertEqual(resolve_path("./shadow", 9, readlink=table), ("/etc/shadow", "cwd"))
        self.assertEqual(resolve_path("../etc/shadow", 8, readlink=table), ("/etc/shadow", "cwd"))
        self.assertEqual(resolve_path("./payload", 8, readlink=table), ("/tmp/payload", "cwd"))
        self.assertEqual(resolve_path("x", 9, dfd=7, readlink=table), ("/etc/sudoers.d/x", "dirfd"))
        self.assertEqual(resolve_path("shadow", 9, dfd=-100, readlink=table), ("/etc/shadow", "cwd"))
        self.assertEqual(resolve_path("/etc/shadow", 9, readlink=table), (None, None))       # nothing to add
        self.assertEqual(resolve_path("/proc/9/status", 9, readlink=table), (None, None))

    def test_failed_lookups_are_unresolved_never_dropped(self):
        gone = links({"/proc/4/cwd": "/etc"})
        self.assertEqual(resolve_path("shadow", 9, readlink=gone), ("shadow", "unresolved"))
        self.assertEqual(resolve_path("shadow", 9, parent=4, readlink=gone), ("/etc/shadow", "parent_cwd"))
        self.assertEqual(resolve_path("shadow", 9, dfd=7, parent=4, readlink=gone), ("shadow", "unresolved"))   # dirfd is not cwd
        self.assertEqual(resolve_path("/proc/self/cwd/shadow", 9, readlink=gone), ("shadow", "unresolved"))
        self.assertEqual(resolve_path("", 9, exe=True, readlink=gone), (None, "unresolved"))
        deep = links({"/proc/9/cwd": "/" + "d" * 1100})
        self.assertEqual(resolve_path("shadow", 9, readlink=deep), ("shadow", "unresolved"))  # too long to carry

    def test_proc_links_are_followed_component_by_component(self):
        table = links({"/proc/9/root": "/", "/proc/9/cwd": "/tmp", "/proc/77/root": "/", "/proc/9/fd/3": "/etc",
                       "/proc/9/fd/4": "socket:[55]", "/proc/9/exe": "/memfd:x (deleted)", "/proc/9/task/12/cwd": "/etc"})
        for name in ("/proc/self/root/etc/shadow", "/proc/thread-self/root/etc/shadow", "/proc/77/root/etc/shadow",
                     "//proc/./self/root//etc/shadow", "/proc/self/root/proc/self/root/etc/shadow",
                     "/proc/self/cwd/../etc/shadow", "/proc/self/fd/3/shadow", "/proc/self/task/12/cwd/shadow"):
            self.assertEqual(resolve_path(name, 9, readlink=table), ("/etc/shadow", "proc_link"), name)
        self.assertEqual(resolve_path("/proc/self/cwd/x", 9, readlink=table), ("/tmp/x", "proc_link"))
        self.assertEqual(resolve_path("/proc/self/fd/4", 9, readlink=table), (None, None))    # a socket is not a path
        self.assertEqual(resolve_path("", 9, exe=True, readlink=table), ("/memfd:x", "exe"))
        # The process has exited: its root is assumed to be the host root, which is the careful reading.
        self.assertEqual(resolve_path("/proc/self/root/etc/shadow", 9, readlink=links({})), ("/etc/shadow", "proc_link"))
        nested = "/proc/self/root" * 9 + "/etc/shadow"         # more links than one name may follow
        self.assertEqual(resolve_path(nested, 9, readlink=table), ("etc/shadow", "unresolved"))
        self.assertTrue(watched("etc/shadow"))

    def test_audit_reproduction_every_spelling_of_shadow_raises_the_incident(self):
        # scratchpad/audit/rb_tmp/relpath.py: only '/etc/shadow' was admitted and detected.
        sensor = daemon({"/proc/9/cwd": "/etc", "/proc/9/root": "/", "/proc/8/cwd": "/tmp", "/proc/7/cwd": "/home/u"})
        for name, pid in (("/etc/shadow", 9), ("shadow", 9), ("./shadow", 9), ("../etc/shadow", 8),
                          ("/proc/self/root/etc/shadow", 9), ("sudoers.d/90-x", 9), ("etc/gshadow", 6)):
            rule, event = judged("file_open", sensor._open_payload(opened(name, pid=pid)))
            self.assertEqual(rule, "sensitive_file_attempt", name)
        self.assertEqual(event["target"], {"path": "etc/gshadow", "resolution": "unresolved", "write": False})
        rule, event = judged("file_open", sensor._open_payload(opened("../etc/shadow", pid=8)))
        self.assertEqual(event["target"], {"path": "/etc/shadow", "typed": "../etc/shadow", "resolution": "cwd", "write": False})
        # The same names in another directory, and other names, stay out.
        for name, pid in (("shadow", 7), ("/etc/passwd", 9), ("notes.txt", 6), ("shadow.backup", 6), ("x/shadow", 6)):
            self.assertEqual(judged("file_open", sensor._open_payload(opened(name, pid=pid)))[0], "not admitted", name)

    def test_openat_directory_descriptor_and_old_probes_without_it(self):
        sensor = daemon({"/proc/9/cwd": "/home/u", "/proc/9/fd/5": "/etc"})
        self.assertEqual(judged("file_open", sensor._open_payload(opened("shadow", dfd=5)))[0], "sensitive_file_attempt")
        self.assertEqual(judged("file_open", sensor._open_payload(opened("shadow", dfd=-100)))[0], "not admitted")
        self.assertEqual(sensor._open_payload(opened("shadow"))["path"], "/home/u/shadow")     # baseline probe: no dfd field

    def test_a_parent_directory_guess_cannot_hide_a_match(self):
        # cat exited before the record was decoded; its parent (pid 4) sits in another directory.
        sensor = daemon({"/proc/4/cwd": "/home/u/work"})
        sensor._exec_payload(executed("/usr/bin/cat", pid=9, ppid=4))
        payload = sensor._open_payload(opened("shadow", pid=9))
        self.assertEqual((payload["path"], payload["path_how"]), ("/home/u/work/shadow", "parent_cwd"))
        rule, event = judged("file_open", payload)
        self.assertEqual(rule, "sensitive_file_attempt")
        self.assertEqual(event["target"]["typed"], "shadow")
        # A recycled pid (other start time) does not inherit the remembered parent.
        self.assertEqual(sensor._open_payload(opened("shadow", pid=9, start=99))["path_how"], "unresolved")
        self.assertEqual(judged("file_open", sensor._open_payload(opened("notes", pid=9)))[0], "not admitted")

    def test_relative_execution_from_a_temporary_directory(self):
        sensor = daemon({"/proc/9/cwd": "/tmp/rt-1", "/proc/4/cwd": "/dev/shm", "/proc/8/cwd": "/home/u"})
        rule, event = judged("process_exec", sensor._exec_payload(executed("./payload")))
        self.assertEqual(rule, "temporary_executable_attempt")
        self.assertEqual(event["target"], {"path": "/tmp/rt-1/payload", "typed": "./payload", "resolution": "cwd"})
        self.assertEqual(judged("process_exec", sensor._exec_payload(executed("x", pid=10, ppid=4)))[0],
                         "temporary_executable_attempt")                                  # exited: the launching shell's directory
        self.assertEqual(judged("process_exec", sensor._exec_payload(executed("/proc/self/cwd/x")))[0], "temporary_executable_attempt")
        self.assertIsNone(judged("process_exec", sensor._exec_payload(executed("./configure", pid=8)))[0])
        self.assertEqual(judged("process_exec", sensor._exec_payload(executed("bin/nmap", pid=8)))[0], "attack_tool_execution")
        rule, event = judged("process_exec", sensor._exec_payload(executed("./payload", pid=11, ppid=12)))
        self.assertIsNone(rule)                                # stated limit: the directory is not known
        self.assertEqual(event["target"], {"path": "./payload", "resolution": "unresolved"})

    def test_relative_persistence_writes(self):
        sensor = daemon({"/proc/9/cwd": "/home/u/.ssh", "/proc/8/cwd": "/etc", "/proc/7/cwd": "/home/u/notes"})
        append = 0o2001
        for name, pid in (("authorized_keys", 9), ("cron.d/x", 8), ("systemd/system/evil.service", 8),
                          ("authorized_keys", 6), (".bashrc", 6), ("cron.d/x", 6), ("user/evil.service", 6)):
            self.assertEqual(judged("file_open", sensor._open_payload(opened(name, pid=pid, flags=append)))[0],
                             "persistence_write_attempt", (name, pid))
        self.assertEqual(judged("file_open", sensor._open_payload(opened("authorized_keys", pid=9)))[0], "not admitted")   # read
        self.assertEqual(judged("file_open", sensor._open_payload(opened("todo.txt", pid=7, flags=append)))[0], "not admitted")
        self.assertEqual(judged("file_open", sensor._open_payload(opened("authorized_keys", pid=7, flags=append)))[0], "not admitted")

    def test_a_name_cut_by_the_probe_buffer_is_judged_by_what_it_can_reach(self):
        sensor = daemon()
        padded = ("/etc/" + "./" * 80 + "shadow")[:127]
        payload = sensor._open_payload(opened(padded))
        self.assertEqual((payload["path"], payload["path_how"]), ("/etc", "truncated"))
        self.assertEqual(judged("file_open", payload)[0], "sensitive_file_attempt")
        self.assertEqual(judged("process_exec", sensor._exec_payload(executed(("/usr/../" * 20 + "tmp/x")[:127])))[0],
                         "temporary_executable_attempt")
        long_real = ("/home/u/project/" + "deep/" * 30)[:127]
        self.assertEqual(judged("file_open", sensor._open_payload(opened(long_real)))[0], "not admitted")
        self.assertIsNone(judged("process_exec", sensor._exec_payload(executed(long_real)))[0])
        # An older sensor does not say; a 127-byte path from it is taken as cut.
        old = normalize({"event_type": "process_exec", "payload": {"filename": ("/var/" + "./" * 80)[:127], "uid": 1000, "pid": 9}},
                        "h", "b", source="kernel")
        self.assertEqual(detect(old)["rule"], "temporary_executable_attempt")

    def test_monitor_places_relative_names_for_an_older_sensor(self):
        # The installed root sensor may stay as it is for a while: it sends './payload' as typed.
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(f"{root}/30")
            with open(f"{root}/30/stat", "w") as f: f.write("30 (payload) S 1 " + "0 " * 17 + "300 " + "0 " * 10)
            with open(f"{root}/30/status", "w") as f: f.write("Uid:\t1000\t1000\t1000\t1000\n")
            event = normalize({"event_type": "process_exec", "payload": {"filename": "./payload", "uid": 1000, "pid": 30,
                               "start_ns": 3_000_000_000, "monotonic_ns": 9}}, "h", "b", source="kernel")
            self.assertIsNone(detect(event))
            found = facts(event, proc_root=root, hz=100, readlink=links({f"{root}/30/cwd": "/tmp/rt-2"}))
            self.assertEqual(found, {"resolved_path": "/tmp/rt-2/payload"})
            event["facts"] = found
            self.assertEqual(detect(event)["rule"], "temporary_executable_attempt")
            event["start_ns"] = 9_000_000_000               # not provably this process: no facts
            self.assertEqual(facts(event, proc_root=root, hz=100, readlink=links({f"{root}/30/cwd": "/tmp/rt-2"})), {})

    def test_untrusted_resolution_fields_are_bounded(self):
        base = {"filename": "shadow", "uid": 1000, "pid": 9}
        for extra in ({"path": "relative/path", "path_how": "cwd"}, {"path": "/x" * 600, "path_how": "cwd"},
                      {"path": 7, "path_how": "cwd"}, {"path": "/etc/shadow", "path_how": "unresolved"}):
            event = normalize({"event_type": "file_open", "payload": {**base, **extra}}, "h", "b", source="kernel")
            self.assertEqual(event["target"], {"path": "shadow", "resolution": "unresolved"}, extra)
        ignored = normalize({"event_type": "file_open", "payload": {**base, "path": "/etc/hosts", "path_how": "trust me"}}, "h", "b", source="kernel")
        self.assertEqual(ignored["target"], {"path": "shadow"})
        event = normalize({"event_type": "file_open", "payload": {**base, "path": "/etc/shadow", "path_how": "cwd"}}, "h", "b", source="kernel")
        event["target"]["resolution"] = "safe"
        with self.assertRaises(ValueError): validate(event)
        self.assertTrue(watched("shadow") and watched("../etc/shadow") and not watched("shadows") and not watched(None))

    def test_red_team_script_has_relative_and_proc_cases(self):
        source = (ROOT / "scripts" / "redteam_detect.py").read_text(encoding="utf-8")
        for case in ("exec_relative_from_tmp", "read_shadow_relative", "read_shadow_dotdot", "read_shadow_proc_root",
                     "renamed_shell_reverse_shell", "benign_shell_udp", "repeated_incidents"):
            self.assertIn(case, source)


class StartClockTests(unittest.TestCase):
    """CS-02 / RB-04: probes sent the monotonic start time; /proc reports boot time."""
    HOUR = 3600 * 1_000_000_000

    def old_sensor_event(self, start_ns, suspended):
        return {"pid": 50, "start_ns": start_ns, "received_ns": 10 * self.HOUR, "received_boottime_ns": 10 * self.HOUR + suspended}

    def test_identity_survives_a_suspend_with_the_installed_probes(self):
        ticks = 500_000                                       # /proc: 5000 s after boot, boot-time clock, 100 Hz
        boot_start = ticks * 10_000_000
        after_suspend = self.old_sensor_event(boot_start - self.HOUR, self.HOUR)       # started after an hour asleep
        self.assertTrue(same_process(after_suspend, ticks, 100))
        self.assertTrue(same_process(self.old_sensor_event(boot_start, self.HOUR), ticks, 100))       # started before it
        self.assertTrue(same_process(self.old_sensor_event(boot_start - self.HOUR // 2, self.HOUR), ticks, 100))
        self.assertFalse(same_process(self.old_sensor_event(boot_start - self.HOUR - 10**9, self.HOUR), ticks, 100))
        self.assertFalse(same_process(self.old_sensor_event(boot_start + 10**9, self.HOUR), ticks, 100))
        self.assertFalse(same_process(self.old_sensor_event(boot_start - 10**9, 0), ticks, 100))       # never suspended: strict
        self.assertFalse(same_process({"pid": 50, "start_ns": boot_start - self.HOUR}, ticks, 100))    # no clocks given: strict
        self.assertFalse(same_process({"pid": 50, "start_ns": None}, ticks, 100))

    def test_boot_time_probes_are_matched_strictly(self):
        ticks = 500_000
        new = dict(self.old_sensor_event(ticks * 10_000_000, self.HOUR), start_clock="boottime")
        self.assertTrue(same_process(new, ticks, 100))
        self.assertFalse(same_process(dict(new, start_ns=new["start_ns"] - self.HOUR), ticks, 100))
        payload = {"filename": "/etc/shadow", "uid": 1000, "pid": 9, "start_ns": 5, "monotonic_ns": 6}
        self.assertEqual(normalize({"event_type": "file_open", "payload": dict(payload, start_clock="boottime")}, "h", "b", source="kernel")["start_clock"], "boottime")
        self.assertNotIn("start_clock", normalize({"event_type": "file_open", "payload": dict(payload, start_clock="monotonic")}, "h", "b", source="kernel"))
        sensor = daemon()
        self.assertEqual(sensor._open_payload(opened("/etc/shadow"))["start_clock"], "boottime")
        sensor.variants["openat"] = "baseline"
        self.assertEqual(sensor._open_payload(opened("/etc/shadow"))["start_clock"], "monotonic")

    def test_lineage_and_sudo_exemption_after_a_suspend(self):
        # Before the fix: lineage "unverified" and no facts, so sudo's own read of /etc/shadow was an incident.
        with tempfile.TemporaryDirectory() as root:
            for pid, comm, ppid, uids in ((1, "systemd", 0, "0\t0\t0\t0"), (50, "sudo", 1, "1000\t0\t0\t0")):
                os.makedirs(f"{root}/{pid}")
                with open(f"{root}/{pid}/stat", "w") as f: f.write(f"{pid} ({comm}) S {ppid} " + "0 " * 17 + "500000 " + "0 " * 10)
                with open(f"{root}/{pid}/status", "w") as f: f.write(f"Uid:\t{uids}\n")
            event = normalize({"event_type": "file_open", "payload": {"filename": "/etc/shadow", "uid": 1000, "pid": 50, "process": "sudo",
                               "start_ns": 5_000_000_000_000 - self.HOUR, "monotonic_ns": 7}}, "h", "b", source="kernel")
            event["received_ns"], event["received_boottime_ns"] = 10 * self.HOUR, 11 * self.HOUR
            self.assertEqual(lineage(event, proc_root=root, hz=100)["identity"], "verified")
            event["facts"] = facts(event, proc_root=root, hz=100)
            self.assertEqual(event["facts"], {"privileged": True})
            self.assertIsNone(detect(event))
            event["received_boottime_ns"] = event["received_ns"]           # the same record on a machine that never slept
            self.assertEqual(lineage(event, proc_root=root, hz=100)["identity"], "unverified")
            self.assertEqual(facts(event, proc_root=root, hz=100), {})


class ConnectRecordTests(unittest.TestCase):
    """RB-03 / CS-12: two incidents per TCP connect; UDP arrived as "unknown" and fired the shell rule."""
    BASE = {"pid": 4242, "monotonic_ns": 10, "start_ns": 5, "uid": 1000, "process": "bash", "dest_ip": "203.0.113.9",
            "dest_port": 4444, "family": 2}

    def rules(self, payloads, source="kernel"):
        out = []
        for payload in payloads:
            self.assertTrue(admit({"event_type": "network_connect", "payload": payload}))
            incident = detect(normalize({"event_type": "network_connect", "payload": payload}, "h", "b", source=source))
            out.append(incident and incident["rule"])
        return out

    def test_audit_reproduction_installed_sensor_stream(self):
        # scratchpad/audit/rb_tmp/dup_incident.py: one bash connect arrives as protocol 0 then 6.
        self.assertEqual(self.rules([dict(self.BASE, protocol=0), dict(self.BASE, protocol=6)]), [None, "shell_network_connection"])
        self.assertEqual(self.rules([dict(self.BASE, process="python3", protocol=0), dict(self.BASE, process="python3", protocol=6)]),
                         [None, "unusual_connection_attempt"])
        self.assertEqual(self.rules([dict(self.BASE, process="nc", dest_port=53, protocol=0)]), [None])     # a UDP connect by nc
        event = normalize({"event_type": "network_connect", "payload": dict(self.BASE, protocol=0)}, "h", "b", source="kernel")
        self.assertTrue(redundant_connect(event))
        event["facts"] = {"tool_identity": "nc"}
        self.assertIsNone(detect(event))                                       # the TCP record carries the masquerade rule

    def test_paired_sensor_records(self):
        self.assertEqual(self.rules([dict(self.BASE, protocol=17)]), ["unusual_connection_attempt"])        # UDP, real port rule only
        self.assertEqual(self.rules([dict(self.BASE, protocol=17, dest_port=53)]), [None])
        self.assertEqual(self.rules([dict(self.BASE, protocol=0, syscall_only=True)]), ["unusual_connection_attempt"])
        self.assertEqual(self.rules([dict(self.BASE, protocol=0, syscall_only=True, dest_port=53)]), [None])  # never the shell rule
        self.assertEqual(self.rules([dict(self.BASE, protocol=0, syscall_only="yes")]), [None])

    def test_other_sources_keep_their_behaviour(self):
        plain = {k: v for k, v in self.BASE.items()}
        self.assertEqual(self.rules([plain], source="simulated"), ["shell_network_connection"])
        self.assertEqual(self.rules([dict(plain, protocol=17, dest_port=53)], source="simulated"), [None])

    def collect(self):
        sent = []
        return daemon_module.ConnectCoalescer(sent.append), sent

    def test_coalescer_sends_one_record_per_connection(self):
        pairs, sent = self.collect()
        pairs.add(dict(self.BASE, protocol=0, monotonic_ns=100))
        pairs.add(dict(self.BASE, protocol=6, monotonic_ns=140))
        pairs.flush(); pairs.flush()
        self.assertEqual([(p["protocol"], p.get("syscall_only")) for p in sent], [(6, None)])
        # A UDP connect on probes without the datagram hook: alone, so sent one drain later, marked.
        pairs.add(dict(self.BASE, protocol=0, dest_port=53, monotonic_ns=200))
        pairs.flush()
        self.assertEqual(len(sent), 1)                         # its twin could still be in the ring
        pairs.flush()
        self.assertEqual([(p["dest_port"], p["protocol"], p.get("syscall_only")) for p in sent[1:]], [(53, 0, True)])
        self.assertEqual(self.rules(sent), ["shell_network_connection", None])
        self.assertEqual((pairs.held, pairs.pending), (0, {}))

    def test_coalescer_mapped_addresses_threads_and_bounds(self):
        pairs, sent = self.collect()
        mapped = dict(self.BASE, family=10, dest_ip="::ffff:203.0.113.9")
        pairs.add(dict(mapped, protocol=0, monotonic_ns=100))
        pairs.add(dict(mapped, protocol=6, monotonic_ns=130))              # tcp_v6_connect
        pairs.add(dict(self.BASE, protocol=6, monotonic_ns=150))           # tcp_v4_connect, same connection
        pairs.flush(); pairs.flush()
        self.assertEqual([(p["family"], p["protocol"]) for p in sent], [(10, 6)])
        del sent[:]
        for stamp in (10_000_000, 10_000_050):                             # two threads, same destination
            pairs.add(dict(self.BASE, protocol=0, monotonic_ns=stamp))
        for stamp in (20_000_000, 30_000_000):
            pairs.add(dict(self.BASE, protocol=6, monotonic_ns=stamp))
        pairs.add(dict(self.BASE, protocol=6, monotonic_ns=90_000_000))    # no system-call record (io_uring): still sent
        pairs.flush(); pairs.flush()
        self.assertEqual([p["protocol"] for p in sent], [6, 6, 6])
        small, out = daemon_module.ConnectCoalescer(lambda p: out.append(p), limit=2), []
        for port in (1, 2, 3):
            small.add(dict(self.BASE, protocol=0, dest_port=port))
        self.assertEqual([(p["dest_port"], p["syscall_only"]) for p in out], [(1, True)])      # full: released, never lost
        self.assertEqual(small.held, 2)

    def test_drain_flushes_and_decoding_matches_the_probe_struct(self):
        calls = []
        probe = types.SimpleNamespace(ring_buffer_consume=lambda: calls.append("consume"), linxai_flush=lambda: calls.append("flush"))
        plain = types.SimpleNamespace(ring_buffer_consume=lambda: calls.append("plain"))
        daemon_module.drain([probe, plain])
        self.assertEqual(calls, ["consume", "flush", "plain"])
        raw = types.SimpleNamespace(pid=7, uid=1000, start_ns=5, monotonic_ns=6, comm=b"nc", family=10, dest_port=4444,
                                    dest_ip=0, protocol=17, dest_ip6=bytes(15) + b"\x01")
        payload = daemon()._connect_payload(raw)
        self.assertEqual((payload["dest_ip"], payload["protocol"], payload["start_clock"]), ("::1", 17, "boottime"))
        self.assertEqual(normalize({"event_type": "network_connect", "payload": payload}, "h", "b", source="kernel")["protocol"], "udp")


class ShellIdentityTests(unittest.TestCase):
    """CS-04: `cp /bin/bash ~/kw` has the task name "kw"; every shell rule was keyed on the name."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = self.temp.name
        os.makedirs(f"{self.root}/bin")
        with open(f"{self.root}/bin/bash", "wb") as f: f.write(b"\x7fELF fake bash" * 50)
        with open(f"{self.root}/bin/curl", "wb") as f: f.write(b"\x7fELF fake curl" * 50)
        self.catalog = ToolCatalog(names=(), which=lambda name: f"{self.root}/bin/bash" if name == "bash" else None)
        self.table = {}

    def proc(self, pid, comm, exe_content, exe_path, stdio=None, tcp=()):
        os.makedirs(f"{self.root}/{pid}/net")
        with open(f"{self.root}/{pid}/stat", "w") as f: f.write(f"{pid} ({comm}) S 1 " + "0 " * 17 + f"{pid * 10} " + "0 " * 10)
        with open(f"{self.root}/{pid}/status", "w") as f: f.write("Uid:\t1000\t1000\t1000\t1000\n")
        with open(f"{self.root}/bin/{exe_content}", "rb") as src, open(f"{self.root}/{pid}/exe", "wb") as dst: dst.write(src.read())
        with open(f"{self.root}/{pid}/net/tcp", "w") as f:
            f.write("  sl  local rem st tx rx tr tm retr uid timeout inode\n")
            for inode in tcp:
                f.write(f"   0: 0100007F:1F90 0100007F:115C 01 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1\n")
        self.table[f"{self.root}/{pid}/exe"] = exe_path
        for fd in (0, 1, 2):
            self.table[f"{self.root}/{pid}/fd/{fd}"] = stdio or "/dev/pts/0"

    def facts(self, kind, pid, path=None, process=None):
        event = {"kind": kind, "pid": pid, "start_ns": pid * 10 * 10_000_000, "process": process,
                 "target": {"path": path} if path else {"address": "203.0.113.9", "port": 8080}}
        return facts(event, proc_root=self.root, tools=self.catalog, hz=100, readlink=links(self.table))

    def connect(self, process, found, protocol=6):
        event = normalize({"event_type": "network_connect", "payload": {"dest_ip": "203.0.113.9", "dest_port": 8080, "protocol": protocol,
                           "uid": 1000, "pid": 9, "process": process}}, "h", "b", source="kernel")
        if found: event["facts"] = found
        incident = detect(event)
        return incident and incident["rule"]

    def test_copied_shell_is_recognised_by_content(self):
        self.proc(20, "kw", "bash", "/home/u/kw")
        self.assertEqual(self.connect("kw", None), None)                       # the audit's reproduction: no rule by name
        found = self.facts("network_connect", 20, process="kw")
        self.assertEqual(found, {"shell_exe": "bash", "tool_identity": "bash"})
        self.assertEqual(self.connect("kw", found), "masqueraded_tool_connection")
        self.assertEqual(self.facts("process_exec", 20, path="/home/u/kw"), {"tool_identity": "bash"})
        self.assertEqual(self.connect("kw", {"shell_exe": "bash"}), "shell_network_connection")
        self.assertIsNone(self.connect("kw", {"shell_exe": "bash"}, protocol=17))

    def test_copied_shell_with_a_socket_on_standard_io(self):
        self.proc(21, "kw", "bash", "/home/u/kw", stdio="socket:[777]", tcp=("777",))
        found = self.facts("process_exec", 21, path="/home/u/kw")
        self.assertEqual(found, {"stdio_tcp": "self", "tool_identity": "bash"})
        event = normalize({"event_type": "process_exec", "payload": {"filename": "/home/u/kw", "uid": 1000, "pid": 21}}, "h", "b", source="kernel")
        event["facts"] = found
        self.assertEqual((detect(event)["rule"], detect(event)["severity"]), ("remote_shell_socket_stdio", "critical"))

    def test_scripts_and_genuine_shells_are_not_masquerades(self):
        self.proc(22, "sync.sh", "bash", "/usr/bin/bash")                      # a script: the kernel names the task after it
        found = self.facts("network_connect", 22, process="sync.sh")
        self.assertEqual(found, {"shell_exe": "bash"})
        self.assertEqual(self.connect("sync.sh", found), "shell_network_connection")
        self.assertEqual(self.facts("process_exec", 22, path="/home/u/sync.sh"), {})
        self.proc(23, "entrypoint", "bash", "/var/lib/docker/overlay2/x/merged/usr/bin/bash")   # same bytes, its own name
        self.assertEqual(self.facts("process_exec", 23, path="/entrypoint"), {})
        self.proc(24, "rbash", "bash", "/usr/bin/rbash (deleted)")
        self.assertEqual(self.facts("process_exec", 24, path="/usr/bin/rbash"), {})
        self.proc(25, "curl", "curl", "/usr/bin/curl")
        self.assertEqual(self.facts("network_connect", 25, process="curl"), {})
        self.assertIsNone(self.connect("curl", {}))
        self.proc(26, "backup", "curl", "/usr/bin/dash")                       # a shell this catalog has no copy of
        self.assertEqual(self.facts("network_connect", 26, process="backup"), {"shell_exe": "dash"})


class FakeTable:
    def __init__(self): self.handler = None
    def open_ring_buffer(self, handler): self.handler = handler
    def event(self, data): return data


class FakeBPF:
    made, refuse_current, missing = [], False, ()

    def __init__(self, text=None, cflags=()):
        self.text, self.cflags, self.attached, self.tables, self.cleaned = text, list(cflags), [], {}, False
        FakeBPF.made.append(self)
        if FakeBPF.refuse_current and not self.cflags:
            raise Exception("Failed to load BPF program")

    def attach_kprobe(self, event=None, fn_name=None):
        if event in FakeBPF.missing or (self.cflags and fn_name not in self.text.split("#ifndef LINXAI_BASELINE")[0]):
            raise Exception("cannot attach " + event)
        self.attached.append((event, fn_name))

    def __getitem__(self, name): return self.tables.setdefault(name, FakeTable())
    def cleanup(self): self.cleaned = True


class DaemonLoaderTests(unittest.TestCase):
    """T-1 / RB-09, CS-03, and the rule that an unverified probe can never take the sensor down."""

    def setUp(self):
        self.real, daemon_module.BPF = daemon_module.BPF, FakeBPF
        logging.disable(logging.CRITICAL); self.addCleanup(logging.disable, logging.NOTSET)
        FakeBPF.made, FakeBPF.refuse_current, FakeBPF.missing = [], False, ()
        self.addCleanup(setattr, daemon_module, "BPF", self.real)
        self.sent = []
        self.daemon = daemon({"/proc/9/cwd": "/tmp"})
        self.daemon.variants = {}
        self.daemon._write_event = lambda kind, payload: self.sent.append((kind, payload))

    def test_current_probes_attach_the_added_entry_points(self):
        execve, connect, openat = self.daemon._load_execve(), self.daemon._load_connect(), self.daemon._load_openat()
        self.assertEqual(execve.attached, [("__x64_sys_execve", "trace_execve"), ("__x64_sys_execveat", "trace_execveat")])
        self.assertIn(("ip4_datagram_connect", "trace_dgram_connect"), connect.attached)
        self.assertIn(("ip6_datagram_connect", "trace_dgram_v6_connect"), connect.attached)
        self.assertEqual(connect.attached[:3], [("__x64_sys_connect", "trace_connect"), ("tcp_v4_connect", "trace_tcp_connect"),
                                                ("tcp_v6_connect", "trace_tcp_v6_connect")])
        report = self.daemon.report()
        self.assertEqual(report["variants"], {"execve": "current", "connect": "current", "openat": "current"})
        self.assertEqual(report["hooks"]["open_syscalls"], ["openat", "open", "openat2"])
        self.assertEqual((execve.linxai_drop_table, connect.linxai_drop_table, openat.linxai_drop_table),
                         ("execve_dropped", "connect_dropped", "openat_dropped"))
        execve["execve_events"].handler(0, executed("./payload"), 0)
        openat["openat_events"].handler(0, opened("/etc/shadow", dfd=-100), 0)
        self.assertEqual([(k, p["filename"], p.get("path")) for k, p in self.sent],
                         [("process_exec", "./payload", "/tmp/payload"), ("file_open", "/etc/shadow", None)])
        self.assertEqual(self.daemon.get_stats(), {"execve": 1, "connect": 0, "openat": 1})

    def test_a_probe_that_does_not_load_falls_back_to_the_verified_build(self):
        FakeBPF.refuse_current = True
        execve, connect, openat = self.daemon._load_execve(), self.daemon._load_connect(), self.daemon._load_openat()
        report = self.daemon.report()
        self.assertEqual(report["variants"], {"execve": "baseline", "connect": "baseline", "openat": "baseline"})
        self.assertEqual([b.cflags for b in FakeBPF.made], [[], ["-DLINXAI_BASELINE=1"]] * 3)
        self.assertEqual(execve.attached, [("__x64_sys_execve", "trace_execve")])
        self.assertEqual(report["hooks"], {"execveat": [], "datagram4": [], "datagram6": [], "open_syscalls": ["openat"]})
        self.assertEqual(len(report["notes"]), 3)
        openat["openat_events"].handler(0, opened("/etc/shadow"), 0)
        self.assertEqual(self.sent[0][1]["start_clock"], "monotonic")           # the monitor is told which clock it got

    def test_missing_optional_symbols_and_a_failing_baseline(self):
        FakeBPF.missing = ("__x64_sys_execveat", "ip4_datagram_connect", "__ip6_datagram_connect")
        self.daemon._load_execve(); self.daemon._load_connect()
        self.assertEqual(self.daemon.report()["hooks"], {"execveat": [], "datagram4": ["__ip4_datagram_connect"],
                                                         "datagram6": ["ip6_datagram_connect"]})
        self.assertEqual(self.daemon.report()["variants"], {"execve": "current", "connect": "current"})
        FakeBPF.missing, FakeBPF.made = ("__x64_sys_execve",), []
        with self.assertRaises(Exception):
            self.daemon._load_execve()
        self.assertTrue(all(b.cleaned for b in FakeBPF.made) and len(FakeBPF.made) == 2)

    def test_module_imports_and_says_so_without_bcc(self):
        daemon_module.BPF = None
        with self.assertRaisesRegex(RuntimeError, "BCC not installed"):
            self.daemon._load_execve()

    def baseline(self, name):
        keep, stack, out = True, [], []
        for line in (PROBES / name).read_text(encoding="utf-8").replace("\r\n", "\n").split("\n"):
            word = line.strip()
            if word in ("#ifdef LINXAI_BASELINE", "#ifndef LINXAI_BASELINE"):
                stack.append(keep); keep = keep and word.startswith("#ifdef"); continue
            if stack and word == "#else":
                keep = stack[-1] and not keep; continue
            if stack and word == "#endif":
                keep = stack.pop(); continue
            if keep: out.append(line)
        return "\n".join(out)

    def test_baseline_build_is_the_probe_verified_on_8_december(self):
        for name, digest in VERIFIED_PROBES.items():
            text = self.baseline(name)
            notice = text.index("/* Built with -DLINXAI_BASELINE"), text.index("#include <uapi/linux/ptrace.h>")
            text = (text[:notice[0]] + text[notice[1]:]).rstrip("\n") + "\n"
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), digest, name)

    def test_current_build_has_the_added_hooks_and_the_boot_time_clock(self):
        for name in VERIFIED_PROBES:
            source = (PROBES / name).read_text(encoding="utf-8")
            self.assertNotIn("start_time", self.current(name))
            self.assertIn("leader->start_boottime", self.current(name))
            self.assertNotIn("start_boottime", self.baseline(name))
            self.assertEqual(source.count("#if"), source.count("#endif"))
        self.assertIn("int trace_execveat(struct pt_regs *ctx)", self.current("execve.c"))
        self.assertIn("&inner->si", self.current("execve.c"))
        for probe in ("sys_enter_openat)", "sys_enter_open)", "sys_enter_openat2)"):
            self.assertIn("TRACEPOINT_PROBE(syscalls, " + probe, self.current("openat.c"))
        self.assertIn('char via_root[] = "/root/";', self.current("openat.c"))
        self.assertIn("int trace_dgram_connect(", self.current("connect.c"))

    def current(self, name):
        source = (PROBES / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        out, keep, stack = [], True, []
        for line in source.split("\n"):
            word = line.strip()
            if word in ("#ifdef LINXAI_BASELINE", "#ifndef LINXAI_BASELINE"):
                stack.append(keep); keep = keep and word.startswith("#ifndef"); continue
            if stack and word == "#else":
                keep = stack[-1] and not keep; continue
            if stack and word == "#endif":
                keep = stack.pop(); continue
            if keep: out.append(line)
        return "\n".join(out)


class KernelBenchmarkTests(unittest.TestCase):
    """RB-08: the idle window left out the openat tracepoint, which loaded after the first snapshot."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("bench_ebpf_kernel", ROOT / "scripts" / "bench_ebpf_kernel.py")
        self.bench = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.bench)
        sensor = "linxai-sensor.service"
        self.kprobes = {n: {"name": name, "type": "kprobe", "unit": sensor, "run_cnt": 0, "run_time_ns": 0}
                        for n, name in enumerate(("trace_execve", "trace_connect", "trace_tcp_connect"), 147)}
        self.full = {**self.kprobes, 155: {"name": "tracepoint__sys", "type": "tracepoint", "unit": sensor, "run_cnt": 0, "run_time_ns": 0}}

    def test_measurement_waits_for_every_sensor_program(self):
        shots, naps = [self.kprobes, self.kprobes, self.full, self.full], []
        settled = self.bench.settle({}, snap=lambda pids: shots.pop(0), sleep=naps.append)
        self.assertEqual(sorted(settled), [147, 148, 149, 155])
        self.assertEqual(len(naps), 3)
        self.assertEqual(self.bench.missing_sensor_programs(self.kprobes), ["openat tracepoint"])
        with self.assertRaisesRegex(RuntimeError, "missing openat tracepoint"):
            self.bench.settle({}, snap=lambda pids: self.kprobes, tries=3, sleep=naps.append)

    def test_a_program_that_appears_mid_window_makes_the_window_not_comparable(self):
        after = {k: dict(v, run_cnt=10, run_time_ns=1000) for k, v in self.full.items()}
        result = self.bench.cost(self.kprobes, after, wall_s=10, cpus=2)
        self.assertEqual((result["programs_appeared"], result["like_for_like"], result["runs"]), (["tracepoint__sys"], False, 30))
        result = self.bench.cost(self.full, after, wall_s=10, cpus=2)
        self.assertEqual((result["programs_appeared"], result["programs_gone"], result["like_for_like"], result["runs"]), ([], [], True, 40))
        source = (ROOT / "scripts" / "bench_ebpf_kernel.py").read_text(encoding="utf-8")
        self.assertIn('result["within_target"] and result["like_for_like"]', source)


if __name__ == "__main__":
    unittest.main()
