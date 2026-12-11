"""Fix round 11 Dec 2026, packaging: both installers, the wheel contents, the root units.

Nothing here touches the real system. The root installer runs against a temporary folder with
a stand-in for systemctl; the ordinary-user installer runs against a temporary home with a
recorded `systemctl --user`; nothing is downloaded, built or started.
"""
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from test_dev_environment import load_script
from test_root_components import build_archive, installer as system

ROOT = Path(__file__).resolve().parent
TARGET = [{"address": "127.0.0.1", "port": 4444}]
WEB = ["web.service"]


class Systemd:
    """Stand-in for /usr/bin/systemctl that remembers what is active and what is enabled."""

    def __init__(self, fail=None, crash=None):
        self.calls, self.active, self.enabled, self.fail, self.crash = [], set(), set(), fail, crash

    def __call__(self, argv, check=True):
        args = list(argv[1:])
        self.calls.append(args)
        verb, units = args[0], [word for word in args[1:] if word.endswith(".service")]
        if self.crash == args[:2]:
            raise KeyboardInterrupt                      # the administrator pressed Ctrl-C, or the host went down
        if self.fail == args[:2]:
            if check:
                raise system.InstallError(f"systemctl {' '.join(args)} failed: simulated")
            return subprocess.CompletedProcess(argv, 1, "", "simulated")
        if verb == "start":
            self.active.update(units)
        elif verb == "stop":
            self.active.difference_update(units)
        elif verb == "enable":
            self.enabled.update(units)
        elif verb == "disable":
            self.enabled.difference_update(units)
            if "--now" in args:
                self.active.difference_update(units)
        answer = ""
        if verb == "is-active":
            answer = "active" if units[0] in self.active else "inactive"
        elif verb == "is-enabled":
            answer = "enabled" if units[0] in self.enabled else "disabled"
        return subprocess.CompletedProcess(argv, 0, answer + "\n", "")


class SystemInstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = tempfile.TemporaryDirectory()
        cls.files = system.read_archive(build_archive(cls.archive.name))

    @classmethod
    def tearDownClass(cls):
        cls.archive.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "root"
        self.systemd = Systemd()
        self.tool = system.Installer(self.root, run=self.systemd, chown=False, clock=lambda: 1_800_000_000.0)

    def tearDown(self):
        self.temp.cleanup()

    def left(self):
        return sorted(path.relative_to(self.root).as_posix() for path in self.root.rglob("*") if path.is_file())

    def events(self):
        return [json.loads(line) for line in (self.root / system.LOG).read_text().splitlines()]

    # RC-3 / CP-5 ---------------------------------------------------------------------------------
    def test_first_install_that_fails_part_way_is_rolled_back(self):
        (self.root / "etc/linxai").mkdir(parents=True)
        (self.root / "etc/linxai/config.yaml").write_text("legacy: kept\n")          # not ours: must survive
        self.systemd.fail = ["start", "linxai-sensor.service"]
        with self.assertRaisesRegex(system.InstallError, r"(?s)linxai-sensor\.service failed: simulated.*was removed"):
            self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=TARGET, services=WEB)
        # Before the fix: trusted tree, polkit action, three units and two configs stayed, with no record.
        self.assertEqual(self.left(), ["etc/linxai/config.yaml", system.LOG])
        self.assertEqual(self.systemd.active, set())                   # the broker that had started is stopped
        self.assertIn(["disable", "--now", "linxai-broker.service"], self.systemd.calls)
        self.assertEqual(self.tool.status(), {"installed": False})
        last = self.events()[-1]
        self.assertEqual((last["event_type"], last["level"], last["rolled_back"]), ("install_failed", "error", True))
        self.assertIn("simulated", last["error"])
        self.systemd.fail = None                                        # the cause is fixed: the same command works
        record = self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=TARGET, services=WEB)
        self.assertEqual((record["state"], record["components"]), ("installed", ["broker", "sensor", "policy"]))

    def test_record_is_written_before_the_first_change_so_an_interrupted_install_can_be_removed(self):
        self.systemd.crash = ["start", "linxai-sensor.service"]
        with self.assertRaises(KeyboardInterrupt):
            self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=TARGET, services=WEB)
        self.assertTrue((self.root / "usr/lib/linxai-trusted/broker_entry.py").is_file())    # really half-installed
        status = self.tool.status()
        self.assertEqual((status["installed"], status["state"]), (False, "incomplete"))
        self.assertEqual(status["components"], ["broker", "sensor", "policy"])
        self.systemd.crash = None
        removed = self.tool.uninstall()
        self.assertEqual(removed["units"], ["linxai-broker.service", "linxai-sensor.service", "linxai-policy.service"])
        self.assertEqual(self.left(), [system.LOG])
        self.assertEqual(self.systemd.active, set())
        self.assertEqual(self.tool.status(), {"installed": False})

    def test_failed_upgrade_keeps_a_record_that_uninstall_and_a_second_install_accept(self):
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=WEB)
        self.systemd.fail = ["start", "linxai-sensor.service"]
        with self.assertRaisesRegex(system.InstallError, r"(?s)simulated.*incomplete.*uninstall"):
            self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=TARGET)
        record = self.tool.record()
        self.assertEqual((record["state"], record["components"]), ("incomplete", ["broker", "sensor", "policy"]))
        self.assertEqual(record["created_config"], ["etc/linxai/broker.json", "etc/linxai/response.json"])
        self.assertIn("etc/systemd/system/linxai-policy.service", record["files"])
        self.assertIn("linxai-broker.service", self.systemd.active)     # what worked before is running again
        last = self.events()[-1]
        self.assertEqual((last["event_type"], last["rolled_back"]), ("install_failed", False))
        self.systemd.fail = None
        record = self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=TARGET)
        self.assertEqual(record["state"], "installed")
        self.tool.uninstall()
        self.assertEqual(self.left(), [system.LOG])

    def test_refusals_happen_before_anything_is_written(self):
        files = dict(self.files)
        del files["usr/lib/systemd/system/linxai-sensor.service"]
        with self.assertRaisesRegex(system.InstallError, "no unit for sensor"):
            self.tool.install(files, ["sensor"], owner_uid=1000, services=WEB)
        with self.assertRaisesRegex(system.InstallError, "block-target"):
            self.tool.install(self.files, ["policy"], owner_uid=1000, services=WEB)
        self.assertEqual(self.left(), [])
        self.assertEqual(self.systemd.calls, [])

    # RC-4 ----------------------------------------------------------------------------------------
    def test_enabled_state_is_what_systemd_reports_not_the_last_command_line(self):
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=WEB, enable=True)
        record = self.tool.install(self.files, ["broker"], owner_uid=1000)            # upgrade without --enable
        self.assertIs(record["enabled"], True)                                        # before the fix: False
        self.assertEqual(record["enabled_units"], ["linxai-broker.service"])
        self.assertIs(self.tool.status()["enabled_at_install"], True)
        record = self.tool.install(self.files, ["face"], owner_uid=1000)              # added without --enable
        self.assertIs(record["enabled"], False)
        self.assertEqual(record["enabled_units"], ["linxai-broker.service"])
        status = self.tool.status()
        self.assertEqual(status["units"]["linxai-face.service"], {"active": "active", "enabled": "disabled"})
        self.assertEqual(status["enabled_units"], ["linxai-broker.service"])

    # CP-7 ----------------------------------------------------------------------------------------
    def install_all(self):
        self.tool.install(self.files, ["policy", "face"], owner_uid=1000, block_targets=TARGET, services=WEB)
        for name in system.COMPONENTS:
            state = self.root / system.STATE_DIRS[name]
            state.mkdir(parents=True)
            (state / "state.sqlite").write_bytes(b"x")

    def test_purge_leaves_no_file_and_no_linxai_directory(self):
        self.install_all()
        self.tool.uninstall(purge=True)
        self.assertEqual(self.left(), [])                 # before the fix: var/lib/linxai-install/install.jsonl
        self.assertFalse((self.root / "etc/linxai").exists())            # before the fix: an empty directory
        self.assertFalse((self.root / system.STATE).exists())
        self.assertEqual([path.name for path in (self.root / "var/lib").iterdir()], [])

    def test_uninstall_without_purge_keeps_state_and_log_and_never_removes_the_owners_files(self):
        self.install_all()
        (self.root / "etc/linxai/config.yaml").write_text("legacy: kept\n")
        self.tool.uninstall()
        self.assertEqual(self.left(), sorted(["etc/linxai/config.yaml", system.LOG,
                                              *(system.STATE_DIRS[name] + "/state.sqlite" for name in system.COMPONENTS)]))
        self.assertEqual(self.events()[-1]["event_type"], "uninstalled")
        (self.root / "etc/linxai/config.yaml").unlink()
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=WEB)
        self.tool.uninstall(keep_config=True)
        self.assertTrue((self.root / "etc/linxai/broker.json").is_file())
        self.tool.install(self.files, ["broker"], owner_uid=1000)
        self.tool.uninstall()
        self.assertTrue((self.root / "etc/linxai/broker.json").is_file())     # kept once: the owner's from then on
        (self.root / "etc/linxai/broker.json").unlink()
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=WEB)
        self.tool.uninstall()
        self.assertFalse((self.root / "etc/linxai").exists())

    # CP-11 ---------------------------------------------------------------------------------------
    def test_installer_accepts_only_service_names_the_broker_accepts(self):
        from operations.broker import Broker
        from operations.registry import normalize_service
        accepted = {}
        for name in ("nginx", "nginx.service", "apache", "httpd.service", "getty@tty1", "a.b-c_d", "linxai-lab-acceptance",
                     "a..b", "foo@.service", "foo@", "x@y@z", "nginx.", "x.service.", "web.socket", "backup.timer",
                     "polkit", "dbus.service", "linxai-monitor", "linxai-sensor.service", "", ".service", "-x",
                     "a b", "../x", "x" * 250, "café", "a\nb", "*"):
            try:
                accepted[name] = system.parse_service(name)
            except system.InstallError:
                continue
            self.assertEqual(accepted[name], normalize_service(name), name)        # the same unit, not a near miss
            Broker(1000, [accepted[name]], None, None)                             # and the broker starts with it
        self.assertEqual(accepted, {"nginx": "nginx.service", "nginx.service": "nginx.service",
                                    "apache": "apache2.service", "httpd.service": "apache2.service",
                                    "getty@tty1": "getty@tty1.service", "a.b-c_d": "a.b-c_d.service",
                                    "linxai-lab-acceptance": "linxai-lab-acceptance.service"})

    def test_installer_never_writes_a_broker_configuration_the_broker_refuses(self):
        from operations.broker import Broker
        many = [f"unit{number}.service" for number in range(33)]
        for services in ([], many):
            with self.subTest(count=len(services)):
                # Before the fix both were written; on 11 Dec 2026 Broker(1000, services, ...) raised
                # ValueError for both ("1-32 explicit services required"), so the unit would restart-loop.
                with self.assertRaisesRegex(system.InstallError, "1 to 32"):
                    self.tool.install(self.files, ["broker"], owner_uid=1000, services=services)
                self.assertEqual(self.left(), [])
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=[*many[:31], many[0]])
        config = json.loads((self.root / "etc/linxai/broker.json").read_text())
        self.assertEqual(config["services"], many[:31])                            # the repeated unit is written once
        self.assertEqual(len(Broker(config["owner_uid"], config["services"], None, None).services), 31)


class RootUnitTests(unittest.TestCase):
    # CP-8 ----------------------------------------------------------------------------------------
    def test_sensor_policy_and_face_units_carry_the_directives_that_cannot_affect_bpf_or_the_camera(self):
        for name in ("sensor", "policy", "face"):
            lines = (ROOT / "deployment" / f"linxai-{name}.service").read_text(encoding="utf-8").splitlines()
            # VM, 11 Dec 2026: these four seccomp-backed directives made the policy daemon's kernel
            # qualification fail with EPERM (every block refused), so the policy unit must not carry them.
            seccomp = ("RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "SystemCallArchitectures=native")
            for directive in ("NoNewPrivileges=yes", "ProtectHome=yes", "PrivateTmp=yes", "UMask=0077"):
                self.assertEqual(lines.count(directive), 1, f"{name}: {directive}")
            for directive in seccomp:
                self.assertEqual(lines.count(directive), 0 if name == "policy" else 1, f"{name}: {directive}")
            keys = {line.split("=", 1)[0] for line in lines if "=" in line}
            # Known to break them: BCC compiles with an in-process JIT and reads kernel headers under
            # /usr/lib/modules; the sensor reads every /proc/<pid>; the policy probe needs the host
            # network; the camera is a device node.
            self.assertFalse(keys & {"MemoryDenyWriteExecute", "ProtectKernelModules", "ProcSubset", "ProtectProc",
                                     "PrivateNetwork", "PrivateDevices", "PrivateUsers"}, name)


class WheelContentTests(unittest.TestCase):
    # CP-12 (packaging half) ----------------------------------------------------------------------
    KEPT = ["executor/__init__.py", "executor/command_builder.py", "executor/face_auth.py",
            "vps/__init__.py", "vps/server_types.py"]

    def test_application_build_source_holds_no_legacy_terminal_and_only_the_imported_legacy_modules(self):
        setup = load_script("setup_dev")
        with setup.clean_build_source() as source:
            built = sorted(path.relative_to(source).as_posix() for path in source.rglob("*") if path.is_file())
        self.assertNotIn("main.py", built)                                         # before the fix: shipped
        self.assertEqual([name for name in built if name.split("/")[0] in {"cie", "logger", "resources", "system"}], [])
        self.assertEqual([name for name in built if name.split("/")[0] in {"executor", "vps"}], self.KEPT)
        for needed in ("operations/cli.py", "operations/agent.py", "ui/desktop.py", "security/monitor.py",
                       "ai/fast_path.py", "discovery/device.py", "voice/pipeline.py", "ebpf/probes/execve.c"):
            self.assertIn(needed, built)

    def test_manifest_lists_no_legacy_package_and_names_the_kept_modules(self):
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        tool = data["tool"]["setuptools"]
        self.assertNotIn("main", tool.get("py-modules", []))
        include = tool["packages"]["find"]["include"]
        self.assertEqual(sorted(include), ["ai*", "discovery*", "ebpf*", "executor", "operations*", "security*",
                                           "ui*", "voice*", "vps"])
        only = data["tool"]["linxai"]["wheel"]["only"]
        self.assertEqual(sorted(f"{package}/{name}" for package, names in only.items() for name in names), self.KEPT)
        self.assertEqual(set(data["project"]["scripts"].values()),
                         {"operations.cli:main", "operations.agent:main", "ui.desktop:main", "security.monitor:main"})

    def test_candidate_wheel_is_built_from_the_same_reduced_source(self):
        package = load_script("package_candidate")
        manifest = (ROOT / "pyproject.toml").read_bytes()
        files = {"pyproject.toml": manifest, "main.py": b"", "operations/cli.py": b"", "scripts/package_trusted.py": b"",
                 "executor/controller.py": b"", "executor/sandbox.py": b"", "vps/manager.py": b"", "cie/engine.py": b"",
                 "executor/sub/deep.py": b"", **{name: b"" for name in self.KEPT}}
        kept = package.wheel_sources(files)
        self.assertEqual(sorted(set(files) - set(kept)),
                         ["executor/controller.py", "executor/sandbox.py", "executor/sub/deep.py", "vps/manager.py"])
        # main.py and cie/ stay in the source tree of the build; the manifest above no longer packages them.
        self.assertIn("scripts/package_trusted.py", kept)


class DeviceLibraryTests(unittest.TestCase):
    # CA-04 ---------------------------------------------------------------------------------------
    def declared(self):
        return json.loads((ROOT / "requirements/devices-os.json").read_text(encoding="utf-8"))

    def test_every_third_party_import_of_an_os_python_worker_is_declared(self):
        local = {path.name for path in ROOT.iterdir() if path.is_dir()}
        found = set()
        for path in sorted((ROOT / "operations").glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and "\n" in node.value):
                    continue
                for match in re.finditer(r"^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b|import[ \t]+([A-Za-z_][\w., \t]*))",
                                         node.value, re.MULTILINE):
                    names = [match.group(1)] if match.group(1) else [part.split(" as ")[0] for part in match.group(2).split(",")]
                    found |= {name.strip().split(".")[0] for name in names}
        found -= set(sys.stdlib_module_names) | local | {""}
        self.assertEqual(found, {"ncclient", "pymodbus", "paho"})
        data = self.declared()
        self.assertEqual({entry["import"].split(".")[0] for entry in data["features"]}, found)
        self.assertEqual({entry["os_package"] for entry in data["features"]},
                         {"python3-ncclient", "python3-pymodbus", "python3-paho-mqtt"})
        self.assertIs(data["routine_setup_installs_os_packages"], False)
        self.assertIn("/usr/bin/python3", data["interpreter"])

    def test_user_installer_reports_missing_device_libraries_with_the_package_to_add_and_installs_nothing(self):
        app = load_script("install_app")
        asked = []

        def probe(module):
            asked.append(module)
            return {"ncclient": "0.6.15", "pymodbus": None, "paho.mqtt.client": "1.6.1"}[module]
        report = app.device_libraries(probe)
        self.assertEqual(sorted(asked), ["ncclient", "paho.mqtt.client", "pymodbus"])
        self.assertEqual({row["import"]: row["version"] for row in report},
                         {"ncclient": "0.6.15", "pymodbus": None, "paho.mqtt.client": "1.6.1"})
        text = "\n".join(app.device_library_lines(report))
        self.assertIn("ncclient 0.6.15", text)
        self.assertRegex(text, r"(?s)Modbus.*missing.*sudo apt install python3-pymodbus")
        self.assertNotIn("python3-ncclient", text)                 # only what is missing is suggested
        self.assertIn("LINxAI does not install", text)

    def test_default_probe_asks_the_os_interpreter_in_isolated_mode_and_survives_its_absence(self):
        app = load_script("install_app")
        done = subprocess.CompletedProcess([], 0, "3.6.9\n", "")
        with patch.object(app.subprocess, "run", return_value=done) as run:
            self.assertEqual(app.os_python_version("pymodbus"), "3.6.9")
        argv = run.call_args.args[0]
        self.assertEqual(argv[:3], ["/usr/bin/python3", "-I", "-c"])
        self.assertEqual(argv[-1], "pymodbus")                     # the module name is an argument, never code
        with patch.object(app.subprocess, "run", side_effect=FileNotFoundError("no /usr/bin/python3")):
            self.assertIsNone(app.os_python_version("pymodbus"))
        with patch.object(app.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "ModuleNotFoundError")):
            self.assertIsNone(app.os_python_version("pymodbus"))


class UserServiceTests(unittest.TestCase):
    # RC-7 / CP-6 ---------------------------------------------------------------------------------
    PREFIX = PurePosixPath("/home/owner/.local/share/linxai app")        # a space, like the Gate A lab prefix

    def setUp(self):
        self.app = load_script("install_app")
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.calls = []
        self.answer = True
        chain = patch.object(self.app, "safe_chain")           # ownership and modes are POSIX; checked on Linux
        chain.start()
        self.addCleanup(chain.stop)
        self.addCleanup(self.temp.cleanup)

    def systemctl(self, *args):
        self.calls.append(list(args))
        return self.answer

    def plan(self, **options):
        return self.app.integration_plan(self.PREFIX, home=self.home, environ={}, **options)

    def test_plan_is_two_user_units_with_the_real_prefix_and_a_desktop_entry_only_with_the_desktop_profile(self):
        plan = self.plan(workspace="/home/owner/linxai-workspace")
        units = self.home / ".config/systemd/user"
        self.assertEqual(sorted(plan), [units / "linxai-agent.service", units / "linxai-monitor.service"])
        agent = plan[units / "linxai-agent.service"].splitlines()
        self.assertIn('ExecStart="/home/owner/.local/share/linxai app/bin/linxai-agent" --workspace "/home/owner/linxai-workspace"', agent)
        monitor = plan[units / "linxai-monitor.service"].splitlines()
        self.assertIn('ExecStart="/home/owner/.local/share/linxai app/bin/linxai-monitor"', monitor)
        for lines in (agent, monitor):
            for kept in ("[Service]", "Restart=on-failure", "NoNewPrivileges=yes", "UMask=0077", "WantedBy=default.target"):
                self.assertIn(kept, lines)
            self.assertEqual([line for line in lines if "%h" in line or line.startswith(("User=", "Group="))], [])
        plan = self.plan(desktop=True)
        entry = self.home / ".local/share/applications/linxai.desktop"
        self.assertEqual(sorted(plan), [units / "linxai-agent.service", units / "linxai-monitor.service", entry])
        self.assertIn('Exec="/home/owner/.local/share/linxai app/bin/linxai-desktop"', plan[entry].splitlines())
        self.assertIn("Terminal=false", plan[entry].splitlines())
        self.assertNotIn("--workspace", plan[units / "linxai-agent.service"])

    def test_plan_follows_absolute_xdg_directories_and_ignores_relative_ones(self):
        config, data = self.home / "cfg", self.home / "data"
        plan = self.app.integration_plan(self.PREFIX, desktop=True, home=self.home,
                                         environ={"XDG_CONFIG_HOME": str(config), "XDG_DATA_HOME": str(data)})
        self.assertEqual(sorted(plan), sorted([config / "systemd/user/linxai-agent.service",
                                               config / "systemd/user/linxai-monitor.service",
                                               data / "applications/linxai.desktop"]))
        plan = self.app.integration_plan(self.PREFIX, home=self.home, environ={"XDG_CONFIG_HOME": "relative/cfg"})
        self.assertEqual({path.parent for path in plan}, {self.home / ".config/systemd/user"})

    def test_plan_refuses_text_that_a_unit_file_would_read_as_something_else(self):
        for prefix in ('/home/o/a"b', "/home/o/a$b", "/home/o/a%hb", "/home/o/a\\b", "/home/o/a\nExecStartPre=/bin/x",
                       "/home/o/a`b", "relative/app", "/home/o/a'b"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, "user services"):
                self.app.integration_plan(PurePosixPath(prefix), home=self.home, environ={})
        with self.assertRaisesRegex(ValueError, "user services"):
            self.plan(workspace="/home/owner/w\nExecStartPre=/bin/x")
        with self.assertRaisesRegex(ValueError, "user services"):
            self.plan(workspace="relative")

    def test_plan_refuses_to_replace_a_unit_that_is_already_there(self):
        mine = self.home / ".config/systemd/user/linxai-monitor.service"
        mine.parent.mkdir(parents=True)
        mine.write_text("[Service]\nExecStart=/home/owner/my-own-monitor\n")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.plan()
        self.assertEqual(mine.read_text(), "[Service]\nExecStart=/home/owner/my-own-monitor\n")
        self.assertEqual([path.name for path in mine.parent.iterdir()], ["linxai-monitor.service"])

    def apply(self, **options):
        plan = self.plan(**options)
        receipt = {"schema": 1}
        saved = []
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.app.apply_integration(plan, receipt, lambda: saved.append(json.loads(json.dumps(receipt))),
                                       systemctl=self.systemctl, user="owner", linger=self.home / "linger")
        return plan, receipt, saved, output.getvalue()

    def test_apply_writes_enables_and_records_and_only_prints_the_lingering_command(self):
        plan, receipt, saved, output = self.apply(desktop=True)
        for path, text in plan.items():
            self.assertEqual(path.read_text(encoding="utf-8"), text)
        self.assertEqual(self.calls, [["daemon-reload"], ["enable", "--now", "linxai-agent.service", "linxai-monitor.service"]])
        # Recorded before the first file is written (an interrupted install is still removable), then updated.
        self.assertEqual(saved[0]["integration"]["enabled"], False)
        self.assertEqual(sorted(saved[0]["integration"]["files"]), sorted(str(path) for path in plan))
        self.assertEqual(receipt["integration"]["enabled"], True)
        self.assertEqual(receipt["integration"]["files"][str(self.home / ".config/systemd/user/linxai-agent.service")],
                         hashlib.sha256(plan[self.home / ".config/systemd/user/linxai-agent.service"].encode()).hexdigest())
        self.assertIn("loginctl enable-linger owner", output)          # printed for the owner to decide
        self.assertFalse([call for call in self.calls if "linger" in " ".join(call) or "loginctl" in " ".join(call)])
        self.assertNotIn("sudo ", output.replace("without sudo", ""))

    def test_apply_says_when_lingering_is_already_on(self):
        (self.home / "linger").mkdir()
        (self.home / "linger/owner").write_text("")
        output = self.apply()[3]
        self.assertIn("already", output)
        self.assertNotIn("loginctl enable-linger", output)

    def test_apply_reports_units_that_could_not_be_enabled_and_keeps_them_removable(self):
        self.answer = False                                    # for example no user session bus over plain SSH
        plan, receipt, saved, output = self.apply()
        self.assertIs(receipt["integration"]["enabled"], False)
        self.assertIn("systemctl --user enable --now linxai-agent.service linxai-monitor.service", output)
        self.assertIn("NOT", output)
        kept = self.app.remove_integration(receipt["integration"], systemctl=self.systemctl)
        self.assertEqual(kept, [])
        self.assertFalse([path for path in plan if path.exists()])

    def test_remove_disables_and_deletes_exactly_the_unmodified_recorded_files(self):
        plan, receipt, saved, output = self.apply(desktop=True)
        agent = self.home / ".config/systemd/user/linxai-agent.service"
        other = agent.with_name("backup.service")
        other.write_text("[Service]\nExecStart=/usr/bin/true\n")                # the owner's own unit
        entry = self.home / ".local/share/applications/linxai.desktop"
        entry.write_text(entry.read_text() + "Icon=mine\n")                     # edited since: the owner's now
        record = dict(receipt["integration"], files=dict(receipt["integration"]["files"]))
        record["files"][str(other)] = hashlib.sha256(other.read_bytes()).hexdigest()   # a receipt that lies
        self.calls.clear()
        kept = self.app.remove_integration(record, systemctl=self.systemctl)
        self.assertEqual(self.calls, [["disable", "--now", "linxai-agent.service", "linxai-monitor.service"], ["daemon-reload"]])
        self.assertFalse(agent.exists())
        self.assertFalse(agent.with_name("linxai-monitor.service").exists())
        self.assertTrue(other.is_file())
        self.assertTrue(entry.is_file())
        self.assertEqual(sorted(kept), sorted([str(other), str(entry)]))

    def install(self, prefix, **options):
        target = prefix / "venv"
        with patch.object(self.app.subprocess, "run") as run, \
                patch.object(self.app.subprocess, "check_output", return_value=str(target / "lib/operations/__init__.py")), \
                patch.object(self.app.os, "getuid", return_value=1000, create=True), \
                patch.object(self.app, "os_python_version", return_value=None), \
                patch.object(self.app, "user_systemctl", self.systemctl), \
                patch.object(self.app, "account_name", return_value="owner"), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            receipt = self.app.install(prefix, **options)
        return receipt, run, output.getvalue()

    def test_ordinary_install_stays_inside_its_prefix_and_reports_the_device_libraries(self):
        prefix = self.home / "app"
        receipt, run, output = self.install(prefix)
        self.assertEqual(self.calls, [])                                        # user services are opt-in
        self.assertEqual(sorted(path.name for path in self.home.iterdir()), ["app"])
        self.assertNotIn("integration", receipt)
        self.assertEqual(json.loads((prefix / self.app.RECEIPT).read_text())["state"], "installed")
        self.assertEqual(receipt["os_python_modules"], {"ncclient": None, "pymodbus": None, "paho.mqtt.client": None})
        self.assertIn("sudo apt install python3-ncclient python3-paho-mqtt python3-pymodbus", output)
        self.assertEqual(len(run.call_args_list), 1)                            # only the locked environment setup
        self.assertIn("--no-editable", run.call_args_list[0].args[0])

    def test_install_with_user_services_records_them_in_the_receipt(self):
        prefix = self.home / "app"
        units = self.home / ".config/systemd/user"
        plan = {units / "linxai-agent.service": "[Service]\nExecStart=agent\n",
                units / "linxai-monitor.service": "[Service]\nExecStart=monitor\n"}
        with patch.object(self.app, "integration_plan", return_value=plan) as planned:
            receipt, run, output = self.install(prefix, user_services=True, workspace="/home/owner/ws")
        self.assertEqual(planned.call_args.args, (prefix, False, "/home/owner/ws"))
        self.assertEqual(self.calls, [["daemon-reload"], ["enable", "--now", "linxai-agent.service", "linxai-monitor.service"]])
        stored = json.loads((prefix / self.app.RECEIPT).read_text())
        self.assertEqual(stored["integration"], receipt["integration"])
        self.assertIs(stored["integration"]["enabled"], True)
        self.assertEqual(sorted(stored["integration"]["files"]), sorted(str(path) for path in plan))
        self.assertTrue((units / "linxai-agent.service").is_file())
        self.assertIn("loginctl enable-linger owner", output)

    def test_existing_unit_refuses_the_install_before_the_prefix_is_created(self):
        prefix = self.home / "app"
        with patch.object(self.app, "integration_plan", side_effect=ValueError("already exists")):
            with self.assertRaisesRegex(ValueError, "already exists"):
                self.install(prefix, user_services=True)
        self.assertFalse(prefix.exists())

    def test_command_line_exposes_the_opt_in_and_reports_services_that_did_not_start(self):
        with patch.object(self.app, "ordinary_user"), patch.object(self.app, "prefix_path", side_effect=Path), \
                patch.object(self.app, "install", return_value={"integration": {"enabled": False}}) as install, \
                patch("sys.stderr", io.StringIO()):
            self.assertEqual(self.app.main(["--prefix", "/p", "--user-services", "--workspace", "/w"]), 3)
        self.assertEqual(install.call_args.args[4:], (True, "/w"))
        with patch.object(self.app, "ordinary_user"), patch.object(self.app, "prefix_path", side_effect=Path), \
                patch.object(self.app, "install", return_value={}) as install:
            self.assertEqual(self.app.main(["--prefix", "/p"]), 0)
        self.assertEqual(install.call_args.args[4:], (False, None))

    @unittest.skipUnless(os.name == "posix", "native POSIX ownership/modes required")
    def test_managed_uninstall_removes_the_recorded_user_services_first(self):
        prefix = self.home / "app"
        prefix.mkdir(mode=0o700)
        plan, receipt, saved, output = self.apply()
        data = {"schema": 1, "prefix": str(prefix), "uid": os.getuid(), "integration": receipt["integration"]}
        (prefix / self.app.RECEIPT).write_text(json.dumps(data))
        self.calls.clear()
        with patch.object(self.app, "user_systemctl", self.systemctl), contextlib.redirect_stdout(io.StringIO()):
            self.app.uninstall(prefix)
        self.assertEqual(self.calls[0], ["disable", "--now", "linxai-agent.service", "linxai-monitor.service"])
        self.assertFalse([path for path in plan if path.exists()])
        self.assertFalse(prefix.exists())


class OfflineIsolationTests(unittest.TestCase):
    # T-4 -----------------------------------------------------------------------------------------
    def test_launcher_test_never_executes_from_a_directory_the_monitor_treats_as_temporary(self):
        import test_gate_a
        from security.events import TEMP_DIRS
        self.assertEqual(TEMP_DIRS, ("/tmp/", "/dev/shm/", "/var/tmp/"))
        for path in ("/tmp", "/tmp/linxai argv x", "/var/tmp/build/home", "/dev/shm/x"):
            self.assertTrue(test_gate_a.monitored_temporary(PurePosixPath(path)), path)
        for path in ("/home/owner", "/home/owner/tmp", "/srv/tmpfiles", "/var/lib/ci"):
            self.assertFalse(test_gate_a.monitored_temporary(PurePosixPath(path)), path)
        with test_gate_a.launcher_directory(home=PurePosixPath("/tmp/ci-home")) as directory:
            self.assertIsNone(directory)                       # the caller skips instead of raising incidents
        with tempfile.TemporaryDirectory() as stand_in, patch.object(test_gate_a, "monitored_temporary", return_value=False):
            home = Path(stand_in).resolve()                    # a stand-in home; the real one is not touched here
            with test_gate_a.launcher_directory(home=home) as directory:
                self.assertTrue(Path(directory).is_dir())
                self.assertEqual(Path(directory).parent, home)
            self.assertFalse(Path(directory).exists())         # and it cleans up after itself


if __name__ == "__main__":
    unittest.main()
