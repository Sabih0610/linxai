"""Requirements 63-65: the supported root-component installer, exercised under a fake root."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))
import install_system as installer  # noqa: E402

ROOT = Path(__file__).resolve().parent


class Recorder:
    def __init__(self): self.calls = []
    def __call__(self, argv, check=True):
        self.calls.append(argv[1:])
        return subprocess.CompletedProcess(argv, 0, "active\n" if argv[1] == "is-active" else "enabled\n", "")


def build_archive(folder):
    path = Path(folder) / "linxai-trusted.tar"
    subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts" / "package_trusted.py"), str(path)],
                   cwd=ROOT, check=True, capture_output=True)
    return path


class ArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.archive = build_archive(cls.temp.name)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_real_archive_verifies(self):
        files = installer.read_archive(self.archive)
        self.assertIn("usr/lib/linxai-trusted/broker_entry.py", files)
        self.assertIn(installer.POLKIT, files)

    def rewrite(self, change):
        files = installer.read_archive(self.archive)
        change(files)
        path = Path(self.temp.name) / f"changed-{len(os.listdir(self.temp.name))}.tar"
        with tarfile.open(path, "w") as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(name); info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        os.chmod(path, 0o644)              # VM 7 Dec 2026: umask 002 made it group-writable, refused first
        return path

    def test_tampered_extra_or_escaping_members_are_refused(self):
        def tamper(files): files["usr/lib/linxai-trusted/broker_entry.py"] += b"\nimport os\n"
        def extra(files): files["usr/lib/linxai-trusted/extra.py"] = b"x = 1\n"
        for change, message in ((tamper, "manifest mismatch"), (extra, "members and manifest differ")):
            with self.assertRaisesRegex(installer.InstallError, message):
                installer.read_archive(self.rewrite(change))
        escaping = Path(self.temp.name) / "escape.tar"
        with tarfile.open(escaping, "w") as archive:
            info = tarfile.TarInfo("../etc/passwd"); info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
        os.chmod(escaping, 0o644)
        with self.assertRaisesRegex(installer.InstallError, "refused archive member"):
            installer.read_archive(escaping)

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_group_or_world_writable_archive_is_refused_before_reading(self):
        # Root installs from this file, so anyone who could rewrite it between check and use is refused.
        shared = self.rewrite(lambda files: None)
        os.chmod(shared, 0o664)
        with self.assertRaisesRegex(installer.InstallError, "group/world-writable"):
            installer.read_archive(shared)

    def test_arguments_are_strict(self):
        self.assertEqual(installer.parse_target("127.0.0.1:4444"), {"address": "127.0.0.1", "port": 4444})
        for bad in ("127.0.0.1", "300.1.1.1:80", "::1:80", "10.0.0.1:0", "10.0.0.1:80; rm -rf /"):
            with self.assertRaises(installer.InstallError):
                installer.parse_target(bad)
        self.assertEqual(installer.parse_service("nginx"), "nginx.service")
        self.assertEqual(installer.parse_service("linxai-lab-acceptance"), "linxai-lab-acceptance.service")
        for bad in ("../x", "a b.service", "linxai-broker.service", "linxai-policy", "-x.service",
                    "a..b", "foo@.service", "x@y@z", "nginx.", "polkit.service"):      # CP-11: the broker refuses these
            with self.assertRaises(installer.InstallError):
                installer.parse_service(bad)
        self.assertEqual(installer.resolve(["policy"]), ["broker", "sensor", "policy"])
        self.assertEqual(installer.resolve(["face"]), ["broker", "face"])
        with self.assertRaises(installer.InstallError):
            installer.resolve(["pam"])


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.files = installer.read_archive(build_archive(self.temp.name))
        self.root = Path(self.temp.name) / "root"
        self.systemctl = Recorder()
        self.tool = installer.Installer(self.root, run=self.systemctl, chown=False, clock=lambda: 1_800_000_000.0)

    def tearDown(self):
        self.temp.cleanup()

    def test_install_writes_code_units_and_owner_config_then_starts_in_order(self):
        record = self.tool.install(self.files, ["policy"], owner_uid=1000,
                                   block_targets=[{"address": "127.0.0.1", "port": 4444}], services=["web.service"])
        self.assertEqual(record["components"], ["broker", "sensor", "policy"])
        entry = self.root / "usr/lib/linxai-trusted/broker_entry.py"
        self.assertEqual(entry.read_bytes(), self.files["usr/lib/linxai-trusted/broker_entry.py"])
        self.assertTrue((self.root / installer.POLKIT).is_file())
        for unit in ("linxai-broker", "linxai-sensor", "linxai-policy"):
            self.assertTrue((self.root / f"etc/systemd/system/{unit}.service").is_file())
        self.assertFalse((self.root / "etc/systemd/system/linxai-face.service").exists())
        broker = json.loads((self.root / "etc/linxai/broker.json").read_text())
        self.assertEqual(broker, {"owner_uid": 1000, "services": ["web.service"]})
        response = json.loads((self.root / "etc/linxai/response.json").read_text())
        self.assertIs(response["auto_enabled"], False)                    # automatic response stays off
        self.assertEqual(set(response), {"owner_uid", "targets", "max_duration", "max_active", "auto_enabled"})
        starts = [call[1] for call in self.systemctl.calls if call[0] == "start"]
        self.assertEqual(starts, ["linxai-broker.service", "linxai-sensor.service", "linxai-policy.service"])
        self.assertNotIn("enable", [call[0] for call in self.systemctl.calls])  # boot enable is opt-in
        self.assertFalse((self.root / "usr/lib/linxai-trusted.new").exists())
        log = [json.loads(line) for line in (self.root / installer.LOG).read_text().splitlines()]
        self.assertEqual((log[-1]["module"], log[-1]["event_type"]), ("installer", "installed"))

    def test_enable_adding_face_later_and_existing_config_is_kept(self):
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=["web.service"])
        (self.root / "etc/linxai/broker.json").write_text('{"owner_uid": 1000, "services": ["mine.service"]}')
        record = self.tool.install(self.files, ["face"], owner_uid=1000, services=["other.service"], enable=True)
        self.assertEqual(record["components"], ["broker", "face"])
        self.assertEqual(record["kept_config"], ["/etc/linxai/broker.json"])
        self.assertIn("mine.service", (self.root / "etc/linxai/broker.json").read_text())   # never overwritten
        face = json.loads((self.root / "etc/linxai/face.json").read_text())
        self.assertIs(face["primary_enabled"], False)
        self.assertIn(["enable", "linxai-broker.service", "linxai-face.service"], self.systemctl.calls)

    def test_refusals(self):
        with self.assertRaisesRegex(installer.InstallError, "block-target"):
            self.tool.install(self.files, ["policy"], owner_uid=1000)
        with self.assertRaisesRegex(installer.InstallError, "ordinary account"):
            self.tool.install(self.files, ["broker"], owner_uid=0)
        # 11 Dec 2026 (CP-11): the broker refuses to start with no service, so the installer asks for one.
        with self.assertRaisesRegex(installer.InstallError, "1 to 32"):
            self.tool.install(self.files, ["broker"], owner_uid=1000)
        self.tool.install(self.files, ["broker"], owner_uid=1000, services=["web.service"])
        with self.assertRaisesRegex(installer.InstallError, "uninstall first"):
            self.tool.install(self.files, ["broker"], owner_uid=1001)

    def test_uninstall_removes_exactly_what_was_recorded(self):
        (self.root / "etc/linxai").mkdir(parents=True)
        (self.root / "etc/linxai/config.yaml").write_text("legacy: kept\n")      # not ours: stays
        self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=[{"address": "127.0.0.1", "port": 4444}],
                          services=["web.service"])
        state = self.root / "var/lib/linxai-policy"
        state.mkdir(parents=True); (state / "policies.sqlite").write_bytes(b"x")
        self.tool.uninstall()
        self.assertFalse((self.root / "usr/lib/linxai-trusted").exists())
        self.assertFalse((self.root / installer.POLKIT).exists())
        self.assertFalse((self.root / "etc/systemd/system/linxai-policy.service").exists())
        self.assertFalse((self.root / "etc/linxai/response.json").exists())
        self.assertTrue((self.root / "etc/linxai/config.yaml").exists())
        self.assertTrue((state / "policies.sqlite").exists())                    # state kept without --purge
        self.assertIn(["disable", "--now", "linxai-broker.service"], self.systemctl.calls)
        self.assertEqual(self.tool.status(), {"installed": False})
        self.tool.install(self.files, ["policy"], owner_uid=1000, block_targets=[{"address": "127.0.0.1", "port": 4444}],
                          services=["web.service"])
        self.tool.uninstall(purge=True)
        self.assertFalse(state.exists())
        with self.assertRaisesRegex(installer.InstallError, "no installation record"):
            self.tool.uninstall()
        # An ordinary user cannot read the root-only record: a clear message, not a traceback.
        from unittest import mock
        with mock.patch.object(type(self.tool), "record", side_effect=PermissionError(13, "denied")):
            with self.assertRaisesRegex(installer.InstallError, "run status with sudo"):
                self.tool.status()

    def test_prerequisites_are_reported_not_installed(self):
        problems, warnings = installer.prerequisites(["broker", "sensor", "policy", "face"], exists=lambda p: False,
                                                     runs=lambda code: False, lsm=lambda: "lockdown,capability,yama")
        text = "\n".join(problems)
        for expected in ("apt install polkitd", "python3-bpfcc", "linux-headers", "python3-opencv"):
            self.assertIn(expected, text)
        self.assertTrue(any("bpf is not in the active LSM list" in w for w in warnings))
        problems, warnings = installer.prerequisites(["broker"], exists=lambda p: True, runs=lambda code: True)
        self.assertEqual((problems, warnings), ([], []))

    def test_command_line_refuses_without_root(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("running as root")
        self.assertEqual(installer.main(["uninstall"]), 2)


if __name__ == "__main__":
    unittest.main()
