"""Release packaging (Windows console build, Linux install entry, release workflow, notes).

Offline: nothing is built, installed, started or downloaded. The build itself is proved by
packaging/windows/build.py (locally) and .github/workflows/release.yml (CI).
"""
import importlib.util
from pathlib import Path, PurePosixPath
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

from test_dev_environment import load_script

ROOT = Path(__file__).resolve().parent


def load_module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module          # dataclass-free, but keeps the repr and imports honest
    spec.loader.exec_module(module)
    return module


buildinfo = load_module("buildinfo", "packaging/buildinfo.py")
icon = load_module("linxai_icon", "packaging/icon.py")
release = load_module("linxai_release", "packaging/release.py")
SPEC = (ROOT / "packaging/windows/linxai-console.spec").read_text(encoding="utf-8")


class VersionTests(unittest.TestCase):
    def project(self, version):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        (Path(directory.name) / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{version}"\n', encoding="utf-8")
        return directory.name

    def test_real_version_is_plain_three_part(self):
        version = buildinfo.project_version(ROOT)
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")

    def test_version_tuple_pads_to_four_numbers(self):
        self.assertEqual(buildinfo.version_tuple("1.2.3"), (1, 2, 3, 0))
        self.assertEqual(buildinfo.version_tuple("0.1.0"), (0, 1, 0, 0))

    def test_unusual_versions_are_refused(self):
        for bad in ("1.2", "1.2.3rc1", "v1.2.3", "1.2.3.4"):
            with self.subTest(bad), self.assertRaises(ValueError):
                buildinfo.project_version(self.project(bad))

    def test_tag_must_equal_the_project_version(self):
        version = buildinfo.project_version(ROOT)
        self.assertEqual(release.check_tag("v" + version), version)
        for bad in ("", None, version, "v" + version + "1", "v9.9.9", "vx", "v1.2", "release-" + version):
            with self.subTest(bad), self.assertRaises(ValueError):
                release.check_tag(bad)


class WindowsSpecTests(unittest.TestCase):
    def test_every_package_data_file_the_console_can_reach_is_in_the_spec(self):
        needed = buildinfo.reachable_data_files(ROOT)
        shipped = {name for names in buildinfo.spec_data_files(SPEC, ROOT).values() for name in names}
        self.assertTrue(needed, "expected the console to reach some package data (ai/phrases.json at least)")
        self.assertEqual(sorted(set(needed) - shipped), [], "package data reachable from ui.console but missing from DATA_FILES")

    def test_console_reaches_the_known_data_packages(self):
        needed = buildinfo.reachable_data_files(ROOT)
        for name in ("ai/phrases.json", "voice/vocabulary.json"):
            self.assertIn(name, needed)

    def test_every_spec_entry_matches_a_file_and_is_declared_package_data(self):
        declared = {Path(package) / pattern for package, patterns in buildinfo.package_data(ROOT).items() for pattern in patterns}
        declared = {path.as_posix() for path in declared}
        for (pattern, destination), matches in buildinfo.spec_data_files(SPEC, ROOT).items():
            with self.subTest(pattern):
                self.assertTrue(matches, f"{pattern} matches no file")
                self.assertIn(pattern, declared, "the spec ships data that pyproject does not declare")
                self.assertEqual(destination, str(PurePosixPath(pattern).parent), "data must land beside its package code")

    def test_spec_is_windowed_folder_build_with_icon_and_version(self):
        self.assertIn("console=False", SPEC)
        self.assertIn("COLLECT(", SPEC)                      # one-folder, not one-file
        self.assertIn("icon=", SPEC)
        self.assertIn("version=", SPEC)
        self.assertIn("project_version", SPEC)

    def test_reachability_follows_function_level_imports(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "ui").mkdir()
            (base / "ui/a.py").write_text("def f():\n    import pkg.inner\n", encoding="utf-8")
            (base / "pkg").mkdir()
            (base / "pkg/__init__.py").write_text("", encoding="utf-8")
            (base / "pkg/inner.py").write_text("from . import sibling\n", encoding="utf-8")
            (base / "pkg/sibling.py").write_text("", encoding="utf-8")
            found = buildinfo.reachable_modules(base, ("ui.a",))
            self.assertLessEqual({"ui.a", "pkg", "pkg.inner", "pkg.sibling"}, found)

    def test_spec_without_data_list_is_an_error(self):
        with self.assertRaises(ValueError):
            buildinfo.spec_data_files("x = 1\n", ROOT)


class IconTests(unittest.TestCase):
    def test_png_and_ico_are_well_formed(self):
        png = icon.png_bytes(16)
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        ico = icon.ico_bytes((16, 32))
        self.assertEqual(ico[:6], b"\x00\x00\x01\x00\x02\x00")

    def test_linux_menu_svg_is_the_same_mark(self):
        self.assertEqual((ROOT / "deployment/linxai.svg").read_text(encoding="utf-8"), icon.SVG)


class ReleaseTests(unittest.TestCase):
    def test_checksums_use_sha256sum_format(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "b.zip").write_bytes(b"two")
            (base / "a.tar.gz").write_bytes(b"one")
            path = release.write_checksums(base)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual([line.split("  ")[1] for line in lines], ["a.tar.gz", "b.zip"])
            self.assertEqual(lines[0].split("  ")[0], release.sha256(base / "a.tar.gz"))
            self.assertNotIn("\r", path.read_text(encoding="utf-8"))
            (base / "c.txt").write_bytes(b"three")           # a rerun does not checksum its own list
            self.assertEqual(len(release.write_checksums(base).read_text(encoding="utf-8").splitlines()), 3)

    def test_notes_fill_every_placeholder_and_state_the_limits(self):
        text = release.render_notes("1.2.3", "v1.2.3", "abc123", {"x.zip": "f" * 64}, "team/linxai")
        self.assertNotRegex(text, r"\$[a-z{]")
        for expected in ("1.2.3", "v1.2.3", "abc123", "x.zip", "f" * 64, "team/linxai/blob/v1.2.3/docs/TEAM_QUICKSTART.md"):
            self.assertIn(expected, text)
        for honest in ("not code-signed", "Not** tested", "root components", "Ollama", "Ubuntu 22.04", "unknown"):
            self.assertIn(honest, text)
        self.assertTrue(text.endswith("\n"))

    def test_template_placeholders_are_exactly_the_ones_render_supplies(self):
        import string
        template = (ROOT / "packaging/RELEASE_NOTES.template.md").read_text(encoding="utf-8")
        names = {match.group("named") for match in string.Template.pattern.finditer(template) if match.group("named")}
        self.assertEqual(names, {"version", "tag", "commit", "repository", "checksums"})

    def test_release_file_names_match_what_the_guide_and_notes_promise(self):
        self.assertEqual(release.linux_archive_name("1.2.3"), "LINxAI-1.2.3-linux.tar.gz")
        guide = (ROOT / "docs/TEAM_QUICKSTART.md").read_text(encoding="utf-8")
        self.assertIn("LINxAI-Console-<version>-windows-x64.zip", guide)
        self.assertIn("LINxAI-<version>-linux.tar.gz", guide)
        self.assertIn("docs/TEAM_QUICKSTART.md", (ROOT / "README.md").read_text(encoding="utf-8"))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.flow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))

    def test_triggers_and_minimal_permissions(self):
        triggers = self.flow[True]                            # YAML reads the key `on` as True
        self.assertEqual(triggers["push"]["tags"], ["v*"])
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(self.flow["permissions"], {"contents": "read"})
        writers = [name for name, job in self.flow["jobs"].items() if "contents" in job.get("permissions", {})]
        self.assertEqual(writers, ["publish"])
        self.assertEqual(self.flow["jobs"]["publish"]["permissions"], {"contents": "write"})
        self.assertIn("refs/tags/v", self.flow["jobs"]["publish"]["if"])

    def test_only_first_party_actions(self):
        uses = [step["uses"] for job in self.flow["jobs"].values() for step in job["steps"] if "uses" in step]
        self.assertTrue(uses)
        for action in uses:
            self.assertTrue(action.startswith("actions/"), action)

    def test_builds_run_on_the_intended_runners_and_the_start_checks_are_present(self):
        jobs = self.flow["jobs"]
        self.assertEqual(jobs["windows-console"]["runs-on"], "windows-latest")
        self.assertEqual(jobs["linux-download"]["runs-on"], "ubuntu-24.04")
        self.assertIn("packaging/windows/build.py", str(jobs["windows-console"]["steps"]))
        self.assertIn("check_release.py", str(jobs["linux-download"]["steps"]))
        self.assertIn("checksums", str(jobs["bundle"]["steps"]))

    def test_release_scripts_exist(self):
        for name in ("packaging/windows/build.py", "packaging/windows/build.ps1", "packaging/linux/check_release.py",
                     "packaging/release.py", "packaging/RELEASE_NOTES.template.md"):
            self.assertTrue((ROOT / name).is_file(), name)

    def test_new_files_hold_no_binary_images_the_candidate_packager_refuses(self):
        refused = {".png", ".ico", ".jpg", ".wav", ".bin"}
        for folder in ("packaging", "deployment"):
            for path in (ROOT / folder).rglob("*"):
                self.assertNotIn(path.suffix.lower(), refused, path)


class LinuxLauncherTests(unittest.TestCase):
    def setUp(self):
        self.start = load_module("linxai_ui_start", "ui/start.py")

    class Process:
        def __init__(self, exit_code=None, returncode=None):
            self.exit_code, self.returncode = exit_code, returncode

        def poll(self):
            return self.exit_code

    def test_running_agent_is_not_started_again(self):
        spawned = []
        result = self.start.ensure_agent("/s", answering=lambda state: True, spawn=lambda state: spawned.append(state))
        self.assertEqual(result, (True, False, ""))
        self.assertEqual(spawned, [])

    def test_absent_agent_is_started_and_waited_for(self):
        answers = iter([False, False, False, True])
        spawned = []
        now = [0.0]
        result = self.start.ensure_agent("/s", answering=lambda state: next(answers),
                                         spawn=lambda state: spawned.append(state) or self.Process(),
                                         sleep=lambda seconds: now.__setitem__(0, now[0] + seconds), clock=lambda: now[0])
        self.assertEqual(result, (True, True, ""))
        self.assertEqual(spawned, ["/s"])

    def test_agent_that_dies_or_never_answers_gives_a_plain_problem_naming_the_log(self):
        now = [0.0]
        tick = lambda seconds: now.__setitem__(0, now[0] + seconds)
        running, started, problem = self.start.ensure_agent("/s", answering=lambda state: False,
                                                            spawn=lambda state: self.Process(exit_code=1, returncode=1),
                                                            sleep=tick, clock=lambda: now[0])
        self.assertFalse(running)
        self.assertIn("agent.log", problem)
        running, started, problem = self.start.ensure_agent("/s", answering=lambda state: False, wait=2,
                                                            spawn=lambda state: self.Process(), sleep=tick, clock=lambda: now[0])
        self.assertFalse(running)
        self.assertIn("did not answer", problem)

    def test_second_agent_losing_the_lock_race_is_fine(self):
        answers = iter([False, False, True])
        result = self.start.ensure_agent("/s", answering=lambda state: next(answers),
                                         spawn=lambda state: self.Process(exit_code=1, returncode=1), sleep=lambda s: None)
        self.assertEqual(result, (True, False, ""))

    def test_first_run_notes_name_what_is_missing_in_plain_words(self):
        report = {"model": {"state": "not_running"}, "broker": {"state": "not_installed"}, "ebpf": {"state": "ready"},
                  "policy": {"state": "not_installed"}}
        notes = self.start.first_run_notes(report)
        self.assertEqual(len(notes), 2)
        self.assertIn("Ollama", notes[0])
        self.assertIn("broker, policy", notes[1])
        self.assertNotIn("sensor", notes[1])
        self.assertEqual(self.start.first_run_notes({"model": {"state": "ready"}, "broker": {"state": "ready"},
                                                     "ebpf": {"state": "ready"}, "policy": {"state": "ready"}}), [])
        self.assertEqual(self.start.first_run_notes("garbage"), [])

    def test_first_run_notice_is_shown_once(self):
        with tempfile.TemporaryDirectory() as directory:
            collect = lambda state: {"model": {"state": "not_running"}}
            with patch.object(self.start, "print"), patch.dict(sys.modules, {"PySide6": None, "PySide6.QtWidgets": None}):
                first = self.start.show_first_run(directory, collect)
                second = self.start.show_first_run(directory, collect)
            self.assertEqual(len(first), 1)
            self.assertEqual(second, [])


class MenuEntryTests(unittest.TestCase):
    PREFIX = PurePosixPath("/home/owner/.local/share/linxai")

    def setUp(self):
        self.app = load_script("install_app")
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        chain = patch.object(self.app, "safe_chain")
        chain.start()
        self.addCleanup(chain.stop)

    def test_menu_plan_is_an_entry_and_an_icon_under_local_share_and_no_services(self):
        plan = self.app.menu_plan(self.PREFIX, home=self.home, environ={})
        entry = self.home / ".local/share/applications/linxai.desktop"
        icon_path = self.home / ".local/share/icons/hicolor/scalable/apps/linxai.svg"
        self.assertEqual(sorted(plan), sorted([entry, icon_path]))
        lines = plan[entry].splitlines()
        self.assertIn('Exec="/home/owner/.local/share/linxai/bin/linxai-start"', lines)
        self.assertIn("Icon=linxai", lines)
        self.assertIn("Terminal=false", lines)
        self.assertNotIn("systemd", plan[entry])
        self.assertEqual(plan[icon_path], icon.SVG)

    def test_menu_plan_refuses_to_overwrite_and_unsafe_prefixes(self):
        self.app.menu_plan(self.PREFIX, home=self.home, environ={})
        entry = self.home / ".local/share/applications/linxai.desktop"
        entry.parent.mkdir(parents=True)
        entry.write_text("mine", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.app.menu_plan(self.PREFIX, home=self.home, environ={})
        self.assertEqual(entry.read_text(encoding="utf-8"), "mine")
        with self.assertRaisesRegex(ValueError, "user services"):
            self.app.menu_plan(PurePosixPath('/home/o/a"b'), home=self.home, environ={})

    def test_apply_then_remove_leaves_nothing_of_ours_and_never_touches_changed_files(self):
        plan = self.app.menu_plan(self.PREFIX, home=self.home, environ={})
        receipt, saves = {}, []
        with patch.object(self.app, "print"):
            self.app.apply_menu(plan, receipt, lambda: saves.append(1))
        self.assertTrue(all(path.is_file() for path in plan))
        self.assertEqual(receipt["integration"]["units"], [])
        self.assertIsNot(receipt["integration"]["enabled"], False)       # main() must not report "services not enabled"
        calls = []
        entry, icon_path = sorted(plan, key=lambda path: path.name)
        icon_path.write_text("edited by the user", encoding="utf-8")
        kept = self.app.remove_integration(receipt["integration"], systemctl=lambda *a: calls.append(a) or True)
        self.assertFalse(entry.exists())
        self.assertTrue(icon_path.exists())
        self.assertEqual(kept, [str(icon_path)])
        self.assertEqual(calls, [], "no systemctl call when no units were installed")

    def test_launcher_for_the_menu_start_is_allowed_and_guarded(self):
        text = self.app.launcher("/p/venv/bin/python", "ui.start")
        self.assertIn("-m ui.start", text)
        self.assertIn("exit 2", text)
        with self.assertRaises(ValueError):
            self.app.launcher("/p/python", "ui.console")

    def test_preflight_names_old_python_and_missing_venv_support(self):
        if self._has_venv():
            self.assertEqual(self.app.preflight((3, 12)), [])
        problems = self.app.preflight((3, 10))
        self.assertTrue(any("3.10" in text and "LINXAI_PYTHON" in text for text in problems))
        with patch.dict(sys.modules, {"ensurepip": None}):
            self.assertTrue(any("python3-venv" in text for text in self.app.preflight((3, 12))))

    @staticmethod
    def _has_venv():
        try:
            import ensurepip, venv  # noqa: F401
            return True
        except ImportError:
            return False


if __name__ == "__main__":
    unittest.main()
