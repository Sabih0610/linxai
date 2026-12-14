"""Build the LINxAI Windows console: an isolated build venv, PyInstaller, two start checks, a zip.

    python packaging/windows/build.py [--no-check] [--skip-install]

Output: dist/LINxAI-Console-<version>-windows-x64.zip (and the folder dist/LINxAI-Console/).
The build venv is build/console-venv. PyInstaller is installed only there, never in the project venv.
The checks start the built exe twice with switches that print or write a file and connect to nothing.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import venv
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "packaging"))
import buildinfo  # noqa: E402

START_HERE = """LINxAI Console {version}

1. Keep this whole folder together (do not move LINxAI-Console.exe out of it).
2. Double-click LINxAI-Console.exe.
3. Windows may say "Windows protected your PC": this build is not signed. Choose More info, then Run anyway.
4. Add your server (the owner gives you address, port, user and a key file), then press Connect.

The full one-page guide is docs/TEAM_QUICKSTART.md in the project repository.
Needs the Windows "OpenSSH Client" feature (already on in Windows 10 1809 and later and in Windows 11).
"""


def run(command, **kwargs):
    print("+", " ".join(str(part) for part in command), flush=True)
    subprocess.run([str(part) for part in command], check=True, **kwargs)


def build_environment(skip_install):
    target = ROOT / "build" / "console-venv"
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        venv.EnvBuilder(with_pip=True).create(target)
    if not skip_install:
        requirements = HERE / "requirements-build.txt"
        # pip, not uv: the repo pins uv in pyproject, and a different uv on PATH refuses to run in the checkout.
        run([python, "-m", "pip", "install", "--disable-pip-version-check", "-r", requirements])
    return python


def check_exe(exe, version):
    """Start the built exe: the version file, then a display-less Qt start. Raises if either is wrong."""
    work = ROOT / "build" / "console-check"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", LOCALAPPDATA=str(work), APPDATA=str(work))
    for switch, expected in (("--version-file", version), ("--smoke-test", "OK " + version)):
        out = work / (switch.strip("-") + ".txt")
        done = subprocess.run([str(exe), switch, str(out)], env=env, timeout=120, cwd=work)
        got = out.read_text(encoding="utf-8").strip() if out.exists() else "(no output file)"
        print(f"check {switch}: exit {done.returncode}, wrote {got!r}")
        if done.returncode != 0 or got != expected:
            raise RuntimeError(f"Built exe failed {switch}: exit {done.returncode}, wrote {got!r}, expected {expected!r}")


def make_zip(folder, version):
    (folder / "START-HERE.txt").write_text(START_HERE.format(version=version), encoding="utf-8", newline="\r\n")
    archive = ROOT / "dist" / f"LINxAI-Console-{version}-windows-x64.zip"
    archive.unlink(missing_ok=True)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                out.write(path, Path(folder.name) / path.relative_to(folder))
    return archive


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-check", action="store_true", help="Skip starting the built exe")
    parser.add_argument("--skip-install", action="store_true", help="Reuse the build venv as it is")
    args = parser.parse_args(argv)
    version = buildinfo.project_version(ROOT)
    python = build_environment(args.skip_install)
    run([python, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", ROOT / "dist",
         "--workpath", ROOT / "build" / "console", HERE / "linxai-console.spec"], cwd=ROOT)
    folder = ROOT / "dist" / "LINxAI-Console"
    exe = folder / "LINxAI-Console.exe"
    if not exe.is_file():
        raise RuntimeError(f"Build finished but {exe} is missing")
    if not args.no_check:
        check_exe(exe, version)
    archive = make_zip(folder, version)
    size = sum(path.stat().st_size for path in folder.rglob("*") if path.is_file())
    print(f"Built {exe}\nFolder size {size / 1e6:.1f} MB; zip {archive.name} {archive.stat().st_size / 1e6:.1f} MB")
    print("sha256", hashlib.sha256(archive.read_bytes()).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
