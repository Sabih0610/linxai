"""Prove a Linux release download installs and starts, as an ordinary user, in a throw-away HOME.

    python3 packaging/linux/check_release.py LINxAI-<version>-linux.tar.gz

Run by .github/workflows/release.yml on a fresh Ubuntu runner. It unpacks the archive, runs
`sh install.sh --desktop`, checks the menu entry and icon, starts the launcher with no display
(QT_QPA_PLATFORM=offscreen) and requires it to still be running with the agent answering after
several seconds, then uninstalls and checks the files are gone. It touches only the temporary HOME.
Needs the network (the installer fetches the pinned packages) and a Linux account that is not root.
"""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

WAIT = 60


def agent_answering(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(str(path))
        return True
    except OSError:
        return False


def agent_pids(state):
    pids = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                words = (entry / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if b"operations.agent" in words and str(state).encode() in words:
                pids.append(int(entry.name))
    return pids


def main(argv):
    if len(argv) != 1 or os.getuid() == 0:
        print(__doc__)
        return 2
    archive = Path(argv[0]).resolve()
    # Under the real home, not /tmp: the installer rightly refuses a path below a world-writable directory.
    with tempfile.TemporaryDirectory(prefix="linxai-release-check-", dir=Path.home()) as temporary:
        home = Path(temporary) / "home"
        home.mkdir(mode=0o700)
        source = Path(temporary) / "source"
        source.mkdir()
        with tarfile.open(archive) as reader:
            reader.extractall(source, filter="data")
        (top,) = [path for path in source.iterdir() if path.is_dir()]
        env = {key: value for key, value in os.environ.items() if not key.startswith(("XDG_", "PYTHONPATH"))}
        env.update(HOME=str(home), QT_QPA_PLATFORM="offscreen")
        prefix = home / ".local/share/linxai"
        entry = home / ".local/share/applications/linxai.desktop"
        icon = home / ".local/share/icons/hicolor/scalable/apps/linxai.svg"

        subprocess.run(["sh", "install.sh", "--desktop"], cwd=top, env=env, check=True, timeout=900)
        for path in (entry, icon, prefix / "bin/linxai-start", prefix / "bin/linxai-desktop"):
            assert path.is_file(), f"missing after install: {path}"
        lines = entry.read_text(encoding="utf-8").splitlines()
        assert f'Exec="{prefix}/bin/linxai-start"' in lines and "Icon=linxai" in lines, lines
        subprocess.run([str(prefix / "bin/linxai"), "--help"], env=env, check=True, timeout=60, capture_output=True)

        state = home / ".linxai"
        state.mkdir(mode=0o700)
        (state / "first-run-seen").write_text("shown\n", encoding="utf-8")   # no modal first-start box: build the real window
        window = subprocess.Popen([str(prefix / "bin/linxai-start")], env=env, cwd=home,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.monotonic() + WAIT
            while time.monotonic() < deadline and not agent_answering(state / "agent.sock"):
                assert window.poll() is None, "launcher exited early:\n" + window.stdout.read()
                time.sleep(0.5)
            assert agent_answering(state / "agent.sock"), "the agent never answered"
            time.sleep(8)                                   # the window must survive its first seconds
            assert window.poll() is None, "window exited early:\n" + window.stdout.read()
            print("launcher started the agent and the offscreen window stayed up for 8 s")
        finally:
            window.terminate()
            try:
                window.wait(10)
            except subprocess.TimeoutExpired:
                window.kill()
            for pid in agent_pids(state):
                os.kill(pid, signal.SIGTERM)
            time.sleep(2)

        subprocess.run(["sh", "uninstall.sh"], cwd=top, env=env, check=True, timeout=120)
        for path in (entry, icon, prefix):
            assert not path.exists(), f"left behind after uninstall: {path}"
    print("install, menu entry, start and uninstall checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
