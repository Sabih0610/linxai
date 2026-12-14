"""Install only the ordinary-user typed application into a dedicated user prefix.

No OS packages, system services, models, PAM or shell profiles are modified.
Existing prefixes are refused; uninstall explicitly before replacing an install.

Only with --user-services: the agent and the incident monitor are also installed as the
caller's own systemd user units (`systemctl --user`, never sudo), plus a desktop entry when
the desktop profile is selected. Uninstall removes exactly those files. Running them while
logged out needs lingering, which is the owner's decision: the command is printed, never run.

The NETCONF and IoT workers run under the OS interpreter, so their libraries cannot come
from this environment; the install reports which are importable there and installs none.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
RECEIPT = ".linxai-install.json"
UNITS = ("linxai-agent.service", "linxai-monitor.service")
DESKTOP_ENTRY = "linxai.desktop"
ICON_FILE = "linxai.svg"
OS_PYTHON = "/usr/bin/python3"
# argv[1] is the distribution, argv[2] the module: names are arguments, never code.
PROBE = ("import importlib, importlib.metadata, sys\n"
         "importlib.import_module(sys.argv[2])\n"
         "try: print(importlib.metadata.version(sys.argv[1]))\n"
         "except Exception: print('version unknown')\n")


def ordinary_user():
    if sys.platform != "linux":
        raise ValueError("Installation requires Linux; Windows supports offline development only")
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise ValueError("Run as an ordinary user, without sudo or set-ID context")


def safe_chain(path):
    """Reject symlinks, foreign owners and writable ancestor directories."""
    for item in reversed((path, *path.parents)):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
            raise ValueError(f"Unsafe installation directory: {item}")


def prefix_path(value):
    raw = Path(value).expanduser()
    if not raw.is_absolute() or ".." in raw.parts:
        raise ValueError("Prefix must be an absolute path without traversal")
    if raw == Path(raw.anchor) or raw == Path.home() or raw == ROOT or ROOT.is_relative_to(raw):
        raise ValueError("Prefix must be a dedicated application directory")
    return raw


def launcher(python, module="operations.cli"):
    if module not in {"operations.cli", "operations.agent", "ui.desktop", "ui.start", "security.monitor"}:
        raise ValueError("Unsupported installed launcher")
    # Guard before importing any user-owned Python code. "$@" preserves each argument.
    return f'''#!/bin/sh
set -eu
uid=$(/usr/bin/id -u)
if [ "$uid" = 0 ] || [ "$uid" != "$(/usr/bin/id -ur)" ] || [ "$(/usr/bin/id -g)" != "$(/usr/bin/id -gr)" ]; then
    echo 'LINxAI requires an ordinary user; sudo/set-ID startup is refused.' >&2
    exit 2
fi
unset PYTHONPATH PYTHONHOME
exec {shlex.quote(str(python))} -I -B -m {module} "$@"
'''


def uninstall(prefix):
    safe_chain(prefix)
    info = prefix.lstat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Installation prefix must be private and owned by the caller")
    receipt = prefix / RECEIPT
    info = receipt.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise ValueError("Unsafe installation receipt")
    data = json.loads(receipt.read_text())
    if data.get("schema") != 1 or data.get("prefix") != str(prefix) or data.get("uid") != os.getuid():
        raise ValueError("Installation receipt does not match prefix/caller")
    if set(p.name for p in prefix.iterdir()) - {RECEIPT, "venv", "bin"}:
        raise ValueError("Unrelated files in prefix; review before uninstalling")
    # rmtree must use fd-based symlink protection. Never follow an altered venv/bin.
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("Safe recursive removal unavailable on this platform")
    if isinstance(data.get("integration"), dict):       # stop the services before their launchers go
        for name in remove_integration(data["integration"], uid=os.getuid()):
            print(f"Left in place (changed since installation, or not LINxAI's): {name}")
    for name in ("bin", "venv"):
        child = prefix / name
        if child.is_symlink():
            raise ValueError(f"Refusing altered installation symlink: {child}")
        if child.exists():
            shutil.rmtree(child)
    receipt.unlink()
    prefix.rmdir()


def os_python_version(module, distribution=None):
    """Version of `module` as the OS interpreter sees it, or None when it cannot import it there."""
    try:
        result = subprocess.run([OS_PYTHON, "-I", "-c", PROBE, distribution or module.split(".")[0], module],
                                capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    version = result.stdout.strip()
    return version if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+!_-]{0,39}", version) else "version unknown"


def device_libraries(probe=None):
    """requirements/devices-os.json rows with the version found (None: not importable). Installs nothing."""
    try:
        features = json.loads((ROOT / "requirements/devices-os.json").read_text(encoding="utf-8"))["features"]
        return [{"feature": row["feature"], "import": row["import"], "os_package": row["os_package"],
                 "version": probe(row["import"]) if probe else os_python_version(row["import"], row["distribution"])}
                for row in features]
    except (OSError, ValueError, KeyError, TypeError):
        return []                                      # a report only: never a reason to fail the install


def device_library_lines(report):
    if not report:
        return []
    lines = [f"Device libraries for the OS interpreter {OS_PYTHON}, which runs the NETCONF and IoT workers",
             "(LINxAI does not install OS packages, and this environment cannot supply them):"]
    lines += [f"  {row['feature']}: {row['import']} {row['version'] or 'missing'}" for row in report]
    missing = sorted(row["os_package"] for row in report if row["version"] is None)
    if missing:
        lines.append("To add what is missing: sudo apt install " + " ".join(missing))
    return lines


def user_systemctl(*args):
    """True when `systemctl --user ...` succeeded. No user session bus is an ordinary case, not an error."""
    try:
        return subprocess.run(["/usr/bin/systemctl", "--user", *args], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def account_name():
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def _unit_word(text, what):
    # Quoted, with nothing systemd or a desktop entry expands or unescapes: no escaping rules to get wrong.
    text = str(text)
    if not text.startswith("/") or any(char in "\"'`$%\\" or ord(char) < 32 or ord(char) == 127 for char in text):
        raise ValueError(f"{what} {text!r} cannot be written into user services: use an absolute path without quotes, "
                         "$, %, backslashes or control characters, or install without --user-services")
    return '"' + text + '"'


def _from_template(name, key, command):
    lines = (ROOT / "deployment" / name).read_text(encoding="utf-8").splitlines()
    found = [index for index, line in enumerate(lines) if line.startswith(key + "=")]
    if len(found) != 1:
        raise ValueError(f"deployment/{name} is not the expected template")
    lines[found[0]] = f"{key}={command}"
    return "\n".join(lines) + "\n"


def integration_plan(prefix, desktop=False, workspace=None, *, home=None, environ=None):
    """{path: text} for the user units (and the desktop entry). Refuses, and changes nothing, if one exists."""
    home = Path(home) if home is not None else Path.home()
    environ = os.environ if environ is None else environ

    def base(variable, default):                           # XDG: a relative value is ignored
        value = environ.get(variable, "")
        return Path(value) if os.path.isabs(value) else home / default
    _unit_word(prefix, "prefix")
    plan = {}
    for name in UNITS:
        command = _unit_word(f"{prefix}/bin/{name.removesuffix('.service')}", "prefix")
        if workspace is not None and name == "linxai-agent.service":
            command += " --workspace " + _unit_word(workspace, "workspace")
        plan[base("XDG_CONFIG_HOME", ".config") / "systemd/user" / name] = _from_template(name, "ExecStart", command)
    if desktop:
        plan[base("XDG_DATA_HOME", ".local/share") / "applications" / DESKTOP_ENTRY] = _from_template(
            DESKTOP_ENTRY, "Exec", _unit_word(f"{prefix}/bin/linxai-desktop", "prefix"))
    for path in plan:
        if path.exists() or path.is_symlink():
            raise ValueError(f"{path} already exists; remove it, or uninstall the installation that owns it, "
                             "or install without --user-services")
        existing = next(item for item in (path.parent, *path.parent.parents) if item.exists())
        safe_chain(existing)                               # refuse here, before the environment is built
    return plan


def _xdg(variable, default, home, environ):
    value = environ.get(variable, "")                      # XDG: a relative value is ignored
    return Path(value) if os.path.isabs(value) else Path(home) / default


def icon_plan(*, home=None, environ=None):
    """{path: text} for the menu icon (deployment/linxai.svg, the same mark the Windows build uses)."""
    home = Path(home) if home is not None else Path.home()
    environ = os.environ if environ is None else environ
    path = _xdg("XDG_DATA_HOME", ".local/share", home, environ) / "icons/hicolor/scalable/apps" / ICON_FILE
    return {path: (ROOT / "deployment" / ICON_FILE).read_text(encoding="utf-8")}


def menu_plan(prefix, *, home=None, environ=None):
    """{path: text}: an application-menu entry (starts the agent if needed, then the window) and its icon.

    No services, no sudo: two files under ~/.local/share. Refuses, and changes nothing, if either exists.
    """
    home = Path(home) if home is not None else Path.home()
    environ = os.environ if environ is None else environ
    _unit_word(prefix, "prefix")
    entry = _xdg("XDG_DATA_HOME", ".local/share", home, environ) / "applications" / DESKTOP_ENTRY
    plan = {entry: _from_template(DESKTOP_ENTRY, "Exec", _unit_word(f"{prefix}/bin/linxai-start", "prefix"))}
    plan.update(icon_plan(home=home, environ=environ))
    check_plan_free(plan)
    return plan


def check_plan_free(plan):
    for path in plan:
        if path.exists() or path.is_symlink():
            raise ValueError(f"{path} already exists; remove it, or uninstall the installation that owns it, "
                             "or install without --desktop")
        existing = next(item for item in (path.parent, *path.parent.parents) if item.exists())
        safe_chain(existing)


def apply_menu(plan, receipt, save):
    """Write the menu files and record them (with hashes) in the receipt first, so uninstall removes exactly them."""
    receipt["integration"] = {"files": {str(path): hashlib.sha256(text.encode()).hexdigest() for path, text in plan.items()},
                              "units": [], "enabled": None}
    save()
    for path, text in plan.items():
        for missing in reversed([item for item in (path.parent, *path.parent.parents) if not item.exists()]):
            missing.mkdir(mode=0o755)
        safe_chain(path.parent)
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.chmod(path, 0o644)
    print("Added LINxAI to the application menu (no services were enabled).\n"
          "Opening it starts your own LINxAI agent if it is not running, then the window.")


def preflight(version=None):
    """Plain-language problems with this interpreter (too old, no venv support). Checked before anything is created."""
    version = tuple(version or sys.version_info[:2])
    problems = []
    if not (3, 11) <= version < (3, 14):
        problems.append(f"Python {version[0]}.{version[1]} cannot run LINxAI: it needs 3.11 to 3.13 (Ubuntu 24.04's "
                        "python3 is 3.12; Ubuntu 22.04's is 3.10, so use a newer interpreter: "
                        "LINXAI_PYTHON=/path/to/python3.12 sh install.sh --desktop)")
    try:
        import ensurepip  # noqa: F401
        import venv  # noqa: F401
    except ImportError:
        problems.append("Python's venv support is not installed. On Ubuntu: sudo apt install python3-venv "
                        "(LINxAI never runs apt itself)")
    return problems


def apply_integration(plan, receipt, save, *, systemctl=None, user=None, linger="/var/lib/systemd/linger"):
    systemctl = systemctl or user_systemctl
    receipt["integration"] = {"files": {str(path): hashlib.sha256(text.encode()).hexdigest() for path, text in plan.items()},
                              "units": list(UNITS), "enabled": False}
    save()                                                 # recorded first: an interrupted install stays removable
    for path, text in plan.items():
        for missing in reversed([item for item in (path.parent, *path.parent.parents) if not item.exists()]):
            missing.mkdir(mode=0o755)
        safe_chain(path.parent)
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.chmod(path, 0o644)
    enabled = bool(systemctl("daemon-reload") and systemctl("enable", "--now", *UNITS))
    receipt["integration"]["enabled"] = enabled
    save()
    user = user if user and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*", user) else "YOUR-ACCOUNT"
    if not enabled:
        print("User services were written but NOT enabled (systemctl --user failed; over plain SSH there may be no\n"
              "user session). From a login session of this account run:\n"
              f"    systemctl --user daemon-reload && systemctl --user enable --now {' '.join(UNITS)}")
    else:
        print(f"User services enabled and started: {', '.join(UNITS)}.")
    if (Path(linger) / user).exists():
        print(f"Lingering is already on for {user}: they also start at boot and keep running after logout.")
    else:
        print(f"They run while {user} is logged in. Starting them at boot and keeping them after logout needs\n"
              "lingering. That is an administrator decision LINxAI never makes; if you want it, run:\n"
              f"    loginctl enable-linger {user}")
    print("Administrator prompts for jobs started by the agent service need a polkit agent in your session\n"
          "(a desktop session has one); this path has not been tested on a machine without a desktop.")


def remove_integration(integration, *, systemctl=None, uid=None):
    """Disable the units and delete the recorded files that are still as installed. Returns what was left."""
    systemctl = systemctl or user_systemctl
    units = [unit for unit in integration.get("units", []) if unit in UNITS]
    if units:
        systemctl("disable", "--now", *units)
    kept = []
    for name, digest in integration.get("files", {}).items():
        path = Path(name)
        if path.name not in (*UNITS, DESKTOP_ENTRY, ICON_FILE) or not path.is_absolute():
            kept.append(name)                              # never delete on a receipt's word alone
            continue
        try:
            info = path.lstat()
            same = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and (uid is None or info.st_uid == uid)
                    and hashlib.sha256(path.read_bytes()).hexdigest() == digest)
        except FileNotFoundError:
            continue
        except OSError:
            same = False
        if same:
            path.unlink()
        else:
            kept.append(name)
    if units:
        systemctl("daemon-reload")
    return kept


def install(prefix, offline=False, desktop=False, voice=False, user_services=False, workspace=None):
    if workspace is not None and not user_services:
        raise ValueError("--workspace only sets the agent service's workspace; use it with --user-services")
    # Planned (and refused) before anything is created; written only after the application works.
    plan = integration_plan(prefix, desktop, workspace) if user_services else {}
    menu = {}
    if desktop:
        if user_services:
            plan.update(icon_plan())               # the entry is in the plan; the icon is not a unit
            check_plan_free(plan)
        else:
            menu = menu_plan(prefix)               # the plain case: menu entry + icon, no services
    # Only create missing parents under a verified chain; do not repair permissions.
    missing = []
    parent = prefix.parent
    while not parent.exists() and not parent.is_symlink():
        missing.append(parent)
        parent = parent.parent
    safe_chain(parent)
    for item in reversed(missing):
        item.mkdir(mode=0o700)
        safe_chain(item)
    safe_chain(prefix.parent)
    prefix.mkdir(mode=0o700)  # Exclusive: preserve every existing install/unrelated file.
    receipt = {"schema": 1, "prefix": str(prefix), "uid": os.getuid(), "state": "incomplete",
               "lock_sha256": hashlib.sha256((ROOT / "uv.lock").read_bytes()).hexdigest()}
    (prefix / RECEIPT).write_text(json.dumps(receipt, indent=2) + "\n")
    target = prefix / "venv"
    command = [sys.executable, "-I", str(ROOT / "scripts/setup_dev.py"), "--venv", str(target), "--no-editable"]
    if desktop:
        command.extend(["--extra", "desktop"])
    if voice:
        command.extend(["--extra", "voice"])
    if offline:
        command.append("--offline")
    subprocess.run(command, check=True, timeout=600)
    python = target / "bin/python"
    # Run outside the checkout; prove imports come from the installed wheel.
    probe = subprocess.check_output([str(python), "-I", "-c", "import operations; print(operations.__file__)"],
                                    cwd=prefix, text=True, timeout=20).strip()
    if not Path(probe).resolve().is_relative_to(target.resolve()):
        raise ValueError("Application import did not resolve inside the installed environment")
    directory = prefix / "bin"
    directory.mkdir(mode=0o700)
    for name, module in (("linxai", "operations.cli"), ("linxai-ops", "operations.cli"), ("linxai-agent", "operations.agent"), ("linxai-desktop", "ui.desktop"), ("linxai-start", "ui.start"), ("linxai-monitor", "security.monitor")):
        path = directory / name
        path.write_text(launcher(python, module))
        path.chmod(0o700)
    libraries = device_libraries()
    receipt.update(state="installed", operations_module=probe, profiles=[name for name,selected in (("desktop",desktop),("voice",voice)) if selected],
                   os_python_modules={row["import"]: row["version"] for row in libraries})

    def save():
        (prefix / RECEIPT).write_text(json.dumps(receipt, indent=2) + "\n")
    save()
    print(f"Installed typed CLI: {directory / 'linxai'}\nAdd {directory} to your PATH explicitly if desired.")
    for line in device_library_lines(libraries):
        print(line)
    if plan:
        apply_integration(plan, receipt, save, user=account_name())
    elif menu:
        apply_menu(menu, receipt, save)
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default=str(Path.home() / ".local/share/linxai"))
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--desktop", action="store_true", help="Install the pinned Qt desktop profile and add LINxAI to your application menu (no sudo, no services)")
    parser.add_argument("--voice",action="store_true",help="Explicit pinned voice packages; never downloads model weights or opens microphone")
    parser.add_argument("--user-services", action="store_true", help="Also install and enable linxai-agent and linxai-monitor as your own systemd user units (systemctl --user, no sudo), and the desktop entry with --desktop")
    parser.add_argument("--workspace", help="With --user-services: the permitted workspace the agent service is started with")
    parser.add_argument("--uninstall", action="store_true", help="Remove only this managed application prefix and the user services it installed; retain audit/configuration")
    args = parser.parse_args(argv)
    try:
        ordinary_user()
        if not args.uninstall:
            problems = preflight()
            if problems:
                raise ValueError("; ".join(problems))
        prefix = prefix_path(args.prefix)
        if args.uninstall:
            uninstall(prefix)
        else:
            receipt = install(prefix, args.offline, args.desktop, args.voice, args.user_services, args.workspace)
            if isinstance(receipt, dict) and receipt.get("integration", {}).get("enabled") is False:
                print("LINxAI is installed, but its user services are not enabled (see above).", file=sys.stderr)
                return 3
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"LINxAI installation refused/failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
