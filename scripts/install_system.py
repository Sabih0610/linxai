"""Supported installer for LINxAI's root components (requirements 63, 64, 65).

The ordinary-user application installs with `sh install.sh` and never needs root. The
protected components below are separate, and need an administrator:

    broker   root service mechanism behind polkit (typed administrative actions)
    sensor   BCC kernel capture (needs python3-bpfcc and kernel headers)
    policy   validated response policies and the BPF LSM enforcer (needs bpf in the LSM list)
    face     protected account-bound camera provider (needs OS OpenCV contrib; primary stays off)

Build the trusted archive from a reviewed checkout as the owner, then install it as root:

    python3 -I scripts/package_trusted.py linxai-trusted.tar
    sudo /usr/bin/python3 -I scripts/install_system.py install --trusted linxai-trusted.tar \\
        --block-target 127.0.0.1:4444 [--components broker,sensor,policy[,face]] \\
        [--service myapp.service ...] [--enable] [--allow-remote-approval]
    sudo /usr/bin/python3 -I scripts/install_system.py status
    sudo /usr/bin/python3 -I scripts/install_system.py uninstall [--purge] [--keep-config]

What it does: verifies every file of the archive against its manifest; records what it is about
to install before the first change, so uninstall can always remove it; installs the trusted
code root-owned and read-only; installs the polkit policy and the chosen units; writes the
owner configuration only where none exists; starts the units in dependency order; and enables
them at boot only with --enable. A first install that fails part-way is removed again; a failed
upgrade is left recorded as incomplete (rerun install, or uninstall). It never installs OS
packages, never touches PAM, and never turns on automatic response or face as the primary
method. Missing prerequisites stop the install with the package to add.

--allow-remote-approval additionally installs ONE polkit rule (docs/WINDOWS_CONSOLE.md section 9) that
makes polkit ask the owner for an administrator password for LINxAI's own broker actions even from an
SSH session. It never allows without authentication. It is off by default, is removed by uninstall, and
an install without the option removes it again.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time

COMPONENTS = ("broker", "sensor", "policy", "face")
DEFAULT = ("broker", "sensor", "policy")
REQUIRES = {"broker": (), "sensor": ("broker",), "policy": ("broker", "sensor"), "face": ("broker",)}
UNIT = {name: f"linxai-{name}.service" for name in COMPONENTS}
TRUSTED = "usr/lib/linxai-trusted"
MANIFEST = "usr/share/doc/linxai/broker-manifest.json"
POLKIT = "usr/share/polkit-1/actions/org.linxai.service.policy"
# Optional remote-approval rule (docs/WINDOWS_CONSOLE.md section 9). The text must equal
# operations.remote_approval.rule_text (this script runs as `python3 -I` and cannot import it).
RULE = "etc/polkit-1/rules.d/49-linxai-remote-approval.rules"
RULE_ACTIONS = ("org.linxai.service.manage", "org.linxai.response.manage",
                "org.linxai.process.manage", "org.linxai.firewall.read", "org.linxai.autopolicy.manage")
OWNER_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
STATE = "var/lib/linxai-install"
RECORD = STATE + "/installed.json"
LOG = STATE + "/install.jsonl"
CONFIG = {"broker": "etc/linxai/broker.json", "policy": "etc/linxai/response.json", "face": "etc/linxai/face.json"}
STATE_DIRS = {"broker": "var/lib/linxai-broker", "sensor": "var/lib/linxai-sensor",
              "policy": "var/lib/linxai-policy", "face": "var/lib/linxai-face"}
MAX_MEMBERS, MAX_BYTES = 500, 16 * 1024 * 1024
# Service names and counts must be exactly what the broker accepts (operations.registry.normalize_service
# and operations.broker.Broker): it refuses anything else at start-up and would restart-loop. This
# script runs as `python3 -I` and cannot import them; test_fix_packaging.py compares the two.
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*(?:@[A-Za-z0-9][A-Za-z0-9_.-]*)?")
OTHER_UNIT_TYPES = (".service", ".socket", ".target", ".timer", ".path", ".mount", ".automount", ".swap",
                    ".slice", ".scope")
SERVICE_ALIASES = {"apache": "apache2", "httpd": "apache2"}
MIN_SERVICES, MAX_SERVICES = 1, 32
# The broker must never be able to stop LINxAI's own protection or its own authorization path.
OWN_UNITS = frozenset({"linxai-broker.service", "linxai-sensor.service", "linxai-policy.service",
                       "linxai-face.service", "linxai-agent.service", "linxai-monitor.service"})
INFRASTRUCTURE_UNITS = frozenset({"polkit.service", "dbus.service"})


class InstallError(Exception):
    pass


def rule_text(owner):
    if not isinstance(owner, str) or not OWNER_NAME.match(owner):
        raise InstallError("the owner account name is not a plain Linux user name; the remote-approval rule needs one")
    tests = " ||\n         ".join(f'action.id == "{name}"' for name in RULE_ACTIONS)
    return (
        "// LINxAI optional remote-approval rule. Installed only by: install_system.py install --allow-remote-approval\n"
        "// Removed by: install_system.py uninstall (or an install without that option).\n"
        "// For the account below and only for LINxAI's own broker actions: always ask for an administrator\n"
        "// password, even when the request comes from a remote (SSH) session. It never allows without\n"
        "// authentication and never remembers an approval. Everything else is left to polkit's own policy.\n"
        "polkit.addRule(function(action, subject) {\n"
        f'    if (subject.user == "{owner}" &&\n'
        f"        ({tests})) {{\n"
        "        return polkit.Result.AUTH_ADMIN;\n"
        "    }\n"
        "    return polkit.Result.NOT_HANDLED;\n"
        "});\n")


def owner_name(uid):
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        raise InstallError(f"no account has uid {uid}") from None


def resolve(components):
    """Selected components plus what they need, in start order."""
    chosen = set()
    for name in components:
        if name not in COMPONENTS:
            raise InstallError(f"unknown component {name!r}; choose from {', '.join(COMPONENTS)}")
        chosen.add(name)
        chosen.update(REQUIRES[name])
    return [name for name in COMPONENTS if name in chosen]


def parse_target(text):
    match = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})", text or "")
    if not match:
        raise InstallError(f"block target must be IPv4:port, got {text!r}")
    address, port = match.group(1), int(match.group(2))
    try:
        socket.inet_aton(address)
    except OSError:
        raise InstallError(f"bad IPv4 address {address!r}") from None
    if any(int(part) > 255 for part in address.split(".")) or not 1 <= port <= 65535:
        raise InstallError(f"bad block target {text!r}")
    return {"address": address, "port": port}


def parse_service(text):
    """The unit the broker will allowlist for this name, or a refusal; never a near miss."""
    name = text.removesuffix(".service") if isinstance(text, str) else ""
    if (not name or len(text) > 255 or not SERVICE.fullmatch(name) or ".." in name or name.endswith(".")
            or name.endswith(OTHER_UNIT_TYPES)):
        raise InstallError(f"bad service name {text!r}: expected one concrete .service unit")
    unit = SERVICE_ALIASES.get(name, name) + ".service"
    if len(unit) > 255:
        raise InstallError(f"bad service name {text!r}: too long")
    if unit in OWN_UNITS or unit in INFRASTRUCTURE_UNITS:
        raise InstallError(f"bad service name {text!r} (LINxAI's own units, polkit and dbus cannot be allowlisted)")
    return unit


def read_archive(path):
    """{member: bytes} after checking members, sizes and every hash against the manifest."""
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise InstallError(f"{path} is not a regular file")
    if os.name == "posix" and info.st_mode & 0o022:
        raise InstallError(f"{path} is group/world-writable; run: chmod go-w '{path}'")
    files, total = {}, 0
    with tarfile.open(path, "r:") as archive:
        members = archive.getmembers()
        if len(members) > MAX_MEMBERS:
            raise InstallError("archive has too many members")
        for member in members:
            name = PurePosixPath(member.name)
            if not member.isfile() or name.is_absolute() or ".." in name.parts or str(name) != member.name:
                raise InstallError(f"refused archive member {member.name!r}")
            total += member.size
            if total > MAX_BYTES:
                raise InstallError("archive too large")
            files[member.name] = archive.extractfile(member).read()
    if MANIFEST not in files:
        raise InstallError("archive has no manifest; build it with scripts/package_trusted.py")
    manifest = json.loads(files[MANIFEST])
    if set(manifest) != set(files) - {MANIFEST}:
        raise InstallError("archive members and manifest differ")
    for name, digest in manifest.items():
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise InstallError(f"manifest mismatch: {name}")
    return files


def run_command(argv, check=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if check and result.returncode != 0:
        raise InstallError(f"{' '.join(argv)} failed: {(result.stderr or result.stdout).strip()[:300]}")
    return result


def prerequisites(components, *, exists=os.path.exists, runs=None, lsm=None):
    """(problems that stop the install, warnings). Nothing is installed to fix them."""
    runs = runs or (lambda code: subprocess.run(["/usr/bin/python3", "-I", "-c", code], capture_output=True,
                                                timeout=60).returncode == 0)
    problems, warnings = [], []
    for tool, package in (("/usr/bin/python3", "python3"), ("/usr/bin/systemctl", "systemd"), ("/usr/bin/ss", "iproute2"),
                          ("/usr/bin/pkcheck", "polkitd"), ("/usr/bin/pkttyagent", "pkexec")):
        if not exists(tool):
            problems.append(f"missing {tool} (apt install {package})")
    if "sensor" in components:
        if not runs("import bcc"):
            problems.append("OS BCC missing for /usr/bin/python3 (apt install python3-bpfcc bpfcc-tools); never the PyPI 'bcc'")
        release = os.uname().release if hasattr(os, "uname") else ""
        if not exists(f"/lib/modules/{release}/build"):
            problems.append(f"kernel headers missing for {release} (apt install linux-headers-{release})")
    if "policy" in components:
        active = lsm() if lsm else _read("/sys/kernel/security/lsm")
        if "bpf" not in (active or "").split(","):
            warnings.append("bpf is not in the active LSM list; the policy daemon will refuse every block until "
                            "lsm=...,bpf is on the kernel command line and the host is rebooted")
    if "face" in components and not runs("import cv2,numpy;cv2.face.LBPHFaceRecognizer_create"):
        problems.append("OpenCV contrib missing for /usr/bin/python3 (apt install python3-opencv; needs cv2.face)")
    return problems, warnings


def _read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


class Installer:
    """All paths are under `root` ("/" for real use; a temporary folder in tests)."""

    def __init__(self, root="/", *, run=run_command, chown=True, clock=time.time, user_name=owner_name):
        self.root, self.run, self.chown, self.clock, self.user_name = Path(root), run, chown, clock, user_name

    def path(self, relative):
        return self.root / relative

    def log(self, event, **details):
        log = self.path(LOG)
        log.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(log.parent, 0o700)
        record = {"timestamp": self.clock(), "host": socket.gethostname()[:64], "module": "installer",
                  "event_type": event, "level": "info", **details}
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        os.chmod(log, 0o600)

    def record(self):
        try:
            return json.loads(self.path(RECORD).read_text())
        except FileNotFoundError:
            return None

    def _save(self, record):
        state = self.path(STATE)
        state.mkdir(parents=True, exist_ok=True)
        os.chmod(state, 0o700)
        self._write(RECORD, (json.dumps(record, indent=2) + "\n").encode(), 0o600)

    def _write(self, relative, data, mode=0o644):
        target = self.path(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".linxai-new")
        temporary.write_bytes(data)
        os.chmod(temporary, mode)
        if self.chown:
            os.chown(temporary, 0, 0)
        os.replace(temporary, target)

    def _systemctl(self, *args, check=True):
        return self.run(["/usr/bin/systemctl", *args], check=check)

    def install(self, files, components, *, owner_uid, block_targets=(), services=(), enable=False, remote_approval=False):
        previous = self.record()
        if previous and previous["owner_uid"] != owner_uid:
            raise InstallError(f"installed for uid {previous['owner_uid']}; uninstall first to change the owner")
        # Adding a component later keeps the ones already installed (the trusted code is shared).
        components = resolve([*(previous or {}).get("components", []), *components])
        if type(owner_uid) is not int or owner_uid <= 0:
            raise InstallError("owner must be an ordinary account (uid > 0)")
        if "policy" in components and not block_targets and not self.path(CONFIG["policy"]).exists():
            raise InstallError("policy needs at least one --block-target ADDRESS:PORT the owner allows blocking")
        services = list(dict.fromkeys(services))
        if len(block_targets) > 32:
            raise InstallError("too many block targets (max 32)")
        if not self.path(CONFIG["broker"]).exists() and not MIN_SERVICES <= len(services) <= MAX_SERVICES:
            raise InstallError(f"the broker needs {MIN_SERVICES} to {MAX_SERVICES} --service units it may start, stop or "
                               f"restart (got {len(services)}); it refuses to start with any other number")
        # Everything that can be refused is refused here, before the first change.
        trusted = {name: data for name, data in files.items() if name.startswith(TRUSTED + "/")}
        if "usr/lib/linxai-trusted/broker_entry.py" not in trusted:
            raise InstallError("archive has no broker_entry.py")
        if POLKIT not in files:
            raise InstallError("archive has no polkit policy")
        for name in components:
            if f"usr/lib/systemd/system/{UNIT[name]}" not in files:
                raise InstallError(f"archive has no unit for {name}")
        rule = None
        if remote_approval:
            if "broker" not in components:
                raise InstallError("--allow-remote-approval needs the broker component")
            if not self.path(RULE).parent.is_dir():
                raise InstallError("/etc/polkit-1/rules.d does not exist (polkit 0.106 or newer is needed); "
                                   "the remote-approval rule was not installed")
            rule = rule_text(self.user_name(owner_uid))
        units = [UNIT[name] for name in components]
        created, kept = list((previous or {}).get("created_config", [])), []
        for name in components:
            relative = CONFIG.get(name)
            if relative is None:
                continue
            if self.path(relative).exists():
                self._check_config(relative, owner_uid)        # never overwrite the owner's settings
                kept.append("/" + relative)
            else:
                created.append(relative)
        installed = set((previous or {}).get("files", [])) | {TRUSTED, POLKIT, *(f"etc/systemd/system/{unit}" for unit in units)}
        # Off by default and re-decided at every install: an install without the option removes the rule.
        installed = sorted(installed | {RULE} if rule else installed - {RULE})
        record = {"schema": 1, "state": "incomplete", "installed": self.clock(), "owner_uid": owner_uid,
                  "components": components, "units": units, "enabled": False,
                  "enabled_units": [unit for unit in self._enabled_before(previous) if unit in units],
                  "files": installed, "remote_approval": bool(rule), "created_config": sorted(set(created)),
                  "manifest_sha256": hashlib.sha256(files[MANIFEST]).hexdigest()}
        # Recorded before the first change: whatever happens next, uninstall knows what to remove.
        self._save(record)
        try:
            self._apply(files, trusted, components, units, owner_uid, block_targets, services, enable, created, rule)
            # What systemd reports, not what this command line asked for: an upgrade without
            # --enable leaves units enabled, and a unit added without it is not.
            record["enabled_units"] = [unit for unit in units
                                       if self._systemctl("is-enabled", unit, check=False).stdout.strip() == "enabled"]
            record["enabled"] = record["enabled_units"] == units
            record["state"] = "installed"
            self._save(record)
        except Exception as error:
            reason = str(error) if isinstance(error, InstallError) else f"{type(error).__name__}: {error}"
            if previous is None:
                try:
                    self._remove(record)
                except Exception as second:
                    self.log("install_failed", level="error", error=reason[:300], rolled_back=False)
                    raise InstallError(f"{reason}\n  removing the partial installation also failed ({type(second).__name__}: "
                                       f"{second}); run uninstall") from error
                self.log("install_failed", level="error", error=reason[:300], rolled_back=True)
                raise InstallError(f"{reason}\n  nothing is left installed: the partial first installation was removed") from error
            self.log("install_failed", level="error", error=reason[:300], rolled_back=False)
            raise InstallError(f"{reason}\n  the upgrade is incomplete and recorded as such: fix the cause and rerun install, "
                               "or run uninstall") from error
        self.log("installed", components=components, enabled=record["enabled"], manifest_sha256=record["manifest_sha256"])
        return {**record, "kept_config": kept}

    @staticmethod
    def _enabled_before(previous):
        if not previous:
            return []
        return previous.get("enabled_units", previous["units"] if previous.get("enabled") else [])

    def _apply(self, files, trusted, components, units, owner_uid, block_targets, services, enable, created, rule=None):
        for unit in reversed(units):                       # stop before replacing code
            self._systemctl("stop", unit, check=False)
        # Trusted code: build beside the live copy, then swap, so a failure never leaves half a tree.
        staging, live, old = self.path(TRUSTED + ".new"), self.path(TRUSTED), self.path(TRUSTED + ".old")
        for leftover in (staging, old):
            shutil.rmtree(leftover, ignore_errors=True)
        for name, data in trusted.items():
            target = staging / PurePosixPath(name).relative_to(TRUSTED)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for path in [staging, *staging.rglob("*")]:
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
            if self.chown:
                os.chown(path, 0, 0)
        if live.exists():
            os.replace(live, old)
        os.replace(staging, live)
        shutil.rmtree(old, ignore_errors=True)
        self._write(POLKIT, files[POLKIT])
        if rule:
            self._write(RULE, rule.encode())
        else:
            self.path(RULE).unlink(missing_ok=True)
        for name in components:
            self._write(f"etc/systemd/system/{UNIT[name]}", files[f"usr/lib/systemd/system/{UNIT[name]}"])
        configs = {"broker": {"owner_uid": owner_uid, "services": list(services)},
                   "policy": {"owner_uid": owner_uid, "targets": list(block_targets), "max_duration": 300,
                              "max_active": 16, "auto_enabled": False},
                   "face": {"owner_uid": owner_uid, "camera_index": 0, "primary_enabled": False}}
        etc = self.path("etc/linxai")
        etc.mkdir(parents=True, exist_ok=True)
        os.chmod(etc, 0o755)
        for name in components:
            relative = CONFIG.get(name)
            if relative in created and not self.path(relative).exists():
                self._write(relative, (json.dumps(configs[name], indent=2) + "\n").encode())
        self._systemctl("daemon-reload")
        for unit in units:
            self._systemctl("start", unit)
        if enable:
            self._systemctl("enable", *units)

    def _check_config(self, relative, owner_uid):
        path = self.path(relative)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and self.chown and (info.st_uid != 0 or info.st_mode & 0o022)):
            raise InstallError(f"/{relative} exists but is not a root-owned, non-writable file; fix or remove it")
        existing = json.loads(path.read_text())
        if existing.get("owner_uid") != owner_uid:
            raise InstallError(f"/{relative} belongs to uid {existing.get('owner_uid')}, not {owner_uid}")

    def _remove(self, record, *, purge=False, keep_config=False):
        """Remove what a record lists. Used by uninstall and to undo a failed first install."""
        def systemctl(*args):                              # removal goes on whatever systemd answers
            try:
                self._systemctl(*args, check=False)
            except Exception:
                pass
        for unit in reversed(record["units"]):
            systemctl("disable", "--now", unit)
        for relative in [*record["files"], TRUSTED + ".new", TRUSTED + ".old"]:
            path = self.path(relative)
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            elif path.exists() or path.is_symlink():
                path.unlink()
        if not keep_config:
            for relative in record.get("created_config", []):
                self.path(relative).unlink(missing_ok=True)
        self._rmdir_if_empty("etc/linxai")                 # stays when the owner keeps anything in it
        if purge:
            for name in record["components"]:
                shutil.rmtree(self.path(STATE_DIRS[name]), ignore_errors=True)
        systemctl("daemon-reload")
        self.path(RECORD).unlink(missing_ok=True)

    def _rmdir_if_empty(self, relative):
        try:
            self.path(relative).rmdir()
        except OSError:
            pass

    def uninstall(self, *, purge=False, keep_config=False):
        record = self.record()
        if record is None:
            raise InstallError("no installation record; nothing was installed by this installer")
        self._remove(record, purge=purge, keep_config=keep_config)
        if purge:                                          # --purge leaves nothing, the install log included
            self.path(LOG).unlink(missing_ok=True)
            self._rmdir_if_empty(STATE)
        else:
            self.log("uninstalled", components=record["components"], purge=purge, kept_config=keep_config)
        return record

    def status(self):
        try:
            record = self.record()
        except PermissionError:
            raise InstallError("run status with sudo: the install record is readable by root only") from None
        if record is None:
            return {"installed": False}
        units = {}
        for unit in record["units"]:
            active = self._systemctl("is-active", unit, check=False).stdout.strip() or "unknown"
            enabled = self._systemctl("is-enabled", unit, check=False).stdout.strip() or "unknown"
            units[unit] = {"active": active, "enabled": enabled}
        state = record.get("state", "installed")           # records written before 11 Dec 2026 have no state
        status = {"installed": state == "installed", "components": record["components"], "owner_uid": record["owner_uid"],
                  "remote_approval_rule": bool(record.get("remote_approval")),
                  "enabled_at_install": record["enabled"], "units": units, "manifest_sha256": record["manifest_sha256"]}
        if "enabled_units" in record:
            status["enabled_units"] = record["enabled_units"]
        if state != "installed":
            status.update(state=state, next="an install did not finish: rerun install, or run uninstall")
        return status


def owner_from_environment(explicit):
    if explicit is not None:
        return explicit
    value = os.environ.get("SUDO_UID", "")
    if not value.isdigit():
        raise InstallError("run through sudo from the owner's account, or pass --owner-uid")
    return int(value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install", help="install, start and optionally enable components")
    install.add_argument("--trusted", type=Path, required=True, help="archive from scripts/package_trusted.py")
    install.add_argument("--components", default=",".join(DEFAULT), help="comma list from " + ", ".join(COMPONENTS))
    install.add_argument("--owner-uid", type=int, help="default: the account that ran sudo")
    install.add_argument("--block-target", action="append", default=[], help="IPv4:port the policy may block")
    install.add_argument("--service", action="append", default=[],
                         help="unit the broker may start/stop/restart (1 to 32; needed when broker.json is first written)")
    install.add_argument("--enable", action="store_true", help="also start the units at boot")
    install.add_argument("--allow-remote-approval", action="store_true",
                         help="also install ONE polkit rule so the owner can approve LINxAI administrator actions from an SSH "
                              "session (the Windows console); the password is still required every time. Off by default; "
                              "removed by uninstall and by any install without this option")
    remove = commands.add_parser("uninstall", help="remove exactly what install recorded")
    remove.add_argument("--purge", action="store_true", help="also delete component state in /var/lib and the install log")
    remove.add_argument("--keep-config", action="store_true", help="keep /etc/linxai files the installer created")
    commands.add_parser("status", help="show installed components and unit states")
    args = parser.parse_args(argv)
    try:
        if args.command != "status" and (not hasattr(os, "geteuid") or os.geteuid() != 0):
            raise InstallError("run with sudo: these components are root services")
        if args.command != "status" and not sys.flags.isolated:
            raise InstallError("run with /usr/bin/python3 -I so no user path or environment is imported as root")
        installer = Installer("/")
        if args.command == "status":
            print(json.dumps(installer.status(), indent=2))
            return 0
        if args.command == "uninstall":
            record = installer.uninstall(purge=args.purge, keep_config=args.keep_config)
            print(f"removed {', '.join(record['components'])}" + (" and their state" if args.purge else "")
                  + ("" if record.get("state", "installed") == "installed" else " (an install that had not finished)"))
            if os.path.isdir("/etc/linxai"):
                print("kept /etc/linxai: it still holds configuration (the owner's own, or kept with --keep-config)")
            return 0
        components = resolve([c.strip() for c in args.components.split(",") if c.strip()])
        problems, warnings = prerequisites(components)
        for warning in warnings:
            print("WARNING:", warning)
        if problems:
            raise InstallError("prerequisites missing:\n  " + "\n  ".join(problems))
        files = read_archive(args.trusted)
        record = installer.install(files, components, owner_uid=owner_from_environment(args.owner_uid),
                                   block_targets=[parse_target(t) for t in args.block_target],
                                   services=[parse_service(s) for s in args.service], enable=args.enable,
                                   remote_approval=args.allow_remote_approval)
        for path in record["kept_config"]:
            print(f"kept existing {path}; edit it yourself to change owner settings")
        print("remote approval rule: " + ("installed (the password is still required every time)" if record["remote_approval"]
                                          else "not installed"))
        off = [unit for unit in record["units"] if unit not in record["enabled_units"]]
        print(f"installed {', '.join(record['components'])} for uid {record['owner_uid']}; "
              + ("enabled at boot" if not off else f"not enabled at boot: {', '.join(off)} (rerun with --enable)"))
        return 0
    except InstallError as error:
        print(f"install_system: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
