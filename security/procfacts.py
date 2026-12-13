"""Process facts the kernel event alone cannot carry (widened detection, 13 Nov 2026).

Read from procfs by the monitor when it processes a real-kernel event, for processes of
the monitored account (procfs only lets the owner read these links):

* `stdio_tcp`: the process, or its parent, has standard input/output on a TCP socket.
  That is the defining shape of a reverse or bind shell however it was launched
  (python/perl/php/ruby one-liners, `nc -e`, `socat exec:`, pty.spawn), and it does not
  occur for terminals, pipes or SSH sessions (pty or AF_UNIX socketpair).
* `tool_identity`: the executable is byte-identical (size + SHA-256) to a known network
  or attack tool installed on the host while running under another name ("kworker").
  A shell counts too when the copied file itself has a name that is not a shell's.
* `shell_exe`: the executable is a shell, by its file name or by content, whatever the
  task name says (a script takes the script's name; a copy takes any name).
* `resolved_path`: a relative executed name joined with the process's current directory,
  for sensors that do not resolve it themselves.

Only metadata is read: fd link targets, /proc/<pid>/net/tcp{,6} inode tables, stat and
the executable's bytes. Never memory or environment. Command lines are read elsewhere (security/cmdline.py, masked). Identity is bound
by start time, so a recycled PID yields no facts. Every failure yields no facts.

`resolve_path` is also used by the root sensor when it decodes a record (CS-01,
11 Dec 2026): the kernel reports the name as the process typed it, and a rule that
compares it with `/etc/shadow` or `/tmp/` is stepped around by `cd /etc; cat shadow`.
It reads procfs links only and never touches the named file.
"""
import hashlib
import os
import shutil

from .lineage import _stat, same_process

# Shells and interpreters whose standard I/O on a TCP socket means a remote shell.
SHELLISH = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "busybox", "ash", "mksh", "tcsh", "csh",
                      "python", "python2", "python3", "perl", "php", "ruby", "lua", "node", "nodejs", "irb",
                      "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "openssl"})
# Binaries worth recognising when renamed (network tools, scanners, tunnels).
KNOWN_TOOLS = ("nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "nmap", "masscan",
               "hydra", "chisel", "openssl")
# Command shells, recognised by content as well (CS-04, 11 Dec 2026): `cp /bin/bash ~/kw` has
# the task name "kw", so no name-keyed rule saw it. busybox is left out: every applet runs it.
SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "mksh", "tcsh", "csh")
SHELL_ALIASES = frozenset({"rbash", "rzsh", "rksh", "ksh93"})
MAX_HASH_BYTES = 64 * 1024 * 1024
AT_FDCWD = -100
NAME_LIMIT = 127                # bytes of a name the probes copy; a name this long was cut
PATH_LIMIT = 1024               # security.events.text() limit for a normalized path
LINK_BUDGET = 8                 # procfs links followed in one name


def shellish(name):
    base = os.path.basename(name or "")
    return base in SHELLISH or base.startswith(("python3.", "python2.", "perl5"))


def shell_named(name):
    """True for a shell's own file names: bash, rbash, bash-static, zsh-5.9, dash.distrib."""
    base = os.path.basename(name or "")
    return (base in SHELLS or base in SHELL_ALIASES or base.split("-", 1)[0] in SHELLS
            or base.split(".", 1)[0] in SHELLS or base.rstrip("0123456789") in SHELLS)


def _clean(target):
    return target[:-10] if target.endswith(" (deleted)") else target


class _Unresolved(Exception):
    def __init__(self, rest):
        super().__init__(rest)
        self.rest = rest


def _magic(out):
    """The procfs link named by the components `out`: (owner, link below /proc/<owner>, kind)."""
    if len(out) < 3 or out[0] != "proc" or not (out[1] in ("self", "thread-self") or out[1].isdigit()):
        return None
    rest = out[2:]
    tail = rest[2:] if len(rest) >= 2 and rest[0] == "task" and rest[1].isdigit() else rest
    if tail in (["root"], ["cwd"]) or (len(tail) == 2 and tail[0] == "fd" and tail[1].isdigit()):
        return out[1], "/".join(rest), tail[0]
    return None


def _walk(path, pid, proc_root, readlink):
    """Normalize an absolute path component by component, replacing /proc/<pid>/root, cwd and
    fd/<n> by what they point at ('..' after such a link is the link target's parent, so this
    cannot be done on the string). Returns (path, True when a link was followed)."""
    parts = [part for part in path.split("/") if part not in ("", ".")]
    out, budget, index, linked = [], LINK_BUDGET, 0, False
    while index < len(parts):
        part = parts[index]
        index += 1
        if part == "..":
            if out: out.pop()
            continue
        out.append(part)
        magic = _magic(out)
        if not magic:
            continue
        owner, link, kind = magic
        if budget == 0:
            raise _Unresolved("/".join(parts[index:]))
        budget -= 1
        try:
            target = readlink(f"{proc_root}/{pid if not owner.isdigit() else int(owner)}/{link}")
        except OSError:
            if kind != "root":
                raise _Unresolved("/".join(parts[index:]))
            target = "/"            # the process is gone; its root is assumed to be the host root
        if not isinstance(target, str) or not target.startswith("/"):
            continue                # socket:[..], pipe:[..]: not a path
        out, linked = [part for part in _clean(target).split("/") if part], True
    return "/" + "/".join(out), linked


def _executed_image(name, pid, proc_root, readlink):
    """The file the kernel really executed for `name`, from /proc/<pid>/exe, or None.

    Evidence order for a relative exec: this first (the kernel's own answer, immune to a
    `cd` the sensor did not see), then the process's cwd, then its parent's cwd (a guess),
    then unresolved. It is only trusted when the link's file name equals the typed one: a
    read taken before the exec finished shows the old image (the shell), and a symlinked
    name shows its target; both fall through to the next, weaker, source. A deleted image
    keeps its name, so " (deleted)" is dropped. If the process has already exited there is
    nothing to read and the caller falls back; that case stays a guess."""
    try:
        image = readlink(f"{proc_root}/{pid}/exe")
    except Exception:
        return None
    if not isinstance(image, str):
        return None
    if image.endswith(" (deleted)"):
        image = image[:-len(" (deleted)")]
    if not image.startswith("/") or "\x00" in image or os.path.basename(image) != os.path.basename(name):
        return None
    try:
        return _clean(image)
    except Exception:
        return None


def resolve_path(name, pid, *, dfd=None, parent=None, exe=False, cut=False, proc_root="/proc", readlink=os.readlink):
    """Return (path, how) for a name as a process passed it to open or exec.

    (None, None): an ordinary absolute name, nothing to add. Otherwise `how` is one of
    cwd (joined with /proc/<pid>/cwd), dirfd (with the directory descriptor of openat),
    parent_cwd (the process had exited; its parent's directory is a guess, and the rules
    also judge the typed name), proc_link (/proc/<pid>/root, cwd or fd followed), exe (an
    empty name: fexecve; the running image), truncated (the name filled the probe's
    buffer, so the end is missing) or unresolved. An unresolved result carries the part
    that could not be placed (a relative name) or None; it is never evidence of safety."""
    if not isinstance(name, str):
        return None, None
    relative = not name.startswith("/")
    how = None
    try:
        if not relative:
            if "/proc/" not in name and not cut:
                return None, None
            path, linked = _walk(name, pid, proc_root, readlink)
            how = "proc_link" if linked else None
        elif not name:
            if not exe:
                return None, "unresolved"
            path, how = _clean(readlink(f"{proc_root}/{pid}/exe")), "exe"
            if not path.startswith("/"):
                return None, "unresolved"
        else:
            base = None
            if exe:
                image = _executed_image(name, pid, proc_root, readlink)
                if image:
                    return image, "exe"
            if type(dfd) is int and dfd != AT_FDCWD:
                base, how = _clean(readlink(f"{proc_root}/{pid}/fd/{dfd}")), "dirfd"
            else:
                try:
                    base, how = _clean(readlink(f"{proc_root}/{pid}/cwd")), "cwd"
                except OSError:
                    if type(parent) is not int or parent <= 0:
                        raise
                    base, how = _clean(readlink(f"{proc_root}/{parent}/cwd")), "parent_cwd"
            if not isinstance(base, str) or not base.startswith("/"):
                return name, "unresolved"
            path, _ = _walk(base + "/" + name, pid, proc_root, readlink)
    except _Unresolved as stop:
        return stop.rest or None, "unresolved"
    except (OSError, ValueError, TypeError):
        return (name or None) if relative else None, "unresolved"
    if cut:
        how = "truncated"
    if how is None:
        return None, None
    if len(path.encode(errors="replace")) > PATH_LIMIT:
        return (name or None) if relative else None, "unresolved"
    return path, how


def _digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class ToolCatalog:
    """Size+hash fingerprints of the host's real tools; files are hashed only on a size match."""
    def __init__(self, names=KNOWN_TOOLS, which=shutil.which, shells=SHELLS):
        self.by_size, self.cache, self.shell_digests = {}, {}, set()
        for group, shell in ((names, False), (shells, True)):
            for name in group:
                found = which(name)
                if not found:
                    continue
                try:
                    real = os.path.realpath(found)
                    size = os.stat(real).st_size
                    if 0 < size <= MAX_HASH_BYTES:
                        digest = _digest(real)
                        known = self.by_size.setdefault(size, {}).setdefault(digest, set())
                        known.update({name, os.path.basename(found), os.path.basename(real)})   # every name the host uses
                        if shell:
                            self.shell_digests.add(digest)
                except OSError:
                    continue

    def lookup(self, path):
        """(names, is_shell) for a known binary at `path`, or None."""
        try:
            info = os.stat(path)
        except OSError:
            return None
        candidates = self.by_size.get(info.st_size)
        if not candidates:
            return None
        key = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
        if key not in self.cache:
            try:
                digest = _digest(path)
            except OSError:
                return None
            if len(self.cache) > 4096:
                self.cache.clear()
            self.cache[key] = (candidates[digest], digest in self.shell_digests) if digest in candidates else None
        return self.cache[key]

    def identify(self, path):
        """The set of host names for a known tool binary at `path`, or None."""
        found = self.lookup(path)
        return found[0] if found else None


def _tcp_inodes(proc_root, pid):
    inodes = set()
    for table in ("tcp", "tcp6"):
        try:
            with open(f"{proc_root}/{pid}/net/{table}", "rb") as stream:
                lines = stream.read(4 << 20).decode(errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 9:
                inodes.add(fields[9])
    return inodes


def _stdio_sockets(proc_root, pid, readlink=os.readlink):
    found = {}
    for fd in (0, 1, 2):
        try:
            target = readlink(f"{proc_root}/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            found[fd] = target[8:-1]
    return found


def _stdio_on_tcp(proc_root, pid, readlink=os.readlink):
    sockets = _stdio_sockets(proc_root, pid, readlink)
    if not sockets:
        return False
    tcp = _tcp_inodes(proc_root, pid)
    return any(inode in tcp for inode in sockets.values())


def facts(event, *, proc_root="/proc", tools=None, hz=None, readlink=os.readlink):
    """Return {} or facts such as {"stdio_tcp": "self"|"parent", "tool_identity": name} for a real-kernel event."""
    pid, out = event.get("pid"), {}
    try:
        first = _stat(proc_root, pid)
    except (OSError, ValueError, IndexError, TypeError):
        return out                                      # already exited
    hz = hz or os.sysconf("SC_CLK_TCK")
    if not same_process(event, first["start_ticks"], hz):
        return out                                      # PID not provably the event's process
    kind = event.get("kind")
    if kind == "file_open":
        # The kernel reports the REAL uid; a setuid-root program (sudo checking the owner's
        # password reads /etc/shadow) runs with effective uid 0 and is not a non-root attempt.
        try:
            with open(f"{proc_root}/{pid}/status", "rb") as stream:
                for line in stream.read(8192).decode(errors="replace").splitlines():
                    if line.startswith("Uid:"):
                        if int(line.split()[2]) == 0:
                            out["privileged"] = True
                        break
        except (OSError, ValueError, IndexError):
            pass
        return out
    if kind not in {"process_exec", "network_connect"}:
        return out
    target = event.get("target") if isinstance(event.get("target"), dict) else {}
    path = target.get("path") if kind == "process_exec" else None
    try:
        exe_name = os.path.basename(_clean(readlink(f"{proc_root}/{pid}/exe")))
    except (OSError, TypeError):
        exe_name = None
    known = tools.lookup(f"{proc_root}/{pid}/exe") if tools is not None else None
    names, shell_binary = known if known else (None, False)
    if kind == "process_exec" and isinstance(path, str) and path and not path.startswith("/") and not target.get("resolution"):
        resolved, how = resolve_path(path, pid, proc_root=proc_root, readlink=readlink)
        if how == "cwd":
            out["resolved_path"] = resolved             # the sensor sent the name as typed (older sensors)
    if kind == "process_exec" and (shellish(path) or shellish(exe_name) or shell_binary):
        if _stdio_on_tcp(proc_root, pid, readlink):
            out["stdio_tcp"] = "self"
        elif first.get("ppid", 0) > 1 and _stdio_on_tcp(proc_root, first["ppid"], readlink):
            try:
                parent = _stat(proc_root, first["ppid"])
                if shellish(parent.get("comm")):
                    out["stdio_tcp"] = "parent"         # e.g. python pty.spawn bridging the socket
            except (OSError, ValueError, IndexError):
                pass
    if kind == "network_connect" and (shell_binary or (exe_name and (exe_name in SHELLS or exe_name in SHELL_ALIASES))):
        out["shell_exe"] = sorted(names, key=len)[0] if shell_binary else exe_name
    if names and shell_binary:
        # A shell runs every script under the script's name, so only the copied file's own
        # name can show a disguise: byte-identical to the host's shell, called something else.
        if exe_name and exe_name not in names and not shell_named(exe_name):
            out["tool_identity"] = sorted(names, key=len)[0]
    elif names:
        shown = os.path.basename(path or "") if kind == "process_exec" else event.get("process", "")
        if shown not in {n[:15] for n in names} | set(names):    # kernel comm is at most 15 characters
            out["tool_identity"] = sorted(names, key=len)[0]
    return out
