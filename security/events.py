"""Normalized untrusted evidence. Text never becomes an operation or authority."""
import hashlib
import ipaddress
import json
import re
import time
from uuid import UUID, uuid4

from . import cmdline as _cmdline

KINDS = frozenset({"process_exec", "network_connect", "file_open"})
# File opens are only evidence for the deterministic file rule; every other open
# on a running host is high-volume noise that starved the capture path on target.
WATCHED_FILES = frozenset({"/etc/shadow", "/etc/sudoers", "/etc/gshadow"})
WATCHED_DIRS = ("/etc/sudoers.d/",)
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")


def canonical(path):
    """Collapse '//', '/./' and '..' in an absolute path the kernel reported as typed by the
    process, so '/tmp//x' or '/etc/./shadow' cannot step around a rule (QA 13 Nov 2026).
    Relative paths stay as reported; they need the kernel-resolved path to be judged."""
    import posixpath
    if not (isinstance(path, str) and path.startswith("/")):
        return path
    return posixpath.normpath("/" + path.lstrip("/"))     # normpath keeps a leading '//' (POSIX); Linux does not


# How the sensor (or the monitor) placed a name the process typed (security.procfacts.resolve_path).
# A resolved path is judged as it stands. The others are never treated as safe (CS-01, 11 Dec 2026):
#   unresolved  the path is the part that could not be placed (a relative name): judged by its tail
#   parent_cwd  a guess from the parent's directory: the path and the typed name are both judged
#   truncated   the name filled the probe's buffer: judged by what the visible part can still reach
#   kernel      reported by a BPF LSM hook (bpf_d_path of the object the kernel resolved): symlinks,
#               '..', cwd, /proc links and renames are already applied. Preferred over every
#               reconstructed path; the original typed name is not carried (12 Dec 2026)
RESOLUTIONS = frozenset({"cwd", "parent_cwd", "dirfd", "proc_link", "exe", "truncated", "unresolved", "kernel"})
VIAS = frozenset({"rename"})            # how a kernel-resolved file record arose, besides an open
NAME_LIMIT = 127        # bytes of a name the probes copy


def _tails(pattern):
    """'/etc/sudoers.d/' -> ('/etc/sudoers.d/', '/sudoers.d/'): what a relative name can match."""
    return tuple(pattern[i:] for i, char in enumerate(pattern) if char == "/" and len(pattern) - i > 1)


def _tail(name):
    """A relative name as '/tail' with './' and leading '../' removed, or None when nothing is left."""
    import posixpath
    if not isinstance(name, str) or not name or name.startswith("/"):
        return None
    parts = [part for part in posixpath.normpath(name).split("/") if part not in ("", ".", "..")]
    return "/" + "/".join(parts) if parts else None


def resolution_of(target):
    """The resolution to judge a file or exec target by. A relative path with no statement from
    the sensor is unresolved; a 127-byte path from a sensor that does not say is taken as cut."""
    how, path = target.get("resolution"), target.get("path")
    if how in RESOLUTIONS:
        return how
    if isinstance(path, str) and path and not path.startswith("/"):
        return "unresolved"
    if isinstance(path, str) and len(path.encode(errors="replace")) == NAME_LIMIT:
        return "truncated"
    return None


def _watched_tail(name):
    tail = _tail(name)
    return bool(tail) and (any(tail == end for item in WATCHED_FILES for end in _tails(item))
                           or any(tail.startswith(end) for item in WATCHED_DIRS for end in _tails(item)))


def watched(path, resolution=None, typed=None):
    if not isinstance(path, str):
        return False
    if not path.startswith("/"):
        return _watched_tail(path)                         # unresolved: 'shadow', '../etc/shadow', 'sudoers.d/x'
    path = canonical(path)
    if path in WATCHED_FILES or path.startswith(WATCHED_DIRS):
        return True
    if resolution == "truncated":
        return any(item.startswith(path) for item in tuple(WATCHED_FILES) + WATCHED_DIRS)
    return resolution == "parent_cwd" and _watched_tail(typed)


def temp_executable(path, resolution=None):
    if not isinstance(path, str) or not path.startswith("/"):
        return False                                       # unresolved: the directory is not known
    path = canonical(path)
    return path.startswith(TEMP_DIRS) or (resolution == "truncated" and any(item.startswith(path) for item in TEMP_DIRS))


# Persistence (13 Nov 2026): places an attacker writes to survive a logout or reboot. Only
# opens with write intent count, so a shell reading ~/.bashrc at start-up is not an incident.
PERSISTENCE_SUFFIXES = ("/.ssh/authorized_keys", "/.ssh/authorized_keys2", "/.bashrc", "/.bash_profile", "/.bash_login",
                        "/.profile", "/.zshrc", "/.zprofile",
                        # 13 Dec 2026 (Atomic Red Team T1546.004-3: an append to ~/.shrc was not seen): the other
                        # start-up and logout files of the common login shells.
                        "/.shrc", "/.zshenv", "/.zlogin", "/.zlogout", "/.kshrc", "/.cshrc", "/.tcshrc", "/.login",
                        "/.bash_logout", "/.config/fish/config.fish")
PERSISTENCE_PREFIXES = ("/etc/cron", "/var/spool/cron/", "/etc/systemd/system/", "/etc/profile.d/", "/etc/init.d/",
                        "/etc/rc.local", "/etc/ld.so.preload", "/etc/environment", "/etc/update-motd.d/")
PERSISTENCE_PARTS = ("/.config/systemd/user/", "/.config/autostart/", "/.local/share/systemd/user/")
# Root legitimately writes most system locations (package upgrades); for root only these count.
ROOT_PERSISTENCE = ("/etc/ld.so.preload", "/.ssh/authorized_keys", "/.ssh/authorized_keys2")
WRITE_FLAGS = 0o1 | 0o2 | 0o100 | 0o1000 | 0o2000      # O_WRONLY O_RDWR O_CREAT O_TRUNC O_APPEND
O_TRUNC, O_APPEND = 0o1000, 0o2000


def writes(flags):
    return type(flags) is int and bool(flags & WRITE_FLAGS)


_PREFIX_TAILS = tuple(end for item in PERSISTENCE_PREFIXES for end in _tails(item))
_PART_TAILS = tuple(end for item in PERSISTENCE_PARTS for end in _tails(item))


def _persistence_tail(name, uid):
    """A name whose directory is not known: can it be a persistence location in some directory?"""
    tail = _tail(name) or ("/" + name if isinstance(name, str) and name and not name.startswith("/") else None)
    if not tail:
        return False
    if uid == 0:
        return (tail.endswith(ROOT_PERSISTENCE[1:]) or any(item.endswith(tail) for item in ROOT_PERSISTENCE[1:])
                or any(tail == end for end in _tails(ROOT_PERSISTENCE[0])))
    return (tail.endswith(PERSISTENCE_SUFFIXES) or any(item.endswith(tail) for item in PERSISTENCE_SUFFIXES)
            or tail.startswith(_PREFIX_TAILS) or any(item in tail for item in PERSISTENCE_PARTS) or tail.startswith(_PART_TAILS))


def persistence_target(path, uid=None, resolution=None, typed=None):
    if not isinstance(path, str) or not path:
        return False
    if not path.startswith("/"):
        return _persistence_tail(path, uid)                 # unresolved: judged by its tail
    path = canonical(path)
    if uid == 0:
        found = path.startswith(ROOT_PERSISTENCE[:1]) or path.endswith(ROOT_PERSISTENCE[1:])
        prefixes = ROOT_PERSISTENCE[:1]
    else:
        found = path.endswith(PERSISTENCE_SUFFIXES) or path.startswith(PERSISTENCE_PREFIXES) or any(p in path for p in PERSISTENCE_PARTS)
        prefixes = PERSISTENCE_PREFIXES
    if found:
        return True
    if resolution == "truncated":
        return any(item.startswith(path) for item in prefixes)
    return resolution == "parent_cwd" and _persistence_tail(typed, uid)


# Shell history files (13 Dec 2026, Atomic Red Team T1070.003): an open with write intent by a program that is not
# a shell, or a command whose arguments name the file. A shell saving its own history is the normal writer and is
# never judged here: bash writes ~/.bash_history with O_APPEND (histappend) or with O_TRUNC at exit, zsh and fish
# rewrite theirs. The consequence, stated in docs/MONITORING.md: `: > ~/.bash_history`, `echo > ~/.bash_history` and
# `cat /dev/null > ~/.bash_history` typed into a shell are opened by that shell and cannot be told from it saving
# its history; only a one-line `sh -c` form that is visible in the arguments is judged.
HISTORY_SUFFIXES = ("/.bash_history", "/.zsh_history", "/.sh_history", "/.ksh_history", "/.zhistory", "/.history",
                    "/.local/share/fish/fish_history")
SHELL_NAMES = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "csh", "tcsh", "mksh", "busybox"})


def history_target(path, resolution=None, typed=None):
    if not isinstance(path, str) or not path:
        return False
    if not path.startswith("/"):
        tail = _tail(path) or ("/" + path)
        return tail.endswith(HISTORY_SUFFIXES)               # unresolved: judged by its tail
    if canonical(path).endswith(HISTORY_SUFFIXES):
        return True
    return resolution == "parent_cwd" and history_target(typed)


def history_overwrite(target, process, path, how, typed):
    """True for a write open of a history file by a program that is not a shell and does not only append."""
    if not target.get("write") or process in SHELL_NAMES or not history_target(path, how, typed):
        return False
    return not (target.get("append") and not target.get("truncate"))


_HISTORY_NAMES = frozenset(item[1:] for item in HISTORY_SUFFIXES if item.count("/") == 1)


def _history_arg(arg):
    """An argument that names a shell history file: a path ending in one of the suffixes, or the bare file name."""
    arg = arg.strip("\"'") if isinstance(arg, str) else arg
    return isinstance(arg, str) and bool(arg) and (arg.endswith(HISTORY_SUFFIXES) or arg in _HISTORY_NAMES)


def _redirects_to_history(words):
    """A shell word list in which `>` or `>|` (not `>>`, not `2>`) is directly followed by a history file name."""
    for i, word in enumerate(words):
        bare = word.lstrip(">|&")
        lead = word[:len(word) - len(bare)]
        if lead not in (">", ">|", "&>"):
            continue
        if _history_arg(bare) or (not bare and i + 1 < len(words) and _history_arg(words[i + 1])):
            return True
    return False


_ESCAPED_BREAK = re.compile(r"\\x(?:0a|0d|09)")


def _words(args):
    # The captured argument vector writes control characters as \xNN (security/cmdline.py), so a multi-line `sh -c` script
    # reaches the rules with the literal text \x0a between its lines. Without this a word such as HISTSIZE=0\x0aecho or
    # .bash_history\x0a never matches (found 13 Dec 2026 on the Atomic Red Team T1690 and T1070.003 tests).
    text = _ESCAPED_BREAK.sub(" ", " ".join(args))
    return text.replace(";", " ; ").replace("&&", " && ").split()


def history_command(basename, args):
    """True when the captured arguments of an executed program overwrite, link away or replace a shell history file.
    Judged on the masked argument vector only (at most six arguments are captured); never interpreted further."""
    if not isinstance(args, list) or len(args) < 2:
        return False
    rest = args[1:]
    named = [a for a in rest if _history_arg(a)]
    if basename == "truncate":
        return bool(named)
    if basename == "dd":
        return any(a.startswith("of=") and _history_arg(a[3:]) for a in rest)
    if basename == "tee":
        return bool(named) and not any(a in {"-a", "--append"} for a in rest)
    if basename == "ln":
        return bool(named) and "/dev/null" in rest
    if basename == "cp":
        return _history_arg(rest[-1]) and "/dev/null" in rest
    if basename in {"mv", "install"}:
        return _history_arg(rest[-1])                     # something now replaces the file
    if basename in SHELL_NAMES and "-c" in rest:
        words = _words(rest)
        if _redirects_to_history(words):
            return True
        has = any(_history_arg(w) for w in words)
        return has and ("truncate" in words or ("/dev/null" in words and ("ln" in words or "cp" in words)))
    return False


# Shell built-ins that stop a shell from recording its commands (T1690). They have no exec of their own: only a
# command line that carries them (env VAR=... program, sh -c 'unset HISTFILE; ...') is visible to the sensor.
_HIST_ASSIGN_OFF = {"HISTFILE": ("", "/dev/null"), "HISTSIZE": ("0",), "HISTFILESIZE": ("0",),
                    "HISTCONTROL": ("ignorespace", "ignoreboth"), "HISTIGNORE": ("*",)}


def history_logging_off(basename, args):
    """True when the captured arguments of a shell -c, env or export command turn shell history logging off."""
    if not args or not isinstance(args, list) or basename not in SHELL_NAMES | {"env"}:
        return False
    if basename != "env" and "-c" not in args[1:]:
        return False
    words = _words(args[1:])
    for i, word in enumerate(words):
        clean = word.strip("\"'")
        name, eq, value = clean.partition("=")
        if eq and name in _HIST_ASSIGN_OFF and value.strip("\"'") in _HIST_ASSIGN_OFF[name]:
            return True
        if clean == "unset" and any(w.strip("\"'") in _HIST_ASSIGN_OFF for w in words[i + 1:i + 4]):
            return True
        if clean == "set" and words[i + 1:i + 3] == ["+o", "history"]:
            return True
        if clean == "history" and words[i + 1:i + 2] == ["-c"]:
            return True
    return False


# Discovery advisories (information only, no incident). A sweep for set-uid or set-gid files is the textbook
# step before a privilege-escalation attempt, and ordinary users rarely run it.
SWEEP_MODES = frozenset({"4000", "2000", "6000", "u=s", "g=s", "u=s,g=s", "g=s,u=s", "u+s", "g+s", "ug+s"})


def setuid_sweep(basename, args):
    """find ... -perm -4000 (or /4000, -2000, -u=s ...): the search for set-uid and set-gid programs."""
    if basename != "find" or not isinstance(args, list):
        return False
    return any(arg == "-perm" and nxt.lstrip("-/+") in SWEEP_MODES for arg, nxt in zip(args, args[1:]))


# Argument-shape rules (13 Dec 2026, second pass over the Atomic Red Team misses, docs/MONITORING.md). Each one judges the
# program that was started and its captured arguments (at most six, 256 bytes each) by structure: a program name AND a
# specific argument shape, never a bare word. They raise `low` advisory incidents (response "advisory") unless the shape is
# an unambiguous escape (`warning`). The text is untrusted evidence: it is matched, never interpreted or stored as a policy.
# Plain discovery commands (whoami, ps, hostname, locale, date, systemctl list-units ...) are deliberately NOT here: one of
# them is ordinary, and a burst of them is the job of security.discovery.
_QUOTES = "\"'"


def _bare(arg):
    return arg.strip(_QUOTES) if isinstance(arg, str) else ""


# T1552.001 / T1555.005: a search of the file system for credential stores.
CRED_SEARCHERS = frozenset({"find", "locate", "plocate", "mlocate", "slocate", "fd", "fdfind"})
CRED_SEARCH_DIRS = ((".oci",), (".aws",), (".azure",), (".config", "gcloud"))
# id_rsa, id_dsa, id_ecdsa and id_ed25519 are left to the adapted rule private_key_or_password_search (security/rules/falco.json).
CRED_SEARCH_NAMES = frozenset({".kdbx", ".kdb", ".ppk", ".git-credentials", ".netrc", "_netrc", ".pgpass", ".s3cfg"})
_FIND_PATTERN_FLAGS = frozenset({"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"})


def _credential_candidate(value):
    parts = [p for p in _bare(value).replace("\\.", ".").split("/") if p]
    for i, part in enumerate(parts):
        for directory in CRED_SEARCH_DIRS:
            if tuple(parts[i:i + len(directory)]) == directory and not any("cache" in q.lower() for q in parts[i + len(directory):]):
                return True                                   # a cloud-CLI credential directory (a cache sweep is housekeeping)
    return bool(parts) and parts[-1].lower().strip("*^$") in CRED_SEARCH_NAMES


def credential_store_search(basename, args):
    """find/locate/fd whose start path is a cloud credential directory (.oci, .aws, .azure, .config/gcloud) or whose name pattern is a
    password-store or credential file (*.kdbx, *.kdb, *.ppk, .git-credentials, .netrc, .pgpass, .s3cfg)."""
    if basename not in CRED_SEARCHERS or not isinstance(args, list) or len(args) < 2:
        return False
    rest, candidates = args[1:], []
    if basename == "find":
        for arg in rest:
            if arg in {"-H", "-L", "-P"}:
                continue
            if arg.startswith(("-", "(", "!")):
                break
            candidates.append(arg)                            # start paths come before the first expression
        candidates += [nxt for arg, nxt in zip(rest, rest[1:]) if arg in _FIND_PATTERN_FLAGS]
    else:
        candidates = [arg for arg in rest if not arg.startswith("-")]
    return any(_credential_candidate(c) for c in candidates)


# T1552.003: reading a database client's command history (it holds queries with passwords and data).
DB_HISTORY_NAMES = frozenset({".mysql_history", ".mariadb_history", ".psql_history", ".sqlite_history", ".rediscli_history", ".dbshell",
                              ".mongosh_repl_history", "mongosh_repl_history", "cql_history"})
HISTORY_READERS = frozenset({"cat", "less", "more", "head", "tail", "tac", "grep", "egrep", "fgrep", "zgrep", "rg", "strings", "cp", "scp",
                             "base64", "xxd", "od", "nl", "bat", "batcat"})


def database_history_read(basename, args):
    return (basename in HISTORY_READERS and isinstance(args, list)
            and any(_bare(a).rsplit("/", 1)[-1] in DB_HISTORY_NAMES for a in args[1:]))


# T1059.004 / GTFOBins: an interpreter or utility asked to start a bare shell, nothing else (`system("/bin/sh")`).
_SHELL_WORD = r"(?:/(?:usr/)?(?:s?bin)/)?(?:ba|da|a|z|k|c|tc|mk)?sh"
_BARE_SHELL = _SHELL_WORD + r"(?:\s+-(?:i|p|l|ip|pi|li|il))*\s*&?\s*"
_AWK_ESCAPE = re.compile(r"\bsystem\s*\(\s*([\"'])" + _BARE_SHELL + r"\1\s*\)")
_PYTHON_ESCAPE = re.compile(r"\b(?:pty\.spawn|os\.(?:system|popen|execv|execvp|execl|execlp)|subprocess\.(?:call|run|Popen|check_call))"
                            r"\s*\(\s*[\[(]?\s*([\"'])" + _BARE_SHELL + r"\1")
_SCRIPT_ESCAPE = re.compile(r"(?:\bexec|\bsystem|\bpopen|os\.execute|\bspawn(?:Sync)?|\bexecSync)\s*\(?\s*[\[(]?\s*([\"'])" + _BARE_SHELL + r"\1")
AWK_NAMES = frozenset({"awk", "gawk", "mawk", "nawk", "original-awk"})
_SHELL_ONLY = re.compile(_SHELL_WORD + r"$")


def shell_spawn_escape(basename, args):
    if not isinstance(args, list) or len(args) < 2:
        return False
    rest = args[1:]
    text_ = " ".join(rest)
    if basename in AWK_NAMES:
        return bool(_AWK_ESCAPE.search(text_))
    if basename.startswith("python"):
        return bool(_PYTHON_ESCAPE.search(text_))
    if basename.startswith(("perl", "ruby", "lua", "php", "node")):
        return bool(_SCRIPT_ESCAPE.search(text_))
    if basename == "find":                                    # find . -exec /bin/sh -p \;  (a bare shell, no file argument)
        for i, arg in enumerate(rest):
            if arg in {"-exec", "-execdir"} and i + 1 < len(rest) and _SHELL_ONLY.match(_bare(rest[i + 1])):
                after = [a for a in rest[i + 2:] if a not in {"-p", "-i", "-l"}]
                return bool(after) and after[0] in {";", "\\;", "+"}
    return False


# T1546.005: a DEBUG trap that records $BASH_COMMAND (every command typed or run is logged). `trap ... ERR` and EXIT use
# BASH_COMMAND or traps for housekeeping all the time and are not matched; neither is a DEBUG trap that does not use it.
_TRAP_DEBUG = re.compile(r"\btrap\s+(?:--\s+)?([\"'])(?=(?:(?!\1).)*BASH_COMMAND)(?:(?!\1).)*\1\s+DEBUG\b")


def command_logging_trap(basename, args):
    return (basename in SHELL_NAMES and isinstance(args, list) and "-c" in args[1:]
            and bool(_TRAP_DEBUG.search(" ".join(args[1:]))))


# T1070.006: timestamps copied from a system program (touch -r /bin/sh file). A local reference file is ordinary build tooling.
SYSTEM_BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/")


def timestamp_from_system_file(basename, args):
    if basename != "touch" or not isinstance(args, list):
        return False
    rest = args[1:]
    for i, arg in enumerate(rest):
        ref = None
        if arg == "--reference":
            ref = rest[i + 1] if i + 1 < len(rest) else None
        elif arg.startswith("--reference="):
            ref = arg[12:]
        elif arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            for j, ch in enumerate(arg[1:], 1):
                if ch == "r":
                    ref = arg[j + 1:] or (rest[i + 1] if i + 1 < len(rest) else None)
                    break
                if ch not in "acfhm":
                    break                                      # -d and -t take a time, not a file
        ref = _bare(ref)
        if ref.startswith("/") and canonical(ref).startswith(SYSTEM_BIN_DIRS):
            return True
    return False


# T1518.001: a search of the process list for several security products from several vendors (grep falcond|nessusd|cbagentd ...).
SECURITY_AGENTS = {"falcond": "crowdstrike", "falcon-sensor": "crowdstrike", "csfalconservice": "crowdstrike", "cbagentd": "carbonblack",
                   "cbdaemon": "carbonblack", "cbsensor": "carbonblack", "nessusd": "tenable", "nessus-agent": "tenable", "osqueryd": "osquery",
                   "filebeat": "elastic", "packetbeat": "elastic", "auditbeat": "elastic", "elastic-agent": "elastic", "elastic-endpoint": "elastic",
                   "wazuh-agent": "wazuh", "ossec": "wazuh", "ossec-agentd": "wazuh", "clamd": "clamav", "freshclam": "clamav", "mdatp": "microsoft",
                   "wdavdaemon": "microsoft", "sentineld": "sentinelone", "sentinelone": "sentinelone", "ds_agent": "trendmicro",
                   "savd": "sophos", "sophos": "sophos", "falco": "falco", "sysmon": "sysmon", "suricata": "suricata", "snort": "snort",
                   "ir_agent": "rapid7", "tripwire": "tripwire", "rkhunter": "rkhunter", "chkrootkit": "chkrootkit"}
_NAME_SPLIT = re.compile(r"[|,\s\\()^$]+")


def security_software_discovery(basename, args):
    if basename not in {"grep", "egrep", "fgrep", "pgrep", "pidof", "rg"} or not isinstance(args, list):
        return False
    names = {t for a in args[1:] for t in _NAME_SPLIT.split(_bare(a).lower()) if t in SECURITY_AGENTS}
    return len(names) >= 3 and len({SECURITY_AGENTS[n] for n in names}) >= 2


# T1036.008: a shell or script interpreter asked to run a file whose name says it is an image, document or media file.
MEDIA_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".pdf", ".mp3", ".mp4", ".wav", ".avi", ".mov",
                  ".mkv", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx")
_CODE_FLAGS = {"python": {"-c", "-m"}, "perl": {"-e", "-E"}, "ruby": {"-e"}}


def script_with_media_name(basename, args):
    if not isinstance(args, list) or len(args) < 2:
        return False
    kind = "shell" if basename in SHELL_NAMES and basename != "busybox" else next((k for k in _CODE_FLAGS if basename.startswith(k)), None)
    if kind is None:
        return False
    for arg in args[1:]:
        if kind == "shell" and arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
            return False                                       # -c: the next word is a command, not a file
        if kind != "shell" and arg in _CODE_FLAGS[kind]:
            return False
        if arg.startswith("-"):
            continue
        return _bare(arg).lower().endswith(MEDIA_SUFFIXES)
    return False


ARGV_SHAPES = (("shell_spawn_escape", "warning", shell_spawn_escape),
               ("shell_command_logging_trap", "warning", command_logging_trap),
               ("timestamp_copied_from_system_file", "low", timestamp_from_system_file),
               ("credential_store_search", "low", credential_store_search),
               ("database_history_read", "low", database_history_read),
               ("security_software_discovery", "low", security_software_discovery),
               ("script_with_media_name", "low", script_with_media_name))


def argv_shape(basename, args):
    """(rule, severity) of the first argument-shape rule the executed program and its captured arguments match, or None."""
    for rule, severity, test in ARGV_SHAPES:
        try:
            if test(basename, args):
                return rule, severity
        except Exception:
            continue                                           # untrusted text must never stop the other rules
    return None


def memfd_target(path):
    """An executable that exists only as an anonymous memory file (memfd_create then execveat): no path to judge."""
    return isinstance(path, str) and path.startswith("/memfd:")


AF_INET, AF_INET6 = 2, 10
# Requirement 39: a shell or raw network tool making an outbound TCP connection is the
# kernel-visible shape of a reverse shell (e.g. bash /dev/tcp, nc -e, socat exec).
# Task names (comm) are at most 15 characters, as reported by the sensor.
SHELL_TOOLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "nc", "ncat", "netcat", "nc.openbsd",
                         "nc.traditional", "socat", "telnet"})
# Requirement 39: execution of well-known offensive tooling (advisory; admins may use some).
ATTACK_TOOLS = frozenset({"nmap", "masscan", "hydra", "john", "hashcat", "msfconsole", "msfvenom", "sqlmap",
                          "nikto", "ncat", "nc.traditional", "socat", "chisel", "mimipenguin", "linpeas.sh"})
# Requirement 38: destination ports conventionally used by backdoors/C2 rather than services.
UNUSUAL_PORTS = frozenset({1337, 4444, 5554, 6666, 6667, 9999, 12345, 31337})


def admit(record):
    """Cheap pre-queue relevance filter for raw sensor records. Returns False for
    records no rule or response can use: unwatched file opens and connects that
    are not IPv4 with a real port (AF_UNIX/IPv6 arrive as 0.0.0.0:0). Process
    executions are always kept. Unknown shapes are kept so normalize() can count
    them as invalid instead of hiding them."""
    if not isinstance(record, dict):
        return True
    payload = record.get("payload")
    if not isinstance(payload, dict):
        return True
    kind = record.get("event_type")
    if kind == "file_open":
        try:
            target = file_target(payload)
        except ValueError:
            return True
        path, how, typed = target["path"], resolution_of(target), target.get("typed", target["path"])
        return watched(path, how, typed) or (writes(payload.get("flags")) and (persistence_target(path, payload.get("uid"), how, typed)
                                                                               or history_target(path, how, typed)))
    if kind == "network_connect":
        family = payload.get("family")
        return family in (None, AF_INET, AF_INET6) and payload.get("dest_port") not in (0, None)
    return True


def file_target(payload):
    """The target of a file or exec record: the path to judge, plus the name as typed and how it
    was placed when the sensor resolved it. A resolved path that is not usable is not trusted:
    the record falls back to the typed name, unresolved."""
    typed = text(payload.get("filename", ""))
    how, resolved = payload.get("path_how"), payload.get("path")
    if how not in RESOLUTIONS:
        return {"path": typed}
    if how == "unresolved":
        usable = isinstance(resolved, str) and resolved and not resolved.startswith("/")
    else:
        usable = isinstance(resolved, str) and resolved.startswith("/")
    if usable:
        try:
            text(resolved)
        except ValueError:
            usable = False
    if not usable:
        resolved, how = typed, "unresolved"
    target = {"path": resolved, "resolution": how}
    if typed != resolved:
        target["typed"] = typed
    if how == "kernel" and payload.get("via") in VIAS:
        target["via"] = payload["via"]
    return target


def redundant_connect(event):
    """True for the syscall-level half of a connection the transport hook also reports.

    The kernel sensor records connect() at the system call (no protocol known there) and again
    in the TCP hook. Sensors since 11 Dec 2026 pair the two and send one record, marking a
    system-call record that had no transport twin `syscall_only`. From an older sensor both
    arrive, and the unmarked one would double every TCP incident and make a UDP connect look
    like a shell connection (RB-03 / CS-12), so no rule fires on it."""
    return (event.get("kind") == "network_connect" and event.get("source") == "kernel"
            and event.get("protocol") not in ("tcp", "udp") and event.get("syscall_only") is not True)


def integer(value, minimum=0):
    if type(value) is not int or value < minimum or value > 2**64 - 1:
        raise ValueError("Invalid bounded event integer")
    return value


def text(value, limit=1024):
    if not isinstance(value, str) or len(value.encode()) > limit or "\x00" in value:
        raise ValueError("Invalid bounded event text")
    return value


def command_line(payload, path):
    """The masked, bounded command line of an exec record, or None. The sensor already masked it; it is
    masked again here (idempotent) so a record from any other source is judged the same way, and a
    value that is not a short list of text is dropped rather than kept raw."""
    args = payload.get("args")
    if not isinstance(args, list) or not 0 < len(args) <= 16 or not all(isinstance(a, str) and len(a) <= 4096 and "\x00" not in a for a in args):
        return None
    masked, cut = _cmdline.mask_argv(args, exe=path)
    source = payload.get("args_source")
    return {"args": masked, "truncated": bool(payload.get("args_truncated")) or cut,
            "source": source if source in ("kernel", "proc") else "unknown", "masked": True}


def normalize(record, host, boot, *, source):
    if not isinstance(record, dict) or record.get("event_type") not in KINDS:
        raise ValueError("Unsupported event kind")
    payload = record.get("payload")
    if not isinstance(payload, dict) or len(json.dumps(payload)) > 8192:
        raise ValueError("Invalid event payload")
    uid, pid = integer(payload.get("uid")), integer(payload.get("pid"), 1)
    start = payload.get("start_ns")
    if start is not None: start = integer(start, 1)
    timestamp = payload.get("monotonic_ns")
    if timestamp is not None: timestamp = integer(timestamp, 1)
    target = {}
    if record["event_type"] == "network_connect":
        address = ipaddress.ip_address(payload.get("dest_ip"))
        if address.version == 6 and address.ipv4_mapped:      # ::ffff:a.b.c.d is an IPv4 destination
            address = address.ipv4_mapped
        target["address"] = str(address)
        target["port"] = integer(payload.get("dest_port"), 1)
        if target["port"] > 65535: raise ValueError("Invalid event port")
    else:
        target = file_target(payload)
        if record["event_type"] == "file_open" and type(payload.get("flags")) is int:
            target["write"] = writes(payload["flags"])
            if payload["flags"] & O_TRUNC: target["truncate"] = True      # history_overwrite tells a rewrite from an append
            if payload["flags"] & O_APPEND: target["append"] = True
    subject = hashlib.sha256(f"{host}:{boot}:{uid}:{pid}:{start}".encode()).hexdigest() if start else None
    event = {"schema": 1, "id": str(uuid4()), "host": text(host, 128), "boot": text(boot, 128),
            "kind": record["event_type"], "protocol": {6:"tcp",17:"udp"}.get(payload.get("protocol"),"unknown"), "uid": uid, "pid": pid, "ppid": integer(payload.get("ppid", 0)),
            "start_ns": start, "subject": subject, "process": text(payload.get("process", ""), 128),
            "monotonic_ns": timestamp, "received_ns": time.monotonic_ns(),
            "received_boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME) if hasattr(time,"CLOCK_BOOTTIME") else None, "target": target,
            "source": source, "identity_quality": "kernel_start_identity" if start and timestamp and source == "kernel" else "incomplete_or_simulated",
            "result": "entry_observation; syscall outcome unknown"}
    if payload.get("start_clock") == "boottime":
        event["start_clock"] = "boottime"                  # start_ns is on the clock of /proc/<pid>/stat (CS-02)
    if payload.get("exe_shell") == "size" and record["event_type"] in {"network_connect", "process_exec"}:
        event["exe_shell"] = "size"                        # the kernel-resolved executable has a host shell's size under another name
    if record["event_type"] == "network_connect" and payload.get("syscall_only") is True:
        event["syscall_only"] = True
    if record["event_type"] == "process_exec" and payload.get("args") is not None:
        line = command_line(payload, target.get("path") or payload.get("filename"))
        if line:
            event["cmdline"] = line                        # masked evidence; never interpreted (docs/MONITORING.md)
    return event


def validate(event):
    if not isinstance(event, dict) or len(json.dumps(event)) > 16384 or event.get("schema") != 1:
        raise ValueError("Invalid normalized event")
    if str(UUID(event["id"])) != event["id"] or event["kind"] not in KINDS:
        raise ValueError("Invalid event identity/kind")
    integer(event["uid"])
    integer(event["pid"], 1)
    text(event["host"], 128)
    text(event["boot"], 128)
    if event["kind"] == "network_connect":
        ipaddress.ip_address(event["target"]["address"])
        if not 1 <= integer(event["target"]["port"], 1) <= 65535: raise ValueError("Invalid port")
    else:
        text(event["target"]["path"])
        if "typed" in event["target"]: text(event["target"]["typed"])
        if event["target"].get("resolution") not in RESOLUTIONS | {None}: raise ValueError("Invalid path resolution")
        if event["target"].get("via") not in VIAS | {None}: raise ValueError("Invalid path origin")
    line = event.get("cmdline")
    if line is not None:
        if (not isinstance(line, dict) or not isinstance(line.get("args"), list) or len(line["args"]) > _cmdline.MAX_ARGS
                or not all(isinstance(a, str) and len(a) <= 4 * _cmdline.MAX_ARG and "\x00" not in a for a in line["args"])
                or sum(map(len, line["args"])) > 4 * _cmdline.MAX_TOTAL):
            raise ValueError("Invalid command line")
    return event


# Destinations an "external" rule does not count: loopback, private, link-local and unspecified addresses.
_LOCAL_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "0.0.0.0/32",
    "::1/128", "fe80::/10", "fc00::/7", "::/128"))


def external(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not any(ip.version == net.version and ip in net for net in _LOCAL_NETWORKS)


# Executed files that are one binary under several names (symlinks), so the executed file does not say which tool ran.
MULTICALL = frozenset({"kmod"})


def rule_view(event, path, how, typed, tcp):
    """The typed fields an adapted rule (security.rules) may judge. Built from the event and the
    paths detect() already placed; nothing here is text from a rule."""
    target = event["target"]
    view = {"kind": event["kind"], "process": event.get("process", ""), "uid": event["uid"], "protocol": "tcp" if tcp else event.get("protocol", "unknown")}
    if event["kind"] == "network_connect":
        view.update(address=target["address"], port=target["port"], external=external(target["address"]))
    else:
        view.update(path=path, basename=path.rsplit("/", 1)[-1], resolution=how or "", write=bool(target.get("write")),
                    watched=event["kind"] == "file_open" and watched(path, how, typed))
        view["invoked"] = view["basename"]
        line = event.get("cmdline") if event["kind"] == "process_exec" else None
        if isinstance(line, dict) and isinstance(line.get("args"), list):
            view.update(args=list(line["args"]), args_text=" ".join(line["args"]))
            # A multi-call binary: the kernel resolves insmod, modprobe and rmmod to the file kmod, so the name
            # the program was started under is argv[0] (masked text from the command line, not a rule value).
            if view["basename"] in MULTICALL and line["args"] and isinstance(line["args"][0], str):
                view["invoked"] = line["args"][0].rsplit("/", 1)[-1]
    return view


def adapted_rule(event, path, how, typed, tcp):
    """The adapted-rule match for an event no built-in rule took, or None. A failure to load or
    evaluate the catalogue must never stop the built-in rules, so it yields no match."""
    try:
        from .rules import evaluate
        return evaluate(rule_view(event, path, how, typed, tcp))
    except Exception:
        return None


def detect(event):
    validate(event)
    rule, severity = None, "warning"
    target = event["target"]
    path, how, typed = target.get("path", ""), None, target.get("typed", target.get("path", ""))
    facts = event.get("facts") if isinstance(event.get("facts"), dict) else {}    # procfs facts (security.procfacts)
    if event["kind"] != "network_connect":
        how = resolution_of(target)
        placed = facts.get("resolved_path")
        if how == "unresolved" and event["kind"] == "process_exec" and isinstance(placed, str) and placed.startswith("/"):
            path, how = placed, "cwd"                      # the monitor placed it for a sensor that did not
        if path.startswith("/"): path = canonical(path)
    line = event.get("cmdline") if event["kind"] == "process_exec" else None
    argv = line.get("args") if isinstance(line, dict) and isinstance(line.get("args"), list) else None
    twin = redundant_connect(event)        # the transport record of the same connection carries the rules
    # Real-kernel connects are TCP when the transport hook says so; other sources may not say.
    tcp = event.get("protocol") == "tcp" or (event.get("source") != "kernel" and event.get("protocol") != "udp")
    if event["kind"] == "process_exec" and facts.get("stdio_tcp") in {"self", "parent"}:
        rule, severity = "remote_shell_socket_stdio", "critical"     # reverse or bind shell, whatever launched it
    elif facts.get("tool_identity") and not twin:
        rule = "masqueraded_tool_execution" if event["kind"] == "process_exec" else "masqueraded_tool_connection"
        severity = "high"
    elif event["kind"] == "file_open" and target.get("write") and persistence_target(path, event["uid"], how, typed):
        rule = "persistence_write_attempt"
    elif event["kind"] == "file_open" and history_overwrite(target, event.get("process", ""), path, how, typed):
        rule = "history_file_tampering"                     # a program that is not a shell rewrote a shell history file
    elif event["kind"] == "file_open" and event["uid"] != 0 and not facts.get("privileged") and watched(path, how, typed):
        rule = "sensitive_file_attempt"
    elif event["kind"] == "process_exec" and memfd_target(path):
        rule, severity = "memfd_executable_attempt", "high"  # BP-011: fileless execution, memfd_create then execveat
    elif event["kind"] == "process_exec" and temp_executable(path, how):
        rule = "temporary_executable_attempt"
    elif event["kind"] == "process_exec" and path.rsplit("/", 1)[-1] in ATTACK_TOOLS:
        rule = "attack_tool_execution"
    elif event["kind"] == "network_connect" and tcp and not twin and (event.get("process") in SHELL_TOOLS or facts.get("shell_exe") or event.get("exe_shell") == "size"):
        rule = "shell_network_connection"                  # shell_exe: a shell by its executable, whatever its task name
    elif event["kind"] == "network_connect" and not twin and target["port"] in UNUSUAL_PORTS:
        rule = "unusual_connection_attempt"
    elif event["kind"] == "process_exec" and not twin and history_command(path.rsplit("/", 1)[-1], argv):
        rule = "history_file_tampering"                     # truncate, link to /dev/null, overwrite: named in the arguments
    elif event["kind"] == "process_exec" and not twin and history_logging_off(path.rsplit("/", 1)[-1], argv):
        rule = "history_logging_disabled"                   # sh -c / env that switches shell history off (T1690)
    elif event["kind"] == "process_exec" and not twin and (shape := argv_shape(path.rsplit("/", 1)[-1], argv)):
        rule, severity = shape                              # argument-shape rules, second pass over the Atomic misses
    adapted = None
    if rule is None and not twin:
        adapted = adapted_rule(event, path, how, typed, tcp)
        if adapted is None:
            if event["kind"] == "process_exec" and setuid_sweep(path.rsplit("/", 1)[-1], argv):
                # Information only: noted on the event, never an incident. Many tools run this search; it matters
                # in a burst (security.discovery) or beside other evidence.
                event["advisory"] = {"rule": "setuid_file_sweep", "severity": "info",
                                     "rule_source": {"project": "LINxAI", "note": "original rule, T1548.001 reconnaissance"}}
            return None
        if not adapted["incident"]:
            # An information-only or shadow rule: noted on the event (stored with it), no incident.
            event["advisory"] = {"rule": adapted["rule"], "severity": adapted["severity"], "rule_source": adapted["source"]}
            return None
        rule, severity = adapted["rule"], adapted["severity"]
    if rule is None: return None
    if how == "parent_cwd" and event["kind"] == "file_open" and rule in {"sensitive_file_attempt", "persistence_write_attempt"} \
            and not (watched(path) if rule == "sensitive_file_attempt" else persistence_target(path, event["uid"])):
        # Judged by the name as typed: the directory was only a guess (the parent's, after a `cd` in a subshell),
        # so the incident names what the process typed, not a path it may never have touched (VM 12 Dec: "<start dir>/shadow").
        event = dict(event, target={"path": typed, "resolution": "unresolved", "write": target.get("write", False), "guess": path})
    incident = {"schema": 1, "id": event["id"], "event_id": event["id"], "state": "observed",
                "rule": rule, "severity": severity, "evidence": event,
                "interpretation": "Deterministic suspicion; entry observation does not prove malicious intent or prevention",
                "response": "none", "created": time.time()}
    if severity == "low":
        incident["response"] = "advisory"                  # an advisory pattern: the automatic response worker never acts on it
    if adapted:
        incident["rule_source"] = adapted["source"]       # fixed attribution from the rule file (security/rules)
    return incident
