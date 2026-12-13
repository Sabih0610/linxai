"""Owner settings of the ordinary-user monitor: `~/.linxai/monitor.json` (13 Dec 2026).

    {"web_uids": [33],                  accounts a web server runs as, for rule web_account_command_execution
     "capture_command_lines": true}     false: the monitor drops the captured command lines of program
                                        starts (security.cmdline); the root sensor has its own switch

The file is optional, small and read as plain data: an unreadable, oversized, symlinked,
foreign-owned or malformed file, or a value of the wrong type, is ignored and the default stands.
Nothing in it is a command, a path or a policy, and it cannot widen what a response may do.
"""
import json
import os
import stat

LIMIT = 4096
DEFAULTS = {"web_uids": [33], "capture_command_lines": True}


def _uids(value):
    return list(value) if isinstance(value, list) and 0 < len(value) <= 16 and all(type(v) is int and 0 <= v < 2**32 for v in value) else None


def load(state_dir):
    """The settings with defaults filled in. Never raises."""
    settings = {key: (list(value) if isinstance(value, list) else value) for key, value in DEFAULTS.items()}
    path = os.path.join(os.fspath(state_dir), "monitor.json")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    except OSError:
        return settings
    try:
        info = os.fstat(fd)
        posix = hasattr(os, "getuid")         # ownership and mode bits mean something only on Linux
        if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT or (posix and (info.st_uid != os.getuid() or info.st_mode & 0o022)):
            return settings
        data = json.loads(os.read(fd, LIMIT + 1).decode("utf-8"))
    except (OSError, ValueError):
        return settings
    finally:
        os.close(fd)
    if isinstance(data, dict) and _uids(data.get("web_uids")):
        settings["web_uids"] = _uids(data["web_uids"])
    if isinstance(data, dict) and data.get("capture_command_lines") is False:
        settings["capture_command_lines"] = False          # only an explicit false; anything else leaves the default
    return settings
