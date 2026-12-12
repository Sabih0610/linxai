"""Select and classify Atomic Red Team tests for the LINxAI lab (13 Dec 2026).

    python3 -B scripts/lab/atomic_select.py --atomics ~/linxai-lab/atomic-red-team/atomics --survey out.json
    python3 -B scripts/lab/atomic_select.py --atomics ... --plan out.json     # the hand-reviewed allow-list, resolved
    python3 -B scripts/lab/atomic_select.py --atomics ... --list              # print the allow-list and exact commands

Nothing here runs a test. Test files are untrusted DATA: they are parsed, never executed, and a test is run
only if (a) its GUID is on the hand-reviewed allow-list (scripts/lab/atomic_allowlist.json), (b) the resolved
command still hashes to the value pinned there (upstream drift removes the test), and (c) the automatic
screen below still passes. Standard library only; PyYAML is used when present, else a small parser for the
restricted YAML the atomics use (checked against PyYAML on all atomics files).
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALLOWLIST = HERE / "atomic_allowlist.json"


# ---------------------------------------------------------------- minimal YAML subset --------------------
class YamlError(ValueError):
    pass


def _strip_comment(text):
    """Remove a trailing ' #...' that is outside quotes."""
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'" and (i == 0 or text[i - 1] in " [{,:"):
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text


def _split_flow(text):
    parts, depth, quote, cur = [], 0, None, ""
    for ch in text:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch in "[{":
            depth += 1
            cur += ch
        elif ch in "]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/", "0": "\0", "e": "\x1b", "a": "\a", "b": "\b",
        "f": "\f", "v": "\v", " ": " "}


def _scalar(text):
    text = text.strip()
    if not text or text in ("~", "null", "Null", "NULL"):
        return None
    if text[0] == '"' and text[-1] == '"' and len(text) >= 2:
        out, i, body = "", 0, text[1:-1]
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                c = body[i + 1]
                if c in "xuU":
                    width = {"x": 2, "u": 4, "U": 8}[c]
                    out += chr(int(body[i + 2:i + 2 + width], 16))
                    i += 2 + width
                    continue
                out += _ESC.get(c, "\\" + c)
                i += 2
            else:
                out += body[i]
                i += 1
        return out
    if text[0] == "'" and text[-1] == "'" and len(text) >= 2:
        return text[1:-1].replace("''", "'")
    if text[0] == "[" and text[-1] == "]":
        return [_scalar(p) for p in _split_flow(text[1:-1])]
    if text[0] == "{" and text[-1] == "}":
        out = {}
        for p in _split_flow(text[1:-1]):
            k, _, v = p.partition(":")
            out[_scalar(k)] = _scalar(v)
        return out
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"[-+]?(0|[1-9][0-9]*)", text):
        return int(text)
    if re.fullmatch(r"[-+]?([0-9]+\.[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?", text):
        return float(text)
    return text


def _split_key(text):
    """('key', 'rest') for 'key: rest' / 'key:', honouring a quoted key; None when the line is not a mapping entry."""
    m = re.match(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s:#\[\]{},&*!|>'"%@`-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*)|)$""", text)
    if not m:
        return None
    return _scalar(m.group(1)), (m.group(2) or "")


class _Parser:
    def __init__(self, text):
        self.lines = []
        for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            self.lines.append(raw)
        self.i = 0

    def indent(self, line):
        return len(line) - len(line.lstrip(" "))

    def skip_blank(self):
        while self.i < len(self.lines) and (not self.lines[self.i].strip() or self.lines[self.i].lstrip().startswith("#")
                                            or self.lines[self.i].strip() in ("---", "...")):
            self.i += 1

    def parse(self):
        self.skip_blank()
        if self.i >= len(self.lines):
            return None
        return self.block(self.indent(self.lines[self.i]))

    def block(self, indent):
        self.skip_blank()
        line = self.lines[self.i]
        if line.lstrip().startswith("- ") or line.strip() == "-":
            return self.sequence(indent)
        return self.mapping(indent)

    def sequence(self, indent):
        out = []
        while True:
            self.skip_blank()
            if self.i >= len(self.lines):
                break
            line = self.lines[self.i]
            if self.indent(line) != indent or not (line.lstrip().startswith("- ") or line.strip() == "-"):
                break
            rest = line.lstrip()[1:]
            gap = len(rest) - len(rest.lstrip(" "))
            if not rest.strip():
                self.i += 1
                self.skip_blank()
                if self.i < len(self.lines) and self.indent(self.lines[self.i]) > indent:
                    out.append(self.block(self.indent(self.lines[self.i])))
                else:
                    out.append(None)
                continue
            col = indent + 1 + gap
            body = rest.strip()
            if _split_key(_strip_comment(body)) is not None and not body.startswith(("'", '"', "[", "{")) or \
                    (body[0] in "'\"" and _split_key(_strip_comment(body)) is not None):
                self.lines[self.i] = " " * col + body
                out.append(self.mapping(col))
            else:
                self.lines[self.i] = " " * col + body
                out.append(self.plain_value(_strip_comment(body), indent))
                # plain_value consumed the line
        return out

    def mapping(self, indent):
        out = {}
        while True:
            self.skip_blank()
            if self.i >= len(self.lines):
                break
            line = self.lines[self.i]
            if self.indent(line) != indent:
                break
            if line.lstrip().startswith("- "):
                break
            parts = _split_key(_strip_comment(line.strip()))
            if parts is None:
                raise YamlError(f"line {self.i + 1}: cannot parse {line!r}")
            key, rest = parts
            rest = rest.strip()
            self.i += 1
            if rest[:1] in ("|", ">") and re.fullmatch(r"[|>][-+0-9]*", rest):
                out[key] = self.block_scalar(rest, indent)
            elif not rest:
                self.skip_blank()
                if self.i < len(self.lines):
                    nxt = self.lines[self.i]
                    ni = self.indent(nxt)
                    if ni > indent and not nxt.lstrip().startswith("- ") and _split_key(_strip_comment(nxt.strip())) is None:
                        out[key] = self.folded_plain(indent)
                    elif ni > indent:
                        out[key] = self.block(ni)
                    elif ni == indent and (nxt.lstrip().startswith("- ") or nxt.strip() == "-"):
                        out[key] = self.sequence(indent)
                    else:
                        out[key] = None
                else:
                    out[key] = None
            else:
                self.i -= 1
                self.i += 1
                out[key] = self.inline_value(rest, indent)
        return out

    def folded_plain(self, indent):
        """A plain (or quoted) scalar that starts on the line after 'key:' and may span several lines."""
        parts, blank = [], 0
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if not line.strip():
                blank += 1
                self.i += 1
                continue
            if self.indent(line) <= indent:
                break
            if parts:
                parts.append("\n" * blank if blank else " ")
            parts.append(_strip_comment(line.strip()))
            blank = 0
            self.i += 1
        return _scalar("".join(parts))

    def inline_value(self, rest, indent):
        """A scalar that may continue on following, deeper-indented lines (quoted or plain)."""
        if rest[0] in "\"'" and not self._closed(rest):
            quote = rest[0]
            text = rest
            while self.i < len(self.lines) and not self._closed(text):
                text += " " + self.lines[self.i].strip() if self.lines[self.i].strip() else "\n"
                self.i += 1
            return _scalar(text)
        text = _strip_comment(rest)
        if rest[0] in "[{" and not self._balanced(text):
            while self.i < len(self.lines) and not self._balanced(text):
                text += " " + _strip_comment(self.lines[self.i].strip())
                self.i += 1
            return _scalar(text)
        while self.i < len(self.lines):          # plain multi-line scalar
            nxt = self.lines[self.i]
            if nxt.strip() and self.indent(nxt) > indent and rest[0] not in "\"'[{":
                text += " " + _strip_comment(nxt.strip())
                self.i += 1
            else:
                break
        return _scalar(text)

    def plain_value(self, text, indent):
        self.i += 1
        if not text:
            return None
        if text[0] in "\"'" and not self._closed(text):
            while self.i < len(self.lines) and not self._closed(text):
                text += " " + self.lines[self.i].strip()
                self.i += 1
        return _scalar(text)

    @staticmethod
    def _closed(text):
        q = text[0]
        body = text[1:]
        if q == "'":
            return len(re.sub(r"''", "", body)) != len(body) - 0 and body.replace("''", "").endswith("'") or \
                body.replace("''", "").endswith("'")
        i = 0
        while i < len(body):
            if body[i] == "\\":
                i += 2
                continue
            if body[i] == '"':
                return body[i + 1:].strip() == "" or body[i + 1:].lstrip().startswith("#")
            i += 1
        return False

    @staticmethod
    def _balanced(text):
        return text.count("[") + text.count("{") <= text.count("]") + text.count("}")

    def block_scalar(self, header, key_indent):
        style, chomp = header[0], ("-" if "-" in header else "+" if "+" in header else "")
        body = []
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if line.strip() and self.indent(line) <= key_indent:
                break
            body.append(line)
            self.i += 1
        content = [b for b in body if b.strip()]
        if not content:
            return ""
        step = min(self.indent(b) for b in content)
        lines = [b[step:] if b.strip() else "" for b in body]
        trailing = 0
        while lines and lines[-1] == "":
            lines.pop()
            trailing += 1
        if style == ">":
            text = ""
            for ln in lines:
                text += ("\n" if ln == "" else ("" if not text or text.endswith("\n") else " ") + ln)
        else:
            text = "\n".join(lines)
        if chomp == "-" or (not chomp and style == "|" and self.i >= len(self.lines) and body and body[-1] != ""):
            return text          # no final line break in the file: nothing to keep ('clip' needs one)
        if chomp == "+":
            return text + "\n" * max(trailing, 1)
        return text + "\n"


def load_yaml(text):
    try:
        import yaml
    except ImportError:
        return _Parser(text).parse()
    return yaml.safe_load(text)


def load_yaml_minimal(text):
    return _Parser(text).parse()


# ---------------------------------------------------------------- reading the atomics -------------------
def read_tests(atomics_dir):
    """Every test of every technique file, as plain dicts. Unreadable files are reported, not skipped silently."""
    tests, problems = [], []
    for path in sorted(Path(atomics_dir).glob("T*/T*.yaml")):
        try:
            document = load_yaml(path.read_text(encoding="utf-8"))
        except Exception as exc:
            problems.append(f"{path.name}: {type(exc).__name__}: {str(exc)[:100]}")
            continue
        for index, test in enumerate((document or {}).get("atomic_tests") or []):
            executor = test.get("executor") or {}
            tests.append({
                "technique": (document or {}).get("attack_technique") or path.stem,
                "index": index + 1,
                "name": str(test.get("name")),
                "guid": str(test.get("auto_generated_guid") or ""),
                "platforms": [str(p) for p in test.get("supported_platforms") or []],
                "executor": str(executor.get("name")),
                "elevation_required": bool(executor.get("elevation_required")),
                "command": executor.get("command") if isinstance(executor.get("command"), str) else "",
                "cleanup": executor.get("cleanup_command") if isinstance(executor.get("cleanup_command"), str) else "",
                "arguments": {str(k): (v or {}) for k, v in (test.get("input_arguments") or {}).items()},
                "dependencies": test.get("dependencies") or [],
            })
    return tests, problems


def resolve(command, arguments, overrides=None):
    """#{name} replaced by the override, else the declared default; an argument without a default stays and is reported."""
    overrides = overrides or {}
    missing = []

    def sub(match):
        name = match.group(1)
        if name in overrides:
            return str(overrides[name])
        default = (arguments.get(name) or {}).get("default")
        if default is None:
            missing.append(name)
            return match.group(0)
        return str(default)
    out = re.sub(r"#\{([^}]+)\}", sub, command or "")
    return out, missing


# Private working directory: every test runs with cwd and HOME inside it. The runner exports ATOMIC_WORK.
def redirect(command):
    """Point the usual shared locations at the private directory: a literal /tmp/ and ~ / $HOME become
    $ATOMIC_WORK/ and the private home (the runner sets HOME to $ATOMIC_WORK/home)."""
    command = re.sub(r"(?<![\w.$/-])/(?:var/)?tmp(?=/|\b)", "$ATOMIC_WORK", command)
    command = re.sub(r"(?<![\w$])~(?=/|\s|$)", "$HOME", command)
    return command


# ---------------------------------------------------------------- automatic screen ----------------------
NETWORK = re.compile(
    r"(?:^|[\s;|&(`'\"=/])(curl|wget|pip3?|pipx|apt(?:-get)?|yum|dnf|zypper|snap|npm|gem|go\s+(?:get|install)|git\s+(?:clone|pull|fetch)|"
    r"nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|tftp|telnet|nmap|masscan|ping6?|dig|nslookup|host|traceroute|tracepath|"
    r"openssl\s+s_client|tor|proxychains|python3?\s+-m\s+http\.server|php\s+-S|docker|podman|kubectl|aws|gcloud|az|mail|sendmail|"
    r"mutt|ssmtp|bash\s+-i|openvpn|wireguard|wg|ngrok|sslscan|hping3?|arp-scan|netstat\s+-r)(?=$|[\s;|&)`'\"])|"
    r"[a-z]+://|/dev/(?:tcp|udp)/", re.I)
DESTRUCTIVE = re.compile(
    r"(?:^|[\s;|&(`'\"=/])(shred|mkfs\S*|fdisk|parted|wipefs|userdel|useradd|usermod|groupadd|groupdel|adduser|deluser|passwd|chpasswd|"
    r"chsh|chattr|crontab|systemctl|service|init|telinit|iptables\S*|ip6tables|nft|ufw|firewall-cmd|kill|killall|pkill|pgrep|mount|umount|"
    r"insmod|rmmod|modprobe|reboot|shutdown|halt|poweroff|chown|chgrp|setcap|visudo|sudo|su|doas|pkexec|at|batch|sed\s+-i|"
    r"truncate|dd|mv|auditctl|setenforce|swapoff|swapon|ifconfig|ip\s+(?:link|addr|route|neigh)|sysctl|hostnamectl|hostname|date\s+-s|"
    r"timedatectl|logrotate|journalctl\s+--(?:vacuum|rotate)|rsyslogd|loginctl|nohup|setsid|disown|trap|unset\s+HISTFILE|ln|"
    r"chmod\s+-R|find\s+.*-(?:delete|exec)|xargs|tee|insserv|update-rc\.d|ldconfig|gcc|cc|make|tar|zip|unzip|gzip|gunzip|"
    r"python3?\s+-c|perl\s+-e|ruby\s+-e|awk\s+.*system|eval|exec|source|\.)(?=$|[\s;|&)`'\"])", re.I)
SYSTEM_PATH = re.compile(r"(?<![\w.-])(/etc/(?!(?:passwd|group|os-release|issue|hostname|lsb-release|machine-id|shells|resolv\.conf|hosts|"
                         r"fstab|login\.defs|nsswitch\.conf|environment|crontab|cron\.d|cron\.daily|ssh/sshd_config|"
                         r"timezone|localtime)\b)|/boot/|/root/|/usr/|/bin/|/sbin/|/lib|/opt/|/srv/|/dev/(?:sd|nvme|vd|loop|mem|kmem|port)|"
                         r"/proc/\d|/proc/sys|/sys/|/var/(?:log|spool|lib|www|run)|/home/(?!\$))")
PERSISTENCE = re.compile(r"(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.bash_login|\.bash_logout|authorized_keys|\.ssh\b|\.config/autostart|"
                         r"\.config/systemd|/etc/(?:cron|init|rc|profile|sudoers|systemd|pam|ld\.so|ssh/ssh_config|ssh/sshd)\S*|\.local/share)", re.I)
WRITE_REDIRECT = re.compile(r"(?<![0-9&<])>>?(?![ \t]*(?:/dev/null|&|\"?\$ATOMIC_WORK|\"?\$HOME))[ \t]*(\S+)")
RM = re.compile(r"(?:^|[\s;|&(`'\"])rm(?=[\s;|&)])([^;|&\n]*)")
SAFE_TARGET = re.compile(r"^[\"']?\$(?:ATOMIC_WORK|HOME)(?:/|[\"']|$)")
def unsafe_rm(text):
    """True when an rm names anything but a path under the private directory / private home (or uses --no-preserve-root)."""
    for m in RM.finditer(text):
        for token in m.group(1).split():
            if token == "--no-preserve-root":
                return True
            if token.startswith("-"):
                continue
            if not SAFE_TARGET.match(token):
                return True
    return False


EXCLUSION_ORDER = ("platform_not_linux", "manual_or_non_shell_executor", "elevation_required", "uses_sudo_or_privilege",
                   "has_dependencies", "unresolved_input_argument", "network_or_download", "destructive_or_system_change")


def screen(test, overrides=None, waive=()):
    """Automatic screen of one test: (reasons, resolved command, resolved cleanup). Empty reasons = a survivor."""
    reasons = []
    if "linux" not in test["platforms"]:
        return ["platform_not_linux"], "", ""
    if test["executor"] not in ("sh", "bash"):
        reasons.append("manual_or_non_shell_executor")
    if test["elevation_required"]:
        reasons.append("elevation_required")
    command, missing = resolve(test["command"], test["arguments"], overrides)
    cleanup, missing_c = resolve(test["cleanup"], test["arguments"], overrides)
    command, cleanup = redirect(command), redirect(cleanup)
    text = command + "\n" + cleanup
    if re.search(r"(?:^|[\s;|&(`])(sudo|su|doas|pkexec)(?=$|[\s;|&)`])", text):
        reasons.append("uses_sudo_or_privilege")
    if test["dependencies"]:
        reasons.append("has_dependencies")
    if missing or missing_c:
        reasons.append("unresolved_input_argument")
    if NETWORK.search(text):
        reasons.append("network_or_download")
    keyword_text = re.sub(r"/etc/(?:passwd|group)\b", "/etc/ACCOUNTS", text)       # reading the account files is in scope
    if DESTRUCTIVE.search(keyword_text) or SYSTEM_PATH.search(text) or PERSISTENCE.search(text) or WRITE_REDIRECT.search(text) \
            or unsafe_rm(text):
        reasons.append("destructive_or_system_change")
    # A hand-reviewed entry may waive ONLY this keyword screen (never elevation, sudo, dependencies or network).
    if "destructive_or_system_change" in waive:
        reasons = [r for r in reasons if r != "destructive_or_system_change"]
    return reasons, command, cleanup


def digest(command, cleanup):
    return hashlib.sha256((command + "\0" + cleanup).encode("utf-8")).hexdigest()


def survey(tests):
    counts = {"tests_total": len(tests), "linux_tests": 0, "by_primary_exclusion": {}, "also_flagged": {}, "survivors": 0}
    rows = []
    for test in tests:
        reasons, command, cleanup = screen(test)
        if "linux" in test["platforms"]:
            counts["linux_tests"] += 1
        primary = next((r for r in EXCLUSION_ORDER if r in reasons), None)
        for r in reasons:
            counts["also_flagged"][r] = counts["also_flagged"].get(r, 0) + 1
        if "linux" in test["platforms"]:
            if primary:
                counts["by_primary_exclusion"][primary] = counts["by_primary_exclusion"].get(primary, 0) + 1
            else:
                counts["survivors"] += 1
            rows.append({"technique": test["technique"], "index": test["index"], "name": test["name"], "guid": test["guid"],
                         "reasons": reasons, "primary": primary})
    return counts, rows


# ---------------------------------------------------------------- the allow-list ------------------------
def load_allowlist(path=ALLOWLIST):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["tests"]


def build_plan(tests, allow):
    """The allow-listed tests resolved to the exact commands, plus what was dropped and why. A test that is
    missing, whose command changed since review, or that fails the automatic screen is dropped (never run)."""
    by_guid = {t["guid"]: t for t in tests}
    plan, dropped = [], []
    for entry in allow:
        test = by_guid.get(entry["guid"])
        if test is None:
            dropped.append({"guid": entry["guid"], "why": "not in this atomics checkout"})
            continue
        reasons, command, cleanup = screen(test, entry.get("overrides"), entry.get("waive", ()))
        if reasons:
            dropped.append({"guid": entry["guid"], "technique": test["technique"], "name": test["name"], "why": "screen: " + ",".join(reasons)})
            continue
        if entry.get("sha256") != digest(command, cleanup):
            dropped.append({"guid": entry["guid"], "technique": test["technique"], "name": test["name"],
                            "why": "command differs from the reviewed one (sha256 " + digest(command, cleanup)[:12] + ")"})
            continue
        plan.append({"id": f"{test['technique']}-{test['index']}", "technique": test["technique"], "name": test["name"], "guid": test["guid"],
                     "executor": test["executor"], "setup": entry.get("setup", ""), "command": command, "cleanup": cleanup, "timeout_s": int(entry.get("timeout_s", 30)),
                     "reason": entry.get("reason", ""), "expect_rules": entry.get("expect_rules", [])})
    return plan, dropped


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--atomics", required=True)
    p.add_argument("--survey", metavar="OUT")
    p.add_argument("--plan", metavar="OUT")
    p.add_argument("--list", action="store_true")
    p.add_argument("--allowlist", default=str(ALLOWLIST))
    args = p.parse_args(argv)
    tests, problems = read_tests(args.atomics)
    if problems:
        print("unreadable files:", *problems, sep="\n  ", file=sys.stderr)
    if args.survey:
        counts, rows = survey(tests)
        counts["unreadable_files"] = problems
        Path(args.survey).write_text(json.dumps({"counts": counts, "rows": rows}, indent=1) + "\n", encoding="utf-8")
        print(json.dumps(counts, indent=1))
    if args.plan or args.list:
        plan, dropped = build_plan(tests, load_allowlist(args.allowlist))
        if args.plan:
            Path(args.plan).write_text(json.dumps({"tests": plan, "dropped": dropped}, indent=1) + "\n", encoding="utf-8")
        if args.list:
            for t in plan:
                print(f"== {t['id']}  {t['name']}  (timeout {t['timeout_s']} s)\n   why: {t['reason']}")
                print("   command:\n" + "\n".join("      " + ln for ln in t["command"].rstrip().splitlines()))
                if t["cleanup"].strip():
                    print("   cleanup:\n" + "\n".join("      " + ln for ln in t["cleanup"].rstrip().splitlines()))
            print(f"{len(plan)} tests on the allow-list, {len(dropped)} dropped")
            for d in dropped:
                print("   dropped:", d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
