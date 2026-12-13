"""Command-line capture: masking, bounds and the owner switch (13 Dec 2026).

The arguments of a program being started are evidence that may carry secrets (a password after -p, a
token in a URL, a key in an environment assignment). They are captured by the root sensor only because
the owner approved it on condition that secrets are masked BEFORE anything is stored, logged or sent to
the monitor. This module is that mask. It is applied by the sensor's decoder (ebpf/daemon.py) before a
record exists outside the kernel ring, and again by security.events.normalize, so a record from any
other source is judged the same way. Masking is idempotent: a masked line masks to itself.

What is masked (each replaced by MASK, the name or flag kept):
  * the value after -p, --password, --passwd, --passphrase, --pass, --token, --secret, --key,
    --api-key, --access-key, --credential(s), --bearer, --auth and similar flags, as `--flag value`
    or `--flag=value`; `-p` is masked unless the program is one where -p is not a secret (mkdir, ssh,
    cp ...), and `-pVALUE` for the mysql family; the password of curl -u user:password
  * NAME=value where NAME looks like a secret (password, secret, token, key, credential, auth ...),
    also inside a longer argument such as `sh -c 'DB_PASSWORD=x cmd'`
  * credentials in URLs (`scheme://user:password@host`, `scheme://token@host`)
  * Authorization / Bearer / Basic header values
  * long high-entropy strings (24+ characters of a base64, hex or token alphabet), which also covers
    pasted keys and encoded payloads; paths and plain words are left alone

What it does NOT catch (stated, not hidden): a short or ordinary-looking secret with no flag, name or
URL around it (`mytool hunter2`); a secret in a program's standard input, environment or a file it
reads; a secret split across arguments; a secret in an argument past the sixth or beyond 256 bytes
(those bytes are never captured at all); high-entropy strings shorter than 24 characters or that
start with '/'; and a secret behind a flag this list does not know. The text that remains is still
untrusted evidence: it is bounded, printable and never interpreted.

Owner switch: `capture_command_lines` in `~/.linxai/monitor.json` (the monitor, security.settings) and in the
root sensor configuration /etc/linxai/broker.json (security.sensor). Either one set to false turns
capture off for what that side stores; the sensor's setting also stops the kernel copy.
"""
import math
import os
import re

MASK = "<masked>"
MAX_ARGS = 8                    # arguments kept
MAX_ARG = 256                   # characters of one argument kept
MAX_TOTAL = 1024                # characters of all arguments kept
PROC_LIMIT = 4096               # bytes read from /proc/<pid>/cmdline

# -p is a password flag for many tools and an ordinary option for these: not masked for them.
P_NOT_SECRET = frozenset({"mkdir", "cp", "mv", "install", "ln", "ssh", "scp", "sftp", "rsync", "ls", "tar", "nc", "ncat", "netcat",
                          "ping", "ping6", "pgrep", "pkill", "ps", "ss", "netstat", "lsof", "touch", "chmod", "chown", "grep",
                          "egrep", "fgrep", "sort", "uniq", "diff", "find", "xargs", "head", "tail", "id", "dirname", "readlink",
                          "pip", "pip3", "git", "docker", "podman", "kubectl", "systemctl", "journalctl", "du", "df", "curl", "wget"})
MYSQL = frozenset({"mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlcheck", "mariadb", "mariadb-dump", "mariadb-admin"})

_SECRET_FLAG = re.compile(r"(password|passwd|passphrase|(^|-)pass($|-)|(^|-)pw($|-)|(^|-)pwd($|-)|secret|token|credential|bearer|"
                          r"apikey|api-key|(^|-)key$|^auth($|orization)|auth-key|access-key)")
_SECRET_NAME = re.compile(r"(pass|pwd|secret|token|credential|bearer|auth|private|apikey|api[-_.]key|access[-_.]key|(^|[-_.])key([-_.]|$)|key$)", re.I)
_FLAG_EQ = re.compile(r"^(--?[A-Za-z][A-Za-z0-9_.-]*)=(.*)$", re.S)
_ASSIGN = re.compile(r"(?P<name>(?<![\w.-])[A-Za-z_][A-Za-z0-9_.-]*)=(?P<value>\"[^\"]*\"|'[^']*'|[^\s\"';&|<>]+)")
_LONG_FLAG = re.compile(r"(?P<flag>(?<![\w-])--[A-Za-z][A-Za-z0-9_-]*)(?P<gap>\s+)(?P<value>\"[^\"]*\"|'[^']*'|[^\s\"';&|<>-][^\s\"';&|<>]*)")
_URL_PASSWORD = re.compile(r"(?P<head>[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@'\"]*):(?P<secret>[^/\s@'\"]*)@")
_URL_TOKEN = re.compile(r"(?P<head>[A-Za-z][A-Za-z0-9+.-]*://)(?P<secret>[^/\s:@'\"]{8,})@")
_HEADER = re.compile(r"(?i)(?P<head>\b(?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token)(?P<sep>\s*[:=]\s*)(?P<scheme>(?:bearer|basic|token)\s+)?(?P<secret>[^\s'\"]+)")
_BEARER = re.compile(r"(?i)(?P<head>\b(?:bearer|basic)\s+)(?P<secret>[A-Za-z0-9._~+/=-]{8,})")
_MYSQL_P = re.compile(r"(?P<head>\b(?:mysql|mysqldump|mysqladmin|mariadb)\w*\b[^|;&\n]*?\s)-p(?P<secret>[^\s'\"]+)")
# openssl: `-k SECRET` (enc, legacy) and `-pass|-passin|-passout|-password pass:SECRET` (env:, file:, fd: and stdin name
# where the secret is, not the secret, and are kept). The value may also be written `-pass=pass:SECRET` by wrappers.
_OPENSSL_PASS_FLAGS = frozenset({"-pass", "-passin", "-passout", "-password", "-passwd"})
_OPENSSL_PASS = re.compile(r"(?P<head>(?<![\w-])-(?:pass|passin|passout|password)(?:\s+|=))(?P<value>[\"']?pass:)(?P<secret>[^\s\"';&|<>]+)")
_OPENSSL_K = re.compile(r"(?P<head>\bopenssl\b[^|;&\n]*?\s-k\s+)(?P<secret>\"[^\"]*\"|'[^']*'|[^\s\"';&|<>]+)")
_CANDIDATE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def entropy(text):
    """Shannon entropy in bits per character."""
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _secret_flag(flag):
    return bool(_SECRET_FLAG.search(flag.lstrip("-").lower().replace("_", "-")))


def _high_entropy(match):
    token = match.group(0)
    if token.startswith(("/", "./", "~")) or token.count("/") >= 2 and token == token.lower():
        return token                                           # a path
    classes = sum(bool(re.search(pattern, token)) for pattern in ("[a-z]", "[A-Z]", "[0-9]"))
    if classes < 2 or entropy(token) < 3.5:
        return token                                           # plain words and ordinary identifiers
    return MASK


def mask_text(text):
    """Mask secrets inside one piece of text (one argument, or a whole command line)."""
    text = _URL_PASSWORD.sub(lambda m: f"{m['head']}:{MASK}@", text)
    text = _URL_TOKEN.sub(lambda m: f"{m['head']}{MASK}@", text)
    text = _HEADER.sub(lambda m: f"{m['head']}{m['sep']}{m['scheme'] or ''}{MASK}", text)
    text = _BEARER.sub(lambda m: f"{m['head']}{MASK}", text)
    text = _OPENSSL_PASS.sub(lambda m: f"{m['head']}{m['value']}{MASK}", text)
    text = _OPENSSL_K.sub(lambda m: f"{m['head']}{MASK}", text)
    text = _MYSQL_P.sub(lambda m: f"{m['head']}-p{MASK}", text)
    text = _ASSIGN.sub(lambda m: f"{m['name']}={MASK}" if _SECRET_NAME.search(m["name"]) else m.group(0), text)
    text = _LONG_FLAG.sub(lambda m: f"{m['flag']}{m['gap']}{MASK}" if _secret_flag(m["flag"]) else m.group(0), text)
    return _CANDIDATE.sub(_high_entropy, text)


def _printable(text):
    return "".join(ch if ch.isprintable() else (f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}") for ch in text)


def mask_argv(args, exe=None):
    """(masked arguments, truncated) for an argument vector of text. Bounded to MAX_ARGS arguments of
    MAX_ARG characters and MAX_TOTAL characters in all; control characters are written as \\xNN."""
    program = os.path.basename(exe or "")
    if args and not program:
        program = os.path.basename(str(args[0]))
    program = os.path.basename(program)
    out, skip, truncated = [], None, len(args) > MAX_ARGS
    for index, raw in enumerate(list(args)[:MAX_ARGS]):
        token = str(raw)
        if skip == "value":
            skip = None
            out.append(MASK if token != MASK else token)
            continue
        if skip == "openssl_pass":
            skip = None
            out.append(f"pass:{MASK}" if token.startswith("pass:") and token != f"pass:{MASK}" else token)
            continue
        if skip == "colon":
            skip = None
            user, colon, _ = token.partition(":")
            out.append(f"{user}:{MASK}" if colon or token == MASK else token)
            continue
        if program == "openssl" and token == "-k" and index + 1 < len(args):
            out.append(token)
            skip = "value"
            continue
        if program == "openssl" and token in _OPENSSL_PASS_FLAGS and index + 1 < len(args):
            out.append(token)
            skip = "openssl_pass"
            continue
        pair = _FLAG_EQ.match(token) if token.startswith("-") else None
        if pair and (_secret_flag(pair[1]) or (pair[1] == "-p" and program not in P_NOT_SECRET)):
            out.append(f"{pair[1]}={MASK}")
        elif pair and program == "curl" and pair[1] in {"--user", "--proxy-user"}:
            user, colon, _ = pair[2].partition(":")
            out.append(f"{pair[1]}={user}:{MASK}" if colon else mask_text(token))
        elif token in {"-p"} and program not in P_NOT_SECRET and index + 1 < len(args) and not str(args[index + 1]).startswith("-"):
            out.append(token)
            skip = "value"
        elif token.startswith("-p") and len(token) > 2 and program in MYSQL:
            out.append("-p" + MASK)
        elif token.startswith("--") and "=" not in token and _secret_flag(token) and index + 1 < len(args) \
                and not str(args[index + 1]).startswith("-"):
            out.append(token)
            skip = "value"
        elif token in {"-u", "--user", "--proxy-user", "-U"} and program == "curl" and index + 1 < len(args):
            out.append(token)
            skip = "colon"
        else:
            out.append(mask_text(token))
    kept, total = [], 0
    for token in out:
        token = _printable(token)
        if len(token) > MAX_ARG:
            token, truncated = token[:MAX_ARG], True
        if total + len(token) > MAX_TOTAL:
            token, truncated = token[:max(0, MAX_TOTAL - total)], True
        total += len(token)
        kept.append(token)
        if total >= MAX_TOTAL:
            truncated = truncated or len(kept) < len(out)
            break
    return kept, truncated


def from_proc(raw):
    """Argument texts from the bytes of /proc/<pid>/cmdline (NUL separated)."""
    if not isinstance(raw, (bytes, bytearray)):
        return []
    parts = bytes(raw[:PROC_LIMIT]).split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    return [part.decode("utf-8", "replace") for part in parts[:MAX_ARGS + 1]]


def proc_cmdline(pid, event, proc_root="/proc", hz=None):
    """Arguments of a still-running process read as root from /proc/<pid>/cmdline, or None. Used only as
    a supplement (the kernel copy was cut, or the probe is not loaded); the result is marked "proc".
    It is accepted only when the process is the one that was observed (start time) and its first
    argument names the same program as the exec: a failed exec leaves the old program's command line."""
    from .lineage import _stat, same_process
    try:
        info = _stat(proc_root, pid)
        if not same_process(event, info["start_ticks"], hz or os.sysconf("SC_CLK_TCK")):
            return None
        with open(f"{proc_root}/{pid}/cmdline", "rb") as stream:
            args = from_proc(stream.read(PROC_LIMIT))
    except (OSError, ValueError, IndexError, AttributeError):
        return None
    wanted = os.path.basename(str(event.get("filename") or event.get("path") or ""))
    if not args or not wanted or os.path.basename(args[0].split(" ", 1)[0]) != wanted and os.path.basename(args[0]) != wanted:
        return None
    return args
