"""Saved servers for the Windows console: %APPDATA%\\LINxAI\\servers.json.

Holds addresses, user names and the path of a private key file. No secret is ever stored here:
no password field exists, and a record that carries one is refused, not trimmed. Everything read
from the file is untrusted (the file can be edited by anything running as the Windows user), so it
is validated again on load and every record that fails is skipped with a reason, not used.
"""
import json
import os
from pathlib import Path
import re
import tempfile

VERSION = 1
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}\Z")
USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\Z")                       # a Linux account name; never starts with "-"
HOST = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z")
IPV6 = re.compile(r"[0-9A-Fa-f:.]{2,45}\Z")
SOURCE = re.compile(r"/[A-Za-z0-9_./-]{1,240}\Z")
FIELDS = {"name", "host", "port", "user", "key", "source_dir"}
SECRET_WORDS = ("password", "passwd", "passphrase", "secret", "token", "pin")


class ServerError(ValueError):
    """A server record that cannot be used. The text says what to fix, in words."""


def data_dir():
    base = os.environ.get("APPDATA")
    return Path(base) / "LINxAI" if base else Path.home() / ".linxai-console"


def servers_path():
    return data_dir() / "servers.json"


def known_hosts_path():
    return data_dir() / "known_hosts"


def validate(record):
    """Return a clean copy of one server record or raise ServerError."""
    if not isinstance(record, dict):
        raise ServerError("A server entry must be an object.")
    for key in record:
        if any(word in str(key).lower() for word in SECRET_WORDS):
            raise ServerError("A server entry must not hold a password or other secret. LINxAI never stores one; "
                              "sign in with an SSH key.")
    unknown = set(record) - FIELDS
    if unknown:
        raise ServerError("Unknown field: " + ", ".join(sorted(str(item)[:24] for item in unknown)))
    name = record.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        raise ServerError("Name: 1 to 48 letters, digits, spaces, dots, dashes or underscores.")
    host = record.get("host")
    if not isinstance(host, str) or not (HOST.match(host) and len(host) <= 253 or (":" in host and IPV6.match(host))):
        raise ServerError("Address: a host name or IP address (no spaces, no user name, no port).")
    if host.startswith("-"):
        raise ServerError("Address must not start with a dash.")
    port = record.get("port", 22)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ServerError("Port: a number from 1 to 65535.")
    user = record.get("user")
    if not isinstance(user, str) or not USER.match(user):
        raise ServerError("User: the Linux account name (lowercase letters, digits, dot, dash or underscore).")
    key = record.get("key")
    if not isinstance(key, str) or not key or len(key) > 400 or any(ord(ch) < 32 for ch in key):
        raise ServerError("Key file: the path of your private SSH key (for example C:\\Users\\you\\.ssh\\id_ed25519).")
    if key.endswith(".pub"):
        raise ServerError("Key file: choose the private key, not the .pub file.")
    result = {"name": name, "host": host, "port": port, "user": user, "key": key}
    source = record.get("source_dir")
    if source not in (None, ""):
        if not isinstance(source, str) or not SOURCE.match(source) or ".." in source.split("/"):
            raise ServerError("LINxAI folder on the server: an absolute path such as /opt/linxai, or leave it empty.")
        result["source_dir"] = source
    return result


def load(path=None):
    """(servers, problems): valid records in file order and one sentence per record that was skipped."""
    path = Path(path or servers_path())
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return [], []
    except OSError as exc:
        return [], [f"The servers file could not be read ({type(exc).__name__})."]
    try:
        if len(raw) > 262144:
            raise ValueError("too large")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("version") != VERSION or not isinstance(data.get("servers"), list):
            raise ValueError("wrong shape")
    except (ValueError, UnicodeDecodeError):
        return [], ["The servers file is damaged or from another version, so none of it was used."]
    servers, problems, seen = [], [], set()
    for index, record in enumerate(data["servers"][:200], 1):
        try:
            record = validate(record)
            if record["name"].lower() in seen:
                raise ServerError("Two servers have the same name.")
        except ServerError as exc:
            problems.append(f"Entry {index} was skipped: {exc}")
            continue
        seen.add(record["name"].lower())
        servers.append(record)
    return servers, problems


def save(servers, path=None):
    """Write atomically. The records are validated first, so a bad one never reaches the disk."""
    path = Path(path or servers_path())
    clean, seen = [], set()
    for record in servers:
        record = validate(record)
        if record["name"].lower() in seen:
            raise ServerError("Two servers have the same name.")
        seen.add(record["name"].lower())
        clean.append(record)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix="servers-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump({"version": VERSION, "servers": clean}, stream, indent=2)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return clean
