"""Automatic, time-limited blocking of one inbound source address that is brute-forcing SSH.

The decision is made here, inside the root policy daemon, from sign-in lines the journal
already holds. The model takes no part, the desktop window and the agent are not needed, and a
policy that nobody has switched on does nothing at all.

Authority comes from ONE root-owned file, /etc/linxai/autopolicy.json (mode 0600, strictly
validated, unknown keys rejected), written only by the typed administrator action
response.autopolicy.set. Every number is capped again here, whatever the file or the action
says. /etc/linxai/autopolicy.off is an out-of-band off switch: while it exists nothing is
counted or blocked and every block is removed within a second, with no restart.

Scope of this milestone: inbound TCP port 22, IPv4 sources only. It does not close sessions that
are already open, and it is not protection against a distributed attack from many addresses.
"""
from collections import deque
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import threading
import time
from uuid import uuid4

from . import authlog

from operations.autopolicy_contracts import (BLOCK_S, MAX_ALLOW, MAX_BLOCKS, MAX_DAYS, MAX_PER_HOUR, PORT, THRESHOLD, WINDOW_S,
                                             PolicyError, _int, canonical_ipv4, validate_allow, validate_set_parameters)

POLICY_PATH = "/etc/linxai/autopolicy.json"
OFF_PATH = "/etc/linxai/autopolicy.off"
SCHEMA = 1
RECENT_LOGIN_S = 24 * 3600
OFF_CHECK_S = 1.0               # the off switch and the file are read at least this often (required: 5 s)
FILE_LIMIT = 16384

REQUIRED = frozenset({"schema", "enabled", "version", "issued", "expires", "threshold", "window_s", "block_s", "allow"})
OPTIONAL = frozenset({"max_blocks", "max_per_hour", "port"})


@dataclass(frozen=True)
class Policy:
    enabled: bool
    version: int
    issued: int
    expires: int
    threshold: int
    window_s: int
    block_s: int
    allow: tuple
    max_blocks: int = MAX_BLOCKS
    max_per_hour: int = MAX_PER_HOUR
    port: int = PORT

    def summary(self):
        return {"enabled": self.enabled, "version": self.version, "issued_wall": self.issued, "expires_wall": self.expires,
                "threshold": self.threshold, "window_s": self.window_s, "block_s": self.block_s,
                "max_blocks": self.max_blocks, "max_per_hour": self.max_per_hour, "port": self.port,
                "allow": list(self.allow)}


def policy_from_document(document, *, now):
    """Strict validation of the file. Raises PolicyError; never repairs, never ignores a key."""
    if not isinstance(document, dict):
        raise PolicyError("policy must be an object")
    keys = set(document)
    if not REQUIRED <= keys or keys - REQUIRED - OPTIONAL:
        raise PolicyError("policy has missing or unknown keys")
    if type(document["schema"]) is not int or document["schema"] != SCHEMA:
        raise PolicyError("unsupported policy schema")
    if type(document["enabled"]) is not bool:
        raise PolicyError("enabled must be true or false")
    version = _int(document["version"], 1, 2 ** 31, "version")
    issued = _int(document["issued"], 0, 2 ** 40, "issued")
    expires = _int(document["expires"], 0, 2 ** 40, "expires")
    if expires <= issued or expires - issued > MAX_DAYS * 86400:
        raise PolicyError(f"the policy must expire within {MAX_DAYS} days of being issued")
    if issued > now + 300:
        raise PolicyError("issued is in the future")
    policy = Policy(document["enabled"], version, issued, expires,
                    _int(document["threshold"], THRESHOLD[0], THRESHOLD[1], "threshold"),
                    _int(document["window_s"], WINDOW_S[0], WINDOW_S[1], "window_s"),
                    _int(document["block_s"], BLOCK_S[0], BLOCK_S[1], "block_s"),
                    validate_allow(document["allow"]),
                    _int(document.get("max_blocks", MAX_BLOCKS), 1, MAX_BLOCKS, "max_blocks"),
                    _int(document.get("max_per_hour", MAX_PER_HOUR), 1, MAX_PER_HOUR, "max_per_hour"))
    if "port" in document and (type(document["port"]) is not int or document["port"] != PORT):
        raise PolicyError("only port 22 is supported")
    return policy


def document_from_policy(policy):
    return {"schema": SCHEMA, "enabled": policy.enabled, "version": policy.version, "issued": policy.issued,
            "expires": policy.expires, "threshold": policy.threshold, "window_s": policy.window_s,
            "block_s": policy.block_s, "allow": list(policy.allow), "max_blocks": policy.max_blocks,
            "max_per_hour": policy.max_per_hour, "port": policy.port}


def default_secure(path, info):
    """Root-owned, private, singly linked regular file in a root-controlled directory chain."""
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1:
        raise PermissionError("autopolicy file must be a private root-owned regular file")
    from operations.supervised import SupervisedLinuxAdapter
    SupervisedLinuxAdapter()._directories(Path(path).parent, 0)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def read_document(path, secure=default_secure):
    """The parsed file, or None when it does not exist. Opened without following links."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        secure(path, info)
        data = os.read(fd, FILE_LIMIT + 1)
    finally:
        os.close(fd)
    if len(data) > FILE_LIMIT:
        raise PolicyError("policy file is too large")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite number")))


def write_document(path, document, secure_dir=None):
    """Atomic replace with mode 0600. The directory must already be root-controlled."""
    path = str(path)
    parent = os.path.dirname(path) or "."
    if secure_dir is not None:
        secure_dir(parent)
    data = (json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    temp = path + ".new"
    try:
        os.unlink(temp)
    except FileNotFoundError:
        pass
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)
    if hasattr(os, "O_DIRECTORY"):
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def secure_directory(parent):
    from operations.supervised import SupervisedLinuxAdapter
    SupervisedLinuxAdapter()._directories(Path(parent), 0)


# ---- what is true about this machine ------------------------------------------------------
def parse_fib_trie_local(text):
    """Addresses configured on this machine, from /proc/net/fib_trie."""
    found, last = set(), None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("|--"):
            last = line[3:].strip()
        elif line == "/32 host LOCAL" and last:
            try:
                found.add(str(ipaddress.IPv4Address(last)))
            except ValueError:
                pass
    return found


def parse_route_gateways(text):
    """Default gateways, from /proc/net/route (little-endian hex fields)."""
    found = set()
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 4 and fields[1] == "00000000":
            try:
                if int(fields[3], 16) & 2:                     # RTF_GATEWAY
                    found.add(socket.inet_ntoa(struct.pack("<I", int(fields[2], 16))))
            except (ValueError, struct.error):
                pass
    return found


def parse_established_peers(text, port, *, v6=False):
    """Remote IPv4 addresses with an established TCP connection to local `port`."""
    found = set()
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "01":
            continue
        try:
            local_port = int(fields[1].rsplit(":", 1)[1], 16)
            remote = fields[2].rsplit(":", 1)[0]
            if local_port != port:
                continue
            if v6:
                if len(remote) != 32 or remote[:24].upper() != "0000000000000000FFFF0000":
                    continue
                remote = remote[24:]
            elif len(remote) != 8:
                continue
            found.add(socket.inet_ntoa(struct.pack("<I", int(remote, 16))))
        except (ValueError, IndexError, struct.error):
            continue
    return found


class HostFacts:
    """Reads the machine's own state. Anything unreadable raises, and the decision then fails closed."""
    def __init__(self, read=None):
        self.read = read or (lambda path: Path(path).read_text(errors="replace")[:4194304])

    def local_addresses(self):
        return parse_fib_trie_local(self.read("/proc/net/fib_trie"))

    def gateways(self):
        return parse_route_gateways(self.read("/proc/net/route"))

    def open_sessions(self, port):
        found = parse_established_peers(self.read("/proc/net/tcp"), port)
        try:
            found |= parse_established_peers(self.read("/proc/net/tcp6"), port, v6=True)
        except FileNotFoundError:
            pass
        return found


# ---- the engine --------------------------------------------------------------------------
class AutoBlocker:
    """Counts SSH failures per source while the policy is on, and blocks within the caps.

    `loader` provides .request(), .state, .reason and .kernel (see security.ingress). Time comes from
    `clock` (monotonic) and `wall`; both are injectable for tests."""
    RECENT = 32
    LIMITED_NOTE_S = 600.0

    def __init__(self, *, loader, audit, owner_uid, policy_path=POLICY_PATH, off_path=OFF_PATH, host=None,
                 clock=time.monotonic, wall=time.time, secure=default_secure, secure_dir=secure_directory,
                 reader_factory=authlog.JournalReader, log=print):
        self.loader, self.audit, self.owner_uid = loader, audit, owner_uid
        self.policy_path, self.off_path = str(policy_path), str(off_path)
        self.host = host or HostFacts()
        self.clock, self.wall, self.secure, self.secure_dir, self.log = clock, wall, secure, secure_dir, log
        self.reader_factory = reader_factory
        self.reader = None
        self.queue = deque(maxlen=20000)
        self.window = authlog.FailureWindow(WINDOW_S[2])
        self.accepted = {}                      # address -> wall time of its latest accepted sign-in
        self.blocks = {}                        # address -> block record (see _install)
        self.block_times = deque()              # monotonic times of new blocks, for the hourly cap
        self.recent = deque(maxlen=self.RECENT)
        self.noted = {}                         # (address, reason) -> monotonic time of the last record
        self.deferred = {}                      # address -> monotonic time before which it is not decided again
        self.policy = None
        self.state, self.reason = "off", "no policy file"
        self.version = 0
        self.next_check = 0.0
        self.sequence = 0
        self.lock = threading.RLock()
        self.counters = {"counted": 0, "blocks": 0, "expired": 0, "skipped": 0, "capped": 0, "refused": 0,
                         "dropped_events": 0, "audit_failures": 0, "install_failures": 0}

    # -- records ------------------------------------------------------------------------------
    def _record(self, status, level, operation_id=None, **details):
        """One audit record with structured fields only: addresses, counts, windows, versions.
        Never a journal line and never a user name."""
        record = {"operation_id": operation_id or str(uuid4()), "phase": "autoblock", "status": status,
                  "fingerprint": "", "level": level, "details": details}
        try:
            self.audit.append(record)
            return True
        except Exception:
            self.counters["audit_failures"] += 1
            return False

    def _card(self, kind, address="", **fields):
        entry = {"kind": kind, "address": address, "wall": int(self.wall())}
        entry.update(fields)
        self.recent.append(entry)

    def _limited(self, address, reason, interval=None):
        """True when this (address, reason) was already recorded recently; keeps a noisy but
        legitimate source from filling the ledger."""
        now = self.clock()
        key = (address, reason)
        last = self.noted.get(key)
        if last is not None and now - last < (interval or self.LIMITED_NOTE_S):
            return True
        if len(self.noted) >= 512:
            for stale in [k for k, t in self.noted.items() if now - t >= (interval or self.LIMITED_NOTE_S)] or list(self.noted)[:128]:
                self.noted.pop(stale, None)
        self.noted[key] = now
        return False

    # -- the policy file and the off switch ------------------------------------------------------
    def _read_state(self, wall_now):
        """(state, reason, policy) from the files, never raising."""
        try:
            if os.path.lexists(self.off_path):
                return "off_switch", "the off switch file exists", None
        except OSError:
            return "invalid", "the off switch could not be checked", None
        try:
            document = read_document(self.policy_path, self.secure)
        except (PolicyError, ValueError, PermissionError, OSError) as exc:
            return "invalid", f"policy file refused ({type(exc).__name__})", None
        if document is None:
            return "off", "no policy file", None
        try:
            policy = policy_from_document(document, now=wall_now)
        except PolicyError as exc:
            return "invalid", f"policy file refused: {str(exc)[:120]}", None
        if not policy.enabled:
            return "disabled", "the policy is switched off", policy
        if wall_now >= policy.expires:
            return "expired", "the policy has expired", policy
        return "active", "", policy

    def refresh(self, force=False):
        """Re-read the files (at most once per OFF_CHECK_S unless forced) and apply a change."""
        now = self.clock()
        if not force and now < self.next_check:
            return
        self.next_check = now + OFF_CHECK_S
        state, reason, policy = self._read_state(self.wall())
        previous = self.state
        with self.lock:
            self.policy = policy if state in {"active", "disabled", "expired"} else None
            if policy is not None:
                self.version = policy.version
            if state == "active":
                self.window.set_window(policy.window_s)
            self.state, self.reason = state, reason
            if state != previous:
                self._transition(previous, state, reason)

    def _transition(self, previous, state, reason):
        level = "info" if state in {"active", "disabled", "off"} else "warning"
        self._record("policy_state", level, state=state, previous=previous, reason=reason[:160], policy_version=self.version)
        self._card("policy", state=state)
        if state == "active":
            self.window.clear()
            self.accepted.clear()
            self._start_reader()
        else:
            self._stop_reader()
            self.window.clear()
            self.queue.clear()
            if self.blocks:
                self._clear_all("off_switch" if state == "off_switch" else f"policy_{state}")

    def _start_reader(self):
        if self.reader is None:
            self.reader = self.reader_factory(self._enqueue)
        self.reader.start()

    def _stop_reader(self):
        if self.reader is not None:
            try:
                self.reader.stop()
            except Exception:
                pass

    def _enqueue(self, kind, address, port, realtime):
        if len(self.queue) == self.queue.maxlen:
            self.counters["dropped_events"] += 1
        self.queue.append((kind, address, port, realtime, self.clock(), self.wall()))

    # -- the periodic pass ---------------------------------------------------------------------
    def tick(self):
        self.refresh()
        if self.state != "active":
            return
        self.loader.request()
        with self.lock:
            wall_now, now = self.wall(), self.clock()
            while self.queue:
                kind, address, port, realtime, arrived, arrived_wall = self.queue.popleft()
                if kind == authlog.ACCEPTED:
                    self._note_accepted(address, realtime if realtime is not None else arrived_wall)
                    continue
                self.counters["counted"] += 1
                count = self.window.add(address, port, kind, arrived)
                if count >= self.policy.threshold:
                    self._consider(address, count, wall_now, now)
            self._reap()

    def _note_accepted(self, address, when):
        if len(self.accepted) >= 4096 and address not in self.accepted:
            del self.accepted[min(self.accepted, key=self.accepted.get)]
        if when > self.accepted.get(address, 0):
            self.accepted[address] = when

    def _never_block(self, address, wall_now):
        """Why this source must not be blocked, or "" when it may be. Fails closed: when the machine's
        own state cannot be read the answer is a refusal."""
        parsed = ipaddress.IPv4Address(address)
        if parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast or address == "255.255.255.255":
            return "loopback_or_special"
        if address in self.policy.allow:
            return "allow_list"
        try:
            if address in self.host.local_addresses():
                return "local_address"
            if address in self.host.gateways():
                return "default_gateway"
            if address in self.host.open_sessions(self.policy.port):
                return "open_session"
        except Exception:
            return "host_state_unreadable"
        if wall_now - self.accepted.get(address, 0) < RECENT_LOGIN_S:
            return "recent_login"
        return ""

    def _consider(self, address, failures, wall_now, now):
        kernel = self.loader.kernel
        if address in self.blocks or now < self.deferred.get(address, 0.0):
            return
        reason = self._never_block(address, wall_now)
        if reason:
            self.counters["skipped"] += 1
            self._defer(address, now, 30.0)
            if not self._limited(address, "skip:" + reason):
                self._record("never_block_skipped", "info", source=address, reason=reason, failures=failures,
                             window_s=self.policy.window_s, threshold=self.policy.threshold, policy_version=self.version)
                self._card("skipped", address, reason=reason)
            return
        if kernel is None:
            if self.loader.state == "loading":
                return                                             # counted; decided when the hook is ready
            self.counters["refused"] += 1
            self._defer(address, now, 10.0)
            if not self._limited(address, "refuse:ingress_unavailable", 60.0):
                self._record("block_refused", "warning", source=address, reason="ingress_unavailable", failures=failures,
                             window_s=self.policy.window_s, threshold=self.policy.threshold, policy_version=self.version)
                self._card("refused", address, reason="ingress_unavailable")
            return
        self._reap()
        reason = ""
        if len(self.blocks) >= self.policy.max_blocks:
            reason = "cap_simultaneous"
        else:
            while self.block_times and now - self.block_times[0] >= 3600:
                self.block_times.popleft()
            if len(self.block_times) >= self.policy.max_per_hour:
                reason = "cap_hourly"
        if reason:
            self.counters["capped"] += 1
            self._defer(address, now, 10.0)
            if not self._limited(address, "cap:" + reason, 60.0):
                self._record("block_refused", "warning", source=address, reason=reason, failures=failures,
                             window_s=self.policy.window_s, threshold=self.policy.threshold, policy_version=self.version,
                             active_blocks=len(self.blocks), blocks_last_hour=len(self.block_times))
                self._card("refused", address, reason=reason)
            return
        self._install(kernel, address, failures, wall_now, now)

    def _defer(self, address, now, seconds):
        if len(self.deferred) >= 1024:
            self.deferred = {a: t for a, t in self.deferred.items() if t > now}
        self.deferred[address] = now + seconds

    def _install(self, kernel, address, failures, wall_now, now):
        policy = self.policy
        self.sequence += 1
        expires_ns = kernel.now_ns() + policy.block_s * 1_000_000_000
        token = ((self.version & 0xFFFFFFFF) << 32) | (self.sequence & 0xFFFFFFFF)
        try:
            kernel.block(address, policy.port, expires_ns, token)
            if not kernel.contains(address, policy.port):
                raise RuntimeError("readback")
        except Exception:
            self.counters["install_failures"] += 1
            try:
                kernel.unblock(address, policy.port)
            except Exception:
                pass
            self._record("block_failed", "error", source=address, failures=failures, window_s=policy.window_s,
                         threshold=policy.threshold, policy_version=self.version)
            self._card("failed", address)
            return
        expires_wall = int(wall_now + policy.block_s)
        # A block that cannot be recorded is not kept: nothing the daemon does on its own is unrecorded.
        if not self._record("blocked", "info", source=address, port=policy.port, failures=failures, window_s=policy.window_s,
                            threshold=policy.threshold, block_s=policy.block_s, policy_version=self.version,
                            expires_wall=expires_wall):
            try:
                kernel.unblock(address, policy.port)
            except Exception:
                pass
            return
        self.blocks[address] = {"address": address, "port": policy.port, "failures": failures, "window_s": policy.window_s,
                                "threshold": policy.threshold, "block_s": policy.block_s, "created_wall": int(wall_now),
                                "expires_wall": expires_wall, "expires_ns": expires_ns, "policy_version": self.version}
        self.block_times.append(now)
        self.counters["blocks"] += 1
        self.window.clear(address)
        self._card("blocked", address, failures=failures, window_s=policy.window_s, block_s=policy.block_s,
                   expires_wall=expires_wall)

    def _dropped(self, kernel, address, port):
        try:
            return int(kernel.denied(address, port))
        except Exception:
            return 0

    def _reap(self):
        kernel = self.loader.kernel
        if kernel is None:
            return
        try:
            current = kernel.now_ns()
            for address, block in list(self.blocks.items()):
                if current >= block["expires_ns"]:
                    dropped = self._dropped(kernel, address, block["port"])
                    kernel.unblock(address, block["port"])
                    del self.blocks[address]
                    self.counters["expired"] += 1
                    self._record("block_expired", "info", source=address, failures=block["failures"], window_s=block["window_s"],
                                 policy_version=block["policy_version"], dropped_connection_attempts=dropped)
                    self._card("expired", address, dropped=dropped)
            for address, port, _expires, _token in kernel.entries():
                if address not in self.blocks:                       # not ours (or already released): never leave it
                    kernel.unblock(address, port)
                    self._record("block_orphan_removed", "warning", source=address)
        except Exception:
            self.counters["install_failures"] += 1

    def _clear_all(self, why):
        kernel = self.loader.kernel
        for address, block in list(self.blocks.items()):
            dropped = 0
            try:
                if kernel is not None:
                    dropped = self._dropped(kernel, address, block["port"])
                    kernel.unblock(address, block["port"])
            except Exception:
                pass
            self._record("block_cleared", "warning", source=address, reason=why, policy_version=block["policy_version"],
                         dropped_connection_attempts=dropped)
            self._card("cleared", address, reason=why)
        self.blocks.clear()
        if kernel is not None:
            try:
                kernel.clear()
            except Exception:
                pass

    # -- owner actions (called by the daemon for the broker, already authorised) ---------------------
    def preview(self, actor_uid, parameters, *, unblock=False):
        if type(actor_uid) is not int or actor_uid != self.owner_uid:
            raise PermissionError("Autopolicy actor differs from the configured owner")
        if unblock:
            if not isinstance(parameters, dict) or set(parameters) != {"address"}:
                raise PolicyError("exactly one address is required")
            canonical_ipv4(parameters["address"])
            with self.lock:
                if parameters["address"] not in self.blocks:
                    raise PolicyError("that address is not blocked")
            return {"owner_uid": actor_uid, "address": parameters["address"]}
        clean = validate_set_parameters(parameters)
        if clean["enabled"] and os.path.lexists(self.off_path):
            raise PermissionError("The off switch file exists; remove it (as root) before enabling")
        return {"owner_uid": actor_uid, "parameters": clean, "version": self.version + 1, "state": self.state}

    def apply_set(self, actor_uid, parameters, operation_id):
        proof = self.preview(actor_uid, parameters)
        clean = proof["parameters"]
        wall_now = int(self.wall())
        try:
            previous = read_document(self.policy_path, self.secure)
            previous = policy_from_document(previous, now=wall_now) if previous else None
        except (PolicyError, ValueError, PermissionError, OSError):
            previous = None
        version = (previous.version if previous else 0) + 1
        if clean["enabled"]:
            policy = Policy(True, version, wall_now, wall_now + clean["days"] * 86400, clean["threshold"], clean["window_s"],
                            clean["block_s"], tuple(clean["allow"]))
        elif previous is not None:
            policy = Policy(False, version, wall_now, wall_now + MAX_DAYS * 86400, previous.threshold, previous.window_s,
                            previous.block_s, previous.allow, previous.max_blocks, previous.max_per_hour)
        else:
            policy = Policy(False, version, wall_now, wall_now + MAX_DAYS * 86400, THRESHOLD[2], WINDOW_S[2], BLOCK_S[2], ())
        write_document(self.policy_path, document_from_policy(policy), self.secure_dir)
        self._record("policy_set", "info", operation_id, enabled=policy.enabled, policy_version=policy.version,
                     threshold=policy.threshold, window_s=policy.window_s, block_s=policy.block_s,
                     expires_wall=policy.expires, allow_count=len(policy.allow))
        self.refresh(force=True)
        return {"enabled": policy.enabled, "version": policy.version, "state": self.state}

    def unblock(self, actor_uid, parameters, operation_id):
        self.preview(actor_uid, parameters, unblock=True)
        address = parameters["address"]
        with self.lock:
            block = self.blocks.pop(address)
            kernel = self.loader.kernel
            dropped = 0
            if kernel is not None:
                dropped = self._dropped(kernel, address, block["port"])
                kernel.unblock(address, block["port"])
            self.window.clear(address)
            self._record("unblocked_by_owner", "info", operation_id, source=address, policy_version=block["policy_version"],
                         dropped_connection_attempts=dropped)
            self._card("unblocked", address)
        return {"address": address, "removed": True}

    # -- reporting -----------------------------------------------------------------------------
    def status(self):
        with self.lock:
            wall_now = self.wall()
            reader = self.reader
            return {"state": self.state, "reason": self.reason[:200], "owner_uid": self.owner_uid,
                    "policy": self.policy.summary() if self.policy is not None else None,
                    "ingress": {"state": self.loader.state, "reason": str(getattr(self.loader, "reason", ""))[:200]},
                    "reader": ({"running": bool(reader.running), "lines": reader.lines, "parsed": reader.parsed,
                                "rejected": reader.rejected, "restarts": reader.restarts, "error": reader.error}
                               if reader is not None and self.state == "active" else None),
                    "blocks": [{"address": b["address"], "port": b["port"], "failures": b["failures"], "window_s": b["window_s"],
                                "threshold": b["threshold"], "created_wall": b["created_wall"], "expires_wall": b["expires_wall"],
                                "left_s": max(0, int(b["expires_wall"] - wall_now)), "policy_version": b["policy_version"]}
                               for b in sorted(self.blocks.values(), key=lambda b: b["created_wall"])],
                    "recent": list(self.recent), "counters": dict(self.counters), "wall": int(wall_now)}

    def shutdown(self):
        """Daemon stop: the reader ends and every block is removed (the kernel map is not pinned either)."""
        self._stop_reader()
        with self.lock:
            if self.blocks:
                self._clear_all("daemon_stopped")
