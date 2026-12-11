"""Opt-in automatic process priority policy (original requirements 48 and 49, decision D3).

Off by default. The owner enables it by writing a private config file in the agent state
directory (``~/.linxai/priority_policy.json``, mode 0600); nothing in the agent API, the
planner or the desktop writes that file, and a config inside the permitted workspace (where a
confirmed ``file.create`` could reach) is refused.

What the policy may do on its own:
  * observe the process table through the typed ``process.list`` read;
  * lower the priority (raise the nice value) of the owner's own *background* processes that
    have used more than a CPU threshold for a sustained window while the whole system has also
    been above a high CPU threshold for that window, through the same typed
    ``process.priority.lower`` action, validation and postconditions as an owner request;
  * when the system has stayed below a lower threshold for the window (hysteresis), prepare the
    validated ``process.priority.restore`` request back to the recorded original nice value.

What it never does: touch another account's or root's process, raise any priority above its
original value, run a shell, prompt for a password from the background loop, or dispatch the
administrative restore. On Linux an unprivileged account cannot lower a nice value (without
CAP_SYS_NICE or a raised RLIMIT_NICE), and the root broker has no automatic owner policy for
``process.priority.restore``, so a restoration is recorded as *pending owner authorization*
and surfaced; the owner previews and confirms it like any other administrative action.

Processes are identified by (pid, start_ticks, uid); a reused PID is never changed.
Every change and every skipped or refused decision is written to the audit ledger.
"""
from collections import OrderedDict
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import stat
import threading
import time

CONFIG_NAME = "priority_policy.json"
KIND = "priority"
MAX_CONFIG_BYTES = 4096
LIST_LIMIT = 50                  # process.list upper bound: the busiest 50 processes
MAX_RECORDS = 16                 # processes the policy may hold lowered or pending at once
MEMO = 512                       # remembered skip decisions (audited once per identity and reason)
DEFAULT_INTERVAL_S = 10

DEFAULTS = {
    "system_cpu_high_percent": 85,   # whole-system CPU (100 = every CPU busy)
    "system_cpu_low_percent": 50,
    "process_cpu_percent": 50,       # per-process CPU (100 = one full CPU)
    "window_s": 60,
    "interval_s": DEFAULT_INTERVAL_S,
    "step": 5,
    "max_nice": 10,
    "max_per_tick": 2,
    "exclude": (),
}
BOUNDS = {
    "system_cpu_high_percent": (50, 100),
    "system_cpu_low_percent": (5, 90),
    "process_cpu_percent": (10, 800),
    "window_s": (20, 3600),
    "interval_s": (5, 300),
    "step": (1, 10),
    "max_nice": (1, 19),
    "max_per_tick": (1, 5),
}
COMM = re.compile(r"[A-Za-z0-9._+:@-]{1,15}")
# Session plumbing whose latency the owner feels even without a terminal or window.
BUILTIN_EXCLUDED = frozenset({
    "systemd", "dbus-daemon", "dbus-broker", "dbus-broker-lau", "pipewire", "pipewire-pulse",
    "wireplumber", "pulseaudio", "ssh-agent", "gpg-agent", "gnome-keyring-d", "at-spi-bus-laun",
    "at-spi2-registr", "xdg-desktop-por", "xdg-document-po", "xdg-permission-", "ibus-daemon",
    "Xorg", "Xwayland", "gnome-shell", "plasmashell", "kwin_x11", "kwin_wayland", "sshd", "ollama",
})
RUNNABLE = frozenset({"R", "S", "D"})
OPEN = frozenset({"lowering", "lowered", "restore_pending", "review_required"})


class ConfigError(ValueError):
    pass


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ConfigError("duplicate key")
    return dict(pairs)


def _no_constant(name):
    raise ConfigError(f"{name} is not allowed")


def parse_config(data):
    """Strict owner config: schema 1, a literal boolean `enabled`, bounded integers, no extras."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_CONFIG_BYTES:
        raise ConfigError("config must be at most 4096 bytes")
    try:
        value = json.loads(bytes(data).decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except ConfigError:
        raise
    except (UnicodeDecodeError, ValueError) as exc:
        raise ConfigError("config is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ConfigError("config must be a JSON object")
    unknown = set(value) - set(DEFAULTS) - {"schema", "enabled"}
    if unknown:
        raise ConfigError("unknown fields: " + ", ".join(sorted(unknown))[:200])
    if type(value.get("schema")) is not int or value["schema"] != 1:
        raise ConfigError("schema must be 1")
    if type(value.get("enabled")) is not bool:
        raise ConfigError("enabled must be true or false")
    config = dict(DEFAULTS, enabled=value["enabled"])
    for name, (low, high) in BOUNDS.items():
        if name in value:
            if type(value[name]) is not int or not low <= value[name] <= high:
                raise ConfigError(f"{name} must be an integer from {low} through {high}")
            config[name] = value[name]
    if config["system_cpu_low_percent"] > config["system_cpu_high_percent"] - 10:
        raise ConfigError("system_cpu_low_percent must be at least 10 below system_cpu_high_percent")
    if config["window_s"] < 2 * config["interval_s"]:
        raise ConfigError("window_s must cover at least two intervals")
    if "exclude" in value:
        names = value["exclude"]
        if (not isinstance(names, list) or len(names) > 32 or len(set(map(str, names))) != len(names)
                or not all(isinstance(n, str) and COMM.fullmatch(n) for n in names)):
            raise ConfigError("exclude must be a list of at most 32 distinct process names (1-15 characters)")
        config["exclude"] = tuple(sorted(names))
    return config


def load_config(path, uid, workspace=None, parse=None):
    """(config or None, status, detail). Only a private owner file can enable the policy.

    `parse` (default: this module's parse_config) lets another opt-in policy reuse the same
    private-file rules; it must raise ConfigError and return a dict with a boolean `enabled`."""
    parse = parse or parse_config
    if workspace:
        root = PurePosixPath(posixpath.normpath(os.fspath(workspace)))
        here = PurePosixPath(posixpath.normpath(os.fspath(path)))
        if here == root or root in here.parents:
            return None, "config_in_workspace", "the config must not be inside the permitted workspace"
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != uid or parent.st_mode & 0o077:
            return None, "config_unsafe", "the state directory must be private and owned by the account"
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, "disabled_no_config", "no owner config; the policy is off by default"
    except OSError as exc:
        return None, "config_unsafe", type(exc).__name__     # a symlink fails here with ELOOP
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_mode & 0o077:
            return None, "config_unsafe", "the config must be a private (0600), singly linked file owned by the account"
        if info.st_size > MAX_CONFIG_BYTES:
            return None, "config_invalid", "config must be at most 4096 bytes"
        data = os.read(fd, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    try:
        config = parse(data)
    except ConfigError as exc:
        return None, "config_invalid", str(exc)[:200]
    if not config["enabled"]:
        return None, "disabled_by_owner", "enabled is false"
    return config, "enabled", ""


def read_identity(pid):
    """start_ticks, nice, uid and ppid of a live process, or None once it has exited."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            text = f.read(4096).decode("utf-8", "replace")
        with open(f"/proc/{pid}/status", "rb") as f:
            status = f.read(8192).decode("utf-8", "replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    rest = text[text.rindex(")") + 2:].split()
    uid = next(int(line.split()[1]) for line in status.splitlines() if line.startswith("Uid:"))
    return {"start_ticks": int(rest[19]), "nice": int(rest[16]), "uid": uid, "ppid": int(rest[1])}


def _int(value):
    return type(value) is int


class PriorityPolicy:
    """One bounded background worker in the ordinary-user agent; no model, no desktop, no root.

    Dependencies are injected so the policy can be tested without real processes:
      runner(request) -> OperationResult-like (status, verified, executed, stdout, reason, operation_id)
      config_loader() -> (config or None, status, detail)
      identity(pid) -> {"start_ticks", "nice", "uid", "ppid"} or None (exited); may raise when unknown
      store: get/put/list/retire; audit: append(record); registry: prepare(action, parameters)
    """

    def __init__(self, *, uid, runner, config_loader, store, audit, registry, identity=read_identity,
                 protected_pids=(), clock=time.monotonic, wall=time.time):
        self.uid, self.runner, self.config_loader = uid, runner, config_loader
        self.store, self.audit, self.registry, self.identity = store, audit, registry, identity
        self.protected = frozenset(p for p in protected_pids if _int(p) and p > 0)
        self.clock, self.wall = clock, wall
        self.config, self.config_state = None, None
        self.high_since = self.low_since = self.last_sample = None
        self.observe_state = None
        self.hot = {}
        self.noted = OrderedDict()
        self.records = {}
        for row in store.list(KIND, 200):
            if row.get("state") in OPEN and len(self.records) < MAX_RECORDS:
                if row["state"] == "lowering":        # the agent stopped between intent and result
                    row.update(state="review_required", reason="agent stopped while the change was in flight")
                    self._save(row)
                self.records[row["id"]] = row
        self.health = {"state": "starting"}
        self._status = {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name="linxai-priority")
        self._publish(None)

    # ---- ledger, records and published status -------------------------------------------
    def _audit(self, phase, status, **details):
        try:
            self.audit.append({"operation_id": details.pop("operation_id", ""), "phase": "priority." + phase,
                               "status": status, "fingerprint": "", "details": details})
            return True
        except Exception:
            return False

    def _save(self, row):
        row["updated"] = self.wall()
        self.store.retire(KIND, lambda old: old.get("state") not in OPEN)
        self.store.put(KIND, row["id"], row)

    def _note(self, proc, reason, **details):
        """Audit a skipped decision once per process identity and reason (bounded memory)."""
        key = (proc["pid"], proc["start_ticks"], reason)
        if key in self.noted:
            return
        written = self._audit("skip", "skipped", reason=reason, pid=proc["pid"], start_ticks=proc["start_ticks"],
                              comm=proc.get("comm", "")[:64], cpu_percent=proc.get("cpu_percent"), **details)
        if written:
            self._remember(key)

    def _remember(self, key):
        self.noted[key] = True
        while len(self.noted) > MEMO:
            self.noted.popitem(last=False)

    def _publish(self, system_cpu):
        config = self.config
        self._status = json.loads(json.dumps({
            "enabled": config is not None, "config": self.config_state, "health": self.health,
            "settings": {k: list(v) if isinstance(v, tuple) else v for k, v in config.items()} if config else None,
            "system_cpu_percent": system_cpu,
            "records": sorted(self.records.values(), key=lambda r: r.get("lowered_at", 0)),
            "pending_restorations": [{"id": r["id"], "pid": r["pid"], "comm": r.get("comm", ""),
                                      "original_nice": r["original_nice"], "applied_nice": r["applied_nice"],
                                      "request": r["restoration"]}
                                     for r in self.records.values() if r["state"] == "restore_pending"],
            "restore": "Pending restorations need owner authorization: preview and confirm each one",
        }))

    def status(self):
        return self._status

    def restoration(self, record_id):
        """The validated restore request for one pending record, for an owner-initiated preview."""
        row = self.records.get(str(record_id)[:64])
        if not row or row["state"] != "restore_pending":
            raise ValueError("No pending priority restoration with that id")
        return json.loads(json.dumps(row["restoration"]))

    # ---- the loop ---------------------------------------------------------------------------
    def run(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as exc:          # never let one bad tick end the worker silently
                self.health = {"state": "degraded", "error": type(exc).__name__}
                self._audit("worker", "error", error=type(exc).__name__)
                self._publish(None)
            interval = self.config["interval_s"] if self.config else DEFAULT_INTERVAL_S
            self.stop.wait(interval)

    def tick(self):
        now = self.clock()
        config, state, detail = self.config_loader()
        if state != self.config_state:
            self._audit("config", state, detail=detail)
            self.config_state = state
        self.config = config
        self._check_records()
        if config is None:
            for row in list(self.records.values()):
                if row["state"] == "lowered":
                    self._prepare_restore(row, "policy_disabled")
            self.high_since = self.low_since = self.last_sample = None
            self.hot.clear()
            self.health = {"state": "disabled"}
            self._publish(None)
            return
        snapshot = self._observe()
        if snapshot is None:
            self.high_since = self.low_since = self.last_sample = None
            self.hot.clear()
            self._publish(None)
            return
        system_cpu, processes = snapshot
        if self.last_sample is not None and now - self.last_sample > 3 * config["interval_s"]:
            self.high_since = self.low_since = None          # a gap breaks "sustained"
            self.hot.clear()
        self.last_sample = now
        self.high_since = (self.high_since if self.high_since is not None else now) if system_cpu >= config["system_cpu_high_percent"] else None
        self.low_since = (self.low_since if self.low_since is not None else now) if system_cpu <= config["system_cpu_low_percent"] else None
        hot = {}
        for proc in processes:
            if proc["cpu_percent"] >= config["process_cpu_percent"]:
                key = (proc["pid"], proc["start_ticks"])
                hot[key] = self.hot.get(key, now)
        self.hot = hot
        window = config["window_s"]
        if self.high_since is not None and now - self.high_since >= window:
            self.health = {"state": "pressure"}
            for row in list(self.records.values()):
                if row["state"] == "restore_pending":
                    row.update(state="lowered", reason="system CPU high again")
                    self._save(row)
                    self._audit("restore", "withdrawn", record=row["id"], pid=row["pid"], start_ticks=row["start_ticks"])
            sustained = [p for p in processes if (p["pid"], p["start_ticks"]) in hot
                         and now - hot[(p["pid"], p["start_ticks"])] >= window]
            self._lower(sorted(sustained, key=lambda p: p["cpu_percent"], reverse=True), config)
        elif self.low_since is not None and now - self.low_since >= window:
            self.health = {"state": "relieved"}
            for row in list(self.records.values()):
                if row["state"] == "lowered":
                    self._prepare_restore(row, "system_load_dropped")
        else:
            self.health = {"state": "watching"}
        self._publish(system_cpu)

    def _observe(self):
        try:
            result = self.runner({"action": "process.list", "parameters": {"limit": LIST_LIMIT}})
            if result.status != "succeeded" or not result.verified:
                raise ValueError(f"{result.status}: {str(result.reason)[:200]}")
            data = json.loads(result.stdout)
            system_cpu = data["cpu_percent"]
            if not isinstance(system_cpu, (int, float)) or isinstance(system_cpu, bool):
                raise ValueError("system CPU missing")
            processes = []
            for p in data["processes"][:LIST_LIMIT]:
                if (isinstance(p, dict) and all(_int(p.get(k)) for k in ("pid", "start_ticks", "uid", "nice"))
                        and isinstance(p.get("cpu_percent"), (int, float)) and not isinstance(p.get("cpu_percent"), bool)
                        and all(isinstance(p.get(k), str) for k in ("comm", "state", "class"))):
                    processes.append(p)
        except Exception as exc:
            if self.observe_state != "failed":
                self._audit("observe", "failed", reason=str(exc)[:200] or type(exc).__name__)
            self.observe_state = "failed"
            self.health = {"state": "observation_failed"}
            return None
        if self.observe_state == "failed":
            self._audit("observe", "recovered")
        self.observe_state = "ok"
        return float(system_cpu), processes

    def _refusal(self, proc, config):
        """Why a sustained-hot process is not eligible, or None. Conservative by design."""
        if proc["uid"] != self.uid:
            return "not_owner"
        if proc["class"] != "background":
            return "not_background"           # has a controlling terminal, is a desktop/session app or is a system task
        comm = proc["comm"]
        if comm.startswith("linxai") or comm in BUILTIN_EXCLUDED:
            return "excluded_builtin"
        if comm in config["exclude"]:
            return "excluded_by_owner"
        if proc["state"] not in RUNNABLE:
            return "not_running"
        if proc["nice"] < 0:
            return "priority_raised_by_administrator"
        if min(proc["nice"] + config["step"], config["max_nice"]) <= proc["nice"]:
            return "at_nice_cap"
        if self._agent_owned(proc["pid"]):
            return "protected_linxai"         # the agent itself or work it runs (builds, workers)
        return None

    def _agent_owned(self, pid):
        """True for a protected PID or any descendant of one; unknown ancestry counts as protected."""
        for _ in range(64):
            if pid in self.protected:
                return True
            if pid <= 1:
                return False
            try:
                found = self.identity(pid)
            except Exception:
                return True
            if found is None or not _int(found.get("ppid")):
                return True
            pid = found["ppid"]
        return True

    def _lower(self, sustained, config):
        changed = 0
        for proc in sustained:
            key = f"{proc['pid']}:{proc['start_ticks']}"
            if key in self.records or (proc["pid"], proc["start_ticks"], "action_refused") in self.noted:
                continue                      # lowered once, never stepped again; refused, never retried
            reason = self._refusal(proc, config)
            if reason is None and sum(r["state"] in OPEN for r in self.records.values()) >= MAX_RECORDS:
                reason = "record_limit"
            if reason is None and changed >= config["max_per_tick"]:
                reason = "per_tick_limit"
            if reason is not None:
                self._note(proc, reason)
                continue
            changed += 1
            self._lower_one(proc, config, key)

    def _lower_one(self, proc, config, key):
        target = min(proc["nice"] + config["step"], config["max_nice"])
        request = {"action": "process.priority.lower",
                   "parameters": {"pid": proc["pid"], "start_ticks": proc["start_ticks"], "nice": target}}
        base = {"pid": proc["pid"], "start_ticks": proc["start_ticks"], "comm": proc["comm"][:64]}
        # The decision must be on the ledger before anything changes.
        if not self._audit("lower", "decided", observed_nice=proc["nice"], target_nice=target,
                           cpu_percent=proc["cpu_percent"], **base):
            self.health = {"state": "audit_failed"}
            return
        row = {"id": key, "state": "lowering", "uid": self.uid, **base, "original_nice": proc["nice"],
               "applied_nice": target, "lowered_at": self.wall()}
        try:
            self._save(row)
        except Exception as exc:
            self._audit("lower", "refused", reason="record store unavailable: " + type(exc).__name__, **base)
            return
        self.records[key] = row
        try:
            result = self.runner(request)
        except Exception as exc:
            row.update(state="review_required", reason="dispatch error: " + type(exc).__name__)
            self._save(row)
            self._audit("lower", "review_required", reason=row["reason"], **base)
            return
        if result.status == "succeeded" and result.verified:
            try:
                prior = json.loads(result.stdout)["prior_nice"]
            except Exception:
                prior = None
            if not _int(prior) or not 0 <= prior < target:
                row.update(state="review_required", reason="worker did not report a valid prior nice value")
                self._save(row)
                self._audit("lower", "review_required", reason=row["reason"], operation_id=result.operation_id, **base)
                return
            row.update(state="lowered", original_nice=prior, operation_id=result.operation_id,
                       restoration={"action": "process.priority.restore",
                                    "parameters": {"pid": proc["pid"], "start_ticks": proc["start_ticks"], "nice": prior}})
            self._save(row)
            self._audit("lower", "lowered", operation_id=result.operation_id, original_nice=prior, nice=target, **base)
            return
        if result.executed is None or result.executed:
            # Possibly partly applied: keep the record so it is never retried and the owner reviews it.
            row.update(state="review_required", reason=f"{result.status}: {str(result.reason)[:200]}",
                       operation_id=result.operation_id)
            self._save(row)
            self._audit("lower", "review_required", reason=row["reason"], operation_id=result.operation_id, **base)
            return
        # Refused before dispatch (identity changed, checks failed, policy denied): nothing changed.
        del self.records[key]
        row.update(state="refused", reason=f"{result.status}: {str(result.reason)[:200]}")
        self._save(row)
        self._audit("lower", "refused", reason=row["reason"], **base)
        self._remember((proc["pid"], proc["start_ticks"], "action_refused"))   # never retried

    def _prepare_restore(self, row, why):
        request = row.get("restoration") or {}
        parameters = request.get("parameters") or {}
        base = {"record": row["id"], "pid": row["pid"], "start_ticks": row["start_ticks"]}
        try:
            if (request.get("action") != "process.priority.restore" or parameters.get("pid") != row["pid"]
                    or parameters.get("start_ticks") != row["start_ticks"] or parameters.get("nice") != row["original_nice"]):
                raise ValueError("restoration does not match the recorded original")
            self.registry.prepare(request["action"], parameters)
        except Exception as exc:
            row.update(state="review_required", reason="restoration invalid: " + str(exc)[:200])
            self._save(row)
            self._audit("restore", "review_required", reason=row["reason"], **base)
            return
        row.update(state="restore_pending", reason=why, restore_prepared_at=self.wall())
        self._save(row)
        # Not dispatched: an unprivileged account cannot lower a nice value and the root broker
        # has no automatic owner policy for this action, so this needs the owner's authorization.
        self._audit("restore", "authorization_required", why=why, original_nice=row["original_nice"],
                    applied_nice=row["applied_nice"], **base)

    def _check_records(self):
        """Drop records whose process exited or whose priority is already back at the original."""
        for row in list(self.records.values()):
            if row["state"] == "lowering":
                continue
            try:
                now = self.identity(row["pid"])
            except Exception:
                continue                      # unknown this tick; keep the record
            base = {"record": row["id"], "pid": row["pid"], "start_ticks": row["start_ticks"]}
            if now is None or now.get("start_ticks") != row["start_ticks"] or now.get("uid") != self.uid:
                row.update(state="ended", reason="process exited; nothing to restore")
                self._save(row)
                del self.records[row["id"]]
                self._audit("restore", "not_needed", reason="process_exited", **base)
            elif _int(now.get("nice")) and now["nice"] <= row["original_nice"] and row["state"] != "review_required":
                row.update(state="restored", reason="priority is back at or above its original value", restored_at=self.wall())
                self._save(row)
                del self.records[row["id"]]
                self._audit("restore", "restored", nice=now["nice"], original_nice=row["original_nice"], **base)
