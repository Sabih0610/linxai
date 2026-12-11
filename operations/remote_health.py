"""Opt-in health polling of configured assets (original requirement 56, decision D6 stretch).

Off by default. The owner turns it on with a private file in the agent state directory
(``~/.linxai/health_policy.json``, mode 0600), checked by the same rules as the priority policy:
nothing in the agent API, the planner or the desktop writes it, and a file inside the permitted
workspace is refused.

What a poll does: for each selected asset, run *read-only* typed actions through the ordinary
operation service, exactly as an owner's typed read would run (validation, mandatory checks and
postconditions):

  * Linux SSH peers, agentless Linux and agentless Windows hosts: ``memory.usage``,
    ``disk.usage`` and ``service.status`` for up to four owner-listed services, all through
    ``remote.operation``;
  * NETCONF and development switches: ``device.inspect``;
  * Modbus and MQTT devices: ``iot.inspect``.

It never changes anything, never asks the model, never prompts, and never reaches an address
that is not already a configured asset. Each asset's latest result is kept in the agent store.

What reaches the audit ledger (``module="health"``): a change of an asset's state (ok / warning /
degraded / failed) together with the phase records of the checks that failed at that moment, a
change of the configuration, and one summary an hour. A scheduled poll that changes nothing
writes nothing: before 11 Dec 2026 every scheduled read wrote about 18 phase records, so four
assets turned the whole 32 MiB ledger over in about a day and pushed the owner's own records
out (audit CA-03). A check the owner starts ("Check now") keeps its full audit trail.
"""
import json
import re
import threading
import time

from .audit import MemoryTrail
from .priority_policy import ConfigError, _no_constant, _no_duplicates, load_config as _load_private

CONFIG_NAME = "health_policy.json"
KIND = "health"
MAX_CONFIG_BYTES = 4096
MAX_ASSETS = 16
MAX_SERVICES = 4
DISABLED_RECHECK_S = 60            # how often a disabled poller rereads its config
STALE_INTERVALS = 3                # a result older than 3 intervals is shown as stale
SUMMARY_S = 3600                   # one summary record an hour while polling is on
EVIDENCE_LIMIT = 128               # phase records kept for the failed checks of one state change
WORST_FIRST = ("failed", "degraded", "warning", "ok")

HOST_PLATFORMS = frozenset({"linux_ssh", "linux_agentless", "windows_agentless"})
DEVICE_PLATFORMS = frozenset({"netconf", "development_file"})
IOT_PLATFORMS = frozenset({"modbus", "mqtt"})
SUPPORTED = HOST_PLATFORMS | DEVICE_PLATFORMS | IOT_PLATFORMS

DEFAULTS = {"interval_s": 300, "memory_warn_percent": 90, "disk_warn_percent": 90}
BOUNDS = {"interval_s": (60, 3600), "memory_warn_percent": (50, 99), "disk_warn_percent": (50, 99)}
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
SERVICE = re.compile(r"[A-Za-z0-9@._-]{1,255}")
RUNNING = frozenset({"active", "running"})
LEVEL = {"ok": "info", "warning": "warning", "degraded": "warning", "failed": "error"}


def parse_config(data):
    """Strict owner config: schema 1, boolean `enabled`, bounded integers, optional asset and
    service lists, no extra fields."""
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
    unknown = set(value) - set(DEFAULTS) - {"schema", "enabled", "assets", "services"}
    if unknown:
        raise ConfigError("unknown fields: " + ", ".join(sorted(unknown))[:200])
    if type(value.get("schema")) is not int or value["schema"] != 1:
        raise ConfigError("schema must be 1")
    if type(value.get("enabled")) is not bool:
        raise ConfigError("enabled must be true or false")
    config = dict(DEFAULTS, enabled=value["enabled"], assets=None, services={})
    for name, (low, high) in BOUNDS.items():
        if name in value:
            if type(value[name]) is not int or not low <= value[name] <= high:
                raise ConfigError(f"{name} must be an integer from {low} through {high}")
            config[name] = value[name]
    if "assets" in value:
        names = value["assets"]
        if (not isinstance(names, list) or not 1 <= len(names) <= MAX_ASSETS
                or not all(isinstance(n, str) and NAME.fullmatch(n) for n in names) or len(set(names)) != len(names)):
            raise ConfigError(f"assets must be a list of 1 to {MAX_ASSETS} distinct asset names")
        config["assets"] = tuple(names)
    if "services" in value:
        services = value["services"]
        if not isinstance(services, dict) or len(services) > MAX_ASSETS:
            raise ConfigError("services must map asset names to service lists")
        for name, listed in services.items():
            if not NAME.fullmatch(name) or (config["assets"] is not None and name not in config["assets"]):
                raise ConfigError(f"services names an asset that is not polled: {name[:32]}")
            if (not isinstance(listed, list) or not 1 <= len(listed) <= MAX_SERVICES or len(set(listed)) != len(listed)
                    or not all(isinstance(s, str) and SERVICE.fullmatch(s) for s in listed)):
                raise ConfigError(f"services for {name} must be 1 to {MAX_SERVICES} distinct service names")
            config["services"][name] = tuple(listed)
    return config


def load_config(path, uid, workspace=None):
    """(config or None, status, detail), with the priority policy's private-file rules."""
    return _load_private(path, uid, workspace, parse=parse_config)


def plan_checks(name, asset, services=()):
    """The read-only typed requests for one asset, or [] when its platform has none."""
    platform = asset.get("platform") if isinstance(asset, dict) else None
    if platform in HOST_PLATFORMS:
        def remote(action, parameters):
            return {"action": "remote.operation", "parameters": {"asset": name, "action": action, "parameters": parameters}}
        return ([remote("memory.usage", {}), remote("disk.usage", {})]
                + [remote("service.status", {"service": service}) for service in services[:MAX_SERVICES]])
    if platform in DEVICE_PLATFORMS:
        return [{"action": "device.inspect", "parameters": {"asset": name}}]
    if platform in IOT_PLATFORMS:
        return [{"action": "iot.inspect", "parameters": {"asset": name}}]
    return []


def check_name(request):
    if request["action"] == "remote.operation":
        nested = request["parameters"]
        service = nested["parameters"].get("service")
        return nested["action"] + (f" {service}" if service else "")
    return request["action"]


# ---- reading results -------------------------------------------------------------------------
def _free_percent(text):
    """Used memory percent from `free --bytes` (total and available columns)."""
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] == "Mem:" and len(fields) >= 7 and fields[1].isdigit() and fields[6].isdigit():
            total, available = int(fields[1]), int(fields[6])
            return round(100 * (total - available) / total, 1) if total else None
    return None


def _df_rows(text):
    """(mount, use percent) from `df -P`."""
    rows = []
    for line in text.splitlines()[1:65]:
        fields = line.split()
        if len(fields) >= 6 and fields[4].endswith("%") and fields[4][:-1].isdigit():
            rows.append((fields[5], int(fields[4][:-1])))
    return rows


def _properties(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def summarize(request, stdout):
    """A few readable numbers from a verified read; {} when the output is not understood."""
    nested = request["parameters"]["action"] if request["action"] == "remote.operation" else request["action"]
    try:
        value = json.loads(stdout)
    except (TypeError, ValueError):
        value = None
    text, data = None, None
    if isinstance(value, dict) and isinstance(value.get("result"), dict):
        inner = value["result"]
        if isinstance(inner.get("stdout"), str) and "operation_id" in inner:
            text = inner["stdout"]                     # Linux SSH peer: the peer's own operation result
        else:
            data = inner                               # agentless Linux / Windows: parsed fields
    try:
        if nested == "memory.usage":
            percent = data.get("used_pct") if data is not None else _free_percent(text or "")
            return {"memory_used_percent": float(percent)} if percent is not None else {}
        if nested == "disk.usage":
            rows = ([(r["mount"], int(r["use_pct"])) for r in data.get("filesystems", [])] if data is not None
                    else _df_rows(text or ""))
            if not rows:
                return {}
            mount, percent = max(rows, key=lambda row: row[1])
            return {"disk_max_percent": percent, "disk_max_mount": str(mount)[:128]}
        if nested == "service.status":
            state = data.get("ActiveState") if data is not None else _properties(text or "").get("ActiveState")
            return {"service": request["parameters"]["parameters"]["service"], "active": str(state)[:32]}
    except (KeyError, TypeError, ValueError, AttributeError):
        return {}
    return {"reachable": True}


def warnings_for(summary, config):
    found = []
    memory = summary.get("memory_used_percent")
    if memory is not None and memory >= config["memory_warn_percent"]:
        found.append(f"memory {memory:g}% used (warning at {config['memory_warn_percent']}%)")
    disk = summary.get("disk_max_percent")
    if disk is not None and disk >= config["disk_warn_percent"]:
        found.append(f"disk {summary.get('disk_max_mount', '?')} {disk}% full (warning at {config['disk_warn_percent']}%)")
    if "active" in summary and summary["active"].lower() not in RUNNING:
        found.append(f"service {summary['service']} is {summary['active']}")
    return found


class HealthPoller:
    """One bounded background worker in the ordinary-user agent; read-only, no model, no root.

    runner(request) -> OperationResult-like (status, verified, stdout, reason, operation_id);
        it writes the ordinary audit trail and is used for checks the owner starts
    quiet_runner(request, trail) -> the same, with the operation's phase records appended to
        `trail` (a MemoryTrail) instead of the ledger; used for scheduled polls. Without it
        scheduled polls use `runner`.
    config_loader() -> (config or None, status, detail); assets_loader() -> {name: asset}
    store: get/put/list; audit: append(record)
    """

    def __init__(self, *, runner, config_loader, assets_loader, store, audit, clock=time.monotonic, wall=time.time,
                 quiet_runner=None, summary_s=SUMMARY_S):
        self.runner, self.config_loader, self.assets_loader = runner, config_loader, assets_loader
        self.store, self.audit, self.clock, self.wall = store, audit, clock, wall
        self.quiet_runner, self.summary_s = quiet_runner, summary_s
        self.counts, self.summary_at = {"rounds": 0, "checks": 0, "failed_checks": 0}, None
        self.rows = {row["id"]: row for row in store.list(KIND, 100)}
        self.config, self.config_state, self.config_detail = None, None, ""
        self.worker = {"state": "starting"}
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name="linxai-health")

    def _audit(self, phase, status, level, **details):
        try:
            self.audit.append({"operation_id": "", "phase": "health." + phase, "status": status,
                               "level": level, "fingerprint": "", "details": details})
        except Exception:
            pass

    def status(self):
        config = self.config or DEFAULTS
        now = self.wall()
        assets = []
        for name in sorted(self.rows):
            row = dict(self.rows[name])
            row["stale"] = now - row.get("checked_at", 0) > STALE_INTERVALS * config["interval_s"]
            assets.append(row)
        return json.loads(json.dumps({
            "enabled": self.config is not None, "config": self.config_state, "detail": self.config_detail,
            "worker": self.worker, "interval_s": self.config["interval_s"] if self.config else None,
            "thresholds": {k: config[k] for k in ("memory_warn_percent", "disk_warn_percent")},
            "assets": assets, "checks": "read-only typed actions; nothing is changed"}))

    def run(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as exc:          # never let one bad tick end the worker silently
                self.worker = {"state": "degraded", "error": type(exc).__name__}
                self._audit("worker", "error", "error", error=type(exc).__name__)
            self.stop.wait(self.config["interval_s"] if self.config else DISABLED_RECHECK_S)

    def tick(self):
        config, state, detail = self.config_loader()
        # VM 7 Dec 2026: a second, different config error kept showing the first one's reason,
        # because only a change of state was recorded. Record a changed reason too.
        if (state, detail) != (self.config_state, self.config_detail):
            self._audit("config", state, "info" if state in {"enabled", "disabled_no_config", "disabled_by_owner"} else "warning",
                        detail=detail)
            self.config_state, self.config_detail = state, detail
        self.config = config
        if config is None:
            self.worker = {"state": "disabled"}
            return
        self.worker = {"state": "polling"}
        assets = self.assets_loader()
        names = list(config["assets"]) if config["assets"] is not None else sorted(
            name for name, asset in assets.items() if isinstance(asset, dict) and asset.get("platform") in SUPPORTED)[:MAX_ASSETS]
        for name in names:
            if self.stop.is_set():
                break
            self.check(name, origin="schedule", assets=assets, config=config)
        self.counts["rounds"] += 1
        now = self.clock()
        if self.summary_at is None:
            self.summary_at = now
        elif now - self.summary_at >= self.summary_s:
            states = {name: self.rows[name]["state"] for name in names if name in self.rows}
            worst = next((state for state in WORST_FIRST if state in states.values()), "ok")
            self._audit("summary", worst, LEVEL[worst], period_s=round(now - self.summary_at), assets=states, **self.counts)
            self.counts, self.summary_at = {"rounds": 0, "checks": 0, "failed_checks": 0}, now
        self.worker = {"state": "idle", "last_round": self.wall()}

    def _evidence(self, trail, operations):
        """The phase records of the checks that failed when an asset's state changed."""
        kept = [record for record in trail.records if record.get("operation_id") in operations][-EVIDENCE_LIMIT:]
        for record in kept:
            try:
                self.audit.append(record)
            except Exception:
                return

    def check(self, name, *, origin="owner", assets=None, config=None):
        """Run one asset's read-only checks now and return its new row."""
        name = str(name)[:64]
        assets = self.assets_loader() if assets is None else assets
        config = config or self.config or dict(DEFAULTS, assets=None, services={})
        asset = assets.get(name)
        if origin == "owner" and not isinstance(asset, dict):
            raise ValueError("No configured asset with that name")
        platform = asset.get("platform") if isinstance(asset, dict) else None
        requests = plan_checks(name, asset, config["services"].get(name, ())) if isinstance(asset, dict) else []
        if origin == "owner" and not requests:
            raise ValueError(f"No health checks for platform {platform!s:.32}")
        # A scheduled poll keeps its phase records in memory; see the module docstring.
        trail = MemoryTrail() if origin == "schedule" and self.quiet_runner is not None else None
        with self.lock:
            started, checks, warnings = self.clock(), [], []
            for request in requests:
                if self.stop.is_set() and origin == "schedule":
                    break
                began = self.clock()
                operation = ""
                try:
                    result = self.runner(request) if trail is None else self.quiet_runner(request, trail)
                    operation = getattr(result, "operation_id", "") or ""
                    ok = result.status == "succeeded" and result.verified is True
                    reason = "" if ok else str(result.reason or result.status)[:300]
                    summary = summarize(request, result.stdout) if ok else {}
                except Exception as exc:
                    ok, reason, summary = False, f"{type(exc).__name__}: {str(exc)[:200]}", {}
                checks.append({"check": check_name(request), "ok": ok, "reason": reason, "summary": summary,
                               "duration_s": round(self.clock() - began, 3), "operation_id": operation})
                warnings += warnings_for(summary, config)
            failed = [c for c in checks if not c["ok"]]
            if not checks:
                state, note = "failed", ("asset is not configured" if asset is None else f"no health checks for platform {platform}")
            else:
                state = "failed" if len(failed) == len(checks) else "degraded" if failed else "warning" if warnings else "ok"
                note = ""
            previous = self.rows.get(name, {})
            row = {"id": name, "platform": platform, "state": state, "origin": origin, "checked_at": self.wall(),
                   "duration_s": round(self.clock() - started, 3), "checks": checks, "warnings": warnings, "note": note,
                   "failures": previous.get("failures", 0) + 1 if state == "failed" else 0}
            self.store.put(KIND, name, row)
            self.rows[name] = row
            if origin == "schedule":
                self.counts["checks"] += len(checks)
                self.counts["failed_checks"] += len(failed)
            if previous.get("state") != state:
                self._audit("state", state, LEVEL[state], asset=name, previous=previous.get("state"), origin=origin,
                            warnings=warnings[:8], failed=[c["check"] for c in failed][:8],
                            reasons=[c["reason"][:160] for c in failed][:8], note=note)
                if trail is not None and failed:
                    self._evidence(trail, {c["operation_id"] for c in failed if c["operation_id"]})
            return row
