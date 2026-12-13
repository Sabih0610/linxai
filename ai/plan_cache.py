"""Small persistent cache of requests the local model already planned successfully.

A model call takes seconds to minutes on a small machine. When the same request text was planned
before, and the plan passed every check, the typed plan is reused instead of asking the model again.

What the cache is not: an authority. A hit only stands in for the model node of the planning graph.
It is re-validated by the action registry and then goes through exactly the checks, preview and
confirmation of a fresh model answer (Planner.propose). The cache is never consulted for wording
that ai.local_planner.unsafe_wording rejects, and it is never filled from a refusal, an error, a
matcher answer or a fixed-rule answer.

Key: sha256 over [normalised request, registry digest, model name, prompt name]. The normalised
request is case-folded with whitespace collapsed. A change of the action table
(operations.registry.registry_digest), of the model or of the prompt makes every old entry a miss.

Value: the typed plan only: {"action", "parameters", "intent"}. The action id must be one the model
route can produce, parameters are short scalars, and names that carry transient or raw-command
values (pid, argv, command ...) are refused. No model text, no shell command, no PID is stored.

File: plain JSON beside learned_phrases.json, private (0600), written atomically. On Linux a file
owned by someone else or writable by group/others is ignored. At most MAX_ENTRIES entries (oldest
dropped), each valid for TTL_SECONDS.
"""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

MAX_ENTRIES = 200
TTL_SECONDS = 30 * 24 * 3600
MAX_FILE_BYTES = 262144
MAX_TEXT_CHARS = 1000            # the model node refuses longer requests anyway
MAX_PARAMETERS = 8
MAX_VALUE_CHARS = 256
FILE_NAME = "plan_cache.json"
_FORBIDDEN_KEYS = frozenset({"pid", "pids", "ppid", "tid", "process", "command", "cmd", "argv", "args", "shell", "script", "stdin", "text"})


def normalise(text):
    return " ".join(str(text).casefold().split())


def _scalar(value):
    return type(value) in (str, int, bool) and (not isinstance(value, str) or (len(value) <= MAX_VALUE_CHARS and "\x00" not in value))


def _optional(action):
    """Names of the parameters of `action` whose declared default is None (the registry's own dataclass), so a None
    value for one of them means "not given". Nothing else may be None: a required parameter left empty is not stored."""
    import dataclasses
    from operations.registry import ACTIONS
    kind = getattr(ACTIONS[action], "parameter_type", None)
    if not dataclasses.is_dataclass(kind):
        return frozenset()
    return frozenset(f.name for f in dataclasses.fields(kind) if f.default is None)


def clean_plan(plan, actions=None, intents=None):
    """{"action", "parameters", "intent"} when `plan` is a cacheable typed plan, else None."""
    from operations.registry import ACTIONS
    from operations.plans import _INTENTS
    actions = actions if actions is not None else frozenset(_INTENTS.values())
    if not isinstance(plan, dict) or set(plan) != {"action", "parameters", "intent"}:
        return None
    action, parameters, intent = plan["action"], plan["parameters"], plan["intent"]
    if not isinstance(action, str) or action not in ACTIONS or action not in actions:
        return None
    if intent not in (intents if intents is not None else _INTENTS) or _INTENTS.get(intent) != action:
        return None
    if not isinstance(parameters, dict) or len(parameters) > MAX_PARAMETERS:
        return None
    optional, kept = _optional(action), {}
    for key, value in parameters.items():
        if not isinstance(key, str) or key.lower() in _FORBIDDEN_KEYS:
            return None
        if value is None and key in optional:
            continue                         # legitimately empty (a service plan's port checks): stored as absent
        if not _scalar(value):
            return None
        kept[key] = value
    return {"action": action, "parameters": kept, "intent": intent}


class PlanCache:
    def __init__(self, path, *, now=time.time, max_entries=MAX_ENTRIES, ttl=TTL_SECONDS):
        self.path, self._now, self.max_entries, self.ttl = Path(path), now, max_entries, ttl

    # ---- key -------------------------------------------------------------------------------------
    @staticmethod
    def key(text, registry_digest, model, prompt=""):
        raw = json.dumps([normalise(text), str(registry_digest), str(model), str(prompt)], ensure_ascii=True)
        return hashlib.sha256(raw.encode()).hexdigest()

    # ---- file ------------------------------------------------------------------------------------
    def _trusted(self):
        try:
            info = self.path.stat()
        except OSError:
            return False
        if info.st_size > MAX_FILE_BYTES or not self.path.is_file():
            return False
        if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o022):
            return False
        return True

    def _load(self):
        """{key: {"plan", "created"}} with everything invalid or expired left out. Untrusted file: any
        doubt gives an empty cache."""
        if not self._trusted():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            rows = data["entries"] if data.get("version") == 1 and isinstance(data.get("entries"), dict) else {}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}
        now, result = self._now(), {}
        for key, row in rows.items():
            if not (isinstance(key, str) and len(key) == 64 and isinstance(row, dict)):
                continue
            created, plan = row.get("created"), clean_plan(row.get("plan"))
            if type(created) not in (int, float) or plan is None or not 0 <= now - created <= self.ttl:
                continue
            result[key] = {"plan": plan, "created": created}
        return result

    def _write(self, entries):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({"version": 1, "entries": entries}, indent=1, sort_keys=True).encode()
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".plan-cache-")
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(data)
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    # ---- use -------------------------------------------------------------------------------------
    def get(self, key):
        """The typed plan stored under `key`, or None."""
        row = self._load().get(key)
        return dict(row["plan"], parameters=dict(row["plan"]["parameters"])) if row else None

    def put(self, key, request, intent, text=""):
        """Store one validated typed request. False when it may not be cached."""
        if len(str(text)) > MAX_TEXT_CHARS:
            return False
        plan = clean_plan({"action": request.get("action"), "parameters": request.get("parameters"), "intent": intent})
        if plan is None:
            return False
        entries = self._load()
        entries.pop(key, None)
        entries[key] = {"plan": plan, "created": self._now()}
        while len(entries) > self.max_entries:
            del entries[min(entries, key=lambda k: entries[k]["created"])]
        try:
            self._write(entries)
        except OSError:
            return False                     # a full or read-only disk must not stop a request
        return True

    def drop(self, key):
        entries = self._load()
        if entries.pop(key, None) is not None:
            try:
                self._write(entries)
            except OSError:
                pass

    def count(self):
        return len(self._load())

    def clear(self):
        """Forget everything; returns how many entries there were."""
        before = self.count()
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        return before
