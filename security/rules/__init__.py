"""Detection rules adapted from public rule sets, kept as data (13 Dec 2026).

Each file in this directory is one source (`falco.json`, `sigma.json`) and holds that project's
attribution once and, for every rule, the original id and title, the author string, the file it was
read from and the LINxAI logic written from the rule's description. Nothing of an upstream rule's
text is copied beyond the identifying metadata.

The logic is a small closed grammar over typed fields of the normalized event (see FIELDS and OPS);
there is no expression language, no regular expression and no value taken from a rule at run time
that came from event content. The attribution (`rule_source`) is a fixed record built from the rule
file only and is copied into an incident; event text can never change it.

A rule is advisory: it selects no response. `state` is `active` (an incident), `shadow` (recorded on
the event as an advisory note, no incident) or `retired`. A rule whose severity is `info` never makes
an incident either. Rules are tried in file order, after every built-in rule of security.events.detect.

Licences (as read, not legal advice): Falco rules are Apache-2.0. Sigma rules are under the
Detection Rule License 1.1, whose text nobody on this project has read yet; docs/THIRD_PARTY_RULES.md
says so and lists every adapted rule.
"""
import json
import re
from pathlib import Path

RULE_DIR = Path(__file__).resolve().parent
CATALOGUES = ("falco.json", "sigma.json")           # tried in this order
KINDS = frozenset({"process_exec", "network_connect", "file_open"})
SEVERITIES = ("info", "warning", "high", "critical")
STATES = ("active", "shadow", "retired")
# Built-in rules an adapted rule may extend (its incident is raised under that name).
EXTENDABLE = frozenset({"attack_tool_execution"})
# Typed fields a predicate may read (the view built by security.events), and what each holds.
# `invoked` is the name the program was started under: the executed file's name, or for a multi-call binary (kmod) argv[0]'s name.
# `args` is the masked argument vector (a list of text) and `args_text` the same joined by single spaces;
# both exist only for an exec whose command line was captured (a rule that reads them lists requires ARGV).
FIELDS = {"path": str, "basename": str, "process": str, "uid": int, "port": int, "address": str,
          "protocol": str, "invoked": str, "external": bool, "write": bool, "watched": bool, "resolution": str,
          "args": list, "args_text": str}
TEXT_OPS = frozenset({"startswith", "endswith", "contains", "icontains", "contains_all"})
LIST_OPS = frozenset({"any_equals", "any_in", "any_startswith", "any_endswith", "any_contains"})
OPS = frozenset({"equals", "in"}) | TEXT_OPS | LIST_OPS
TEXT_LIMIT = 300                # longest metadata string
MAX_RULES, MAX_PREDICATES, MAX_VALUES = 256, 16, 256
_ID = re.compile(r"^linxai\.[a-z]+\.[0-9a-z]+\.[a-z0-9_]+$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
_MITRE = re.compile(r"^T\d{4}(\.\d{3})?$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_RULE_KEYS = {"id", "name", "version", "state", "title", "severity", "mitre", "upstream", "modified", "modification",
              "requires", "extends", "params", "match"}
_UPSTREAM_KEYS = {"rule_id", "title", "author", "file", "note"}
_SOURCE_KEYS = {"project", "licence", "licence_name", "licence_text_read", "copyright", "commit", "retrieved", "repository", "ref"}

_overrides = {}
_cache = None


class RuleError(ValueError):
    pass


def _text(value, what, limit=TEXT_LIMIT):
    if not isinstance(value, str) or not value or len(value) > limit or any(not ch.isprintable() for ch in value):
        raise RuleError(f"{what}: bounded printable text required")
    return value


def _predicate(raw, params, where):
    if not isinstance(raw, dict) or set(raw) - {"field", "op", "value", "param"}:
        raise RuleError(f"{where}: unknown predicate shape")
    field, op = raw.get("field"), raw.get("op")
    if field not in FIELDS or op not in OPS:
        raise RuleError(f"{where}: unknown field or operator")
    if ("value" in raw) == ("param" in raw):
        raise RuleError(f"{where}: exactly one of value and param")
    if "param" in raw and raw["param"] not in params:
        raise RuleError(f"{where}: undeclared param")
    value = raw.get("value", params.get(raw.get("param")))
    items = value if isinstance(value, list) else [value]
    if not items or len(items) > MAX_VALUES or op == "in" and not isinstance(value, list):
        raise RuleError(f"{where}: bad value list")
    kind = FIELDS[field]
    if (kind is list) != (op in LIST_OPS):
        raise RuleError(f"{where}: list operators belong to list fields only")
    kind = str if kind is list else kind
    for item in items:
        if type(item) is not kind or (kind is str and (not item or len(item) > 256 or "\x00" in item)):
            raise RuleError(f"{where}: value type")
    if (op in TEXT_OPS) and kind is not str:
        raise RuleError(f"{where}: text operator on a non-text field")
    return {"field": field, "op": op, "value": value, "param": raw.get("param")}


def _group(raw, params, where, allow_both=False):
    """A list of predicates. In `any` and `none` an item may also be {"both": [predicate, ...]}: a branch
    or an exception that applies only when all its predicates hold at once (a program AND a path)."""
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_PREDICATES:
        raise RuleError(f"{where}: predicate list")
    items = []
    for item in raw:
        if allow_both and isinstance(item, dict) and set(item) == {"both"}:
            members = _group(item["both"], params, where)
            if not 2 <= len(members) <= 4:
                raise RuleError(f"{where}: both needs two to four predicates")
            items.append({"both": members})
        else:
            items.append(_predicate(item, params, where))
    return items


def _compile(raw, source):
    if not isinstance(raw, dict) or set(raw) - _RULE_KEYS:
        raise RuleError("rule: unknown key")
    if not _ID.match(str(raw.get("id"))) or not _NAME.match(str(raw.get("name"))):
        raise RuleError("rule: id or name")
    where = raw["id"]
    if raw.get("state") not in STATES or raw.get("severity") not in SEVERITIES or type(raw.get("version")) is not int:
        raise RuleError(f"{where}: state, severity or version")
    if raw.get("extends") is not None and raw["extends"] not in EXTENDABLE:
        raise RuleError(f"{where}: cannot extend that rule")
    mitre = raw.get("mitre") or []
    if not isinstance(mitre, list) or not all(isinstance(code, str) and _MITRE.match(code) for code in mitre):
        raise RuleError(f"{where}: mitre")
    upstream = raw.get("upstream")
    if not isinstance(upstream, dict) or set(upstream) - _UPSTREAM_KEYS or not {"rule_id", "title", "author", "file"} <= set(upstream):
        raise RuleError(f"{where}: upstream")
    for key in ("rule_id", "title", "author", "file"):
        _text(upstream[key], f"{where} upstream.{key}")
    if type(raw.get("modified")) is not bool:
        raise RuleError(f"{where}: modified flag")
    modification = _text(raw.get("modification"), f"{where} modification", 400) if raw["modified"] else ""
    params = raw.get("params") or {}
    if not isinstance(params, dict) or any(not _NAME.match(str(key)) for key in params):
        raise RuleError(f"{where}: params")
    match = raw.get("match")
    if not isinstance(match, dict) or set(match) - {"kind", "all", "any", "none"} or match.get("kind") not in KINDS:
        raise RuleError(f"{where}: match")
    requires = raw.get("requires") or []
    if not isinstance(requires, list) or any(item not in {"ARGV"} for item in requires):
        raise RuleError(f"{where}: requires")
    url = f"https://github.com/{source['project']}/blob/{source['commit']}/{upstream['file']}"
    attribution = {"project": source["project"], "rule_id": upstream["rule_id"], "title": upstream["title"],
                   "author": upstream["author"], "licence": source["licence_name"], "licence_spdx": source["licence"],
                   "licence_text_read": source["licence_text_read"], "url": url, "commit": source["commit"],
                   "modified": raw["modified"], "modification": modification, "mitre": mitre,
                   "linxai_id": raw["id"], "state": raw["state"]}
    if source.get("copyright"):
        attribution["copyright"] = source["copyright"]
    return {"id": raw["id"], "name": raw["name"], "state": raw["state"], "severity": raw["severity"], "title": _text(raw["title"], "title"),
            "rule": raw.get("extends") or raw["name"], "incident": raw["severity"] != "info" and raw["state"] == "active",
            "kind": match["kind"], "requires": tuple(requires), "params": dict(params), "source": attribution,
            "all": _group(match.get("all"), params, where), "any": _group(match.get("any"), params, where, allow_both=True),
            "none": _group(match.get("none"), params, where, allow_both=True)}


def _read(name):
    path = RULE_DIR / name
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != 1 or set(raw) - {"schema", "source", "rules"}:
        raise RuleError(f"{name}: schema")
    source = raw.get("source")
    if not isinstance(source, dict) or set(source) - _SOURCE_KEYS or not {"project", "licence", "licence_name", "commit", "retrieved"} <= set(source):
        raise RuleError(f"{name}: source")
    if not _COMMIT.match(str(source["commit"])) or type(source.get("licence_text_read", False)) is not bool:
        raise RuleError(f"{name}: source commit or licence flag")
    source = {"licence_text_read": False, **source}
    for key in ("project", "licence", "licence_name", "retrieved", "copyright"):
        if key in source:
            _text(source[key], f"{name} source.{key}")
    if not isinstance(raw.get("rules"), list) or len(raw["rules"]) > MAX_RULES:
        raise RuleError(f"{name}: rules")
    return [_compile(item, source) for item in raw["rules"]]


def load(force=False):
    """Every adapted rule, validated. Raises RuleError on a malformed catalogue (the tests load it)."""
    global _cache
    if _cache is None or force:
        rules, seen = [], set()
        for name in CATALOGUES:
            for rule in _read(name):
                if rule["id"] in seen:
                    raise RuleError(f"duplicate rule id {rule['id']}")
                seen.add(rule["id"])
                rules.append(rule)
        _cache = rules
    return _cache


def configure(values=None):
    """Owner overrides of a rule's declared params (for example the web server's uid)."""
    global _overrides
    clean = {}
    for key, value in (values or {}).items():
        if isinstance(value, list) and len(value) <= 16 and all(type(item) is int and 0 <= item < 2**32 for item in value):
            clean[key] = list(value)
    _overrides = clean
    return dict(clean)


def _holds(predicate, view, rule):
    field, op = predicate["field"], predicate["op"]
    have = view.get(field)
    if have is None:
        return False
    value = predicate["value"]
    if predicate["param"] and predicate["param"] in _overrides:
        value = _overrides[predicate["param"]]
    values = value if isinstance(value, list) else [value]
    if op in LIST_OPS:
        if not isinstance(have, list):
            return False
        if op == "any_equals" or op == "any_in":
            return any(item in values for item in have)
        if op == "any_startswith":
            return any(item.startswith(tuple(values)) for item in have)
        if op == "any_endswith":
            return any(item.endswith(tuple(values)) for item in have)
        return any(value in item for item in have for value in values)
    if op == "equals":
        return have in values and type(have) is type(values[0])
    if op == "in":
        return have in values
    if not isinstance(have, str):
        return False
    if op == "icontains":
        low = have.lower()
        return any(item.lower() in low for item in values)
    if op == "contains_all":
        return all(item in have for item in values)
    if op == "startswith":
        if have.startswith(tuple(values)):
            return True
        # A name that filled the probe's buffer was cut: judged by what its visible part can still reach.
        return field == "path" and view.get("resolution") == "truncated" and any(item.startswith(have) for item in values)
    if op == "endswith":
        return have.endswith(tuple(values))
    return any(item in have for item in values)


def matches(rule, view):
    if view.get("kind") != rule["kind"] or rule["state"] == "retired":
        return False
    if rule["requires"] and view.get("args") is None:
        return False                                            # needs the command line, which this event does not carry
    member = lambda p: all(_holds(q, view, rule) for q in p["both"]) if "both" in p else _holds(p, view, rule)
    return (all(_holds(p, view, rule) for p in rule["all"])
            and (not rule["any"] or any(member(p) for p in rule["any"]))
            and not any(member(p) for p in rule["none"]))


def evaluate(view):
    """The first adapted rule that matches the view, as a result record, or None."""
    for rule in load():
        if matches(rule, view):
            return {"rule": rule["rule"], "severity": rule["severity"], "incident": rule["incident"],
                    "id": rule["id"], "state": rule["state"], "source": dict(rule["source"], mitre=list(rule["source"]["mitre"]))}
    return None


def attribution_lines(source, limit=240):
    """The 'Based on' lines for an incident's rule_source: plain printable text, bounded.
    The record is data copied from a rule file, never built from event content, and is still
    escaped here because an explain view prints it next to evidence."""
    if not isinstance(source, dict):
        return []

    def clean(value, size=limit):
        text = " ".join(str(value).split())
        return "".join(ch if ch.isprintable() else "?" for ch in text)[:size]

    project = clean(source.get("project"), 60)
    kind = "Falco rule" if project.startswith("falcosecurity") else "Sigma rule" if project.startswith("SigmaHQ") else "rule"
    first = (f"Rule: {clean(source.get('linxai_id'), 100)} (LINxAI adapted rule, {clean(source.get('state'), 12)}). "
             f"Based on the {project} {kind} \"{clean(source.get('title'), 120)}\" (id {clean(source.get('rule_id'), 80)}), "
             f"author: {clean(source.get('author'), 160)}.")
    licence = clean(source.get("licence"), 80) + ("" if source.get("licence_text_read") else " (licence text not yet read by this project)")
    changed = "yes (" + clean(source.get("modification"), 320) + ")" if source.get("modified") else "no"
    second = f"Licence: {licence}; modified: {changed}. " + clean(source.get("url"), 220)
    lines = [first, second]
    if source.get("copyright"):
        lines.append(clean(source["copyright"], 120))
    return lines
