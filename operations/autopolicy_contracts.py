"""Typed actions for automatic, time-limited blocking of an SSH brute-force source.

response.autopolicy.set      administrator action: switch the automatic policy on (with every number)
                             or off. Own polkit action id org.linxai.autopolicy.manage.
response.autopolicy.unblock  administrator action: remove one automatic block early.
response.autopolicy.status   read-only: what the policy daemon reports (state, blocks, time left).

Nothing executes here. The numbers below are the hard caps; the root policy daemon enforces the same
ones again (security/autopolicy.py imports them from this module), so the registry, the preview and
the daemon cannot disagree. The model never supplies a parameter of these actions.
"""
from dataclasses import dataclass
import ipaddress
import json

from ._policy_program import POLICY_PROGRAM

PORT = 22
THRESHOLD = (5, 50, 10)         # failures: minimum, maximum, default
WINDOW_S = (30, 600, 120)
BLOCK_S = (60, 3600, 900)
MAX_BLOCKS = 16                 # simultaneous
MAX_PER_HOUR = 6                # new blocks in any rolling hour
MAX_DAYS = 30                   # the policy itself expires
MAX_ALLOW = 32

METHODS = {"response.autopolicy.set": "autopolicy_set", "response.autopolicy.unblock": "autopolicy_unblock",
           "response.autopolicy.status": "autopolicy_status"}
AUTOPOLICY_PROGRAM = POLICY_PROGRAM.replace(
    "request['method'] = 'apply' if sys.argv[1] == 'response.network.block' else 'revoke'",
    "request['method'] = " + repr(METHODS) + "[sys.argv[1]]")
assert repr(METHODS) + "[sys.argv[1]]" in AUTOPOLICY_PROGRAM and "'revoke'" not in AUTOPOLICY_PROGRAM


class PolicyError(ValueError):
    """A policy file or action parameter outside the accepted shape."""


def _int(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise PolicyError(f"{name} must be a whole number from {low} through {high}")
    return value


def canonical_ipv4(value, name="address"):
    if not isinstance(value, str) or len(value) > 15:
        raise PolicyError(f"{name} must be a canonical IPv4 address")
    try:
        parsed = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise PolicyError(f"{name} must be a canonical IPv4 address") from exc
    if str(parsed) != value:
        raise PolicyError(f"{name} must be a canonical IPv4 address")
    return value


def validate_allow(allow):
    if not isinstance(allow, (list, tuple)) or len(allow) > MAX_ALLOW:
        raise PolicyError(f"allow must be a list of at most {MAX_ALLOW} addresses")
    result = tuple(canonical_ipv4(item, "allow entry") for item in allow)
    if len(set(result)) != len(result):
        raise PolicyError("allow entries must be unique")
    return result


def validate_set_parameters(parameters):
    """Disable is exactly {"enabled": false}; enable names every number (allow is optional)."""
    if not isinstance(parameters, dict) or type(parameters.get("enabled")) is not bool:
        raise PolicyError("enabled (true or false) is required")
    if parameters["enabled"] is False:
        if set(parameters) != {"enabled"}:
            raise PolicyError("disabling takes no other field")
        return {"enabled": False}
    needed = {"enabled", "threshold", "window_s", "block_s", "days"}
    if not needed <= set(parameters) <= needed | {"allow"}:
        raise PolicyError("enabling needs exactly enabled, threshold, window_s, block_s, days and optionally allow")
    return {"enabled": True,
            "threshold": _int(parameters["threshold"], THRESHOLD[0], THRESHOLD[1], "threshold"),
            "window_s": _int(parameters["window_s"], WINDOW_S[0], WINDOW_S[1], "window_s"),
            "block_s": _int(parameters["block_s"], BLOCK_S[0], BLOCK_S[1], "block_s"),
            "days": _int(parameters["days"], 1, MAX_DAYS, "days"),
            "allow": list(validate_allow(parameters.get("allow", [])))}


@dataclass(frozen=True)
class AutopolicySet:
    enabled: bool
    threshold: int = 0
    window_s: int = 0
    block_s: int = 0
    days: int = 0
    allow: tuple = ()


@dataclass(frozen=True)
class AutopolicyUnblock:
    address: str


@dataclass(frozen=True)
class AutopolicyStatus:
    pass


def describe(typed):
    """The administrator action in plain words, for the OS prompt and the preview."""
    if isinstance(typed, AutopolicyUnblock):
        return f"remove the automatic block on {typed.address}"
    if not typed.enabled:
        return "switch automatic SSH blocking off"
    allowed = f", {len(typed.allow)} address(es) never blocked" if typed.allow else ""
    return (f"switch automatic SSH blocking on: block a source for {typed.block_s} s after {typed.threshold} failed sign-ins "
            f"within {typed.window_s} s, for {typed.days} day(s){allowed}")


def prepare(registry, identifier, parameters, contract):
    from .registry import InvalidParameters, PreparedAction, requirement
    if registry.actor_uid is None and identifier != "response.autopolicy.status":
        raise InvalidParameters("Backend OS identity is required")
    try:
        if identifier == "response.autopolicy.status":
            if parameters:
                raise InvalidParameters("status takes no parameters")
            checks = (requirement("linux_runtime"), requirement("trusted_executable", path="/usr/bin/python3"))
            post = (requirement("exit_code", value=0), requirement("autopolicy_status_observed"))
            return PreparedAction(contract, AutopolicyStatus(), ("/usr/bin/python3", "-I", "-c", AUTOPOLICY_PROGRAM, identifier),
                                  checks, post, b"{}")
        if identifier == "response.autopolicy.unblock":
            if set(parameters) != {"address"}:
                raise InvalidParameters("exactly one address is required")
            typed = AutopolicyUnblock(canonical_ipv4(parameters["address"]))
            body = {"address": typed.address}
            scope = requirement("autopolicy_owner_scope", action=identifier, parameters=json.dumps(body, sort_keys=True))
            post = (requirement("exit_code", value=0), requirement("autopolicy_applied", action=identifier, address=typed.address))
        else:
            clean = validate_set_parameters(parameters)
            typed = AutopolicySet(clean["enabled"], clean.get("threshold", 0), clean.get("window_s", 0), clean.get("block_s", 0),
                                  clean.get("days", 0), tuple(clean.get("allow", ())))
            body = clean
            scope = requirement("autopolicy_owner_scope", action=identifier, parameters=json.dumps(body, sort_keys=True))
            post = (requirement("exit_code", value=0), requirement("autopolicy_applied", action=identifier, parameters=json.dumps(body, sort_keys=True)))
    except PolicyError as exc:
        raise InvalidParameters(str(exc)) from exc
    stdin = json.dumps({"actor_uid": registry.actor_uid, "parameters": body}, sort_keys=True, separators=(",", ":")).encode()
    checks = (requirement("linux_runtime"), requirement("trusted_executable", path="/usr/bin/python3"),
              requirement("authenticated_authorization", action=identifier), scope)
    return PreparedAction(contract, typed, ("/usr/bin/python3", "-I", "-c", AUTOPOLICY_PROGRAM, identifier), checks, post, stdin)
