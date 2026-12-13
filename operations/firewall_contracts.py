"""Read-only firewall inspection for one port (requirement 19); no execution occurs here.

Firewall rules are readable only by root, so this read goes through the broker with OS
authorization like any administrative action. It runs one fixed program, changes nothing,
and cannot be pointed at anything but a port number and tcp/udp.
"""
from dataclasses import dataclass

from ._firewall_program import FIREWALL_PROGRAM


@dataclass(frozen=True)
class FirewallQuery:
    port: int
    protocol: str = "tcp"


def prepare(registry, identifier, parameters, contract):
    from .registry import InvalidParameters, PreparedAction, requirement, validate_port
    if set(parameters) - {"port", "protocol"} or "port" not in parameters:
        raise InvalidParameters("firewall.inspect takes a port and an optional protocol")
    protocol = parameters.get("protocol", "tcp")
    if protocol not in ("tcp", "udp"):
        raise InvalidParameters("protocol must be tcp or udp")
    typed = FirewallQuery(validate_port(parameters["port"]), protocol)
    checks = (requirement("linux_runtime"), requirement("trusted_executable", path="/usr/bin/python3"),
              requirement("authenticated_authorization", action=identifier, port=typed.port))
    post = (requirement("exit_code", value=0), requirement("firewall_report_observed", port=typed.port, protocol=protocol))
    argv = ("/usr/bin/python3", "-I", "-c", FIREWALL_PROGRAM, str(typed.port), protocol)
    return PreparedAction(contract, typed, argv, checks, post)
