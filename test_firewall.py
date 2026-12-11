"""Requirement 19: read-only firewall inspection for one port, through the broker."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from operations._firewall_program import FIREWALL_PROGRAM
from operations.broker import ADMIN, BrokerSystem, Polkit
from operations.conflicts import analyze
from operations.jobs import is_read
from operations.registry import ActionRegistry, InvalidParameters, Privilege
from operations.service import Execution, Identity, Operation

ROOT = Path(__file__).resolve().parent

RULESET = {"nftables": [
    {"metainfo": {"json_schema_version": 1}},
    {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
    {"chain": {"family": "inet", "table": "filter", "name": "lan", "handle": 2}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 5, "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [80, 443]}}}, {"drop": None}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 6, "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"range": [6000, 6010]}}}, {"jump": {"target": "lan"}}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 7, "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 443}}, {"accept": None}]}},
]}
UFW = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo Action From\n22/tcp ALLOW IN Anywhere\n443/tcp DENY IN Anywhere\n8443/tcp ALLOW IN Anywhere\n"


def run_program(port, protocol="tcp", nft=RULESET, ufw=UFW):
    """Execute the root program in-process with nft/ufw replaced by canned output."""
    def fake(argv, **kwargs):
        if argv[0] == "/usr/sbin/nft":
            return subprocess.CompletedProcess(argv, 0 if nft is not None else 1, json.dumps(nft) if nft is not None else "", "")
        if argv[0] == "/usr/sbin/ufw":
            return subprocess.CompletedProcess(argv, 0 if ufw is not None else 1, ufw or "", "")
        raise AssertionError(argv)
    out = io.StringIO()
    with patch("subprocess.run", side_effect=fake), patch.object(sys, "argv", ["-c", str(port), protocol]), contextlib.redirect_stdout(out):
        try:
            exec(compile(FIREWALL_PROGRAM, "firewall", "exec"), {"__name__": "__main__"})
        except SystemExit as stop:
            if stop.code not in (0, None): return stop.code, out.getvalue()
    return 0, out.getvalue()


class FirewallProgramTests(unittest.TestCase):
    def report(self, *args, **kwargs):
        code, text = run_program(*args, **kwargs)
        self.assertEqual(code, 0, text)
        self.assertLess(len(text), 8192)                     # fits the broker's output limit
        return json.loads(text)

    def test_rules_naming_the_port_and_their_verdicts(self):
        report = self.report(443)
        self.assertEqual([r["handle"] for r in report["rules"]], [5])          # udp 443 is not tcp 443
        self.assertEqual(report["rules"][0]["verdict"], "drop")
        self.assertEqual(report["decision"], "block")                          # RA-7: decided by hook, order and policy
        self.assertIn("inbound tcp port 443 is blocked", report["verdict"])
        self.assertEqual(report["chains"], [{"family": "inet", "table": "filter", "name": "input", "hook": "input", "policy": "drop"}])
        self.assertIn("443/tcp DENY IN Anywhere", report["ufw"])
        self.assertNotIn("8443/tcp ALLOW IN Anywhere", report["ufw"])         # 8443 is not port 443
        self.assertEqual(report["backends"], ["nftables", "ufw"])

    def test_accept_range_and_default_policy_verdicts(self):
        accepted = self.report(22)
        self.assertEqual((accepted["ipv4"], accepted["ipv6"]), ("accept", "block"))    # this ufw list has no IPv6 rule for 22
        self.assertIn("IPv4 accepted", accepted["verdict"])
        self.assertEqual(self.report(22, ufw=None)["decision"], "accept")
        ranged = self.report(6005)
        self.assertEqual(ranged["rules"][0]["verdict"], "jump lan")
        self.assertEqual(ranged["decision"], "block")                          # the jumped chain is empty; the policy drops
        self.assertIn("policy drop", " ".join(self.report(8080)["basis"]))
        self.assertEqual(self.report(443, "udp", ufw=None)["decision"], "accept")
        self.assertEqual(self.report(443, "udp")["decision"], "block")         # nftables accepts it, the ufw list does not
        open_policy = {"nftables": [{"chain": {"family": "ip", "table": "t", "name": "in", "hook": "input", "policy": "accept"}}]}
        self.assertIn("is accepted", self.report(8080, nft=open_policy, ufw=None)["verdict"])

    def test_unreadable_firewall_and_bad_arguments_fail(self):
        self.assertEqual(run_program(443, nft=None, ufw=None)[0], 3)
        self.assertEqual(run_program(0)[0], 2)
        self.assertEqual(run_program(80, "icmp")[0], 2)


class FirewallActionTests(unittest.TestCase):
    def test_contract_is_admin_fixed_argv_and_strict_parameters(self):
        registry = ActionRegistry(actor_uid=1000)
        prepared = registry.prepare("firewall.inspect", {"port": 443})
        self.assertEqual(prepared.contract.privilege, Privilege.AUTHENTICATED_ADMIN)
        self.assertEqual(prepared.argv, ("/usr/bin/python3", "-I", "-c", FIREWALL_PROGRAM, "443", "tcp"))
        self.assertIn("authenticated_authorization", [c.identifier for c in prepared.mandatory_checks])
        self.assertIn("firewall_report_observed", [c.identifier for c in prepared.postconditions])
        for bad in ({}, {"port": 0}, {"port": 443, "protocol": "icmp"}, {"port": 443, "table": "filter"}, {"port": "443; nft flush ruleset"}):
            with self.assertRaises(InvalidParameters):
                registry.prepare("firewall.inspect", bad)
        self.assertIn("firewall.inspect", ADMIN)
        self.assertTrue(is_read({"action": "firewall.inspect", "parameters": {"port": 443}}))

    def test_polkit_asks_for_the_firewall_read_action_with_the_port(self):
        runner = Mock()
        runner._run.return_value = Execution("op", (), 0)
        peer = Mock(pid=1234, start=987654, uid=1000)
        prepared = ActionRegistry(actor_uid=1000).prepare("firewall.inspect", {"port": 8443})
        with patch("security.face.FaceClient", side_effect=RuntimeError("no face service")):
            Polkit(runner).authorize(peer, Operation("op-1", Identity(1000, 1000, "owner"), "{}", prepared))
        argv = runner._run.call_args.args[1]
        self.assertEqual(argv[argv.index("--action-id") + 1], "org.linxai.firewall.read")
        self.assertIn("read firewall rules for tcp port 8443", argv)
        policy = (ROOT / "deployment" / "org.linxai.service.policy").read_text(encoding="utf-8")
        self.assertIn('<action id="org.linxai.firewall.read">', policy)

    def test_broker_verifies_the_report_matches_the_port(self):
        prepared = ActionRegistry(actor_uid=1000).prepare("firewall.inspect", {"port": 443})
        post = next(c for c in prepared.postconditions if c.identifier == "firewall_report_observed")
        system = BrokerSystem(Mock())
        good = Execution("op", prepared.argv, 0, stdout=run_program(443)[1])
        self.assertTrue(system.verify("op", post, prepared, good, Mock()).ok)
        other = Execution("op", prepared.argv, 0, stdout=run_program(22)[1])
        self.assertFalse(system.verify("op", post, prepared, other, Mock()).ok)
        self.assertFalse(system.verify("op", post, prepared, Execution("op", prepared.argv, 0, stdout="not json"), Mock()).ok)

    def test_preview_offers_the_firewall_read_when_ufw_is_on(self):
        def runner(argv):
            return "Id=web.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n"
        result = analyze("service.start", {"service": "web.service", "port_free": 8080}, runner=runner,
                         firewall=lambda: True, ports=lambda: set())
        self.assertIn({"action": "firewall.inspect", "parameters": {"port": 8080}}, [a["request"] for a in result["alternatives"]])
        quiet = analyze("service.start", {"service": "web.service", "port_free": 8080}, runner=runner,
                        firewall=lambda: False, ports=lambda: set())
        self.assertNotIn("firewall.inspect", json.dumps(quiet))


class FirewallPlanningTests(unittest.TestCase):
    def test_plain_questions_become_the_typed_firewall_read(self):
        from ai.fast_path import classify_fast
        from operations.plans import adapt_plan
        registry = ActionRegistry(actor_uid=1000)
        cases = {"is port 443 blocked?": (443, "tcp"), "show firewall rules for port 8080": (8080, "tcp"),
                 "does ufw allow udp port 53": (53, "udp"), "is port 22/tcp blocked by the firewall": (22, "tcp")}
        for text, (port, protocol) in cases.items():
            plan = classify_fast(text)
            self.assertEqual(plan["intent"], "firewall_list", text)
            prepared = adapt_plan(plan, registry)
            self.assertEqual(prepared.contract.identifier, "firewall.inspect", text)
            self.assertEqual((prepared.parameters.port, prepared.parameters.protocol), (port, protocol), text)
        self.assertEqual(classify_fast("check port 443")["intent"], "port_check")     # no firewall word: listener check
        # Change requests are not answered with a read (label eval 7 Dec 2026: these became firewall_list).
        for change in ("allow port 80 through the firewall", "open port 443 in ufw", "block port 23 in the firewall",
                       "remove the firewall rule for port 8080", "deny port 21 in ufw", "please open port 22 in ufw"):
            plan = classify_fast(change)
            self.assertNotEqual((plan or {}).get("intent"), "firewall_list", change)
        with self.assertRaises(InvalidParameters):
            adapt_plan({"intent": "firewall_list", "target": "", "port": ""}, registry)


if __name__ == "__main__":
    unittest.main()
