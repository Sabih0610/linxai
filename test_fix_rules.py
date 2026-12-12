"""Detection rules adapted from public rule sets (13 Dec 2026). Offline: synthetic sensor records through
the real normalize() and detect(); no BCC, no root, no kernel, no network. Every case is a fixed,
bounded record: nothing loops on a clock or waits.

What these tests cannot show: that a rule is quiet on a real host (false-alarm rates are judgements, not
measurements), or that a real sensor delivers the record a case assumes. scripts/lab/vm/rules-run.sh and
scripts/lab/attack_coverage.py measure that on the lab, run by the owner."""
import json
from pathlib import Path
import tempfile
import unittest

from operations.explain import explain_incident
from security import rules, settings
from security.events import detect, normalize

ROOT = Path(__file__).resolve().parent
HOST, BOOT = "h", "b"
O_WRONLY = 0o1


def make(kind, **fields):
    payload = {"pid": 4242, "uid": 1000, "start_ns": 77, "monotonic_ns": 1000, "process": "x"}
    payload.update(fields)
    return normalize({"event_type": kind, "payload": payload}, HOST, BOOT, source="kernel")


def run(path, uid=1000, process=None):
    """An exec record whose path the sensor placed (so the rules judge it as it stands)."""
    return make("process_exec", uid=uid, process=process or path.rsplit("/", 1)[-1][:15], filename=path, path=path, path_how="cwd")


def connect(address, port, process="x", uid=1000):
    return make("network_connect", process=process, uid=uid, dest_ip=address, dest_port=port, family=2, protocol=6)


def write_open(path, flags=O_WRONLY, uid=0, process="vim"):
    return make("file_open", uid=uid, process=process, filename=path, flags=flags)


class Base(unittest.TestCase):
    def setUp(self):
        rules.configure({})
        self.addCleanup(rules.configure, {})

    def hit(self, event, name, project=None):
        incident = detect(event)
        self.assertIsNotNone(incident, name)
        self.assertEqual(incident["rule"], name)
        if project:
            self.assertEqual(incident["rule_source"]["project"], project)
        return incident

    def quiet(self, event):
        self.assertIsNone(detect(event))
        self.assertNotIn("advisory", event)


class CatalogueTests(Base):
    def test_every_shipped_catalogue_loads_and_carries_full_attribution(self):
        loaded = rules.load(force=True)
        self.assertGreaterEqual(len(loaded), 13)
        self.assertEqual(len({r["id"] for r in loaded}), len(loaded))
        for rule in loaded:
            source = rule["source"]
            for key in ("project", "rule_id", "title", "author", "licence", "url", "commit", "modified", "mitre"):
                self.assertTrue(source[key] not in (None, "") or key in ("modified", "mitre"), f"{rule['id']} lacks {key}")
            self.assertTrue(source["url"].startswith("https://github.com/") and source["commit"] in source["url"])
            self.assertEqual(rule["state"], "active")
            if source["modified"]:
                self.assertTrue(source["modification"])
            self.assertRegex(rule["id"], r"^linxai\.(falco|sigma)\.")

    def test_licences_are_named_and_the_unread_one_says_so(self):
        by_project = {r["source"]["project"]: r["source"] for r in rules.load()}
        self.assertEqual(by_project["falcosecurity/rules"]["licence_spdx"], "Apache-2.0")
        self.assertIn("Detection Rule License", by_project["SigmaHQ/sigma"]["licence"])
        self.assertFalse(by_project["SigmaHQ/sigma"]["licence_text_read"])

    def test_malformed_rules_are_refused(self):
        source = {"project": "p/q", "licence": "X", "licence_name": "X", "licence_text_read": False, "commit": "a" * 40, "retrieved": "d"}
        good = {"id": "linxai.sigma.abc123.sample_rule", "name": "sample_rule", "version": 1, "state": "active", "title": "t", "severity": "warning",
                "mitre": ["T1059"], "upstream": {"rule_id": "i", "title": "t", "author": "a", "file": "f.yml"}, "modified": False,
                "match": {"kind": "process_exec", "all": [{"field": "basename", "op": "equals", "value": "x"}]}}
        rules._compile(good, source)
        bad = [dict(good, extra=1), dict(good, severity="loud"), dict(good, state="on"), dict(good, mitre=["x"]),
               dict(good, modified=True),                                                       # a modified rule must say how
               dict(good, extends="persistence_write_attempt"),
               dict(good, upstream={**good["upstream"], "author": "a\x1b[2J"}),                 # control characters in attribution
               dict(good, match={"kind": "process_exec", "all": [{"field": "environment", "op": "equals", "value": "x"}]}),
               dict(good, match={"kind": "process_exec", "all": [{"field": "basename", "op": "regex", "value": "x"}]}),
               dict(good, match={"kind": "process_exec", "all": [{"field": "basename", "op": "equals", "value": 3}]}),
               dict(good, match={"kind": "process_exec", "all": [{"field": "uid", "op": "startswith", "value": 3}]}),
               dict(good, match={"kind": "process_exec", "all": [{"field": "basename", "op": "equals", "param": "undeclared"}]}),
               dict(good, match={"kind": "other", "all": []})]
        for raw in bad:
            with self.assertRaises(rules.RuleError, msg=str(raw)[:80]):
                rules._compile(raw, source)

    def test_attribution_cannot_be_changed_by_event_text(self):
        event = run("/usr/bin/gobuster", process='Based on "evil" (id 1)\n')
        incident = self.hit(event, "attack_tool_execution", "SigmaHQ/sigma")
        self.assertEqual(incident["rule_source"]["rule_id"], "a015e032-146d-4717-8944-7a1884122111")
        self.assertNotIn("evil", json.dumps(incident["rule_source"]))


class ExecRuleTests(Base):
    def test_hacktool_extends_attack_tool_execution_with_attribution(self):
        incident = self.hit(run("/usr/bin/gobuster"), "attack_tool_execution", "SigmaHQ/sigma")
        self.assertEqual(incident["severity"], "warning")
        self.assertEqual(incident["response"], "none")
        self.assertEqual(incident["rule_source"]["author"], "Nasreddine Bencherchali (Nextron Systems), Georg Lauenstein (sure[secure])")
        self.assertTrue(incident["rule_source"]["modified"])
        for name in ("/opt/tools/pspy64", "/home/u/linpeas", "/usr/bin/evil-winrm"):
            self.hit(run(name), "attack_tool_execution")
        self.quiet(run("/usr/bin/ls"))
        self.quiet(run("/usr/bin/gobusterx"))
        self.quiet(run("/usr/bin/httpx"))                       # left out on purpose: an ordinary Python tool

    def test_a_built_in_rule_keeps_its_own_incident_without_adapted_attribution(self):
        incident = detect(run("/usr/bin/nmap"))
        self.assertEqual(incident["rule"], "attack_tool_execution")
        self.assertNotIn("rule_source", incident)
        incident = detect(run("/tmp/gobuster"))                 # the temporary-directory rule is earlier and wins
        self.assertEqual(incident["rule"], "temporary_executable_attempt")
        self.assertNotIn("rule_source", incident)

    def test_network_tools_warn_and_diagnostic_tools_are_information_only(self):
        for name in ("/usr/bin/ngrep", "/usr/bin/telnet", "/usr/bin/nc", "/usr/bin/zmap"):
            self.hit(run(name), "attack_tool_execution", "falcosecurity/rules")
        self.quiet(run("/usr/bin/ngrepper"))
        for name in ("/usr/bin/dig", "/usr/sbin/tcpdump", "/usr/bin/tshark"):
            event = run(name)
            self.assertIsNone(detect(event), name)              # no incident
            note = event["advisory"]
            self.assertEqual((note["rule"], note["severity"]), ("network_tool_observed", "info"))
            self.assertEqual(note["rule_source"]["project"], "falcosecurity/rules")
        other = run("/usr/bin/host")
        self.assertIsNone(detect(other))
        self.assertNotIn("advisory", other)

    def test_bulk_data_removal_matches_the_tools_and_the_mkfs_variants(self):
        for name in ("/usr/bin/shred", "/sbin/mke2fs", "/sbin/mkfs", "/sbin/mkfs.ext4", "/sbin/mkfs.xfs"):
            incident = self.hit(run(name), "bulk_data_removal_tool", "falcosecurity/rules")
            self.assertEqual(incident["rule_source"]["mitre"], ["T1485"])
        for name in ("/usr/bin/mkdir", "/usr/bin/mktemp", "/usr/bin/mkfsx", "/usr/bin/shredder"):
            self.quiet(run(name))

    def test_user_management_is_information_only(self):
        for name in ("/usr/sbin/useradd", "/usr/sbin/usermod", "/usr/sbin/chpasswd", "/usr/bin/passwd", "/usr/sbin/deluser"):
            event = run(name)
            self.assertIsNone(detect(event), name)
            self.assertEqual(event["advisory"]["rule"], "user_management_tool")
            self.assertEqual(event["advisory"]["severity"], "info")
        self.quiet(run("/usr/bin/sudo"))
        self.quiet(run("/usr/bin/su"))                          # the original excludes su and sudo

    def test_web_account_commands_use_the_web_uid_and_the_owner_can_change_it(self):
        self.hit(run("/bin/sh", uid=33), "web_account_command_execution", "SigmaHQ/sigma")
        self.hit(run("/usr/bin/whoami", uid=33), "web_account_command_execution")
        self.quiet(run("/bin/sh", uid=1000))                    # another account
        self.quiet(run("/usr/sbin/apache2", uid=33))            # the web server itself and its workers are not matched
        self.quiet(run("/usr/bin/convert", uid=33))             # an ordinary helper program is not matched
        self.assertEqual(rules.configure({"web_uids": [48, 99]}), {"web_uids": [48, 99]})
        self.hit(run("/bin/bash", uid=48), "web_account_command_execution")
        self.quiet(run("/bin/sh", uid=33))                      # the default account no longer applies
        self.assertEqual(rules.configure({"web_uids": ["33"]}), {})     # wrong types are ignored, the default stands
        self.hit(run("/bin/sh", uid=33), "web_account_command_execution")

    def test_service_directories_catch_a_program_start_but_not_lookalikes(self):
        self.hit(run("/var/www/html/uploads/shell"), "service_directory_execution", "SigmaHQ/sigma")
        self.hit(run("/srv/www/x"), "service_directory_execution")
        self.hit(run("/var/lib/mysql/plugin"), "service_directory_execution")
        self.quiet(run("/var/wwwroot/x"))
        self.quiet(run("/usr/bin/php"))
        self.quiet(run("/var/lib/mysqlx/x"))

    def test_a_name_cut_by_the_probe_is_judged_by_what_it_can_still_reach(self):
        cut = "/var/www/" + "d" * 118                          # 127 bytes: the probe's buffer is full
        self.assertEqual(len(cut.encode()), 127)
        self.hit(make("process_exec", filename=cut, path=cut, path_how="truncated"), "service_directory_execution")
        short = "/var/w"                                       # a visible part that can still reach /var/www/
        self.hit(make("process_exec", filename=short, path=short, path_how="truncated"), "service_directory_execution")
        self.quiet(make("process_exec", filename="/opt/" + "d" * 120, path="/opt/" + "d" * 120, path_how="truncated"))

    def test_insmod_doas_and_at(self):
        self.hit(run("/usr/sbin/insmod"), "insmod_execution", "SigmaHQ/sigma")
        self.hit(run("/usr/bin/doas"), "doas_execution")
        self.hit(run("/usr/bin/at"), "scheduled_job_at")
        self.hit(run("/usr/sbin/atd"), "scheduled_job_at")
        for name in ("/usr/sbin/modprobe", "/usr/bin/cat", "/usr/bin/data", "/usr/bin/doasx"):
            self.quiet(run(name))
        self.assertFalse(detect(run("/usr/bin/doas"))["rule_source"]["modified"])      # the logic is the source's

    def test_a_relative_name_is_judged_by_its_file_name(self):
        event = make("process_exec", filename="./doas", path="./doas", path_how="unresolved")
        self.hit(event, "doas_execution")
        self.quiet(make("process_exec", filename="./www/x", path="./www/x", path_how="unresolved"))


class FileAndNetworkRuleTests(Base):
    def test_sudoers_writes_by_root_are_caught_and_the_exceptions_are_narrow(self):
        incident = self.hit(write_open("/etc/sudoers.d/90-evil"), "sudoers_write", "SigmaHQ/sigma")
        self.assertEqual(incident["severity"], "high")
        self.hit(write_open("/etc/sudoers"), "sudoers_write")
        self.quiet(write_open("/etc/sudoers", flags=0))                                   # a read
        self.quiet(write_open("/etc/sudoers.d/90-evil", process="visudo"))
        self.quiet(write_open("/etc/sudoers.d/README.dpkg-new", process="dpkg"))
        self.hit(write_open("/etc/sudoers.d/90-evil", process="dpkg"), "sudoers_write")    # dpkg is excepted for one file only
        self.hit(write_open("/etc/sudoers.d/README.dpkg-new", process="vim"), "sudoers_write")
        self.quiet(write_open("/etc/hosts"))
        # A non-root account is still taken by the built-in rule, which comes first.
        self.hit(write_open("/etc/sudoers", uid=1000), "sensitive_file_attempt")

    def test_ssh_to_a_web_dns_or_backdoor_port_needs_a_public_destination(self):
        self.hit(connect("203.0.113.7", 443, "ssh"), "ssh_unusual_port", "falcosecurity/rules")
        self.hit(connect("203.0.113.7", 8080, "ssh"), "ssh_unusual_port")
        self.quiet(connect("203.0.113.7", 22, "ssh"))
        self.quiet(connect("10.1.2.3", 443, "ssh"))
        self.quiet(connect("203.0.113.7", 443, "curl"))
        udp = make("network_connect", process="ssh", dest_ip="203.0.113.7", dest_port=443, family=2, protocol=17)
        self.quiet(udp)

    def test_callback_ports_need_a_public_destination(self):
        for port in (888, 999, 6789, 50501):
            self.hit(connect("198.51.100.4", port), "malware_callback_port", "SigmaHQ/sigma")
        for address in ("127.0.0.1", "10.0.0.5", "172.16.4.4", "192.168.1.9", "169.254.1.1"):
            self.quiet(connect(address, 6789))
        for port in (2222, 4000, 51820, 8531, 443):             # dropped from the list on purpose
            self.quiet(connect("198.51.100.4", port))
        self.hit(connect("198.51.100.4", 4444), "unusual_connection_attempt")             # the built-in rule keeps 4444

    def test_the_transport_twin_of_a_connection_is_not_judged_twice(self):
        twin = make("network_connect", process="ssh", dest_ip="203.0.113.7", dest_port=443, family=2)
        self.assertIsNone(detect(twin))                         # an unmarked syscall-level record from an older sensor


class ExplainAndDataTests(Base):
    def test_explain_shows_who_the_rule_is_based_on(self):
        incident = detect(run("/usr/bin/doas"))
        text = " ".join(explain_incident(incident))
        for needle in ("doas_execution", "Linux Doas Tool Execution", "067d8238-7127-451c-a9ec-fa78045b618b",
                       "Sittikorn S, Teoderick Contreras", "Detection Rule License (DRL) 1.1", "not yet read", "modified: no", "github.com/SigmaHQ/sigma"):
            self.assertIn(needle, text)
        falco = " ".join(explain_incident(detect(run("/usr/bin/shred"))))
        self.assertIn("The Falco Authors", falco)
        self.assertIn("Apache License 2.0", falco)
        self.assertIn("modified: yes", falco)
        self.assertNotIn("not yet read", falco)
        plain = " ".join(explain_incident(detect(run("/usr/bin/nmap"))))
        self.assertNotIn("Based on", plain)                     # a LINxAI rule has no "based on" line

    def test_explain_prints_attribution_as_bounded_plain_text(self):
        incident = {"rule": "r", "severity": "warning", "evidence": {"uid": 1, "target": {"path": "/x"}},
                    "rule_source": {"project": "SigmaHQ/sigma", "title": "T\x1b[31m" + "x" * 900, "author": "A\nB", "rule_id": "id", "licence": "L",
                                    "url": "https://u", "modified": True, "modification": "m" * 900, "linxai_id": "l", "state": "active"}}
        lines = explain_incident(incident)
        for line in lines:
            self.assertNotIn("\x1b", line)
            self.assertNotIn("\n", line)
            self.assertLess(len(line), 900)

    def test_third_party_document_lists_every_adapted_rule_and_the_unread_licence(self):
        text = (ROOT / "docs" / "THIRD_PARTY_RULES.md").read_text(encoding="utf-8")
        for rule in rules.load():
            self.assertIn(rule["id"], text)
            self.assertIn(rule["source"]["rule_id"], text)
            self.assertIn(rule["source"]["author"], text)
        for needle in ("Apache License 2.0", "Detection Rule License (DRL) 1.1", "has not been read by anyone"):
            self.assertIn(needle, text)

    def test_coverage_data_has_a_row_and_a_reproduction_for_every_rule(self):
        from scripts.lab import attack_coverage as coverage
        table = coverage.rule_specs()
        ids = [row["id"] for row in table]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertFalse(set(ids) & {item["id"] for item in coverage.specs()})
        self.assertEqual(len(coverage.all_specs()), len(coverage.specs()) + len(table))
        script = (ROOT / "scripts" / "lab" / "vm" / "rules-run.sh").read_text(encoding="utf-8")
        covered = {row["rule"] for row in table}
        for rule in rules.load():
            self.assertIn(rule["name"], covered, rule["id"])
            self.assertIn(f"# rule: {rule['name']} ", script + " ", rule["id"])
        for row in table:
            self.assertLessEqual(set(row), coverage.FIELDS, row["id"])
            self.assertRegex(row["technique"], coverage.ID_FORMAT)
            row["run"].format(tmp="/tmp/x", home="/tmp/x/home", port=1, c2port=2, rt="/run/user/1000")
            if row["expected"]:
                self.assertIn(row["expected"][0], {r["rule"] for r in rules.load()} | {"attack_tool_execution"})
            if row["run"].startswith("(not run)") or row["unreproducible"] or row["needs_root"]:
                self.assertTrue(row["run"].startswith("(not run)"), row["id"])
            else:
                for word in coverage.FORBIDDEN_IN_RUN + ("curl", "nc ", "chmod", "sudo", ">>"):
                    self.assertNotIn(word, row["run"], row["id"])
                self.assertTrue("{rt}" in row["run"] or row["run"].startswith(("shred --version", "/usr/sbin/insmod --version", "sh -c '/var/www/")), row["id"])

    def test_the_lab_script_is_ordinary_user_loopback_only_and_non_destructive(self):
        import re
        script = (ROOT / "scripts" / "lab" / "vm" / "rules-run.sh").read_text(encoding="utf-8")
        self.assertIn('[ "$(id -u)" != 0 ]', script)
        code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
        for word in ("sudo", "curl", "wget", "ssh", "nc", "mkfs", "dd", "systemctl", "apt", "chmod", "tee", "kill", "useradd", "passwd -"):
            self.assertIsNone(re.search(rf"\b{re.escape(word)}\b", code), word)
        self.assertNotIn("rm -rf", code)
        self.assertIn("trap 'rm -r \"$WORK\"' EXIT", script)
        self.assertIn("shred --version", script)
        self.assertGreaterEqual(script.count("not reproduced on the lab"), 4)


class SettingsTests(unittest.TestCase):
    def test_defaults_and_a_valid_owner_file(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(settings.load(folder), {"web_uids": [33]})
            (Path(folder) / "monitor.json").write_text(json.dumps({"web_uids": [48, 1001]}), encoding="utf-8")
            self.assertEqual(settings.load(folder)["web_uids"], [48, 1001])

    def test_a_bad_file_leaves_the_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "monitor.json"
            for content in ("{not json", json.dumps({"web_uids": []}), json.dumps({"web_uids": ["33"]}), json.dumps({"web_uids": [-1]}),
                            json.dumps([1]), json.dumps({"web_uids": [1] * 17}), " " * 5000):
                path.write_text(content, encoding="utf-8")
                self.assertEqual(settings.load(folder), {"web_uids": [33]}, content[:20])


if __name__ == "__main__":
    unittest.main()
