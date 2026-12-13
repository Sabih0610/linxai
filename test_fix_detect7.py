"""Argument-shape rules added after the second pass over the Atomic Red Team run d misses (13 Dec 2026). Offline: synthetic records through
the real normalize/detect; no sensor, no root. What these cannot show: that the VM sensor delivers the arguments (the lab run measures it).

Each rule has a positive case taken from the Atomic test it answers, and realistic benign near-misses that must stay silent.
Plain single discovery commands stay unreported by design and are tested here too."""
import json
import unittest
from pathlib import Path

from security.events import detect, normalize, argv_shape
from test_fix_detect6 import exec_record

ROOT = Path(__file__).resolve().parent


def run(path, args, **more):
    event = normalize(exec_record(path, args, **more), "h", "b", source="kernel")
    incident = detect(event)
    return incident, event


def rule_of(path, args):
    incident, _ = run(path, args)
    return incident["rule"] if incident else None


class Cases:
    rule = None
    severity = None
    positives = ()          # (path, args)
    benign = ()

    def test_positive_cases(self):
        for path, args in self.positives:
            incident, _ = run(path, args)
            self.assertIsNotNone(incident, args)
            self.assertEqual((incident["rule"], incident["severity"]), (self.rule, self.severity), args)
            self.assertEqual(incident["response"], "advisory" if self.severity == "low" else "none")

    def test_benign_near_misses_stay_quiet(self):
        self.assertGreaterEqual(len(self.benign), 3)
        for path, args in self.benign:
            self.assertIsNone(rule_of(path, args), args)


class CredentialStoreSearchTests(Cases, unittest.TestCase):
    rule, severity = "credential_store_search", "low"
    positives = (("/usr/bin/find", ["find", "//.oci/sessions", "-name", "token", "-type"]),                         # T1552.001-17
                 ("/usr/bin/find", ["find", "/tmp/x/atomic_t1555_005", "(", "-name", "*.kdbx", "-o"]),             # T1555.005-5
                 ("/usr/bin/find", ["find", "/", "-name", ".git-credentials"]),
                 ("/usr/bin/find", ["find", "/home", "-iname", "*.kdbx"]),
                 ("/usr/bin/find", ["find", "-L", "/home/u/.aws", "-type", "f"]),
                 ("/usr/bin/plocate", ["plocate", ".kdbx"]),
                 ("/usr/bin/find", ["find", "/home", "-path", "*/.config/gcloud/*"]))
    benign = (("/usr/bin/find", ["find", ".", "-name", "*.py"]),
              ("/usr/bin/find", ["find", "/var/log", "-name", "*.log", "-mtime", "+7"]),
              ("/usr/bin/find", ["find", "/home/u/.aws/cli/cache", "-type", "f", "-mtime"]),        # housekeeping of a cache
              ("/usr/bin/find", ["find", "/home/u/.ssh", "-name", "*.pub"]),
              ("/usr/bin/find", ["find", "/home/u/Music", "-name", "*.mp3"]),
              ("/usr/bin/find", ["find", ".", "-name", "credentials_test.py"]),
              ("/usr/bin/locate", ["locate", "libssl.so"]),
              ("/usr/bin/cat", ["cat", "/home/u/.aws/credentials"]),                                    # a read is a file open, not this rule
              ("/usr/bin/find", ["find", "/usr/bin", "-name", "python3"]))


class DatabaseHistoryReadTests(Cases, unittest.TestCase):
    rule, severity = "database_history_read", "low"
    positives = (("/usr/bin/cat", ["cat", "/tmp/x/home/.mysql_history"]),                                   # T1552.003-4
                 ("/usr/bin/grep", ["grep", "-i", "password", "/home/u/.psql_history"]),
                 ("/usr/bin/tail", ["tail", "-n", "100", ".sqlite_history"]),
                 ("/usr/bin/cp", ["cp", "/home/u/.rediscli_history", "/tmp/loot"]))
    benign = (("/usr/bin/cat", ["cat", "/home/u/.bashrc"]),
              ("/usr/bin/grep", ["grep", "pass", "/etc/hosts"]),
              ("/usr/bin/ls", ["ls", "-la", "/home/u/.mysql_history"]),                                 # listing is not reading
              ("/usr/bin/vim", ["vim", "/home/u/.psql_history"]),                                     # an editor is not a reader tool here
              ("/usr/bin/mysql", ["mysql", "--defaults-file=/home/u/.my.cnf", "-e", "select 1"]),
              ("/usr/bin/grep", ["grep", "-n", "mysql_history", "/home/u/notes.txt"]),
              ("/usr/bin/less", ["less", "/home/u/mysql_history.txt"]))


class ShellSpawnEscapeTests(Cases, unittest.TestCase):
    rule, severity = "shell_spawn_escape", "warning"
    positives = (("/usr/bin/mawk", ["awk", 'BEGIN {system("/bin/sh &")}']),                                 # T1059.004-14
                 ("/usr/bin/gawk", ["gawk", "BEGIN{system(\"sh\")}"]),
                 ("/usr/bin/python3.12", ["python3", "-c", 'import pty; pty.spawn("/bin/bash")']),
                 ("/usr/bin/python3.12", ["python3", "-c", "import os; os.system('/bin/sh -i')"]),
                 ("/usr/bin/perl", ["perl", "-e", 'exec "/bin/sh";']),
                 ("/usr/bin/find", ["find", ".", "-exec", "/bin/sh", "-p", "\\;"]),
                 ("/usr/bin/lua5.4", ["lua", "-e", 'os.execute("/bin/sh")']))
    benign = (("/usr/bin/mawk", ["awk", 'BEGIN{system("date")}']),
              ("/usr/bin/mawk", ["awk", "{print $1}", "/etc/passwd"]),
              ("/usr/bin/mawk", ["awk", 'BEGIN{system("bash build.sh")}']),                            # a shell running a script is ordinary
              ("/usr/bin/python3.12", ["python3", "-c", 'import os; os.system("ls -l")']),
              ("/usr/bin/python3.12", ["python3", "-c", 'import pty; pty.spawn("ls")']),
              ("/usr/bin/perl", ["perl", "-e", 'print "sh\\n"']),
              ("/usr/bin/find", ["find", ".", "-exec", "sh", "{}", "\\;"]),
              ("/usr/bin/find", ["find", ".", "-name", "*.sh", "-exec", "chmod", "+x"]),
              ("/usr/bin/find", ["find", ".", "-exec", "sh", "-c", "echo"]))


class CommandLoggingTrapTests(Cases, unittest.TestCase):
    rule, severity = "shell_command_logging_trap", "warning"
    positives = (("/usr/bin/bash", ["bash", "-c", "trap 'echo \"$BASH_COMMAND\" >> /tmp/x/art-fish.txt' DEBUG\\x0awhoami\\x0aid"]),       # T1546.005-5
                 ("/usr/bin/bash", ["bash", "-c", 'trap "logger -- $BASH_COMMAND" DEBUG; ls']),
                 ("/usr/bin/bash", ["bash", "-c", "trap -- 'echo ${BASH_COMMAND} >> /tmp/l' DEBUG"]))
    benign = (("/usr/bin/bash", ["bash", "-c", "trap 'echo failed: $BASH_COMMAND' ERR; make"]),          # ERR traps report the failing command
              ("/usr/bin/bash", ["bash", "-c", "trap 'rm -f /tmp/lock' EXIT INT; sleep 1"]),
              ("/usr/bin/bash", ["bash", "-c", "trap '' DEBUG"]),
              ("/usr/bin/bash", ["bash", "-c", "trap 'echo tick' DEBUG; ls"]),                         # a DEBUG trap that does not log the command
              ("/usr/bin/bash", ["bash", "build.sh", "trap", "DEBUG"]),
              ("/usr/bin/python3.12", ["python3", "-c", "trap '$BASH_COMMAND' DEBUG"]))


class TimestampCopyTests(Cases, unittest.TestCase):
    rule, severity = "timestamp_copied_from_system_file", "low"
    positives = (("/usr/bin/touch", ["touch", "-acmr", "/bin/sh", "/tmp/x/T1070.006-reference.txt"]),         # T1070.006-4
                 ("/usr/bin/touch", ["touch", "-r", "/usr/bin/ls", "payload"]),
                 ("/usr/bin/touch", ["touch", "--reference=/usr/sbin/sshd", "payload"]),
                 ("/usr/bin/touch", ["touch", "--reference", "/bin/bash", "payload"]),
                 ("/usr/bin/touch", ["touch", "-r/bin/sh", "payload"]))
    benign = (("/usr/bin/touch", ["touch", "-r", "reference.txt", "target.txt"]),                            # build tooling keeps a local stamp
              ("/usr/bin/touch", ["touch", "-r", "/home/u/src/a.c", "/home/u/build/a.o"]),
              ("/usr/bin/touch", ["touch", "-r", "/var/lib/dpkg/status", "stamp"]),
              ("/usr/bin/touch", ["touch", "-d", "2020-01-01", "file"]),
              ("/usr/bin/touch", ["touch", "-c", "/bin/sh"]),
              ("/usr/bin/touch", ["touch", "/tmp/x/f"]),
              ("/usr/bin/touch", ["touch", "-a", "-m", "/usr/bin/foo"]))


class SecuritySoftwareDiscoveryTests(Cases, unittest.TestCase):
    rule, severity = "security_software_discovery", "low"
    positives = (("/usr/bin/grep", ["grep", "-E", "falcond|nessusd|cbagentd|td-agent|packetbeat|filebeat|auditbeat|osqueryd"]),    # T1518.001-4
                 ("/usr/bin/grep", ["egrep", "falcond|nessusd|cbagentd"]),
                 ("/usr/bin/pidof", ["pidof", "falcond", "osqueryd", "clamd"]),
                 ("/usr/bin/grep", ["grep", "-e", "sysmon\\|suricata\\|wazuh-agent"]))
    benign = (("/usr/bin/grep", ["grep", "falcond"]),
              ("/usr/bin/pgrep", ["pgrep", "-a", "filebeat|auditbeat|packetbeat"]),                      # one vendor's own agents
              ("/usr/bin/grep", ["grep", "nessusd|osqueryd", "ps.txt"]),                                   # two names only
              ("/usr/bin/grep", ["grep", "-r", "TODO|FIXME|XXX", "src"]),
              ("/usr/bin/ps", ["ps", "aux", "falcond", "nessusd", "cbagentd"]),
              ("/usr/bin/grep", ["grep", "error", "/var/log/syslog"]))


class MediaNamedScriptTests(Cases, unittest.TestCase):
    rule, severity = "script_with_media_name", "low"
    positives = (("/usr/bin/dash", ["sh", "/tmp/x/image.png"]),                                              # T1036.008-1
                 ("/usr/bin/bash", ["bash", "-x", "/home/u/holiday.JPG"]),
                 ("/usr/bin/python3.12", ["python3", "/tmp/x/report.pdf"]),
                 ("/usr/bin/perl", ["perl", "invoice.docx"]))
    benign = (("/usr/bin/dash", ["sh", "/home/u/install.sh"]),
              ("/usr/bin/dash", ["sh", "notes.txt"]),                                                    # .txt scripts exist
              ("/usr/bin/bash", ["bash", "-c", "convert a.png b.jpg"]),                                  # -c: a command string
              ("/usr/bin/bash", ["bash", "-ec", "optipng image.png"]),
              ("/usr/bin/python3.12", ["python3", "-c", "open('a.png')"]),
              ("/usr/bin/python3.12", ["python3", "-m", "http.server"]),
              ("/usr/bin/python3.12", ["python3", "plot.png.py"]),
              ("/usr/bin/convert", ["convert", "a.png", "b.jpg"]),
              ("/usr/bin/cat", ["cat", "image.png"]))


class StillUnreportedTests(unittest.TestCase):
    """Deliberate: single ordinary commands from the Atomic list stay silent, one by one."""

    def test_plain_discovery_and_ordinary_commands_are_not_incidents(self):
        for path, args in (("/usr/bin/whoami", ["whoami"]), ("/usr/bin/ps", ["ps", "aux"]), ("/usr/bin/hostname", ["hostname"]),
                           ("/usr/bin/locale", ["locale"]), ("/usr/bin/date", ["date"]), ("/usr/bin/systemctl", ["systemctl", "--type=service"]),
                           ("/usr/bin/base64", ["base64", "-d", "/tmp/x/T1140.encoded"]), ("/usr/bin/gzip", ["gzip", "-k", "/home/u/victim.txt"]),
                           ("/usr/bin/cat", ["cat", "/etc/passwd"]), ("/usr/bin/mkdir", ["mkdir", "/tmp/x/.hidden-directory"]),
                           ("/usr/bin/bash", ["bash", "/tmp/tmp.AbCdEfGhIj"]), ("/usr/bin/dash", ["sh"]),
                           ("/usr/bin/find", ["find", ".", "-type", "f", "-name", ".*"]), ("/usr/bin/grep", ["grep", "x:0:", "/etc/passwd"])):
            self.assertIsNone(rule_of(path, args), args)

    def test_setuid_sweep_stays_an_information_note(self):
        incident, event = run("/usr/bin/find", ["find", "/usr/bin", "-perm", "-4000"])
        self.assertIsNone(incident)
        self.assertEqual(event["advisory"]["rule"], "setuid_file_sweep")


class OrderAndRobustnessTests(unittest.TestCase):
    def test_earlier_rules_keep_precedence(self):
        # a history rewrite by sh -c that also carries an awk escape stays a history incident: the first matching rule wins
        self.assertEqual(rule_of("/usr/bin/dash", ["sh", "-c", "cat /dev/null > /home/u/.bash_history"]), "history_file_tampering")
        self.assertEqual(rule_of("/tmp/x/touch", ["touch", "-r", "/bin/sh", "f"]), "temporary_executable_attempt")

    def test_no_command_line_or_odd_arguments_never_raise(self):
        self.assertIsNone(argv_shape("find", None))
        self.assertIsNone(argv_shape("touch", ["touch"]))
        self.assertIsNone(argv_shape("awk", []))
        self.assertIsNone(argv_shape("touch", ["touch", "-r"]))
        self.assertIsNone(argv_shape("find", ["find"]))
        self.assertIsNone(rule_of("/usr/bin/find", None))

    def test_the_incident_never_stores_a_command_as_a_policy(self):
        incident, _ = run("/usr/bin/mawk", ["awk", 'BEGIN {system("/bin/sh &")}'])
        self.assertEqual(incident["response"], "none")
        self.assertNotIn("policy", incident)
        self.assertEqual(incident["state"], "observed")

    def test_exec_events_reach_the_monitor_without_sensor_changes(self):
        from security.events import admit
        for path, args in (("/usr/bin/touch", ["touch", "-r", "/bin/sh", "f"]), ("/usr/bin/mawk", ["awk", 'BEGIN {system("/bin/sh")}'])):
            self.assertTrue(admit(exec_record(path, args)))          # exec records are always kept by the sensor's filter


class LabCaseTests(unittest.TestCase):
    NEW = ("credential_store_search", "database_history_read", "shell_spawn_escape", "shell_command_logging_trap",
           "timestamp_copied_from_system_file", "security_software_discovery", "script_with_media_name")

    def test_rules_run_has_a_harmless_case_for_each_and_the_coverage_file_lists_them(self):
        script = (ROOT / "scripts" / "lab" / "vm" / "rules-run.sh").read_bytes()
        self.assertNotIn(b"\r", script)
        script = script.decode("utf-8")
        data = json.loads((ROOT / "scripts" / "lab" / "rule_coverage.json").read_text(encoding="utf-8"))
        listed = {row["rule"]: row for row in data["builtin_rows"]}
        for rule in self.NEW:
            self.assertIn(f"# rule: {rule}", script)
            self.assertIn(rule, listed)
            self.assertRegex(listed[rule]["atomic"], r"^T\d{4}(\.\d{3})?-\d+$")
            self.assertIn(listed[rule]["severity"], ("low", "warning"))
        import re
        code = re.sub(r"'[^']*'", "''", "\n".join(l for l in script.splitlines() if not l.lstrip().startswith("#")))
        self.assertNotRegex(code, r"\bsudo\b")


if __name__ == "__main__":
    unittest.main()
