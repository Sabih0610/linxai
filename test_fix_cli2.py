"""Fix round 11 Dec 2026 (VM verification defects 4 and 6): incident id prefixes and socket cleanup.

Offline: no agent socket, no model, no real ~/.linxai."""
import re
import tempfile
import unittest
from pathlib import Path

from operations.agent import resolve_record_id
from test_fix_cli import bare_agent

FULL = "1b1df95a-c9e3-4d0f-8a55-0f2c9e1d7a10"
OTHER = "1b1df95a-ffff-4d0f-8a55-0f2c9e1d7a11"
ANOMALY = "bb821727-34d1-4e22-9c6b-3a1f0d9e5c42"


class PrefixStore:
    """The two methods the lookup uses, with the real Store's prefix semantics."""
    def __init__(self, rows):
        self.rows = rows

    def get(self, kind, key):
        return self.rows.get((kind, key))

    def match_prefix(self, kind, prefix, limit=2):
        return sorted(k for (found, k) in self.rows if found == kind and k.startswith(prefix))[:limit]


def incident(ident):
    return {"id": ident, "rule": "sensitive_file_attempt", "severity": "high", "detail": "/etc/shadow", "time": 1.0}


class ResolveTests(unittest.TestCase):
    def setUp(self):
        self.store = PrefixStore({("incident", FULL): incident(FULL), ("incident", OTHER): incident(OTHER),
                                  ("anomaly", ANOMALY): {"id": ANOMALY}})
        self.kinds = ("incident", "anomaly")

    def test_exact_full_id_still_works_even_when_it_is_also_a_prefix(self):
        self.assertEqual(resolve_record_id(self.store, self.kinds, FULL), ("incident", FULL))

    def test_unique_prefix_of_eight_or_more_resolves(self):
        self.assertEqual(resolve_record_id(self.store, self.kinds, "1b1df95a-c9e"), ("incident", FULL))   # as --timeline prints it
        self.assertEqual(resolve_record_id(self.store, self.kinds, "bb821727"), ("anomaly", ANOMALY))

    def test_ambiguous_prefix_is_refused_in_a_sentence(self):
        with self.assertRaisesRegex(ValueError, "more than one record"):
            resolve_record_id(self.store, self.kinds, "1b1df95a")

    def test_too_short_prefix_is_refused_in_a_sentence(self):
        with self.assertRaisesRegex(ValueError, "at least 8 characters"):
            resolve_record_id(self.store, self.kinds, "1b1df95")

    def test_unknown_and_wildcard_text_match_nothing(self):
        self.assertIsNone(resolve_record_id(self.store, self.kinds, "deadbeef"))
        self.assertIsNone(resolve_record_id(self.store, self.kinds, "%%%%%%%%"))
        self.assertIsNone(resolve_record_id(self.store, self.kinds, "1b1df95a-c9e3-4d0f-8a55-0f2c9e1d7a1"[:0] + "x" * 70))


class AgentExplainTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        import test_fix_cli as base
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.agent = bare_agent(self.temp)
        (Path(self.temp) / "security.sqlite").touch()
        rows = {("incident", FULL): incident(FULL), ("incident", OTHER): incident(OTHER), ("anomaly", ANOMALY): {"id": ANOMALY}}
        fake = type("PrefixSecurity", (base.FakeSecurityStore,), {"rows": rows,
                    "match_prefix": lambda self, kind, prefix, limit=2: sorted(k for (f, k) in rows if f == kind and k.startswith(prefix))[:limit]})
        self.enterContext(patch("operations.agent.Store", fake))
        self.enterContext(patch("operations.agent.explain_incident", create=True))

    def call(self, **fields):
        return self.agent.handle(1000, {"version": 1, "method": "explain", **fields})

    def test_explain_accepts_the_timeline_prefix_and_reports_the_full_id(self):
        reply = self.call(id="1b1df95a-c9e")
        self.assertEqual((reply["kind"], reply["id"]), ("incident", FULL))
        self.assertEqual(self.call(id=FULL)["id"], FULL)
        self.assertEqual(self.call(id="bb821727")["kind"], "anomaly")

    def test_explain_refuses_ambiguous_and_short_prefixes(self):
        with self.assertRaisesRegex(ValueError, "more than one"):
            self.call(id="1b1df95a")
        with self.assertRaisesRegex(ValueError, "at least 8"):
            self.call(id="1b1d")
        with self.assertRaisesRegex(ValueError, "No job, incident or anomaly"):
            self.call(id="ffffffff")

    def test_propose_response_resolves_a_prefix_but_digests_stay_exact(self):
        from unittest.mock import Mock
        self.agent.responses = Mock(); self.agent.responses.propose.return_value = {"state": "preview"}
        self.assertEqual(self.agent.handle(1000, {"version": 1, "method": "propose_response", "incident_id": "1b1df95a-c9e"}), {"state": "preview"})
        self.assertEqual(self.agent.responses.propose.call_args[0][0]["id"], FULL)
        # Confirmation digests and job ids are not matched by prefix: a job id prefix finds no job.
        self.agent.store.put("job", "12345678-aaaa-bbbb-cccc-000000000000", {"id": "12345678-aaaa-bbbb-cccc-000000000000", "state": "preview"})
        with self.assertRaises(ValueError):
            self.agent.handle(1000, {"version": 1, "method": "explain", "id": "12345678"})


class RealStoreTests(unittest.TestCase):
    def test_match_prefix_is_literal_and_bounded(self):
        import sqlite3
        from operations.store import Store
        fake = Store.__new__(Store)
        import threading
        fake.lock = threading.RLock(); fake.db = sqlite3.connect(":memory:")
        fake.db.execute("CREATE TABLE records (kind TEXT, id TEXT, body TEXT, updated REAL)")
        for ident in (FULL, OTHER, "a_cdefgh1", "abcdefgh2"):
            fake.db.execute("INSERT INTO records VALUES ('incident',?,'{}',0)", (ident,))
        self.assertEqual(len(fake.match_prefix("incident", "1b1df95a")), 2)
        self.assertEqual(fake.match_prefix("incident", "a_cdefgh"), ["a_cdefgh1"])     # underscore is not a wildcard
        self.assertEqual(fake.match_prefix("anomaly", "1b1df95a"), [])


class SocketCleanupTests(unittest.TestCase):
    def test_real_socket_relay_test_removes_its_temp_home_and_closes_its_socket(self):
        source = Path(__file__).with_name("test_windows_console.py").read_text(encoding="utf-8")
        body = source[source.index("def test_real_socket_relay_checks_ownership"):]
        body = body[:body.index("\nclass ")]
        self.assertRegex(body, r"addCleanup\(shutil\.rmtree, home")
        self.assertIn("addCleanup(server.close)", body)
        self.assertEqual(len(re.findall(r"mkdtemp\(", body)), 1)


if __name__ == "__main__":
    unittest.main()
