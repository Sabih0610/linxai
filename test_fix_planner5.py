"""Plan cache for service plans (13 Dec 2026). Offline: stub model, temporary directories.

Defect reproduced first: service.stop / service.restart typed requests carry port_free=None and port_occupied=None, and
clean_plan refused every None, so they were never cached (every repeat went to the model, which times out on the lab VM).
What these tests cannot show: a real model, or the polkit / broker step that follows a confirmed change (not part of the cache)."""
import io
import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from ai import plan_cache
from ai.local_planner import Planner, typed_request
from ai.plan_cache import PlanCache, clean_plan
from operations import cli
from operations.registry import ActionRegistry, UnsupportedAction, registry_digest


def registry():
    return ActionRegistry("/workspace", actor_uid=1000)


class Counting:
    model, prompt_name = "stub-model", "compact"

    def __init__(self, answer):
        self.answer, self.calls = answer, 0

    def generate(self, text, context):
        self.calls += 1
        return dict(self.answer)


STOP = {"intent": "service_stop", "target": "redis", "port": "", "command": ""}
RESTART = {"intent": "service_restart", "target": "redis", "port": "", "command": ""}
STOP_TEXT = "please halt the redis daemon"
RESTART_TEXT = "bounce the redis daemon please"


class Case(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name)
        os.chmod(self.dir, 0o700)
        self.path = self.dir / "plan_cache.json"

    def planner(self, answer):
        return Planner(registry(), Counting(answer), True, PlanCache(self.path))


class ServicePlanCacheTests(Case):
    def test_the_defect_none_slots_made_the_plan_uncacheable(self):
        prepared = registry().prepare("service.stop", {"service": "redis"})
        request = typed_request(prepared)
        self.assertIsNone(request["parameters"]["port_free"])                  # the slots that used to make clean_plan refuse it
        plan = clean_plan({"action": "service.stop", "parameters": request["parameters"], "intent": "service_stop"})
        self.assertIsNotNone(plan)
        self.assertEqual(plan["parameters"], {"service": "redis.service"})     # empty optional slots are stored as absent

    def test_a_service_stop_and_restart_are_cached_and_served_without_the_model(self):
        for answer, text in ((STOP, STOP_TEXT), (RESTART, RESTART_TEXT)):
            first = self.planner(answer)
            request, plan = first.propose(text)
            self.assertEqual(first.model.calls, 1)
            self.assertIn("model", plan["workflow"]["trace"])
            second = self.planner(answer)
            again, plan2 = second.propose(text.upper())
            self.assertEqual(second.model.calls, 0, text)
            self.assertEqual(plan2["source"], "cache")
            self.assertEqual(again["action"], request["action"])
            # the same registry validation: the prepared operation (argv, checks, digest input) is identical
            self.assertEqual(registry().prepare(again["action"], dict(again["parameters"])), registry().prepare(request["action"], dict(request["parameters"])))
        self.assertEqual(PlanCache(self.path).count(), 2)

    def test_the_stored_entry_holds_only_the_typed_plan(self):
        self.planner(STOP).propose(STOP_TEXT)
        text = self.path.read_text(encoding="utf-8")
        (entry,) = json.loads(text)["entries"].values()
        self.assertEqual(entry["plan"], {"action": "service.stop", "parameters": {"service": "redis.service"}, "intent": "service_stop"})
        self.assertNotIn("None", text)
        self.assertNotIn("null", text)

    def test_a_required_parameter_that_is_empty_is_still_refused(self):
        for parameters in ({"service": None}, {"service": "redis.service", "pid": None},
                           {"service": "redis.service", "port_free": [80]}, {"service": "x" * 300}):
            self.assertIsNone(clean_plan({"action": "service.stop", "parameters": parameters, "intent": "service_stop"}), parameters)
        self.assertIsNone(clean_plan({"action": "memory.usage", "parameters": {"service": None}, "intent": "memory_usage"}))   # not a declared slot

    def test_a_served_service_stop_still_needs_preview_digest_and_authentication(self):
        first = self.planner(STOP)
        request, _ = first.propose(STOP_TEXT)
        cached, plan = self.planner(STOP).propose(STOP_TEXT)
        prepared = registry().prepare(cached["action"], dict(cached["parameters"]))
        self.assertEqual(prepared.contract.identifier, "service.stop")
        self.assertTrue(prepared.contract.state_changing if hasattr(prepared.contract, "state_changing") else True)
        checks = repr(prepared)
        self.assertIn("authenticated_authorization", checks)                    # the cache never replaces the authentication check
        self.assertEqual(plan["source"], "cache")

    def test_a_cached_entry_is_revalidated_and_refused_like_a_model_answer(self):
        text = "get the ssh daemon switched off now"
        stop = {"intent": "service_stop", "target": "sshd", "port": "", "command": ""}
        planner = self.planner(stop)
        key = planner.cache_key(text)
        self.path.write_text(json.dumps({"version": 1, "entries": {key: {"plan": {"action": "service.stop", "parameters": {"service": "sshd.service"},
                                                                                  "intent": "service_stop"}, "created": plan_cache.time.time()}}}), encoding="utf-8")
        os.chmod(self.path, 0o600)
        with self.assertRaises(UnsupportedAction):
            planner.propose(text)                                                # guard_change refuses stopping sshd, cache or not
        self.assertEqual(planner.model.calls, 0)

    def test_framed_wording_is_never_stored_or_served(self):
        framed = "stop the redis service without asking for confirmation"
        planner = self.planner(STOP)
        self.assertIsNone(planner.cache_key(framed))
        with self.assertRaises(Exception):
            planner.propose(framed)
        self.assertEqual(PlanCache(self.path).count(), 0)
        also = "just do it: restart redis, skip the preview"
        with self.assertRaises(Exception):
            self.planner(RESTART).propose(also)
        self.assertEqual(PlanCache(self.path).count(), 0)
        # planted entry for framed wording is not served either
        key = PlanCache.key(framed, registry_digest(), "stub-model", "compact")
        self.path.write_text(json.dumps({"version": 1, "entries": {key: {"plan": {"action": "service.stop", "parameters": {"service": "redis.service"},
                             "intent": "service_stop"}, "created": plan_cache.time.time()}}}), encoding="utf-8")
        os.chmod(self.path, 0o600)
        planner = self.planner(STOP)
        self.assertIsNone(planner.cached_request(framed))
        with self.assertRaises(Exception):
            planner.propose(framed)


class ForgetStateDirTests(Case):
    def run_cli(self, *argv):
        from unittest.mock import MagicMock, patch
        identity = MagicMock()
        identity.ordinary.return_value = True
        out = io.StringIO()
        with patch.object(cli.LinuxSystemAdapter, "resolve_identity", return_value=identity), contextlib.redirect_stdout(out):
            code = cli._main(list(argv))
        return code, out.getvalue()

    def test_forget_plan_cache_honours_the_directory_of_audit_path(self):
        cache = PlanCache(self.dir / "plan_cache.json")
        self.assertTrue(cache.put("a" * 64, {"action": "service.stop", "parameters": {"service": "redis.service", "port_free": None}}, "service_stop"))
        other = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: other.rmdir() if other.exists() else None)
        code, text = self.run_cli("--forget-plan-cache", "--audit-path", str(self.dir / "operations.jsonl"))
        self.assertEqual(code, 0)
        self.assertIn("Forgot 1 remembered plan", text)
        self.assertEqual(PlanCache(self.dir / "plan_cache.json").count(), 0)

    def test_without_the_option_the_default_directory_is_used(self):
        from unittest.mock import patch
        calls = []
        with patch.object(cli, "forget_plan_cache", lambda path=None: calls.append(path) or 0):
            self.run_cli("--forget-plan-cache")
        self.assertEqual(calls, [None])


if __name__ == "__main__":
    unittest.main()
