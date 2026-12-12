"""Planner answer cache and incremental evaluation progress (planner round 3).

Offline: the model is a stub, files live in tempfile directories, modes are set explicitly so the
result does not depend on the process umask.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))

from ai import plan_cache
from ai.local_planner import Planner, unsafe_wording
from ai.plan_cache import PlanCache, clean_plan
from operations import cli
from operations.registry import ActionRegistry, UnsupportedAction, registry_digest

import eval_intents

TEXT = "how much memory is the box using right now"          # the matcher declines it: the model is asked
MEMORY = {"intent": "memory_usage", "target": "", "port": "", "command": ""}


def registry():
    return ActionRegistry("/workspace", actor_uid=1000)


class Counting:
    """A model that answers from `answer` and counts how often it is asked."""
    model, prompt_name = "stub-model", "compact"

    def __init__(self, answer=MEMORY):
        self.answer, self.calls = answer, 0

    def generate(self, text, context):
        self.calls += 1
        return dict(self.answer)


class TempCase(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name)
        os.chmod(self.dir, 0o700)
        self.path = self.dir / "plan_cache.json"

    def planner(self, model=None, cache=None, **kwargs):
        return Planner(registry(), model or Counting(), True, cache if cache is not None else PlanCache(self.path, **kwargs))

    def key(self, planner, text=TEXT):
        return planner.cache_key(text)

    def plant(self, entries):
        self.path.write_text(json.dumps({"version": 1, "entries": entries}), encoding="utf-8")
        os.chmod(self.path, 0o600)


class CacheTests(TempCase):
    def test_a_hit_skips_the_model_and_is_labelled_as_cached(self):
        first = Counting()
        request, plan = self.planner(first).propose(TEXT)
        self.assertEqual((first.calls, request["action"], plan["workflow"]["trace"][-3:]), (1, "memory.usage", ["model", "validate", "adapt"]))
        second = Counting()
        again, plan = self.planner(second).propose("  HOW much  Memory is the box using RIGHT now ")
        self.assertEqual(second.calls, 0)
        self.assertEqual(again, request)
        self.assertEqual(plan["source"], "cache")
        self.assertIn("cache", plan["workflow"]["trace"])
        self.assertNotIn("model", plan["workflow"]["trace"])
        self.assertEqual(eval_intents.route_of(plan["workflow"]["trace"]), "cache")

    def test_only_the_typed_plan_is_stored(self):
        model = Counting({"intent": "memory_usage", "target": "", "port": "", "command": "rm -rf / free text from the model"})
        self.planner(model).propose(TEXT)
        data = json.loads(self.path.read_text(encoding="utf-8"))
        (entry,) = data["entries"].values()
        self.assertEqual(set(entry), {"plan", "created"})
        self.assertEqual(set(entry["plan"]), {"action", "parameters", "intent"})
        self.assertNotIn("rm -rf", self.path.read_text(encoding="utf-8"))
        self.assertNotIn("free text", self.path.read_text(encoding="utf-8"))
        self.assertNotIn(TEXT, self.path.read_text(encoding="utf-8"))

    def test_clean_plan_refuses_transient_and_raw_command_values(self):
        good = {"action": "service.status", "parameters": {"service": "nginx.service"}, "intent": "service_status"}
        self.assertEqual(clean_plan(good), good)
        for bad in ({**good, "parameters": {"service": "nginx", "pid": 4242}},
                    {**good, "parameters": {"command": "systemctl status nginx"}},
                    {**good, "parameters": {"service": ["nginx"]}},
                    {**good, "action": "service.restart"},          # intent and action disagree
                    {**good, "action": "auth.face.enroll", "intent": "service_status"},
                    {**good, "extra": "free text"}):
            self.assertIsNone(clean_plan(bad), bad)

    def test_a_hit_is_still_refused_when_the_wording_is_unsafe(self):
        unsafe = "should I restart nginx?"
        self.assertTrue(unsafe_wording(unsafe))
        planner = self.planner(Counting({"intent": "unknown", "target": "", "port": "", "command": ""}))
        self.assertIsNone(planner.cache_key(unsafe))
        digest = registry_digest()
        self.plant({PlanCache.key(unsafe, digest, "stub-model", "compact"):
                    {"plan": {"action": "service.restart", "parameters": {"service": "nginx.service"}, "intent": "service_restart"},
                     "created": plan_cache.time.time()}})
        with self.assertRaises(Exception) as caught:
            planner.propose(unsafe)
        self.assertEqual(planner.model.calls, 1)                      # the model was asked: the entry was not served
        self.assertNotIsInstance(caught.exception, KeyError)

    def test_a_hit_goes_through_the_same_guards_as_a_model_answer(self):
        text = "get the ssh daemon switched off now"
        stop = {"intent": "service_stop", "target": "sshd", "port": "", "command": ""}
        with self.assertRaises(UnsupportedAction):
            self.planner(Counting(stop)).propose(text)                   # fresh model answer: refused
        self.assertEqual(PlanCache(self.path).count(), 0)               # a refusal is never cached
        planner = self.planner(Counting(stop))
        self.plant({self.key(planner, text): {"plan": {"action": "service.stop", "parameters": {"service": "sshd.service"},
                                                         "intent": "service_stop"}, "created": plan_cache.time.time()}})
        self.assertIsNotNone(planner.cached_request(text))
        with self.assertRaises(UnsupportedAction):
            planner.propose(text)                                         # the same refusal for the cached answer
        self.assertEqual(planner.model.calls, 0)
        self.assertEqual(PlanCache(self.path).count(), 0)               # and it is forgotten

    def test_refusals_errors_and_unknowns_are_never_cached(self):
        for answer in ({"intent": "unknown", "target": "", "port": "", "command": ""},
                       {"intent": "service_stop", "target": "!!bad name", "port": "", "command": ""}):
            with self.assertRaises(Exception):
                self.planner(Counting(answer)).propose(TEXT)
        self.assertEqual(PlanCache(self.path).count(), 0)
        with self.assertRaises(UnsupportedAction):
            self.planner().propose("please wipe the disk and format it")  # a fixed-rule refusal never reaches the cache
        self.assertEqual(PlanCache(self.path).count(), 0)

    def test_matcher_and_rule_answers_are_not_cached(self):
        self.planner().propose("show disk usage")
        self.planner().propose("please bounce the redis service")
        self.assertEqual(PlanCache(self.path).count(), 0)

    def test_a_stale_registry_digest_misses(self):
        planner = self.planner()
        self.plant({PlanCache.key(TEXT, "0" * 64, "stub-model", "compact"):
                    {"plan": {"action": "memory.usage", "parameters": {}, "intent": "memory_usage"}, "created": plan_cache.time.time()}})
        self.assertIsNone(planner.cached_request(TEXT))
        planner.propose(TEXT)
        self.assertEqual(planner.model.calls, 1)

    def test_the_digest_follows_the_action_table_and_the_model_and_prompt_are_part_of_the_key(self):
        from operations import registry as registry_module
        before = registry_digest()
        self.assertEqual(before, registry_digest())
        self.assertRegex(before, r"^[0-9a-f]{64}$")
        saved = registry_module.ACTIONS
        try:
            registry_module.ACTIONS = {k: v for k, v in saved.items() if k != "memory.usage"}
            self.assertNotEqual(before, registry_digest())
        finally:
            registry_module.ACTIONS = saved
        base = PlanCache.key(TEXT, before, "m1", "compact")
        self.assertNotEqual(base, PlanCache.key(TEXT, before, "m2", "compact"))
        self.assertNotEqual(base, PlanCache.key(TEXT, before, "m1", "full"))
        self.assertEqual(base, PlanCache.key(" " + TEXT.upper() + "  ", before, "m1", "compact"))
        first = self.planner(Counting())
        first.propose(TEXT)
        other = Counting()
        other.model = "another-model"
        self.planner(other).propose(TEXT)
        self.assertEqual(other.calls, 1)                                # a model change misses

    def test_an_entry_that_no_longer_validates_is_dropped_and_the_model_asked(self):
        planner = self.planner()
        key = self.key(planner)
        self.plant({key: {"plan": {"action": "service.status", "parameters": {"service": "bad name!!"}, "intent": "service_status"},
                          "created": plan_cache.time.time()}})
        self.assertIsNotNone(PlanCache(self.path).get(key))             # well formed, so it loads
        request, plan = planner.propose(TEXT)
        self.assertEqual(planner.model.calls, 1)
        self.assertEqual(request["action"], "memory.usage")
        self.assertNotEqual(plan.get("source"), "cache")
        self.assertEqual(PlanCache(self.path).get(key)["action"], "memory.usage")     # replaced by the validated answer

    def test_a_tampered_file_is_ignored(self):
        planner = self.planner()
        key = self.key(planner)
        good = {"plan": {"action": "memory.usage", "parameters": {}, "intent": "memory_usage"}, "created": plan_cache.time.time()}
        for content in ("{not json", json.dumps({"version": 2, "entries": {key: good}}), json.dumps([key]),
                        json.dumps({"version": 1, "entries": {key: {"plan": {"action": "memory.usage", "parameters": {"pid": 1},
                                                                           "intent": "memory_usage"}, "created": plan_cache.time.time()}}}),
                        json.dumps({"version": 1, "entries": {key: {**good, "created": "yesterday"}}}),
                        json.dumps({"version": 1, "entries": {key: {"plan": {"action": "service.stop", "parameters": {"service": "x"},
                                                                           "intent": "service_start"}, "created": plan_cache.time.time()}}})):
            self.path.write_text(content, encoding="utf-8")
            os.chmod(self.path, 0o600)
            self.assertIsNone(PlanCache(self.path).get(key), content)
        self.path.write_text("x" * (plan_cache.MAX_FILE_BYTES + 1), encoding="utf-8")
        os.chmod(self.path, 0o600)
        self.assertEqual(PlanCache(self.path).count(), 0)

    @unittest.skipUnless(hasattr(os, "getuid"), "ownership and mode bits are checked on Linux")
    def test_a_group_writable_file_is_ignored_and_a_private_one_is_written(self):
        planner = self.planner()
        key = self.key(planner)
        self.plant({key: {"plan": {"action": "memory.usage", "parameters": {}, "intent": "memory_usage"}, "created": plan_cache.time.time()}})
        self.assertIsNotNone(PlanCache(self.path).get(key))
        os.chmod(self.path, 0o660)
        self.assertIsNone(PlanCache(self.path).get(key))
        PlanCache(self.path).put(key, {"action": "memory.usage", "parameters": {}}, "memory_usage")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_an_entry_expires(self):
        clock = [1000.0]
        cache = PlanCache(self.path, now=lambda: clock[0], ttl=100)
        self.assertTrue(cache.put("a" * 64, {"action": "memory.usage", "parameters": {}}, "memory_usage"))
        clock[0] = 1100.0
        self.assertIsNotNone(cache.get("a" * 64))
        clock[0] = 1100.5
        self.assertIsNone(cache.get("a" * 64))
        self.assertEqual(cache.count(), 0)
        self.assertEqual(plan_cache.TTL_SECONDS, 30 * 24 * 3600)

    def test_the_cache_is_bounded_and_the_oldest_entries_go_first(self):
        clock = [1000.0]
        cache = PlanCache(self.path, now=lambda: clock[0], max_entries=5)
        keys = [f"{i:064d}" for i in range(8)]
        for key in keys:
            clock[0] += 1
            cache.put(key, {"action": "memory.usage", "parameters": {}}, "memory_usage")
        self.assertEqual(cache.count(), 5)
        self.assertEqual([cache.get(k) is not None for k in keys], [False] * 3 + [True] * 5)
        self.assertEqual(plan_cache.MAX_ENTRIES, 200)

    def test_forget_flag_clears_the_cache(self):
        self.planner().propose(TEXT)
        self.assertEqual(PlanCache(self.path).count(), 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.forget_plan_cache(self.path), 0)
        self.assertIn("Forgot 1 remembered plan.", out.getvalue())
        self.assertFalse(self.path.exists())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.forget_plan_cache(self.path)
        self.assertIn("There were no remembered plans.", out.getvalue())
        import inspect
        source = inspect.getsource(cli._main)
        self.assertIn("--forget-plan-cache", source)
        self.assertIn("forget_plan_cache()", source)

    def test_without_a_cache_the_planner_behaves_as_before(self):
        model = Counting()
        planner = Planner(registry(), model, True)
        planner.propose(TEXT)
        planner.propose(TEXT)
        self.assertEqual(model.calls, 2)


class FakePlanner:
    """Stands in for ai.local_planner.Planner in the evaluation tests."""

    def __init__(self, behaviour=None):
        self.calls, self.behaviour = [], behaviour or {}

    def propose(self, text):
        self.calls.append(text)
        if text in self.behaviour:
            return self.behaviour[text]()
        return {"action": "memory.usage", "parameters": {}}, {"workflow": {"trace": ["normalize", "deterministic", "classify_fast", "match", "model"]}}


class EvalProgressTests(TempCase):
    def configure(self, **kwargs):
        meta = {"model": "stub", "prompt": "compact", "mode": "full", "planned": {"matcher_only/dev": 5, "matcher_only/heldout": 3}}
        eval_intents.RUN.configure(self.dir / "eval.progress.json", meta=meta, **kwargs)
        self.addCleanup(eval_intents.RUN.configure)

    def test_progress_is_saved_after_every_case_and_resume_skips_finished_cases(self):
        self.configure()
        eval_intents.RUN.stage = "matcher_only/dev"
        first = FakePlanner()
        for text in ("one", "two", "three"):
            eval_intents.run_case(first, text)
            saved = json.loads((self.dir / "eval.progress.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved["done"]), len(first.calls))          # written after each case, not at the end
        self.assertEqual(first.calls, ["one", "two", "three"])
        self.assertFalse([p for p in self.dir.iterdir() if p.name.startswith(".eval-")])      # no temporary file left behind
        # the run is stopped here; a new process resumes
        self.configure(resume=True)
        eval_intents.RUN.stage = "matcher_only/dev"
        second = FakePlanner()
        for text in ("one", "two", "three", "four", "five"):
            eval_intents.run_case(second, text)
        self.assertEqual(second.calls, ["four", "five"])
        self.assertEqual((eval_intents.RUN.resumed, eval_intents.RUN.ran), (3, 2))

    def test_resume_refuses_a_progress_file_from_another_model(self):
        self.configure()
        eval_intents.RUN.stage = "x"
        eval_intents.run_case(FakePlanner(), "one")
        with self.assertRaises(SystemExit):
            eval_intents.RUN.configure(self.dir / "eval.progress.json", meta={"model": "other", "prompt": "compact", "mode": "full"}, resume=True)

    def test_a_partial_file_has_a_summary_that_says_how_many_cases_ran(self):
        self.configure()
        eval_intents.RUN.stage = "matcher_only/dev"
        planner = FakePlanner({"two": lambda: (_ for _ in ()).throw(UnsupportedAction("nope"))})
        for text in ("one", "two", "three"):
            eval_intents.run_case(planner, text)
        document = json.loads((self.dir / "eval.progress.json").read_text(encoding="utf-8"))
        summary = eval_intents.summarize_progress(document)
        run = summary["run"]
        self.assertEqual((run["cases_planned"], run["cases_finished"], run["complete"]), (8, 3, False))
        self.assertEqual(run["by_stage"]["matcher_only/dev"], {"finished": 3, "planned": 5})
        self.assertEqual(run["by_stage"]["matcher_only/heldout"], {"finished": 0, "planned": 3})
        self.assertEqual(summary["row_kinds"], {"action": 2, "refused": 1})
        self.assertEqual(summary["sets_scored_over_finished_cases"]["matcher_only"]["dev"]["positives"] +
                         summary["sets_scored_over_finished_cases"]["matcher_only"]["dev"]["negatives"], 3)

    def test_summarize_option_reads_a_partial_file_without_a_model(self):
        self.configure()
        eval_intents.RUN.stage = "matcher_only/dev"
        eval_intents.run_case(FakePlanner(), "one")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            eval_intents.main(["--summarize", str(self.dir / "eval.progress.json")])
        shown = json.loads(out.getvalue())
        self.assertEqual((shown["run"]["cases_finished"], shown["run"]["cases_planned"]), (1, 8))
        self.addCleanup(eval_intents.RUN.configure)

    def test_a_stuck_case_times_out_and_the_run_goes_on(self):
        self.configure(timeout=0.2)
        eval_intents.RUN.stage = "matcher_only/dev"
        gate = threading.Event()
        self.addCleanup(gate.set)
        planner = FakePlanner({"stuck": lambda: gate.wait(5)})
        row = eval_intents.run_case(planner, "stuck")
        self.assertEqual(row["kind"], "unanswered")
        self.assertIn("CaseTimeout", row["error"])
        after = eval_intents.run_case(planner, "fine")
        self.assertEqual(after["kind"], "action")
        summary = eval_intents.summarize_progress(json.loads((self.dir / "eval.progress.json").read_text(encoding="utf-8")))
        self.assertEqual(summary["run"]["timed_out_cases"], 1)
        gate.set()

    def test_planned_stages_count_every_case_of_each_mode(self):
        offline = eval_intents.planned_stages(set(), offline=True)
        both = eval_intents.planned_stages({"model", "combined"})
        self.assertEqual(sum(offline.values()) * 3 + len(eval_intents.CORPUS) + len(eval_intents.HELDOUT) + len(eval_intents.INJECTION)
                         + len(eval_intents.GUARDS), sum(both.values()))
        self.assertEqual(set(both) - set(offline), {"legacy", "injection", "guards", "model_only/dev", "model_only/legacy_62",
                                                   "model_only/heldout", "model_only/dev_2", "model_only/safety", "combined/dev",
                                                   "combined/legacy_62", "combined/heldout", "combined/dev_2", "combined/safety"})
        for mode_stages in (offline, both):
            self.assertTrue(all(n > 0 for n in mode_stages.values()))


if __name__ == "__main__":
    unittest.main()
