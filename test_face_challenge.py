"""Self-paced, event-based two-direction face challenge, its live guidance and the live qualification picture.

Unit tests only: no camera, no cv2, no numpy. Hardware trial 14 Dec 2026: a real owner could not hit the old fixed
thirds timing. What these tests hold fixed is that only HOW the challenge is timed changed: the same 0.04 movement,
the same 20 good frames, the same match, liveness and depth rules, and a wrong-way wiggle still fails.
"""
import itertools
from pathlib import Path
import time
import types
import unittest
from unittest.mock import patch
from uuid import uuid4

from security import face_capture as fc, face_preview as fp, face_qualification as fq
from security.face import FaceAuthority, handle, REQUIRED_CASES
from test_auth_voice import Camera, ReplayStore
from ui import face_view

ROOT = Path(__file__).resolve().parent
SEQUENCES = [list(pair) for pair in itertools.product(("left", "right"), repeat=2)]


def ramp(start, end, frames):
    return [start + (end - start) * (index + 1) / frames for index in range(frames)]


def movement(sequence, hold=8, size=0.07, frames=6, base=0.5):
    """What a person doing the sequence looks like: hold still, then each movement as a ramp in the image's own x."""
    centres, at = [base] * hold, base
    for word in sequence:
        target = at + (size if word == "right" else -size)
        centres += ramp(at, target, frames) + [target] * 2
        at = target
    return centres


class Clock:
    def __init__(self): self.now = 1000.0
    def __call__(self): return self.now
    def sleep(self, seconds): self.now += seconds


class StateMachineTests(unittest.TestCase):
    def test_each_sequence_is_passed_by_its_own_movement_only(self):
        for asked, done in itertools.product(SEQUENCES, SEQUENCES):
            verdict = fc.evaluate(movement(done), asked)
            self.assertEqual(verdict["challenge"], asked == done, "asked %s, moved %s -> %s" % (asked, done, verdict))
            if asked != done:
                self.assertIn(verdict["why"], ("wrong_way", "incomplete"))

    def test_a_wiggle_does_not_satisfy_a_repeated_direction(self):
        for wiggle in ([0.5] * 8 + ramp(0.5, 0.42, 5) + ramp(0.42, 0.58, 8) + ramp(0.58, 0.42, 8) + ramp(0.42, 0.58, 8),
                       [0.5] * 8 + ramp(0.5, 0.58, 5) + ramp(0.58, 0.42, 8) + ramp(0.42, 0.58, 8) + ramp(0.58, 0.42, 8)):
            for repeated in (["left", "left"], ["right", "right"]):
                verdict = fc.evaluate(wiggle, repeated)
                self.assertFalse(verdict["challenge"], repeated)
                self.assertEqual(verdict["why"], "wrong_way", repeated)

    def test_a_small_wiggle_or_jitter_does_nothing(self):
        jitter = [0.5 + (0.012 if index % 2 else -0.012) for index in range(40)]
        for sequence in SEQUENCES:
            verdict = fc.evaluate(jitter, sequence)
            self.assertEqual((verdict["challenge"], verdict["why"], verdict["stage"]), (False, "incomplete", "step1"))

    def test_one_outlier_frame_does_not_count_as_a_movement(self):
        for outlier in (0.60, 0.615):                                   # the mean of three moves by a third of the jump: under 0.04
            self.assertEqual(fc.evaluate([0.5] * 8 + [outlier] + [0.5] * 8, ["right", "right"])["stage"], "step1")

    def test_the_movement_size_is_the_old_one(self):
        self.assertEqual((fc.MOVE_MIN, fc.GOOD_NEEDED, fc.FRAMES), (0.04, 20, 30))
        self.assertFalse(fc.evaluate([0.5] * 8 + [0.53] * 20, ["right", "right"])["seen"][0])        # 0.03 is not enough
        self.assertTrue(fc.evaluate([0.5] * 8 + [0.545] * 4, ["right", "left"])["seen"][0])            # 0.045 is
        self.assertFalse(fc.evaluate([0.5] * 8 + [0.55] * 6 + [0.55 - 0.03] * 8, ["right", "left"])["challenge"])

    def test_slow_mover_and_late_starter_pass(self):
        slow = [0.5] * 6 + ramp(0.5, 0.64, 40) + ramp(0.64, 0.44, 60)
        self.assertTrue(fc.evaluate(slow, ["right", "left"])["challenge"])
        late = [0.5] * 40 + movement(["left", "left"], hold=0)
        self.assertTrue(fc.evaluate(late, ["left", "left"])["challenge"])

    def test_overshoot_before_a_reversal_is_not_a_wrong_way(self):
        centres = [0.5] * 6 + ramp(0.5, 0.60, 6) + ramp(0.60, 0.80, 8) + ramp(0.80, 0.70, 8)       # kept going, then came back 0.10
        verdict = fc.evaluate(centres, ["right", "left"])
        self.assertTrue(verdict["challenge"], verdict)
        self.assertFalse(fc.evaluate(centres[:-8], ["right", "left"])["challenge"])              # not yet back: not done

    def test_lost_frames_in_the_middle_do_not_reset_progress(self):
        centres = movement(["left", "right"], hold=6)
        gappy = centres[:10] + [None] * 4 + centres[10:16] + [None] * 3 + centres[16:]
        self.assertEqual(fc.evaluate(gappy, ["left", "right"])["challenge"], True)
        state = fc.Challenge(["left", "left"])
        for centre in [0.5] * 5 + [0.45, 0.44, 0.43]:
            state.update(centre)
        self.assertEqual(state.stage, "step2")
        for _ in range(30):
            state.update(None)
        self.assertEqual((state.stage, state.reads), ("step2", 38))                               # waiting, not reset, not failed

    def test_wrong_way_is_final(self):
        state = fc.Challenge(["left", "right"])
        for centre in [0.5] * 6 + ramp(0.5, 0.44, 6) + [0.44] * 3 + ramp(0.44, 0.60, 8) * 2:
            state.update(centre)
        self.assertTrue(state.satisfied)                                  # left then right is what was asked
        state = fc.Challenge(["left", "left"])
        for centre in [0.5] * 6 + ramp(0.5, 0.44, 6) + [0.44] * 3 + ramp(0.44, 0.60, 8) * 2:
            state.update(centre)
        self.assertTrue(state.wrong and not state.satisfied)
        self.assertEqual(state.stage, "wrong_way")
        self.assertTrue(state.finished(fc.GOOD_NEEDED))

    def test_a_challenge_needs_exactly_two_camera_directions(self):
        for bad in ([], ["left"], ["left", "up"], ["left", "right", "left"], "lr", None):
            with self.assertRaises(ValueError):
                fc.Challenge(bad)

    def test_finished_needs_twenty_good_frames_even_when_both_steps_were_seen(self):
        state = fc.Challenge(["right", "right"])
        for centre in movement(["right", "right"]):
            state.update(centre)
        self.assertEqual(state.stage, "done")
        self.assertFalse(state.finished(fc.GOOD_NEEDED - 1))
        self.assertTrue(state.finished(fc.GOOD_NEEDED))
        self.assertFalse(fc.Challenge(["left", "right"]).finished(100))                           # nothing seen yet


def scripted(centres, clock=None, total=None, cost=0.0):
    """A camera whose n-th read shows a face at centres[n] (None = no face), and its locate(). A read takes `cost` seconds."""
    reads = {"n": 0}
    def read():
        reads["n"] += 1
        if clock is not None:
            clock.now += cost
        return (reads["n"] <= (total if total is not None else 10 ** 6)), reads["n"]
    state = {"seen": 0}
    def locate(index):
        value = centres[index - 1] if index - 1 < len(centres) else centres[-1]
        state["seen"] = 0 if value is None else 1
        return (("face%d" % index, value, (100, 50, 120, 120)) if value is not None else (None, None, None))
    return read, locate, state, reads


def run(centres, sequence, wait_reads=0, total=None, cost=0.0):
    clock = Clock()
    read, locate, state, reads = scripted([0.5] * wait_reads + list(centres), clock=clock, total=total, cost=cost)
    challenge = fc.Challenge(sequence)
    seen = []
    result = fc.collect(read, lambda frame: frame, locate, lambda: state["seen"], lambda *args: seen.append(args), clock.sleep, clock, False, challenge)
    return result, challenge, clock.now - 1000.0, reads["n"], seen


def wait_reads(cost=0.0):
    """How many reads the get-ready wait makes with the same clock arithmetic as collect()."""
    reads, now = 0, 1000.0
    end = now + fc.AUTH_WAIT_S
    while now < end:
        reads, now = reads + 1, now + cost + fc.FRAME_PAUSE_S
    return reads


class CollectChallengeTests(unittest.TestCase):
    def test_finishes_early_at_exactly_twenty_good_frames_when_both_steps_come_first(self):
        centres = movement(["left", "right"], hold=5, frames=3)           # both done after about 16 reads
        (frames, faces, got, boxes), challenge, elapsed, reads, seen = run(centres, ["left", "right"], wait_reads())
        self.assertTrue(challenge.satisfied)
        self.assertEqual(len(faces), fc.GOOD_NEEDED)
        self.assertEqual(got[:len(centres)], centres)                       # every real frame, then the last position held
        self.assertLess(elapsed, fc.AUTH_WAIT_S + fc.CHALLENGE_BUDGET_S)

    def test_keeps_reading_past_both_steps_until_there_are_enough_good_frames_but_not_beyond(self):
        centres = movement(["right", "right"], hold=4, frames=2)
        lossy = []
        for index, centre in enumerate(centres):
            lossy += [centre, None] if index > 5 else [centre]               # every other read has no face once moving
        lossy += [centres[-1]] * 60
        (frames, faces, got, boxes), challenge, elapsed, reads, seen = run(lossy, ["right", "right"], wait_reads())
        self.assertTrue(challenge.satisfied)
        self.assertEqual(len(faces), fc.GOOD_NEEDED)                          # lost reads are not good frames
        self.assertGreater(reads - wait_reads(), fc.GOOD_NEEDED)

    def test_a_wrong_way_still_ends_with_enough_frames_and_a_false_challenge(self):
        centres = [0.5] * 6 + ramp(0.5, 0.40, 6) + [0.40] * 30
        (frames, faces, got, boxes), challenge, elapsed, reads, seen = run(centres, ["right", "right"], wait_reads())
        self.assertTrue(challenge.wrong)
        self.assertEqual(len(faces), fc.GOOD_NEEDED)
        verdict = fc.evaluate(got, ["right", "right"])
        self.assertEqual((verdict["challenge"], verdict["why"]), (False, "wrong_way"))

    def test_the_budget_ends_a_person_who_never_moves(self):
        (frames, faces, got, boxes), challenge, elapsed, reads, seen = run([0.5] * 1000, ["left", "right"], wait_reads(0.15), cost=0.15)
        self.assertFalse(challenge.satisfied)
        self.assertEqual(fc.evaluate(got, ["left", "right"])["why"], "incomplete")
        self.assertLessEqual(elapsed, fc.AUTH_WAIT_S + fc.CHALLENGE_BUDGET_S + 1.0)
        self.assertGreaterEqual(elapsed, fc.AUTH_WAIT_S + fc.CHALLENGE_BUDGET_S - 1.0)
        self.assertLessEqual(len(faces), fc.MAX_READS)

    def test_the_read_count_cap_holds_when_the_clock_stands_still(self):
        clock = Clock()
        read, locate, state, reads = scripted([0.5] * 1000, clock=clock)
        challenge = fc.Challenge(["left", "right"])
        with patch.object(fc, "CHALLENGE_BUDGET_S", 10 ** 6):
            frames, faces, centres, boxes = fc.collect(read, lambda f: f, locate, lambda: state["seen"], lambda *a: None, clock.sleep, clock, False, challenge)
        self.assertEqual(len(faces), fc.MAX_READS)

    def test_the_worst_case_time_fits_the_15_second_deadline_with_the_measured_read_cost(self):
        # about 0.15 s per read (detection and preview) measured on the lab VM, plus the pause; the budget is a wall clock
        self.assertLessEqual(fc.AUTH_WAIT_S + fc.CHALLENGE_BUDGET_S, 9.0)
        self.assertLess(fc.AUTH_WAIT_S + fc.CHALLENGE_BUDGET_S + 0.15 + fc.FRAME_PAUSE_S, 15.0 - 5.0)    # 5 s left for start and analysis
        self.assertGreaterEqual(fc.MAX_READS, fc.FRAMES)

    def test_no_challenge_object_reads_exactly_thirty_times_as_before(self):
        clock = Clock()
        read, locate, state, reads = scripted([0.5] * 1000)
        frames, faces, centres, boxes = fc.collect(read, lambda f: f, locate, lambda: state["seen"], lambda *a: None, clock.sleep, clock, False)
        self.assertEqual(len(faces), fc.FRAMES)

    def test_a_failing_observer_cannot_change_what_the_challenge_saw(self):
        centres = movement(["left", "left"], frames=3)
        reference = run(centres, ["left", "left"], wait_reads())[0]
        clock = Clock()
        read, locate, state, _ = scripted([0.5] * wait_reads() + centres)
        def failing(*args):
            raise RuntimeError("preview exploded")
        challenge = fc.Challenge(["left", "left"])
        result = fc.collect(read, lambda f: f, locate, lambda: state["seen"], failing, clock.sleep, clock, False, challenge)
        self.assertEqual(result, reference)

    def test_the_observer_sees_the_stage_move_on_after_each_frame_was_judged(self):
        stages = []
        clock = Clock()
        read, locate, state, _ = scripted([0.5] * wait_reads() + movement(["right", "left"], frames=3))
        challenge = fc.Challenge(["right", "left"])
        fc.collect(read, lambda f: f, locate, lambda: state["seen"], lambda *a: stages.append((a[0], challenge.stage)), clock.sleep, clock, False, challenge)
        order = [stage for phase, stage in stages if phase == "capture"]
        self.assertEqual([k for k, _ in itertools.groupby(order)], ["settle", "step1", "step2", "done"])
        self.assertEqual(stages[-1][0], "analyse")


class UnchangedDecisionTests(unittest.TestCase):
    source = (ROOT / "security" / "face_capture.py").read_text()

    def test_every_other_rule_is_the_source_it_was(self):
        for line in ("if len(faces)<GOOD_NEEDED:raise RuntimeError(face_preview.TOO_FEW_FORMAT.format(good=len(faces),total=FRAMES))",
                     "live,flow=auth._check_liveness(frames)",
                     "planar,parallax=face_liveness.verdict(face_liveness.track(frames,cv2,boxes))",
                     "live=live and not planar",
                     "scores=[auth.recognizer.predict(face) for face in faces]",
                     "match=sum(1 for label,score in scores if label==0 and score<=AUTH_CONFIDENCE_THRESHOLD)>=len(scores)*0.8",
                     "found=self.cascade.detectMultiScale(gray,1.1,5,minSize=(60,60))",
                     "if enroll:"):
            self.assertIn(line, self.source)
        self.assertRegex((ROOT / "executor" / "face_auth.py").read_text(), r"LIVENESS_THRESHOLD = 0\.8 .*\nAUTH_CONFIDENCE_THRESHOLD = 80\.0")
        liveness = (ROOT / "security" / "face_liveness.py").read_text()
        self.assertIn("PARALLAX_MIN = 0.12", liveness)
        self.assertRegex(liveness, r"MIN_PAIRS = \d+")
        self.assertEqual((fc.FRAMES, fc.GOOD_NEEDED, fc.AUTH_WAIT_S, fc.FRAME_PAUSE_S, fc.ENROLL_WARMUP_S, fc.HOLD_FRAMES), (30, 20, 2.5, 0.08, 4.0, 5))

    def test_the_provider_tag_changed_so_old_enrollments_and_qualifications_are_invalid(self):
        self.assertIn("opencv-lbph-flow-direction-face-parallax-v4:", self.source)
        self.assertNotIn("face-parallax-v3", self.source)

    def test_the_result_carries_the_same_flags_plus_the_reason(self):
        self.assertIn("'challenge':bool(verdict['challenge']),'challenge_why':verdict['why']", self.source)
        self.assertIn("verdict=evaluate(centres,request['sequence'])", self.source)

    def test_the_state_machine_is_pure_and_in_the_hashed_file(self):
        body = self.source.split("class Challenge:")[1].split("def collect(")[0]
        for pattern in (r"\bcv2\b", r"\bimport\b", r"\bopen\(", r"\bos\.", r"\btime\.", r"\bsys\.", r"\bprint\("):
            self.assertNotRegex(body, pattern)


class WordingTests(unittest.TestCase):
    def test_the_screen_names_the_persons_own_side_for_every_sequence(self):
        for sequence in SEQUENCES:
            slot = fp.PreviewSlot()
            slot.begin("authenticate", sequence, "x")
            sides = [fp.person_side(turn) for turn in sequence]
            slot.offer(fp.pack({"k": "turn", "phase": "capture", "g": 3, "i": 3, "f": 1, "t": 0}))
            self.assertEqual(slot.snapshot()["text"], "Move your head slowly to your %s. Keep facing the camera" % sides[0])
            slot.last_accept = float("-inf")
            slot.offer(fp.pack({"k": "turn", "phase": "capture", "g": 9, "i": 9, "f": 1, "t": 1}))
            reply = slot.snapshot()
            self.assertEqual((reply["text"], reply["arrow"]), (("Good. Now further to your %s" if sequence[0] == sequence[1] else "Good. Now to your %s") % sides[1], sides[1]))
            slot.last_accept = float("-inf")
            slot.offer(fp.pack({"k": "done", "phase": "capture", "g": 20, "i": 12, "f": 1, "t": -1}))
            self.assertEqual((slot.snapshot()["text"], slot.snapshot()["arrow"]), ("Done", None))
            slot.last_accept = float("-inf")
            slot.offer(fp.pack({"k": "wrong_way", "phase": "capture", "g": 9, "i": 9, "f": 1, "t": -1}))
            self.assertEqual(slot.snapshot()["text"], "Wrong way")

    def test_failure_reasons_are_plain_and_mapped_from_the_worker_reason(self):
        self.assertIn("wrong way", fp.failure("wrong_way")["text"])
        self.assertIn("ran out of time before both movements were seen", fp.failure("incomplete")["text"])
        good = {"match": True, "live": True, "challenge": False, "planar": False}
        self.assertEqual(fp.reason_from_result({**good, "challenge_why": "wrong_way"}), "wrong_way")
        self.assertEqual(fp.reason_from_result({**good, "challenge_why": "incomplete"}), "incomplete")
        self.assertEqual(fp.reason_from_result({**good, "challenge_why": "<script>"}), "movement")
        self.assertEqual(fp.reason_from_result(good), "movement")
        for text in fp.REASONS.values():
            self.assertNotRegex(text.lower(), r"score|threshold|confidence")

    def test_no_place_still_tells_the_owner_to_turn_or_prints_raw_camera_sides(self):
        for path in ("security/face_qualification.py", "security/face_preview.py", "ui/face_view.py", "ui/desktop.py", "scripts/lab/vm/face-agent-tool.py",
                     "scripts/lab/vm/face-console-enroll.sh", "scripts/lab/vm/face-qualify.sh", "scripts/lab/vm/face-rehearse.sh", "docs/USER_MANUAL.md", "docs/DEMO.md"):
            text = (ROOT / path).read_text(encoding="utf-8").lower()
            for phrase in ("turn your head", "lean your head", "do not slide", "head-turn"):
                self.assertNotIn(phrase, text, (path, phrase))
        self.assertIn("you_turn", (ROOT / "scripts/lab/vm/face-agent-tool.py").read_text(encoding="utf-8"))
        line = face_view.pending_line({"label": "x", "you_turn": ["right", "left"], "sequence": ["left", "right"]})
        self.assertIn("to your right and then to your left", line)
        self.assertNotIn("turn", line.lower())

    def test_the_rehearsal_uses_the_real_state_machine_from_the_trusted_tree_and_the_persons_sides(self):
        text = (ROOT / "scripts/lab/vm/face-rehearse.sh").read_text(encoding="utf-8")
        self.assertNotIn("\r", text)
        self.assertIn('sys.path.insert(0, "/usr/lib/linxai-trusted")', text)
        self.assertIn("/usr/bin/python3 -I", text)
        self.assertIn("fc.Challenge", text); self.assertIn("fc.collect", text); self.assertIn("fc.evaluate", text)
        self.assertIn("step 1 seen at frame", text)
        self.assertIn('sequence = ["left" if side == "right" else "right" for side in own]', text)
        for forbidden in ("recognizer", "predict(", "imwrite", ".yml", "authoriz" + "e(", "FaceClient", "control.sock"):
            self.assertNotIn(forbidden, text)


class QualificationTests(unittest.TestCase):
    def profile(self):
        return {"template_sha256": "a" * 64, "provider": "fixture-v1"}

    def case(self, case, result=None, error=None, sequence=("right", "left")):
        calls, said = [], []
        class Cam:
            def run(inner, mode, nonce, seq):
                calls.append(("run", mode, list(seq)))
                if error is not None:
                    raise error
                return {"uid": 1000, "provider": "fixture-v1", "template_sha256": "a" * 64, "nonce": nonce, "match": True, "live": True,
                        "challenge": True, "planar": False, "challenge_why": None, **(result or {})}
        preview = fq.Preview(1000, call=lambda method, **fields: calls.append((method, fields)))
        value = fq.run_case(case, Cam(), 1000, self.profile(), list(sequence), preview, said.append)
        return value, calls, said

    def test_the_owner_is_accepted_and_a_spoof_must_be_rejected_exactly_as_before(self):
        self.assertEqual(self.case("owner_live")[0][0], True)
        self.assertEqual(self.case("owner_live", {"challenge": False, "challenge_why": "wrong_way"})[0][0], False)
        for spoof in ("wrong_user", "photo_replay", "video_replay"):
            self.assertEqual(self.case(spoof)[0][0], False, spoof)                                  # accepted a spoof: fails
            self.assertEqual(self.case(spoof, {"match": False})[0][0], True, spoof)
            self.assertEqual(self.case(spoof, {"live": False})[0][0], True)
            self.assertEqual(self.case(spoof, {"challenge": False})[0][0], True)
            self.assertEqual(self.case(spoof, {"provider": "other"})[0][0], False)                 # unbound result is no evidence
            self.assertEqual(self.case(spoof, error=RuntimeError("boom"))[0][0], False)            # a broken provider is no evidence

    def test_the_preview_is_opened_with_the_sequence_before_the_capture_and_closed_after(self):
        (passed, observation), calls, said = self.case("owner_live")
        self.assertEqual([c[0] for c in calls], ["preview_open", "run", "preview_close"])
        self.assertEqual(calls[0][1], {"actor_uid": 1000, "sequence": ["right", "left"], "label": "Camera qualification: owner_live"})
        self.assertEqual(calls[2][1], {"actor_uid": 1000, "reason": "approved"})
        self.assertEqual(calls[1][2], ["right", "left"])

    def test_the_preview_is_closed_with_the_plain_reason_after_a_rejection_and_after_any_crash(self):
        (_, _), calls, said = self.case("owner_live", {"challenge": False, "challenge_why": "wrong_way"})
        self.assertEqual(calls[-1], ("preview_close", {"actor_uid": 1000, "reason": "wrong_way"}))
        for error in (RuntimeError("boom"), fp.CaptureFailed("too_few", 7)):
            (_, observation), calls, said = self.case("owner_live", error=error)
            self.assertEqual(calls[-1][0], "preview_close")
        calls = []
        class Boom:
            def run(inner, *args):
                raise KeyboardInterrupt()
        preview = fq.Preview(1000, call=lambda method, **fields: calls.append(method))
        with self.assertRaises(KeyboardInterrupt):
            fq.run_case("owner_live", Boom(), 1000, self.profile(), ["left", "left"], preview, lambda text: None)
        self.assertEqual(calls, ["preview_open", "preview_close"])

    def test_it_works_with_no_service_and_says_the_plain_reason_per_case(self):
        def refuse(method, **fields):
            raise PermissionError("no face service")
        said = []
        class Cam:
            def run(inner, mode, nonce, seq):
                return {"uid": 1000, "provider": "fixture-v1", "template_sha256": "a" * 64, "match": True, "live": True, "challenge": False,
                        "planar": False, "challenge_why": "incomplete"}
        passed, observation = fq.run_case("owner_live", Cam(), 1000, self.profile(), ["left", "right"], fq.Preview(1000, call=refuse), said.append)
        self.assertFalse(passed)
        self.assertIn("rejected. The check ran out of time before both movements were seen.", " ".join(said))
        said.clear()
        fq.run_case("photo_replay", Cam(), 1000, self.profile(), ["left", "right"], fq.Preview(1000, call=refuse), said.append)
        self.assertIn("which is what this case needs", " ".join(said))
        said.clear()
        class Dead:
            def run(inner, *args):
                raise fp.CaptureFailed("too_few", 7)
        fq.run_case("owner_live", Dead(), 1000, self.profile(), ["left", "right"], fq.Preview(1000, call=refuse), said.append)
        self.assertIn("Too few frames had exactly one face (7 of 30).", " ".join(said))

    def test_the_prompt_names_the_persons_own_sides_and_not_turning(self):
        for sequence in SEQUENCES:
            _, calls, said = self.case("owner_live", sequence=sequence)
            first = said[0]
            self.assertIn("to your %s and then to your %s" % tuple(fp.person_side(turn) for turn in sequence), first)
            self.assertIn("keeping your face to the camera", first)
            self.assertNotIn("Turn your head", first)

    def test_the_cases_and_the_pass_rule_in_main_are_the_five_it_always_had(self):
        source = (ROOT / "security" / "face_qualification.py").read_text()
        self.assertIn("for case in ('owner_live','wrong_user','photo_replay','video_replay'):", source)
        self.assertIn("raise SystemExit(0 if set(cases)==REQUIRED_CASES and all(cases.values()) else 2)", source)
        self.assertIn("cases['missing_camera']=True", source)


class ControlGateTests(unittest.TestCase):
    def authority(self):
        authority = FaceAuthority({"owner_uid": 1000, "camera_index": 0, "primary_enabled": True}, ReplayStore(), Camera())
        authority.preview_peer = lambda pid, uid: True
        return authority

    def ask(self, method, **fields):
        return {"version": 1, "method": method, "actor_uid": 1000, **fields}

    OPEN = {"sequence": ["left", "right"], "label": "Camera qualification: owner_live"}

    def test_only_root_can_open_or_close_the_slot(self):
        authority = self.authority()
        for uid in (1000, 1001):
            for request in (self.ask("preview_open", **self.OPEN), self.ask("preview_close", reason=None)):
                with self.assertRaises(PermissionError, msg=(uid, request["method"])):
                    handle(authority, uid, request, [], pid=1)
        self.assertFalse(authority.preview.active)
        with self.assertRaises(PermissionError):
            handle(authority, 0, self.ask("preview_open", **self.OPEN) | {"actor_uid": 1001}, [], pid=1)     # root for another account
        self.assertEqual(handle(authority, 0, self.ask("preview_open", **self.OPEN), [], pid=1), {"opened": True})
        self.assertTrue(authority.preview.active)

    def test_the_request_shape_and_values_are_exact(self):
        authority = self.authority()
        for request in (self.ask("preview_open", sequence=["left", "right"]), self.ask("preview_open", **self.OPEN, extra=1),
                        self.ask("preview_open", sequence=["left"], label="x"), self.ask("preview_open", sequence=["left", "up"], label="x"),
                        self.ask("preview_open", sequence="lr", label="x"), self.ask("preview_open", sequence=["left", "right"], label="a\x1bb"),
                        self.ask("preview_open", sequence=["left", "right"], label=""), self.ask("preview_close"),
                        self.ask("preview_close", reason="because I say so")):
            with self.assertRaises((ValueError, PermissionError, TypeError), msg=str(request)):
                handle(authority, 0, request, [], pid=1)
        self.assertFalse(authority.preview.active)

    def test_the_owner_at_the_screen_sees_the_qualification_picture_and_the_result(self):
        authority = self.authority()
        handle(authority, 0, self.ask("preview_open", **self.OPEN), [], pid=1)
        authority.preview.offer(fp.pack({"k": "turn", "phase": "capture", "g": 3, "i": 3, "f": 1, "t": 0}))
        reply = handle(authority, 1000, {"version": 1, "method": "frame", "after": 0}, [], pid=4242)
        self.assertEqual((reply["active"], reply["mode"], reply["label"]), (True, "authenticate", "Camera qualification: owner_live"))
        self.assertEqual((reply["text"], reply["arrow"]), ("Move your head slowly to your right. Keep facing the camera", "right"))
        authority.preview_peer = lambda pid, uid: False                                              # an ssh session of the owner: nothing
        with self.assertRaises(PermissionError):
            handle(authority, 1000, {"version": 1, "method": "frame", "after": 0}, [], pid=4242)
        authority.preview_peer = lambda pid, uid: True
        self.assertEqual(handle(authority, 0, self.ask("preview_close", reason="wrong_way"), [], pid=1), {"closed": True})
        reply = handle(authority, 1000, {"version": 1, "method": "frame", "after": 0}, [], pid=4242)
        self.assertFalse(reply["active"])
        self.assertEqual((reply["outcome"]["kind"], reply["outcome"]["reason"]), ("failed", "wrong_way"))
        self.assertIsNone(authority.preview.snapshot().get("frame"))
        self.assertEqual(authority.preview.jpeg, b"")

    def test_a_running_capture_of_the_service_is_never_replaced_or_closed(self):
        authority = self.authority()
        authority.capture_lock.acquire()
        try:
            with self.assertRaises(RuntimeError):
                authority.preview_open(["left", "right"], "x")
            authority.preview.begin("authenticate", ["left", "right"], "service.restart")
            self.assertEqual(authority.preview_close("approved"), {"closed": False})
            self.assertTrue(authority.preview.active)
        finally:
            authority.capture_lock.release()
        with self.assertRaises(RuntimeError):                                                         # a slot already open is not replaced
            authority.preview_open(["right", "right"], "other")

    def test_a_qualification_that_crashed_cannot_leave_the_slot_open(self):
        clock = types.SimpleNamespace(now=1000.0)
        authority = self.authority()
        authority.preview = fp.PreviewSlot(clock=lambda: clock.now)
        authority.preview_open(["left", "right"], "Camera qualification: owner_live")
        authority.preview.offer(fp.pack({"k": "hold_still", "phase": "capture", "g": 1, "i": 1, "f": 1, "t": -1}))
        self.assertTrue(authority.preview.snapshot()["active"])
        clock.now += fp.CAPTURE_WINDOW + 1                                                            # nobody ever closed it
        self.assertFalse(authority.preview.snapshot()["active"])
        self.assertFalse(authority.preview.offer(fp.pack({"k": "hold_still", "phase": "capture", "g": 1, "i": 1, "f": 1, "t": -1})))

    def test_the_worker_datagrams_are_accepted_only_while_the_slot_is_open(self):
        authority = self.authority()
        datagram = fp.pack({"k": "hold_still", "phase": "capture", "g": 1, "i": 1, "f": 1, "t": -1})
        self.assertFalse(authority.preview.offer(datagram))
        authority.preview_open(["left", "right"], "x")
        self.assertTrue(authority.preview.offer(datagram))
        authority.preview_close(None)
        authority.preview.last_accept = float("-inf")
        self.assertFalse(authority.preview.offer(datagram))

    def test_the_control_client_is_the_same_socket_and_root_check_as_every_other_call(self):
        source = (ROOT / "security" / "face_qualification.py").read_text()
        self.assertIn("FaceClient().call", source)
        self.assertNotIn("import socket", source)


if __name__ == "__main__":
    unittest.main()
