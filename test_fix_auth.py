"""Fix round 11 Dec 2026, package AUTH: voice scoring and capture, face approval, broker refusals.

Every effect is a deterministic double: no microphone, camera, model, polkit, logind or root.
"""
import importlib
import io
import json
from pathlib import Path
import struct
import sys
import types
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from operations import ipc
from operations import broker as broker_module
from operations.broker import ADMIN, Broker, BrokerClient, BrokerService, BrokerSystem, Polkit
from operations.registry import ActionRegistry, requirement
from operations.service import Execution, Identity, Observation, Operation, _Stop
from security import face as face_module
from security.face import FaceAuthority, FaceClient
from voice import pipeline
from voice.pipeline import FRAME_BYTES, wer

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
import accept_voice  # noqa: E402

try:
    import numpy as np
except ImportError:                       # numpy comes with the hardware extra / OS OpenCV
    np = None


class PeerDouble:
    pid, uid, gid, start = 1234, 1000, 1000, 987654
    def validate(self):
        return Identity(self.uid, self.uid, "owner")


class Ledger:
    def __init__(self):
        self.records = []
    def append(self, record):
        self.records.append(json.loads(json.dumps(record)))


class Admissions:
    def __init__(self):
        self.rows = {}
    def put(self, kind, key, value, *, replace=True, limit=1000):
        if not replace and key in self.rows:
            raise ValueError("Replay")
        self.rows[key] = value


class SystemDouble:
    def __init__(self, peer):
        self.peer, self.authorized, self.calls = peer, None, []
    def resolve_identity(self):
        return self.peer.validate()
    def check(self, op_id, required, identity):
        return Observation(op_id, required, True, "observed", "initial")
    def execute(self, op_id, prepared, identity):
        self.calls.append((op_id, prepared))
        return Execution(op_id, prepared.argv, 0)
    def verify(self, op_id, required, prepared, execution, identity):
        return Observation(op_id, required, True, "observed")


def operation(action="service.restart", parameters=None):
    parameters = {"service": "linxai-lab"} if parameters is None else parameters
    return Operation(str(uuid4()), PeerDouble().validate(), "{}", ActionRegistry(actor_uid=1000).prepare(action, parameters))


BLOCK = {"policy_id": "5b0f3d0e-6a55-4d0c-9d43-0d7c7b1b7a11", "event_id": "0c9c1c52-2f3f-4a6e-8f0e-3d0f6c1f2b22",
         "address": "203.0.113.7", "port": 4444, "duration": 60}


# --- RA-1 ---------------------------------------------------------------------------------------

class WerNormalisationTests(unittest.TestCase):
    def test_case_and_sentence_punctuation_are_not_word_errors(self):
        self.assertEqual(wer("show disk usage", "Show disk usage."), {"errors": 0, "reference_words": 3, "wer": 0.0})
        for reference, heard in (("check what is running on port 8080", "Check what is running on port 8080?"),
                                 ("restart the nginx service", "Restart the NGINX service!"),
                                 ("bring interface ethernet-1/1 down", "Bring interface Ethernet 1/1 down."),
                                 ("create a file called notes.txt", "Create a file called notes.txt."),
                                 ("list running processes", "List, running processes..."),
                                 ("what's using the cpu", "What’s using the CPU?"),
                                 ("install version 3.12", "Install version 3.12.")):
            self.assertEqual(wer(reference, heard)["errors"], 0, (reference, heard))

    def test_vocabulary_scored_against_itself_with_capitals_and_full_stops_passes(self):
        phrases = accept_voice.load_corpus(ROOT / "voice" / "vocabulary.json")
        self.assertEqual(len(phrases), 25)
        rows = [{"reference": phrase, "transcript": phrase[0].upper() + phrase[1:] + "."} for phrase in phrases]
        result = accept_voice.score_corpus(rows)
        self.assertEqual((result["errors"], result["wer"], result["passed"]), (0, 0.0, True), result["worst"])
        # 107 space-separated words; notes.txt and ethernet-1/1 are scored as their 2 and 3 parts.
        self.assertEqual(result["reference_words"], 110)

    def test_wrong_missing_and_extra_words_still_count(self):
        self.assertAlmostEqual(wer("restart nginx service", "Restart Apache service.")["wer"], 1 / 3)
        self.assertEqual(wer("show disk usage", "show usage")["errors"], 1)
        self.assertEqual(wer("show disk usage", "show the disk usage")["errors"], 1)
        self.assertEqual(wer("check port 8080", "check port 8081")["errors"], 1)
        self.assertEqual(wer("install version 3.12", "install version 3.13")["errors"], 1)
        self.assertEqual(wer("set the plc setpoint to 25", "set the plc setpoint to 2.5")["errors"], 1)
        self.assertEqual(wer("show disk usage", "")["errors"], 3)

    def test_bounds_and_empty_reference(self):
        for reference in ("", "...", " ?! "):
            with self.assertRaises(ValueError):
                wer(reference, "anything")
        with self.assertRaises(ValueError):
            wer("x" * 16385, "x")
        with self.assertRaises(ValueError):
            wer("show", None)
        with self.assertRaises(ValueError):
            wer("a " * 1025, "a")


# --- RA-10 --------------------------------------------------------------------------------------

class Microphone:
    """sounddevice and webrtcvad doubles.

    The first 30 ms frame arrives when the stream opens; each later one arrives when the VAD is
    asked about the frame before it, so the run is deterministic and needs no second thread.
    """
    def __init__(self, voiced, *, status_at=(), burst=1):
        self.voiced, self.status_at, self.burst = list(voiced), set(status_at), burst
        self.frames = [struct.pack("<H", index) * (FRAME_BYTES // 2) for index in range(len(self.voiced))]
        self.sent, self.streams, self.vads, self.rates, self.callback, self.closed = 0, [], [], set(), None, 0
        owner = self
        class RawInputStream:
            def __init__(self, **options):
                owner.streams.append({k: v for k, v in options.items() if k != "callback"})
                owner.callback = options["callback"]
            def __enter__(self):
                for _ in range(owner.burst):
                    owner.deliver()
                return self
            def __exit__(self, *exc):
                owner.closed += 1
        class Vad:
            def __init__(self, mode):
                owner.vads.append(mode)
            def is_speech(self, frame, rate):
                owner.rates.add(rate)
                owner.deliver()
                return owner.voiced[owner.frames.index(frame)]
        self.modules = {"sounddevice": types.SimpleNamespace(RawInputStream=RawInputStream),
                        "webrtcvad": types.SimpleNamespace(Vad=Vad)}

    def deliver(self):
        if self.sent < len(self.frames):
            index, self.sent = self.sent, self.sent + 1
            self.callback(memoryview(self.frames[index]), 480, None, index in self.status_at)

    def capture(self, duration=1):
        with patch.dict(sys.modules, self.modules):
            return pipeline.capture(duration)


class CaptureTests(unittest.TestCase):
    def test_utterance_is_returned_from_first_speech_to_trailing_silence(self):
        mic = Microphone([False, False, True, True, True] + [False] * 20 + [True] * 5)
        pcm = mic.capture(10)
        self.assertEqual(pcm, b"".join(mic.frames[2:25]))                 # 3 voiced + 20 quiet frames, nothing before or after
        self.assertEqual(mic.streams, [{"samplerate": 16000, "blocksize": 480, "channels": 1, "dtype": "int16"}])
        self.assertEqual((mic.vads, mic.rates, mic.closed), ([2], {16000}, 1))

    def test_silence_proposes_nothing_and_closes_the_microphone(self):
        mic = Microphone([False] * 40)
        with self.assertRaisesRegex(ValueError, "No speech detected"):
            mic.capture(1)                                                # 1 s is 33 frames; the rest is never read
        self.assertEqual(mic.closed, 1)
        self.assertEqual(mic.sent, 34)

    def test_overflow_reported_by_the_device_refuses_the_whole_capture(self):
        mic = Microphone([True] * 3 + [False] * 20, status_at={1})
        with self.assertRaisesRegex(RuntimeError, "Audio overflow"):
            mic.capture(5)
        self.assertEqual(mic.closed, 1)

    def test_frames_dropped_by_a_full_queue_refuse_the_whole_capture(self):
        mic = Microphone([True] * 12 + [False] * 20, burst=10)            # 10 frames at once into a queue of 8
        with self.assertRaisesRegex(RuntimeError, "Audio overflow"):
            mic.capture(5)

    def test_speech_still_running_at_the_deadline_is_returned(self):
        mic = Microphone([True] * 5)                                      # then the device goes quiet until the 1 s deadline
        self.assertEqual(mic.capture(1), b"".join(mic.frames))
        self.assertEqual(mic.closed, 1)

    def test_bad_durations_never_open_the_microphone(self):
        mic = Microphone([True])
        for duration in (0, 16, True, 2.5, "5", None):
            with self.assertRaises(ValueError):
                mic.capture(duration)
        self.assertEqual(mic.streams, [])


# --- CP-4 / CS-17 -------------------------------------------------------------------------------

class Logind:
    """Runner double: answers loginctl from a table and pkcheck with a fixed exit code."""
    def __init__(self, sessions=None, display="", pkcheck=0, trusted=True):
        self.sessions, self.display, self.pkcheck, self.trusted, self.calls = sessions or {}, display, pkcheck, trusted, []
    def _trusted_executable(self, path):
        if not self.trusted:
            raise PermissionError("untrusted")
        return path
    def _run(self, op_id, argv, stdin, timeout):
        self.calls.append(tuple(argv))
        if argv[0] == "/usr/bin/pkcheck":
            return Execution(op_id, argv, self.pkcheck)
        if argv[:2] == ("/usr/bin/loginctl", "show-user"):
            return Execution(op_id, argv, 0, f"Display={self.display}\n")
        if argv[:2] == ("/usr/bin/loginctl", "show-session") and argv[2] in self.sessions:
            return Execution(op_id, argv, 0, "".join(f"{k}={v}\n" for k, v in self.sessions[argv[2]].items()))
        return Execution(op_id, argv, 1, "", "No such session")


LOCAL = {"Active": "yes", "Remote": "no", "State": "active", "User": "1000", "Class": "user"}
SESSION = "0::/user.slice/user-1000.slice/session-3.scope\n"
MANAGER = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/linxai-agent.service\n"


class FaceSessionTests(unittest.TestCase):
    def allowed(self, cgroup, **logind):
        self.runner = Logind(**logind)
        return face_module.local_active_session(PeerDouble(), self.runner, str(uuid4()), cgroup=cgroup)

    def test_active_local_session_of_the_same_account_is_accepted(self):
        self.assertIs(self.allowed(SESSION, sessions={"3": LOCAL}), True)
        self.assertEqual(self.runner.calls[-1][:3], ("/usr/bin/loginctl", "show-session", "3"))

    def test_remote_inactive_foreign_or_non_user_sessions_are_refused(self):
        for change in ({"Remote": "yes"}, {"Active": "no"}, {"State": "online"}, {"State": "closing"},
                       {"User": "1001"}, {"Class": "greeter"}, {"Class": "manager"}):
            self.assertIs(self.allowed(SESSION, sessions={"3": {**LOCAL, **change}}), False, change)
        self.assertIs(self.allowed(SESSION, sessions={}), False)                       # loginctl fails
        self.assertIs(self.allowed(SESSION, sessions={"3": {"Active": "yes"}}), False)  # incomplete answer
        self.assertIs(self.allowed(SESSION, sessions={"3": LOCAL}, trusted=False), False)

    def test_user_manager_process_uses_the_display_session_like_polkit(self):
        self.assertIs(self.allowed(MANAGER, sessions={"7": LOCAL}, display="7"), True)
        self.assertEqual([call[1] for call in self.runner.calls], ["show-user", "show-session"])
        self.assertIs(self.allowed(MANAGER, sessions={"7": LOCAL}, display=""), False)           # no graphical session
        self.assertIs(self.allowed(MANAGER, sessions={"7": {**LOCAL, "Remote": "yes"}}, display="7"), False)
        self.assertIs(self.allowed(MANAGER, sessions={"7": LOCAL}, display="7;reboot"), False)

    def test_unexpected_cgroup_paths_never_reach_loginctl(self):
        for cgroup in ("", "garbage", "0::/system.slice/ssh.service\n", "0::/\n",
                       "0::/user.slice/user-1001.slice/session-3.scope\n",                # another account's session
                       "0::/user.slice/user-1000.slice/session-3.scope.evil\n",
                       "0::/user.slice/user-1000.slice/session-../3.scope\n",
                       "0::/user.slice/user-1000.slice/user@1001.service/x\n"):
            self.assertIs(self.allowed(cgroup, sessions={"3": LOCAL}, display="3"), False, cgroup)
            self.assertEqual(self.runner.calls, [], cgroup)
        # A cgroup the account made itself inside its own manager cannot name a session.
        nested = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/session-3.scope\n"
        self.assertIs(self.allowed(nested, sessions={"3": LOCAL}, display=""), False)

    def test_unreadable_proc_is_refused(self):
        self.runner = Logind(sessions={"3": LOCAL})
        with patch.object(face_module.Path, "read_text", side_effect=OSError("gone")):
            self.assertIs(face_module.local_active_session(PeerDouble(), self.runner, str(uuid4())), False)


class FaceApprovalTests(unittest.TestCase):
    def test_challenge_label_names_the_action_and_the_exact_target(self):
        for action, parameters, expected in (
                ("service.restart", None, "service.restart on linxai-lab.service"),
                ("service.stop", {"service": "nginx"}, "service.stop on nginx.service"),
                ("response.network.block", BLOCK, f"response.network.block on {BLOCK['policy_id']} 203.0.113.7:4444 for 60s"),
                ("process.priority.restore", {"pid": 4000, "start_ticks": 40000, "nice": 0},
                 "process.priority.restore on process 4000 (start 40000) to nice 0")):
            client = FaceClient()
            client.call = Mock(return_value={"authorized": False})
            self.assertFalse(client.authorize(PeerDouble(), operation(action, parameters)))
            self.assertEqual(client.call.call_args.kwargs["label"], expected)

    def test_owner_sees_the_target_while_the_camera_runs_and_odd_labels_are_refused(self):
        seen = []
        class Camera:
            real = True
            def run(self, mode, nonce, sequence):
                seen.append(dict(authority.pending))
                return {"uid": 1000, "nonce": nonce, "match": True, "live": True, "challenge": True,
                        "template_sha256": "a" * 64, "provider": "fixture"}
        class Store:
            rows = {("face_profile", "1000"): {"uid": 1000, "enrolled": True, "template_sha256": "a" * 64, "provider": "fixture"},
                    ("face_qualification", "1000"): {"origin": "actual_device_suite", "template_sha256": "a" * 64, "provider": "fixture",
                                                     "expires": __import__("time").time() + 3600,
                                                     "cases": {case: True for case in face_module.REQUIRED_CASES}}}
            def get(self, kind, key): return self.rows.get((kind, key))
            def put(self, kind, key, value, **kw): self.rows[kind, key] = value
        authority = FaceAuthority({"owner_uid": 1000, "camera_index": 0, "primary_enabled": True}, Store(), Camera())
        fields = dict(uid=1000, operation_id=str(uuid4()), digest="b" * 64)
        proof = authority.authenticate(nonce=str(uuid4()), label="service.stop on nginx.service", **fields)
        self.assertTrue(proof["authorized"])
        self.assertEqual(seen[0]["label"], "service.stop on nginx.service")
        self.assertIsNone(authority.pending)
        for label in ("service.stop on nginx.service\nApproved by owner", "x\x1b[2J", "", None, 7):
            authority.next_attempt = 0
            with self.assertRaises(ValueError):
                authority.authenticate(nonce=str(uuid4()), label=label, **fields)
        self.assertEqual(len(seen), 1)                                    # the camera never ran for those

    def test_broker_tries_face_only_from_an_active_local_session(self):
        for session, face_answer, expected_method, face_calls in ((False, True, "polkit", 0), (True, True, "qualified_face", 1),
                                                                  (True, False, "polkit", 1)):
            runner = Logind()
            auth = Polkit(runner)
            with patch.object(face_module, "local_active_session", return_value=session) as check, \
                    patch.object(FaceClient, "authorize", return_value=face_answer) as face:
                self.assertTrue(auth.authorize(PeerDouble(), operation()))
            self.assertEqual((auth.last_method, face.call_count), (expected_method, face_calls))
            self.assertEqual(check.call_count, 1)
            self.assertEqual(any(call[0] == "/usr/bin/pkcheck" for call in runner.calls), expected_method == "polkit")

    def test_session_check_failure_or_enrollment_action_always_takes_the_password_path(self):
        runner = Logind()
        auth = Polkit(runner)
        with patch.object(face_module, "local_active_session", side_effect=RuntimeError("logind down")), \
                patch.object(FaceClient, "authorize", return_value=True) as face:
            self.assertTrue(auth.authorize(PeerDouble(), operation()))
            self.assertEqual((auth.last_method, face.call_count), ("polkit", 0))
        with patch.object(face_module, "local_active_session", return_value=True) as check, \
                patch.object(FaceClient, "authorize", return_value=True) as face:
            self.assertTrue(auth.authorize(PeerDouble(), operation("auth.face.enroll", {})))
            self.assertEqual((auth.last_method, face.call_count, check.call_count), ("polkit", 0, 0))


# --- CS-10 / RB-01 ------------------------------------------------------------------------------

class FaceRegionArithmeticTests(unittest.TestCase):
    """The parts of the face-region rule that need no numpy run everywhere."""
    def setUp(self):
        if np is None:
            # Import the module against an empty stand-in; only numpy-free functions are called.
            saved = sys.modules.pop("security.face_liveness", None)
            with patch.dict(sys.modules, {"numpy": types.ModuleType("numpy")}):
                self.liveness = importlib.import_module("security.face_liveness")
            sys.modules.pop("security.face_liveness", None)
            if saved is not None:
                sys.modules["security.face_liveness"] = saved
            import security
            if hasattr(security, "face_liveness") and saved is None:
                del security.face_liveness
        else:
            from security import face_liveness
            self.liveness = face_liveness

    def test_region_is_the_ellipse_inside_the_detected_box(self):
        region = self.liveness.face_region((200, 100, 120, 160), (480, 640))
        self.assertEqual(region, (260.0, 180.0, 60.0, 80.0))             # centre x, centre y, half width, half height
        inside = self.liveness.in_region
        self.assertTrue(inside(260, 180, region) and inside(319, 180, region) and inside(260, 101, region))
        self.assertFalse(inside(202, 102, region))                        # box corner: background, not face
        self.assertFalse(inside(321, 180, region) or inside(100, 100, region))

    def test_degenerate_or_out_of_frame_boxes_give_no_region(self):
        for box in ((0, 0, 4, 4), (10, 10, 0, 50), (-30, 10, 100, 100), (600, 10, 100, 100), (10, 400, 100, 100), None, (1, 2, 3)):
            self.assertIsNone(self.liveness.face_region(box, (480, 640)), box)

    def test_no_box_for_every_frame_means_no_evidence(self):
        frame = types.SimpleNamespace(shape=(480, 640))
        cv2 = Mock()
        self.assertEqual(self.liveness.track([], cv2, []), [])
        self.assertEqual(self.liveness.track([frame, frame], cv2, [(200, 100, 120, 160)]), [])
        self.assertEqual(self.liveness.track([frame, frame], cv2, None), [])
        self.assertEqual(self.liveness.track([frame, frame], cv2, [(0, 0, 2, 2), (200, 100, 120, 160)]), [])
        cv2.goodFeaturesToTrack.assert_not_called()


@unittest.skipIf(np is None, "numpy not installed (setup_dev.py --extra hardware)")
class FaceRegionLivenessTests(unittest.TestCase):
    """A photo moved in front of a textured room: the room's still points must not count."""
    def setUp(self):
        from security import face_liveness
        import test_face_liveness as model
        self.liveness, self.model = face_liveness, model

    def scene(self, subject, steps):
        model = self.model
        views = model.frames_of(subject, steps)
        boxes = []
        for view in views:
            low, high = view.min(axis=0) - 10, view.max(axis=0) + 10
            boxes.append((int(low[0]), int(low[1]), int(high[0] - low[0]), int(high[1] - low[1])))
        rng = np.random.default_rng(11)
        room = np.c_[rng.uniform(5, 635, 80), rng.uniform(5, 475, 80)]
        region = self.liveness.face_region(boxes[0], (480, 640))
        hidden = np.array([self.liveness.in_region(x, y, region) for x, y in room])
        room = room[~hidden]                                              # the subject hides what is behind it
        self.assertGreater(len(room), 30)
        return [np.r_[view, room] for view in views], boxes

    def flow(self, tables):
        """cv2 stand-in: corners are the scene points under the mask; tracking follows each point exactly."""
        frames = [np.zeros((480, 640), np.uint8) for _ in tables]
        index = lambda frame: next(i for i, other in enumerate(frames) if other is frame)
        def good(image, mask=None, **options):
            table = tables[index(image)]
            keep = [mask is None or (0 <= int(y) < 480 and 0 <= int(x) < 640 and mask[int(y), int(x)] > 0) for x, y in table]
            return table[np.array(keep)].reshape(-1, 1, 2).astype(np.float32)
        def lucas_kanade(before, after, points, _next, **options):
            source, target = tables[index(before)], tables[index(after)]
            rows = [int(np.argmin(np.linalg.norm(source - point, axis=1))) for point in points.reshape(-1, 2)]
            return target[rows].reshape(-1, 1, 2).astype(np.float32), np.ones((len(rows), 1), np.uint8), None
        cv2 = types.SimpleNamespace(goodFeaturesToTrack=good, calcOpticalFlowPyrLK=lucas_kanade,
                                    TERM_CRITERIA_EPS=2, TERM_CRITERIA_COUNT=1)
        return frames, cv2

    def test_photo_in_front_of_a_still_room_is_planar(self):
        for steps in (self.model.SLIDE, self.model.TILTED_PHOTO):
            tables, boxes = self.scene(self.model.photo(), steps)
            # The defect: every point of the frame together fits no single plane, so the old
            # whole-frame tracking called this moved photo "not planar" and let it pass.
            whole, ratio = self.liveness.verdict(list(zip(tables, tables[1:])))
            self.assertFalse(whole, ratio)
            frames, cv2 = self.flow(tables)
            pairs = self.liveness.track(frames, cv2, boxes)
            self.assertEqual(len(pairs), len(frames) - 1)
            self.assertTrue(all(len(before) >= self.liveness.MIN_POINTS for before, _ in pairs))
            planar, ratio = self.liveness.verdict(pairs)
            self.assertTrue(planar, ratio)
            self.assertLess(ratio, 0.01)

    def test_turning_head_in_front_of_the_same_room_still_shows_parallax(self):
        tables, boxes = self.scene(self.model.head(), self.model.TURN)
        frames, cv2 = self.flow(tables)
        planar, ratio = self.liveness.verdict(self.liveness.track(frames, cv2, boxes))
        self.assertFalse(planar, ratio)
        self.assertGreater(ratio, self.liveness.PARALLAX_MIN)

    def test_points_that_leave_the_face_are_dropped(self):
        tables, boxes = self.scene(self.model.photo(), self.model.SLIDE)
        frames, cv2 = self.flow(tables)
        for (before, after), box in zip(self.liveness.track(frames, cv2, boxes), boxes[1:]):
            region = self.liveness.face_region(box, (480, 640))
            self.assertTrue(all(self.liveness.in_region(x, y, region) for x, y in after))
            self.assertEqual(len(before), len(after))


# --- CP-9 ---------------------------------------------------------------------------------------

class Connection:
    def __init__(self, first=b"\x00"):
        self.timeouts, self.closed, self.first, self.peeks = [], False, first, []
    def settimeout(self, value):
        self.timeouts.append(value)
    def recv(self, size, flags=0):
        self.peeks.append((size, flags))
        return self.first
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        self.closed = True


class RefusedPeerAuditTests(unittest.TestCase):
    def setUp(self):
        self.audit, self.now = Ledger(), [1000.0]
        self.refusals = broker_module.Refusals(self.audit, clock=lambda: self.now[0])
        self.broker = types.SimpleNamespace(owner_uid=1000, handle=Mock(return_value={"operation_id": "x", "status": "succeeded"}))

    def serve(self, *, credentials=(4321, 1001, 1001), peer=None, receive=None, send=None, first=b"\x00"):
        conn = Connection(first)
        peer_read = Mock(side_effect=peer) if isinstance(peer, Exception) else Mock(return_value=peer)
        with patch.object(ipc, "credentials", Mock(side_effect=credentials) if isinstance(credentials, Exception) else Mock(return_value=credentials)), \
                patch.object(broker_module.Peer, "read", peer_read), \
                patch.object(ipc, "receive", Mock(side_effect=receive) if isinstance(receive, Exception) else Mock(return_value=receive)), \
                patch.object(ipc, "send", Mock(side_effect=send)) as sent:
            broker_module.serve(conn, self.broker, self.refusals)
        self.assertTrue(conn.closed)
        return sent

    def other(self, uid=1001):
        peer = PeerDouble()
        peer.uid = uid
        return peer

    def test_wrong_account_leaves_one_audit_line_and_never_reaches_dispatch(self):
        sent = self.serve(peer=self.other())
        self.broker.handle.assert_not_called()
        sent.assert_not_called()
        self.assertEqual(len(self.audit.records), 1)
        record = self.audit.records[0]
        self.assertEqual((record["phase"], record["status"], record["fingerprint"]), ("admission", "connection_refused", ""))
        self.assertEqual(record["details"], {"stage": "owner", "error_type": "PermissionError", "pid": 4321, "uid": 1001, "gid": 1001})
        self.assertEqual(ipc.request_id(record["operation_id"]), record["operation_id"])

    def test_unreadable_setid_and_malformed_peers_are_recorded_by_stage(self):
        self.serve(credentials=OSError("no peer credentials"), peer=OSError("no peer credentials"))
        self.serve(credentials=(77, 1000, 1000), peer=PermissionError("Peer exited, changed credentials or was reused"))
        self.serve(credentials=(78, 1000, 1000), peer=PeerDouble(), receive=ValueError("Protocol frame exceeds bound"))
        self.serve(credentials=(79, 1000, 1000), peer=PeerDouble(), receive=TimeoutError("Protocol read deadline expired"))
        self.broker.handle.assert_not_called()
        self.assertEqual([(r["details"]["stage"], r["details"]["error_type"], r["details"].get("pid")) for r in self.audit.records],
                         [("peer", "OSError", None), ("peer", "PermissionError", 77), ("request", "ValueError", 78), ("request", "TimeoutError", 79)])
        self.assertEqual({r["status"] for r in self.audit.records}, {"connection_refused"})

    def test_owner_request_is_dispatched_once_and_adds_no_refusal(self):
        envelope = {"version": 1, "request_id": str(uuid4()), "request": {}}
        peer = PeerDouble()
        sent = self.serve(credentials=(1234, 1000, 1000), peer=peer, receive=envelope)
        self.broker.handle.assert_called_once_with(peer, envelope)
        self.assertEqual(sent.call_args.args[1], {"operation_id": "x", "status": "succeeded"})
        self.assertEqual(self.audit.records, [])
        # A reply that cannot be delivered is recorded, but not as a refused peer.
        self.serve(credentials=(1234, 1000, 1000), peer=peer, receive=envelope, send=BrokenPipeError("gone"))
        self.assertEqual([(r["status"], r["details"]["stage"]) for r in self.audit.records], [("reply_failed", "reply")])

    def test_owner_connection_closed_without_a_byte_is_a_probe_not_a_refusal(self):
        sent = self.serve(credentials=(1234, 1000, 1000), peer=PeerDouble(), first=b"", receive=ValueError("Incomplete protocol frame"))
        self.broker.handle.assert_not_called()
        sent.assert_not_called()
        self.assertEqual(self.audit.records, [])
        # The same silence from another account is still a refused connection.
        self.serve(peer=self.other(), first=b"")
        self.assertEqual([r["details"]["stage"] for r in self.audit.records], ["owner"])

    def test_a_flood_cannot_turn_the_ledger_over(self):
        for _ in range(500):
            self.serve(peer=self.other())
        self.assertEqual(len(self.audit.records), broker_module.Refusals.LIMIT)
        self.now[0] += broker_module.Refusals.WINDOW + 1
        self.serve(peer=self.other(1002))
        summary, latest = self.audit.records[-2:]
        self.assertEqual((summary["status"], summary["details"]), ("further_connections_refused", {"count": 500 - broker_module.Refusals.LIMIT, "window_s": 60}))
        self.assertEqual(latest["details"]["uid"], 1001)                  # credentials come from the kernel, not the peer object
        self.assertEqual(len(self.audit.records), broker_module.Refusals.LIMIT + 2)

    def test_audit_failure_never_stops_the_broker(self):
        self.audit.append = Mock(side_effect=OSError("disk full"))
        self.serve(peer=self.other())                                     # no exception
        self.broker.handle.assert_not_called()

    def test_face_socket_records_refused_peers_the_same_way(self):
        authority = types.SimpleNamespace(config={"owner_uid": 1000}, status=lambda: {"uid": 1000})
        def serve(uid, request):
            conn = Connection()
            with patch.object(ipc, "credentials", return_value=(55, uid, uid)), \
                    patch.object(ipc, "receive", Mock(side_effect=request) if isinstance(request, Exception) else Mock(return_value=request)), \
                    patch.object(ipc, "send") as sent:
                face_module.serve(conn, authority, self.audit, self.refusals)
            return sent.call_args.args[1]
        self.assertEqual(serve(1000, {"version": 1, "method": "status"}), {"status": "ok", "result": {"uid": 1000}})
        self.assertEqual(self.audit.records, [])
        self.assertEqual(serve(1001, {"version": 1, "method": "status"}), {"status": "error", "reason": "PermissionError"})
        self.assertEqual(serve(1000, {"version": 1, "method": "status", "authorized": True}), {"status": "error", "reason": "ValueError"})
        self.assertEqual(serve(1000, {"version": 1, "method": "enroll", "actor_uid": 1000, "parameters": {}, "operation_id": str(uuid4())}),
                         {"status": "error", "reason": "PermissionError"})
        self.assertEqual([(r["status"], r["details"]["stage"], r["details"]["error_type"], r["details"]["uid"]) for r in self.audit.records],
                         [("connection_refused", "peer", "PermissionError", 1001), ("connection_refused", "request", "ValueError", 1000),
                          ("connection_refused", "request", "PermissionError", 1000)])


# --- CP-10 --------------------------------------------------------------------------------------

class ProtectedUnitTests(unittest.TestCase):
    def test_broker_refuses_to_manage_any_linxai_daemon_or_its_authentication(self):
        for name in ("linxai-sensor", "linxai-policy.service", "linxai-face", "linxai-broker", "linxai-agent", "linxai-monitor",
                     "polkit", "dbus.service"):
            with self.assertRaisesRegex(ValueError, "cannot be managed"):
                Broker(1000, ["linxai-lab", name], None, None)
        self.assertEqual(Broker(1000, ["linxai-lab", "linxai-lab-acceptance", "nginx"], None, None).services,
                         {"linxai-lab.service", "linxai-lab-acceptance.service", "nginx.service"})

    def test_a_protected_unit_is_refused_at_authorization_even_if_a_caller_supplies_it(self):
        peer, audit = PeerDouble(), Ledger()
        auth = Mock()
        service = BrokerService(str(uuid4()), {"action": "service.stop", "parameters": {"service": "linxai-sensor"}}, peer, 1000,
                                {"linxai-sensor.service"}, SystemDouble(peer), auth, audit)
        result = service.run(service.request)
        self.assertEqual(result.status, "authorization_denied")
        auth.authorize.assert_not_called()


# --- RA-6 ---------------------------------------------------------------------------------------

class PortPreconditionTests(unittest.TestCase):
    LISTEN = "LISTEN 0      511          0.0.0.0:8080       0.0.0.0:*\n"

    def observe(self, name, stdout="", returncode=0, error="", trusted=True):
        system = BrokerSystem(PeerDouble())
        system._trusted_executable = Mock(side_effect=None if trusted else PermissionError("untrusted"))
        system._run = Mock(return_value=Execution("op", (), returncode, stdout, error=error))
        required = requirement(name, port=8080)
        try:
            observed = system.check("op", required, PeerDouble().validate())
        finally:
            self.system = system
        self.assertEqual((observed.operation_id, observed.requirement), ("op", required))
        return observed

    def test_free_and_occupied_follow_the_listening_socket_table(self):
        self.assertTrue(self.observe("tcp_port_free").ok)
        self.assertFalse(self.observe("tcp_port_free", self.LISTEN).ok)
        occupied = self.observe("tcp_port_occupied", self.LISTEN)
        self.assertTrue(occupied.ok)
        self.assertEqual(occupied.evidence, self.LISTEN)
        self.assertFalse(self.observe("tcp_port_occupied").ok)
        self.assertFalse(self.observe("tcp_port_occupied", " \n").ok)     # blank output is not a listener

    def test_exact_bounded_ss_query(self):
        self.observe("tcp_port_free")
        self.system._trusted_executable.assert_called_once_with("/usr/bin/ss")
        self.assertEqual(self.system._run.call_args.args,
                         ("op", ("/usr/bin/ss", "-H", "-l", "-n", "-t", "sport = :8080"), b"", 3))

    def test_a_failed_query_proves_neither_state(self):
        for name in ("tcp_port_free", "tcp_port_occupied"):
            self.assertFalse(self.observe(name, self.LISTEN, returncode=1).ok)
            self.assertFalse(self.observe(name, "", returncode=1).ok)
            self.assertFalse(self.observe(name, self.LISTEN, error="Command deadline exceeded").ok)
            self.assertFalse(self.observe(name, "", returncode=None, error="Command I/O, deadline or launch failed").ok)
            with self.assertRaises(PermissionError):                      # the service layer records this as a failed check
                self.observe(name, trusted=False)
            self.system._run.assert_not_called()

    def test_conditional_start_carries_the_check_to_the_broker(self):
        prepared = ActionRegistry(actor_uid=1000).prepare("service.start", {"service": "linxai-lab", "port_free": 8080})
        self.assertIn(requirement("tcp_port_free", port=8080), prepared.mandatory_checks)
        prepared = ActionRegistry(actor_uid=1000).prepare("service.restart", {"service": "linxai-lab", "port_occupied": 8080})
        self.assertIn(requirement("tcp_port_occupied", port=8080), prepared.mandatory_checks)


# --- CP-3 ---------------------------------------------------------------------------------------

class PolkitMessageTests(unittest.TestCase):
    """The OS prompt is the consent step for a root action, so it must name action and target."""
    def details(self, action, parameters):
        runner = Logind()
        target = operation(action, parameters)
        with patch.object(face_module, "local_active_session", return_value=False):
            self.assertTrue(Polkit(runner).authorize(PeerDouble(), target))
        argv = runner.calls[-1]
        self.assertEqual(argv[:7], ("/usr/bin/pkcheck", "--action-id", argv[2], "--process", "1234,987654,1000", "--allow-user-interaction", "--detail"))
        pairs = {argv[i + 1]: argv[i + 2] for i in range(6, len(argv), 3)}
        self.assertEqual(set(pairs), {"action", "target", "operation", "digest", "polkit.message"})
        self.assertEqual(pairs["operation"], target.operation_id)
        self.assertRegex(pairs["digest"], "^[0-9a-f]{64}$")
        self.assertEqual(pairs["action"], action)
        self.assertEqual(pairs["polkit.message"], f"Authorize LINxAI {action} on {pairs['target']}")
        return argv[2], pairs["target"], pairs["polkit.message"]

    def test_every_broker_action_names_its_exact_target_in_the_prompt(self):
        cases = {
            "service.start": ({"service": "nginx"}, "org.linxai.service.manage", "nginx.service"),
            "service.stop": ({"service": "linxai-lab"}, "org.linxai.service.manage", "linxai-lab.service"),
            "service.restart": ({"service": "postgresql@16-main"}, "org.linxai.service.manage", "postgresql@16-main.service"),
            "response.network.block": (BLOCK, "org.linxai.response.manage", f"{BLOCK['policy_id']} 203.0.113.7:4444 for 60s"),
            "response.policy.revoke": ({"policy_id": BLOCK["policy_id"]}, "org.linxai.response.manage", BLOCK["policy_id"]),
            "auth.face.enroll": ({}, "org.linxai.face.manage", "account UID 1000"),
            "auth.face.revoke": ({}, "org.linxai.face.manage", "account UID 1000"),
            "process.priority.restore": ({"pid": 4000, "start_ticks": 40000, "nice": 0}, "org.linxai.process.manage",
                                         "process 4000 (start 40000) to nice 0"),
            "firewall.inspect": ({"port": 8443}, "org.linxai.firewall.read", "read firewall rules for tcp port 8443"),
            "response.autopolicy.set": ({"enabled": True, "threshold": 10, "window_s": 120, "block_s": 900, "days": 7},
                                        "org.linxai.autopolicy.manage",
                                        "switch automatic SSH blocking on: block a source for 900 s after 10 failed sign-ins within 120 s, for 7 day(s)"),
            "response.autopolicy.unblock": ({"address": "203.0.113.9"}, "org.linxai.autopolicy.manage",
                                            "remove the automatic block on 203.0.113.9"),
        }
        self.assertEqual(set(cases), set(ADMIN))                          # a new broker action needs a row here
        for action, (parameters, polkit_action, target) in cases.items():
            seen_action, seen_target, message = self.details(action, parameters)
            self.assertEqual((seen_action, seen_target), (polkit_action, target), action)
            self.assertEqual(message, f"Authorize LINxAI {action} on {target}")
            self.assertTrue(message.isprintable())

    def test_two_requests_for_different_services_show_different_prompts_and_digests(self):
        first = self.details("service.stop", {"service": "nginx"})
        second = self.details("service.stop", {"service": "postgresql"})
        self.assertNotEqual(first[2], second[2])


# --- H-5 (broker half) --------------------------------------------------------------------------

class RefusalReasonTests(unittest.TestCase):
    def setUp(self):
        self.peer, self.audit, self.store = PeerDouble(), Ledger(), Admissions()
        self.system, self.auth = SystemDouble(self.peer), Mock()
        self.auth.authorize.return_value = True
        self.broker = Broker(1000, ["linxai-lab"], self.store, self.audit,
                             system_factory=lambda peer: self.system, authorizer_factory=lambda system: self.auth)
        self.request = {"action": "service.restart", "parameters": {"service": "linxai-lab"}}

    def envelope(self, **changes):
        return {"version": 1, "request_id": str(uuid4()), "request": self.request, **changes}

    def refused(self, envelope):
        result = self.broker.handle(self.peer, envelope)
        self.assertLessEqual({"operation_id", "status", "reason", "fingerprint", "executed", "verified", "stdout",
                              "stderr", "recovery", "audit_complete", "restoration"}, set(result))  # no reply key removed
        self.assertEqual((type(result["status"]), type(result["reason"])), (str, str))
        self.assertFalse(result["executed"])
        self.assertFalse(self.system.calls)
        return result

    def test_admission_refusals_say_which_rule_refused(self):
        used = self.envelope()
        self.assertEqual(self.broker.handle(self.peer, used)["status"], "succeeded")
        self.system.calls.clear()
        cases = (("envelope", self.envelope(argv=["/bin/sh"]), "request envelope is not supported"),
                 ("envelope", self.envelope(version=2), "request envelope is not supported"),
                 ("action", self.envelope(request={"action": "service.restart"}), "not an accepted typed administrative action"),
                 ("action", self.envelope(request={"action": "disk.usage", "parameters": {}}), "not an accepted typed administrative action"),
                 ("action", self.envelope(request={"action": "service.restart", "parameters": {"service": "a;b"}}), "not an accepted typed administrative action"),
                 ("replay", used, "request ID was already used"))
        for stage, envelope, phrase in cases:
            before = len(self.audit.records)
            result = self.refused(envelope)
            self.assertEqual(result["status"], "broker_denied")
            self.assertTrue(result["reason"].startswith("Broker admission/replay refused: "), result["reason"])
            self.assertIn(phrase, result["reason"])
            self.assertEqual(self.audit.records[before:][-1]["details"]["stage"], stage)
            self.assertEqual(self.audit.records[before:][-1]["status"], "broker_denied")
        self.broker.owner_uid = 1001
        result = self.refused(self.envelope())
        self.assertIn("calling account is not the configured owner", result["reason"])
        self.assertEqual(self.audit.records[-1]["details"]["stage"], "owner")

    def test_refusal_text_never_echoes_request_content(self):
        marker = "s3cr3t-marker"
        for envelope in (self.envelope(request={"action": marker, "parameters": {}}),
                         self.envelope(request={"action": "service.restart", "parameters": {"service": marker + ";x"}}),
                         self.envelope(**{marker: True})):
            result = self.refused(envelope)
            self.assertNotIn(marker, json.dumps(result))
            self.assertNotIn(marker, json.dumps(self.audit.records))

    def test_allowlist_and_os_decisions_keep_their_own_status_and_reason(self):
        self.request["parameters"]["service"] = "unlisted"
        result = self.refused(self.envelope())
        self.assertEqual((result["status"], result["reason"]), ("authorization_denied", "Caller, action or service not in root-owned allowlist"))
        self.request["parameters"]["service"] = "linxai-lab"
        runner = Logind()
        self.broker.authorizer_factory = lambda system: Polkit(runner)
        expected = {3: ("authentication_cancelled", "dismissed"),
                    1: ("authentication_authorization_required", "refused"),
                    2: ("authentication_authorization_required", "no authentication agent")}
        with patch.object(face_module, "local_active_session", return_value=False):
            for code, (status, phrase) in expected.items():
                runner.pkcheck = code
                result = self.refused(self.envelope())
                self.assertEqual(result["status"], status)
                self.assertIn(phrase, result["reason"])
                final = [r for r in self.audit.records if r["operation_id"] == result["operation_id"] and r["phase"] == "result"]
                self.assertEqual([(r["status"], r["details"]["reason"]) for r in final], [(status, result["reason"])])
            runner._run = lambda op_id, argv, stdin, timeout: Execution(op_id, argv, None, started=False, error="Command deadline exceeded")
            result = self.refused(self.envelope())
            self.assertEqual(result["status"], "authentication_authorization_required")
            self.assertIn("could not be completed", result["reason"])
        reasons = {r["details"]["reason"] for r in self.audit.records if r["phase"] == "result" and r["status"].startswith("authentication_")}
        self.assertEqual(len(reasons), 4)                                 # four causes, four different sentences

    def test_client_says_whether_anything_was_sent(self):
        result = BrokerClient("/nonexistent-linxai/broker.sock").run(self.request)
        self.assertEqual((result.status, result.executed, result.audit_complete), ("authentication_authorization_required", None, False))
        self.assertIn("nothing was sent", result.reason)
        self.assertTrue(result.reason.startswith("Trusted broker unavailable"))

    def through_socket(self, reply, operation_id=None):
        """BrokerClient.run against a root-owned socket double whose reply is `reply`."""
        class Sock:
            def __init__(self, *a): pass
            def __enter__(self): return self
            def __exit__(self, *exc): return False
            def settimeout(self, value): pass
            def connect(self, path): pass
        info = types.SimpleNamespace(st_mode=0o140666, st_uid=0)
        with patch.object(broker_module.Path, "lstat", return_value=info), \
                patch.object(broker_module.SupervisedLinuxAdapter, "_directories", return_value=None), \
                patch.object(broker_module.socket, "socket", Sock), \
                patch.object(broker_module.socket, "AF_UNIX", 1, create=True), \
                patch.object(ipc, "credentials", return_value=(1, 0, 0)), \
                patch.object(ipc, "send") as sent, \
                patch.object(ipc, "receive", Mock(side_effect=reply) if isinstance(reply, Exception) else Mock(return_value=reply)):
            result = BrokerClient().run(self.request, operation_id=operation_id)
        self.assertEqual(sent.call_count, 1)
        self.assertEqual(set(sent.call_args.args[1]), {"version", "request_id", "request"})
        return result

    def test_client_passes_a_broker_refusal_through_with_its_status_and_reason(self):
        self.broker.owner_uid = 1001
        envelope = self.envelope()
        refusal = self.broker.handle(self.peer, envelope)
        result = self.through_socket({**refusal, "field_from_a_newer_broker": 1}, envelope["request_id"])
        self.assertEqual((result.status, result.executed, result.operation_id), ("broker_denied", False, envelope["request_id"]))
        self.assertIn("calling account is not the configured owner", result.reason)
        other = self.through_socket({**refusal, "operation_id": str(uuid4())}, envelope["request_id"])
        self.assertEqual((other.status, other.executed), ("authentication_authorization_required", None))   # uncorrelated reply
        self.assertIn("unconfirmed", other.reason)

    def test_client_accepts_an_older_broker_reply_and_still_requires_the_checked_fields(self):
        key = str(uuid4())
        old = {"operation_id": key, "status": "succeeded", "reason": "All required postconditions verified", "fingerprint": "a" * 64,
               "executed": True, "verified": True, "stdout": "", "stderr": "", "recovery": "unsupported",
               "audit_complete": True, "restoration": None}                # reply shape before 11 Dec 2026
        result = self.through_socket(old, key)
        self.assertEqual((result.status, result.executed, result.verified, result.fingerprint), ("succeeded", True, True, "a" * 64))
        self.assertEqual((getattr(result, "returncode", None), getattr(result, "duration_s", None)), (None, None))
        newer = self.through_socket({**old, "returncode": 0, "duration_s": 0.25, "field_from_a_newer_broker": [1]}, key)
        self.assertEqual((newer.status, newer.verified), ("succeeded", True))
        if hasattr(newer, "returncode"):
            self.assertEqual((newer.returncode, newer.duration_s), (0, 0.25))
        # Tolerance never accepts a reply without its identity or outcome.
        for missing in ("operation_id", "status", "reason"):
            broken = self.through_socket({k: v for k, v in old.items() if k != missing}, key)
            self.assertEqual((broken.status, broken.executed, broken.audit_complete), ("authentication_authorization_required", None, False), missing)
            self.assertIn("unconfirmed", broken.reason)

    def test_client_reports_a_lost_reply_as_unconfirmed_not_as_unavailable(self):
        result = self.through_socket(TimeoutError("Protocol read deadline expired"))
        self.assertEqual((result.status, result.executed), ("authentication_authorization_required", None))
        self.assertIn("unconfirmed", result.reason)
        self.assertIn("may have run", result.reason)
        self.assertNotIn("nothing was sent", result.reason)


if __name__ == "__main__":
    unittest.main()
