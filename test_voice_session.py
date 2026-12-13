"""Requirements 12-14: the voice model stays loaded between requests; vocabulary WER run."""
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

from voice.client import VoiceSession
from voice.worker import request_duration, serve

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
import accept_voice  # noqa: E402

# A stand-in worker: "loads" once at start, then answers each request line with the request
# number and its own pid, so the test can see that one process served every request.
FAKE = r'''
import json, os, sys, time
loads = 1
for n, line in enumerate(sys.stdin, 1):
    duration = json.loads(line)["duration"]
    if duration == 13: time.sleep(30)                       # misses the deadline
    if duration == 14: print(json.dumps({"error": "ValueError: No speech detected"}), flush=True); continue
    print(json.dumps({"text": f"request {n} pid {os.getpid()} loads {loads}"}), flush=True)
'''


class VoiceSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.session = VoiceSession(Path(self.temp.name).absolute(), command=(sys.executable, "-I", "-c", FAKE),
                                    deadline_s=3, ordinary=lambda: True)

    def tearDown(self):
        self.session.close()
        self.temp.cleanup()

    def test_one_worker_serves_every_request(self):
        first, second = self.session.listen(5), self.session.listen(5)
        self.assertTrue(first.startswith("request 1 ") and second.startswith("request 2 "))
        self.assertEqual(first.split("pid ")[1], second.split("pid ")[1])        # same process, model loaded once

    def test_error_reply_keeps_the_worker_and_a_missed_deadline_replaces_it(self):
        self.session.listen(5)
        with self.assertRaisesRegex(RuntimeError, "No speech detected"):
            self.session.listen(14)
        self.assertTrue(self.session.listen(5).startswith("request 3 "))          # still the same worker
        started = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            self.session.listen(13)
        self.assertLess(time.monotonic() - started, 10)
        self.assertTrue(self.session.listen(5).startswith("request 1 "))          # a fresh worker

    def test_arguments_and_identity(self):
        with self.assertRaises(ValueError):
            self.session.listen(16)
        with self.assertRaises(ValueError):
            VoiceSession("relative/model")
        refused = VoiceSession(Path(self.temp.name).absolute(), command=(sys.executable, "-c", FAKE), ordinary=lambda: False)
        with self.assertRaises(PermissionError):
            refused.listen(5)


class ServingWorkerTests(unittest.TestCase):
    def test_model_loads_once_and_bad_requests_do_not_stop_serving(self):
        loads, out = [], io.StringIO()
        serve("/models/base", lines=['{"duration": 5}\n', '{"duration": 99}\n', 'not json\n', '{"duration": 3}\n'], out=out,
              load_model=lambda path: loads.append(path) or "MODEL",
              capture=lambda duration: b"\0\0" * duration,
              transcribe=lambda pcm, path, model: f"{len(pcm)} bytes with {model}")
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(loads, ["/models/base"])
        self.assertEqual(replies[0]["text"], "10 bytes with MODEL")
        self.assertIn("error", replies[1]); self.assertIn("error", replies[2])
        self.assertEqual(replies[3]["text"], "6 bytes with MODEL")
        for bad in ('{"duration": 5, "device": 2}', '{"duration": true}', "x" * 300):
            with self.assertRaises(ValueError):
                request_duration(bad)


class VocabularyRunTests(unittest.TestCase):
    def test_corpus_and_overall_wer(self):
        phrases = accept_voice.load_corpus(ROOT / "voice" / "vocabulary.json")
        self.assertEqual(len(phrases), 25)
        heard = {"restart the nginx service": "restart the engine x service", "show disk usage": "show disk usage"}
        def listen(model):
            phrase = prompts[-1].split('say: "')[1].rstrip('" ')
            if phrase == "show memory usage":
                raise RuntimeError("Voice input unavailable")
            return heard[phrase]
        prompts = []
        result = accept_voice.run_corpus("/m", ["restart the nginx service", "show disk usage", "show memory usage"],
                                         ask=prompts.append, listen=listen)
        # nginx -> "engine x": 1 substitution + 1 insertion = 2 errors; failed capture counts 3 of 3 words.
        self.assertEqual((result["reference_words"], result["errors"], result["failed_captures"]), (10, 5, 1))
        self.assertAlmostEqual(result["wer"], 0.5)
        self.assertFalse(result["passed"])
        self.assertEqual(result["worst"][0]["reference"], "show memory usage")
        self.assertEqual(accept_voice.main([]), 3)                                # hardware opt-in required


if __name__ == "__main__":
    unittest.main()
