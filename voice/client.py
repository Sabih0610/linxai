"""Hard-deadline voice process. Only transcript text crosses into the planning API.

The Whisper model used to load again on every click (a new process each time). A VoiceSession
keeps one isolated worker per model directory: the model loads once, each request still has a
45 s deadline, and a worker that misses it is killed and started fresh on the next request.
"""
import atexit
import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import threading

DEADLINE_S = 45
MAX_LINE = 16384


def _ordinary():
    from operations.supervised import SupervisedLinuxAdapter
    return SupervisedLinuxAdapter().resolve_identity().ordinary()


class VoiceSession:
    def __init__(self, model, *, command=None, deadline_s=DEADLINE_S, ordinary=_ordinary):
        path = Path(model)
        if not path.is_absolute() or not path.is_dir():
            raise ValueError('Install/provide local Whisper weights explicitly; no automatic downloads')
        self.command = tuple(command or (sys.executable, '-I', '-B', '-m', 'voice.worker', '--model', str(path), '--serve'))
        self.deadline_s, self.ordinary = deadline_s, ordinary
        self.lock, self.proc, self.replies = threading.Lock(), None, None

    def _start(self):
        if not self.ordinary():
            raise PermissionError('Voice input requires ordinary account')
        env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
        if os.name == "nt" and os.environ.get("SYSTEMROOT"):
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]          # test hosts only; voice runs on Linux
        self.proc = subprocess.Popen(list(self.command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, cwd="/", env=env, close_fds=True,
                                     start_new_session=os.name == "posix")
        replies, stdout = queue.Queue(maxsize=4), self.proc.stdout
        def read():
            while True:
                line = stdout.readline(MAX_LINE + 1)
                if not line or len(line) > MAX_LINE:
                    replies.put(None)                               # EOF or oversized reply: worker unusable
                    return
                replies.put(line)
        threading.Thread(target=read, daemon=True).start()
        self.replies = replies

    def _stop(self):
        proc, self.proc, self.replies = self.proc, None, None
        if proc is None:
            return
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL) if os.name == "posix" else proc.kill()
            except (OSError, ProcessLookupError):
                proc.kill()
            proc.wait(timeout=5)
        try:
            proc.stdout.close()                       # the reader thread has seen EOF by now
        except OSError:
            pass

    def listen(self, duration=10):
        if type(duration) is not int or not 1 <= duration <= 15:
            raise ValueError('Voice duration must be 1–15 seconds')
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                self._stop()
                self._start()
            try:
                self.proc.stdin.write((json.dumps({"duration": duration}) + "\n").encode())
                self.proc.stdin.flush()
                line = self.replies.get(timeout=self.deadline_s)
            except (OSError, queue.Empty):
                line = None
            if line is None:
                self._stop()
                raise RuntimeError('Voice input unavailable, incomplete or timed out')
            try:
                reply = json.loads(line)
            except ValueError:
                self._stop()
                raise RuntimeError('Voice worker sent an invalid reply') from None
        if not isinstance(reply, dict) or 'error' in reply:
            raise RuntimeError('Voice input failed: ' + str(reply.get('error', 'unknown') if isinstance(reply, dict) else 'invalid')[:240])
        text = reply.get('text')
        if not isinstance(text, str) or not text.strip() or len(text.encode()) > 8192:
            raise ValueError('Invalid transcript')
        return text

    def close(self):
        with self.lock:
            self._stop()


_sessions, _sessions_lock = {}, threading.Lock()


def listen(model, duration=10):
    """Transcribe one utterance with the session kept for this model directory."""
    key = str(model)
    with _sessions_lock:
        session = _sessions.get(key)
        if session is None:
            session = _sessions[key] = VoiceSession(model)
    return session.listen(duration)


@atexit.register
def close_all():
    with _sessions_lock:
        sessions = list(_sessions.values())
        _sessions.clear()
    for session in sessions:
        session.close()
