"""Display-only live preview and plain failure reasons for the protected face capture.

Direction of travel: the root capture worker -> this module's datagram socket (root only) ->
the root face service's one in-memory slot -> the account owner's `frame` request. Nothing
flows back. The slot is read by the desktop to draw a picture and an instruction; no match,
liveness, challenge or authorization decision reads from it, writes to it or waits for it.

Design bounds (all enforced here, all unit tested in test_face_preview.py):
- the worker sends non-blocking datagrams and drops on any error, so a slow, absent or hostile
  reader cannot delay or extend the capture; with no reader attached the capture is the same;
- a frame is a grayscale JPEG of at most 320x240 and 32 KiB, mirrored like a selfie, at most
  about 14 per second, kept only in memory as the single latest frame, never written to disk,
  never logged and never put in an audit record;
- the slot accepts frames only while a capture is running and for a short deadline after it began;
- guidance is a key chosen by root code from what the detector sees (face count, face size,
  frame number); the text is attached by the service. No score or threshold is ever sent.

Which way is "left" (the only subtle part). security/face_capture.py measures the face centre in
the RAW camera image, whose x axis grows toward the image's right. A person looking at the camera
sees their own left on the image's right (the camera faces them), so a raw "right" challenge needs
the person to move toward THEIR OWN LEFT. The preview is mirrored like a mirror, so a face that
moves toward its own left also moves toward the left of the screen: the arrow on screen and the
word in the instruction are the person's own side, and person_side() is the single mapping.
"""
import base64
import json
import os
import re
import socket
import stat
import struct
import threading
import time

PREVIEW_SOCKET = "/run/linxai-face/preview.sock"

# The capture contract the picture explains. They are defined in face_capture.py (covered by the
# provider hash, since they decide the result) and only read here, so the progress bar cannot
# disagree with what the capture needs and a display change cannot alter a result.
from security.face_capture import FRAMES, GOOD_NEEDED

MAX_WIDTH, MAX_HEIGHT = 320, 240
MAX_JPEG = 32768
MAX_HEADER = 512
MAX_DATAGRAM = 2 + MAX_HEADER + MAX_JPEG
SEND_INTERVAL = 0.07        # worker side: at most about 14 frames a second
ACCEPT_INTERVAL = 0.05      # service side: drop frames that arrive faster than this
SERVE_INTERVAL = 0.08       # service side: a picture is handed out at most this often
CAPTURE_WINDOW = 30.0       # a capture's preview expires after this many seconds, ended or not
OUTCOME_KEEP = 120.0        # how long the last result stays readable by the owner
CLOSE_FRACTION = 0.2        # face narrower than this share of the picture: "Move closer" (display only)

PHASES = ("warmup", "capture", "analyse")

HINTS = {
    "no_face": "I cannot see a face. Look at the camera",
    "many_faces": "Only one face may be in the picture",
    "move_closer": "Move closer",
    "hold_still": "Hold still and look at the camera",
    "get_ready": "Look at the camera and get ready",
    "turn": "Move your head slowly to your {side}. Keep facing the camera",
    "done": "Done",
    "wrong_way": "Wrong way",
    "checking": "Checking. One moment",
}

REASONS = {
    "camera": "The camera could not be opened.",
    "too_few": "Too few frames had exactly one face ({good} of {total}).",
    "timeout": "The check ran out of time.",
    "wrong_way": "You moved your head the wrong way.",
    "incomplete": "The check ran out of time before both movements were seen.",
    "movement": "The head movement did not match the directions.",
    "flat": "The face looked flat, like a photo or a screen.",
    "not_live": "No natural movement was seen. Move a little while you look at the camera.",
    "no_match": "The face did not match the recorded face.",
    "record_again": "The recorded face was made by an older version of this check. Record your face again.",
    "busy": "The camera is being used by another program.",
    "unavailable": "The face check could not run. Your password is used instead.",
}

CAMERA_MARKER = "Camera unavailable; password fallback required"
TOO_FEW_FORMAT = "Insufficient single-face samples ({good} of {total})"
_TOO_FEW = re.compile(r"Insufficient single-face samples \((\d{1,3}) of (\d{1,3})\)")


class CaptureFailed(RuntimeError):
    """The capture worker failed. The message is the old generic one; `code` and `good` are for the owner's screen."""
    def __init__(self, code="unavailable", good=None):
        super().__init__("Camera/provider unavailable or deadline exceeded")
        self.code, self.good = code if code in REASONS else "unavailable", good


# ---- directions -----------------------------------------------------------------------------

def person_side(turn):
    """The side of the PERSON's own body for a challenge word as face_capture.py measures it.

    face_capture.py: "right" means the face centre's x in the raw camera image grows. The camera
    faces the person, so image-right is the person's left."""
    if turn == "right":
        return "left"
    if turn == "left":
        return "right"
    raise ValueError("challenge turn must be left or right")


def screen_arrow(turn):
    """Which way the arrow points on the mirrored preview: the person's own side."""
    return person_side(turn)


def scale_box(box, source_width, source_height):
    """A box in the camera picture, scaled to fit the preview size (units: preview pixels)."""
    ratio = min(MAX_WIDTH / source_width, MAX_HEIGHT / source_height, 1.0)
    return tuple(int(round(value * ratio)) for value in box), int(round(source_width * ratio)), int(round(source_height * ratio))


def mirror_box(box, width):
    """The same box in a left-right mirrored picture of the given width."""
    x, y, w, h = box
    return (width - x - w, y, w, h)


def preview_box(box, source_width, source_height):
    """Camera box -> (box, width, height) in the mirrored, downscaled preview."""
    scaled, width, height = scale_box(box, source_width, source_height)
    return mirror_box(scaled, width), width, height


# ---- guidance (root-side, from what the detector sees) --------------------------------------

def hint_for(mode, phase, step, count, box, width, stage=None):
    """(hint key, turn index or None) for one frame. No scores are involved.

    stage is the capture worker's challenge stage (security/face_capture.py Challenge.stage): while holding
    still the picture says so, then it asks for the first direction (turn index 0), then the second (1),
    then "Done", or "Wrong way" when the attempt failed. Without a stage (enrollment) there are no directions."""
    if mode == "authenticate" and phase == "capture" and stage in ("done", "wrong_way"):
        return stage, None
    if count > 1:
        return "many_faces", None
    if count < 1 or box is None:
        return "no_face", None
    close = width > 0 and box[2] < CLOSE_FRACTION * width
    if mode == "authenticate" and phase == "capture" and stage in ("step1", "step2"):
        return "turn", 0 if stage == "step1" else 1
    if mode == "authenticate" and phase == "warmup" and not close:
        return "get_ready", None
    return ("move_closer" if close else "hold_still"), None


# ---- datagram format (worker -> service) ------------------------------------------------------

def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Preview field out of range")
    return value


def pack(header, jpeg=b""):
    head = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()
    if len(head) > MAX_HEADER or len(jpeg) > MAX_JPEG:
        raise ValueError("Preview datagram exceeds bound")
    return struct.pack("!H", len(head)) + head + jpeg


def unpack(data):
    """Validate one datagram. Returns a new header holding only known, in-range fields, and the JPEG."""
    if not isinstance(data, (bytes, bytearray)) or not 2 < len(data) <= MAX_DATAGRAM:
        raise ValueError("Preview datagram size")
    size, = struct.unpack("!H", data[:2])
    if not 2 <= size <= MAX_HEADER or 2 + size > len(data):
        raise ValueError("Preview header size")
    raw, jpeg = json.loads(data[2:2 + size]), bytes(data[2 + size:])
    if not isinstance(raw, dict) or set(raw) - {"k", "phase", "g", "i", "f", "t", "box", "w", "h"}:
        raise ValueError("Preview header fields")
    if raw.get("k") not in HINTS or raw.get("phase") not in PHASES:
        raise ValueError("Preview hint")
    header = {"k": raw["k"], "phase": raw["phase"], "g": _integer(raw.get("g", 0), 0, FRAMES), "i": _integer(raw.get("i", 0), 0, FRAMES),
              "f": _integer(raw.get("f", 0), 0, 9), "t": _integer(raw.get("t", -1), -1, 1), "box": None, "w": 0, "h": 0}
    if jpeg:
        if len(jpeg) > MAX_JPEG or not jpeg.startswith(b"\xff\xd8") or not jpeg.endswith(b"\xff\xd9"):
            raise ValueError("Preview image")
        header["w"], header["h"] = _integer(raw.get("w"), 16, MAX_WIDTH), _integer(raw.get("h"), 16, MAX_HEIGHT)
    box = raw.get("box")
    if box is not None:
        if not isinstance(box, list) or len(box) != 4 or not jpeg:
            raise ValueError("Preview box")
        x, y, w, h = (_integer(value, 0, MAX_WIDTH) for value in box)
        if w < 1 or h < 1 or x + w > header["w"] or y + h > header["h"]:
            raise ValueError("Preview box outside the picture")
        header["box"] = [x, y, w, h]
    return header, jpeg


class Sender:
    """Worker side. Every method is non-blocking and never raises: a preview must not change a capture."""
    def __init__(self, path=PREVIEW_SOCKET, clock=time.monotonic, connect=None):
        self.path, self.clock, self.connect = path, clock, connect
        self.sock, self.last = None, float("-inf")

    def open(self):
        try:
            if self.connect is not None:
                self.sock = self.connect()
                return self.sock is not None
            info = os.lstat(self.path)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                return False
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.connect(self.path)
            self.sock = sock
            return True
        except Exception:
            self.sock = None
            return False

    def send(self, header, jpeg=b"", force=False):
        if self.sock is None:
            return False
        now = self.clock()
        if not force and now - self.last < SEND_INTERVAL:
            return False
        self.last = now
        try:
            data = pack(header, jpeg)
        except ValueError:
            return False                       # too big: drop this frame, keep the socket
        try:
            self.sock.send(data)
            return True
        except (BlockingIOError, InterruptedError):
            return False                       # nobody is keeping up: drop this frame
        except Exception:
            self.close()                       # absent or broken reader: stop trying, capture goes on
            return False

    def close(self):
        sock, self.sock = self.sock, None
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


# ---- the service's one in-memory slot ---------------------------------------------------------

class PreviewSlot:
    """Latest frame and guidance of the running capture, and the last result. Memory only."""
    def __init__(self, clock=time.monotonic):
        self.clock, self.lock = clock, threading.Lock()
        self.session, self.seq, self.active = 0, 0, False
        self.mode, self.sequence, self.label, self.deadline = None, [], "", 0.0
        self.header, self.jpeg, self.size = None, b"", (0, 0)
        self.outcome, self.outcome_until = None, 0.0
        self.last_accept = self.last_serve = float("-inf")

    def begin(self, mode, sequence=(), label=""):
        with self.lock:
            self.session += 1
            self.active, self.mode, self.sequence, self.label = True, mode, list(sequence), str(label)[:256]
            self.deadline = self.clock() + CAPTURE_WINDOW
            self.header, self.jpeg, self.size, self.outcome = None, b"", (0, 0), None
            self.last_accept = self.last_serve = float("-inf")

    def offer(self, data):
        """One datagram from the worker. Returns True when it replaced the latest frame."""
        now = self.clock()
        try:
            header, jpeg = unpack(data)
        except Exception:
            return False
        with self.lock:
            if not self.active or now > self.deadline or now - self.last_accept < ACCEPT_INTERVAL:
                return False
            self.last_accept, self.seq = now, self.seq + 1
            self.header = header
            if jpeg:                                                          # a state-only datagram keeps the last picture
                self.jpeg, self.size = jpeg, (header["w"], header["h"])
            return True

    def end(self, outcome=None):
        with self.lock:
            self.active, self.header, self.jpeg, self.size = False, None, b"", (0, 0)
            if outcome is not None:
                self.outcome, self.outcome_until = outcome, self.clock() + OUTCOME_KEEP

    def note(self, outcome):
        """A result with no camera use (deleting the recording)."""
        with self.lock:
            self.session += 1
            self.outcome, self.outcome_until = outcome, self.clock() + OUTCOME_KEEP

    def text_of(self, header):
        key = header["k"]
        if key == "turn" and header["t"] in (0, 1) and len(self.sequence) == 2:
            side = person_side(self.sequence[header["t"]])
            if header["t"] == 0:
                return HINTS["turn"].format(side=side)
            return ("Good. Now further to your {}" if self.sequence[0] == self.sequence[1] else "Good. Now to your {}").format(side)
        if key == "get_ready" and len(self.sequence) == 2:
            return "Get ready: move your head slowly sideways, to your {} and then to your {}. Keep facing the camera".format(*(person_side(turn) for turn in self.sequence))
        return HINTS["get_ready"] if key == "turn" else HINTS[key]

    def snapshot(self, after=0):
        """What the owner's window may see now. The picture is left out when it is not newer than `after`
        or was handed out less than SERVE_INTERVAL ago."""
        now = self.clock()
        with self.lock:
            if self.active and now > self.deadline:
                self.active, self.header, self.jpeg, self.size = False, None, b"", (0, 0)
            if self.outcome is not None and now > self.outcome_until:
                self.outcome = None
            reply = {"session": self.session, "active": self.active, "mode": self.mode if self.active else None, "seq": self.seq,
                     "need": GOOD_NEEDED, "steps": FRAMES, "outcome": self.outcome}
            if not self.active or self.header is None:
                return reply
            header = self.header
            reply.update({"phase": header["phase"], "good": header["g"], "step": header["i"], "faces": header["f"], "text": self.text_of(header),
                          "hint": header["k"], "arrow": person_side(self.sequence[header["t"]]) if header["k"] == "turn" and header["t"] in (0, 1) and len(self.sequence) == 2 else None,
                          "box": header["box"], "width": self.size[0], "height": self.size[1], "label": self.label if self.mode == "authenticate" else "",
                          "frame": None})
            if self.jpeg and self.seq > after and now - self.last_serve >= SERVE_INTERVAL:
                self.last_serve = now
                reply["frame"] = base64.b64encode(self.jpeg).decode("ascii")
            return reply


# ---- plain results ---------------------------------------------------------------------------

def failure(code, good=None):
    code = code if code in REASONS else "unavailable"
    return {"kind": "failed", "reason": code, "good": good, "total": FRAMES,
            "text": REASONS[code].format(good=good if good is not None else 0, total=FRAMES)}


def classify_capture_error(error, stderr):
    """Map how the worker process ended to (code, good frames). Only fixed markers are read; the worker's
    own text is never shown, because it is untrusted evidence for the screen."""
    text = stderr if isinstance(stderr, str) else ""
    if "deadline" in str(error or "").lower():
        return "timeout", None
    found = _TOO_FEW.search(text)
    if found:
        return "too_few", int(found.group(1))
    if CAMERA_MARKER in text:
        return "camera", None
    if "BlockingIOError" in text:
        return "busy", None
    return "unavailable", None


def reason_from_result(result, profile=None):
    """Why a finished authenticate capture was not accepted, or None. Only flags the worker reported."""
    if profile is not None and (result.get("template_sha256") != profile.get("template_sha256") or result.get("provider") != profile.get("provider")):
        return "record_again"
    if result.get("match") is not True:
        return "no_match"
    if result.get("planar") is True:
        return "flat"
    if result.get("challenge") is not True:
        return {"wrong_way": "wrong_way", "incomplete": "incomplete"}.get(result.get("challenge_why"), "movement")
    if result.get("live") is not True:
        return "not_live"
    return None


def exception_outcome(exc):
    if isinstance(exc, CaptureFailed):
        return failure(exc.code, exc.good)
    return failure("unavailable")


# ---- the root datagram listener --------------------------------------------------------------

def sender_uid(ancillary):
    """The kernel-attested uid of a datagram's sender from SCM_CREDENTIALS, or None."""
    for level, kind, data in ancillary:
        if level == getattr(socket, "SOL_SOCKET", 1) and kind == getattr(socket, "SCM_CREDENTIALS", 2) and len(data) >= struct.calcsize("3i"):
            return struct.unpack("3i", data[:struct.calcsize("3i")])[1]
    return None


def listen(slot, directory="/run/linxai-face", stop=None):
    """Bind the root-only datagram socket and feed the slot from a daemon thread. Returns (socket, thread)."""
    path = os.path.join(directory, "preview.sock")
    if os.path.lexists(path):
        info = os.lstat(path)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
            raise PermissionError("Unknown preview socket")
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    previous = os.umask(0o177)
    try:
        sock.bind(path)
    finally:
        os.umask(previous)
    os.chmod(path, 0o600)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    sock.settimeout(1.0)
    def run():
        while stop is None or not stop.is_set():
            try:
                data, ancillary, flags, _ = sock.recvmsg(MAX_DATAGRAM + 1, socket.CMSG_SPACE(struct.calcsize("3i")))
            except socket.timeout:
                continue
            except OSError:
                return
            if flags & socket.MSG_TRUNC or sender_uid(ancillary) != 0:
                continue
            slot.offer(data)
    thread = threading.Thread(target=run, daemon=True, name="linxai-face-preview")
    thread.start()
    return sock, thread
