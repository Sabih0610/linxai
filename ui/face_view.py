"""What the Face-ID-style window says, as plain data. No Qt here, so it is unit tested without a screen.

The reply comes from the root face service's `frame` method (security/face_preview.py), which answers
only the account owner at the local screen. Everything in it is display-only: this module never
returns anything toward the service, and nothing in it can authorize or change a face check.
All text is untrusted-for-display and is passed through ui.render.clean.
"""
import base64
import binascii

from ui.render import clean

MAX_FRAME_BYTES = 32768           # the service's own bound; a bigger picture is not drawn
IDLE_MS, ACTIVE_MS, BACKOFF_MS = 700, 120, 5000
APPROVED_CLOSE_MS = 2500


def frame_bytes(reply):
    """The JPEG of a reply, or None when absent, too large or not a JPEG."""
    text = reply.get("frame") if isinstance(reply, dict) else None
    if not isinstance(text, str) or not text or len(text) > MAX_FRAME_BYTES * 4 // 3 + 8:
        return None
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data if 0 < len(data) <= MAX_FRAME_BYTES and data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9") else None


def enrolled_detail(reply):
    """Why a recorded face is, or is not, used yet, in words, from the service's real status flags."""
    if reply.get("primary_enabled") is not True:
        return ("It is not used yet: face approval is switched off on this computer, and an administrator must also "
                "test it with the real camera before it can approve anything. Your password is still used for everything.")
    if reply.get("qualified") is not True:
        return ("It is not used yet: an administrator must first test it with the real camera "
                "(that test is not passed, or has expired). Your password is still used for everything.")
    return "It can now approve administrator actions for you. Your password still works too."


def int_of(value, low, high, default=0):
    return value if type(value) is int and low <= value <= high else default


def view_of(reply):
    """One window state from one reply. `kind` is 'live', 'result' or 'idle'."""
    reply = reply if isinstance(reply, dict) else {}
    need, steps = int_of(reply.get("need"), 1, 100, 20), int_of(reply.get("steps"), 1, 100, 30)
    if reply.get("active") is True:
        enrol = reply.get("mode") == "enroll"
        hint = reply.get("hint")
        arrow = reply.get("arrow") if reply.get("arrow") in ("left", "right") else None
        box = reply.get("box")
        box = box if (isinstance(box, list) and len(box) == 4 and all(type(v) is int and 0 <= v <= 1000 for v in box)) else None
        good = int_of(reply.get("good"), 0, steps)
        return {"kind": "live", "title": "Recording your face" if enrol else "Checking your face",
                "label": clean(reply.get("label") or "", 160) if not enrol else "",
                "instruction": clean(reply.get("text") or "Look at the camera", 120), "arrow": arrow,
                "good": min(good, need), "need": need, "steps": steps, "step": int_of(reply.get("step"), 0, steps),
                "progress": "Good frames: %d of %d" % (min(good, need), need),
                "tone": "ok" if hint in ("hold_still", "turn", "get_ready", "done") else "warn", "box": box,
                "size": (int_of(reply.get("width"), 0, 320), int_of(reply.get("height"), 0, 240)), "frame": frame_bytes(reply),
                "poll_ms": ACTIVE_MS}
    outcome = reply.get("outcome")
    if isinstance(outcome, dict):
        kind = outcome.get("kind")
        text = clean(outcome.get("text") or "", 300)
        if kind == "enrolled":
            return {"kind": "result", "tone": "ok", "title": "Face recorded", "headline": "Face recorded.", "detail": enrolled_detail(reply),
                    "poll_ms": IDLE_MS, "close_ms": None}
        if kind == "approved":
            return {"kind": "result", "tone": "ok", "title": "Face accepted", "headline": "Face accepted.", "detail": "", "poll_ms": IDLE_MS,
                    "close_ms": APPROVED_CLOSE_MS}
        if kind == "deleted":
            return {"kind": "result", "tone": "ok", "title": "Face deleted", "headline": "Your recorded face was deleted.",
                    "detail": "Your password is used for administrator actions.", "poll_ms": IDLE_MS, "close_ms": None}
        return {"kind": "result", "tone": "bad", "title": "Face check did not succeed", "headline": "That did not work.",
                "detail": text + " You can try again; your password still works.", "poll_ms": IDLE_MS, "close_ms": None}
    return {"kind": "idle", "poll_ms": IDLE_MS}


def pending_line(pending):
    """The Settings line while a check runs. Directions come from root already in the person's own sides."""
    pending = pending if isinstance(pending, dict) else {}
    sides = [clean(side, 8) for side in (pending.get("you_turn") or [])[:2] if side in ("left", "right")]
    line = "Camera check requested for " + clean(pending.get("label", "an action"), 80) + "."
    if len(sides) == 2:
        line += " Hold still and look at the camera, then move your head slowly sideways, to your %s and then to your %s. Keep facing the camera." % tuple(sides)
    return line


def buttons_of(face):
    """Which Settings buttons make sense from the service's status. A service that is not reachable
    keeps set-up visible (the password path is unaffected)."""
    enrolled = isinstance(face, dict) and face.get("enrolled") is True
    return {"setup": not enrolled, "again": enrolled, "delete": enrolled}
