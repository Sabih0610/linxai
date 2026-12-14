"""Ordinary-user helper for the face lab scripts (scripts/lab/vm/face-*.sh). Never run as root.

    face-agent-tool.py ping                 is the agent at ~/.linxai/agent.sock answering? prints its pid
    face-agent-tool.py status               the face service's own status, in plain words
    face-agent-tool.py dry ACTION           make a typed preview, print it, then CANCEL it (nothing runs)
    face-agent-tool.py run ACTION           make a typed preview, confirm it at once, wait, print the outcome

ACTION is enroll (auth.face.enroll), revoke (auth.face.revoke) or admin-trial
(service.restart of linxai-lab-acceptance.service, the only unit on the lab broker allow-list).

It builds nothing but the typed request {"action", "parameters"} for the agent, exactly like the
desktop's typed_preview. The agent, the root broker and polkit decide; this helper holds no
credentials and never reads a password. Run it from the source tree (LINXAI_SRC, default the
current directory) with that tree's venv python, e.g.  .venv/bin/python -B face-agent-tool.py status
"""
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.environ.get("LINXAI_SRC") or os.getcwd())

ACTIONS = {
    "enroll": ("auth.face.enroll", {}),
    "revoke": ("auth.face.revoke", {}),
    "admin-trial": ("service.restart", {"service": "linxai-lab-acceptance.service"}),
}
WAIT_S = 240          # polkit's prompt waits up to 120 s, then the broker runs the action


def say(text=""):
    print(text, flush=True)


def face_state():
    """(status dict or None, plain sentence). None means the root face service is not answering."""
    from security.face import FaceClient
    try:
        value = FaceClient().call("status")
    except Exception as exc:
        return None, ("The face service is not running or not reachable (" + type(exc).__name__ + "). "
                      "Run face-root-setup.sh first (see OWNER_STEPS.md). Nothing was changed.")
    parts = ["recorded face: " + ("yes" if value.get("enrolled") else "no"),
             "camera-qualified in the last 24 h: " + ("yes" if value.get("qualified") else "no"),
             "face as the primary method: " + ("ON" if value.get("primary_enabled") else "off")]
    return value, "; ".join(parts)


def plain_error(exc):
    text = str(exc)
    if "Face mechanism refused" in text or "face_owner_scope" in text or "Untrusted face" in text:
        return "The face service refused or is not running. " + text[:300]
    return text[:400]


def describe(row, header):
    say(header)
    say("  job id        : " + str(row.get("id")))
    say("  digest        : " + str(row.get("digest")))
    say("  action        : " + str((row.get("request") or {}).get("action")) + "  " + json.dumps((row.get("request") or {}).get("parameters")))
    say("  privilege     : " + str(row.get("privilege")))
    say("  mandatory checks (run by the root broker at confirm time): " + ", ".join(row.get("mandatory_checks") or []))
    say("  postconditions: " + ", ".join(row.get("postconditions") or []))
    conflicts = row.get("conflicts") if isinstance(row.get("conflicts"), dict) else {}
    say("  decision      : " + str(conflicts.get("decision", "none recorded")) + "  (state=" + str(row.get("state")) + ")")
    say("  expires in    : " + str(int(row.get("expires", 0) - time.time())) + " s")


def make_preview(client, action):
    name, parameters = ACTIONS[action]
    return client.call("typed_preview", request={"action": name, "parameters": parameters})


def watch_challenge(stop):
    """Print the sideways-movement directions the root face service wants. The desktop shows them in its window;
    this VM has no desktop, so without this the directions are invisible and a camera check cannot pass."""
    from security.face import FaceClient
    seen = None
    while not stop.is_set():
        try:
            pending = FaceClient().call("status").get("pending")
        except Exception:
            pending = None
        if isinstance(pending, dict) and pending.get("nonce") != seen:
            seen = pending.get("nonce")
            sides = [side for side in (pending.get("you_turn") or [])[:2] if side in ("left", "right")]    # the person's own sides, from root
            steps = " and then to your ".join(sides)
            say("\n>>> FACE CHECK for " + str(pending.get("label", "an action"))[:120] + ": LOOK AT THE CAMERA, hold still, then move your head slowly sideways (keep facing the camera) to your " + steps + " <<<\n")
        stop.wait(0.3)


def command_ping(client):
    import socket
    from operations import ipc
    path = os.path.expanduser("~/.linxai/agent.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(path)
        pid = ipc.credentials(sock)[0]
    client.call("jobs")
    say("agent pid=" + str(pid))
    return 0


def command_status(client):
    value, sentence = face_state()
    say("Face service: " + sentence)
    return 0 if value is not None else 2


def command_dry(client, action):
    value, sentence = face_state()
    say("Face service: " + sentence)
    try:
        row = make_preview(client, action)
    except Exception as exc:
        say("PREVIEW REFUSED: " + plain_error(exc))
        return 2
    describe(row, "Preview made for " + action + " (NOT confirmed):")
    client.call("cancel", id=row["id"])
    say("Preview cancelled; nothing ran.")
    return 0


def command_run(client, action):
    value, sentence = face_state()
    say("Face service: " + sentence)
    if value is None:
        return 2
    if action == "admin-trial" and not (value.get("primary_enabled") and value.get("qualified") and value.get("enrolled")):
        say("NOTE: face is not fully switched on, so you WILL be asked for your password. That is the correct fallback, not a fault.")
    try:
        row = make_preview(client, action)
    except Exception as exc:
        say("PREVIEW REFUSED: " + plain_error(exc))
        return 2
    describe(row, "Preview made (a preview lasts 60 s; it is confirmed now with exactly this id and digest):")
    try:
        client.call("confirm", id=row["id"], digest=row["digest"])
    except Exception as exc:
        say("CONFIRM REFUSED: " + plain_error(exc))
        return 1
    say("Confirmed. Waiting for the root broker (password prompt, or camera for the trial).")
    stop = threading.Event()
    thread = threading.Thread(target=watch_challenge, args=(stop,), daemon=True)
    thread.start()
    from operations.cli import IN_PROGRESS, result_lines
    deadline, last, final = time.monotonic() + WAIT_S, None, row
    try:
        while time.monotonic() < deadline:
            final = client.call("job", id=row["id"])
            if final.get("state") != last:
                last = final.get("state")
                say("  job state: " + str(last))
            if final.get("state") not in IN_PROGRESS:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        say("Interrupted. The job may still finish in the agent; check with: linxai --job " + row["id"])
        return 1
    finally:
        stop.set()
    if final.get("state") in IN_PROGRESS:
        say("Still not finished after " + str(WAIT_S) + " s. See it later with: linxai --job " + row["id"])
        return 1
    say("")
    say("OUTCOME (plain words) and the readable tail of the result:")
    for line in result_lines(final)[-20:]:
        say("  " + line)
    result = final.get("result") if isinstance(final.get("result"), dict) else {}
    if final.get("state") != "succeeded" and result.get("reason"):
        say("  reason recorded: " + str(result["reason"])[:300])
    after, sentence = face_state()
    say("Face service afterwards: " + sentence)
    return 0 if final.get("state") == "succeeded" else 1


def main(argv):
    if hasattr(os, "getuid") and os.getuid() == 0:
        say("Run this as the ordinary account, not root. Nothing was done.")
        return 2
    if not argv or argv[0] not in {"ping", "status", "dry", "run"} or (argv[0] in {"dry", "run"} and (len(argv) != 2 or argv[1] not in ACTIONS)):
        say(__doc__.split("\n\n")[0])
        return 2
    from operations.agent import AgentClient
    client = AgentClient()
    try:
        if argv[0] == "ping":
            return command_ping(client)
        if argv[0] == "status":
            return command_status(client)
        return (command_dry if argv[0] == "dry" else command_run)(client, argv[1])
    except Exception as exc:
        say("The LINxAI agent did not answer: " + type(exc).__name__ + ": " + str(exc)[:300])
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
