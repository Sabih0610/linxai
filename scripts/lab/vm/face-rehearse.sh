#!/bin/bash
# Rehearsal for the face check, OWNER runs with sudo (the camera device is root/video only):
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-rehearse.sh left right"
# The two words are YOUR OWN sides (the side of your body), as the live window says them. It runs the real
# self-paced challenge loop and state machine of security/face_capture.py, taken from the installed trusted tree
# (/usr/lib/linxai-trusted, python3 -I; nothing else of the product is imported): hold still, then move your head
# slowly sideways to your first side, then to your second, keeping your face to the camera. Each movement is
# recognised as it happens ("step 1 seen at frame n"); it ends as soon as both were seen and 20 good frames exist,
# or after the time budget. It reads no template, recognises nobody, saves no picture and authorizes nothing.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
A="${1:-left}"; B="${2:-left}"
case "$A$B" in leftleft|leftright|rightleft|rightright) ;; *) echo "usage: $0 left|right left|right   (your own sides)"; exit 1;; esac
echo "Directions for this rehearsal, in your own sides: $A, then $B."
echo "Face the camera. After you press Enter: about 2.5 s to get ready, then hold still for a moment, then move your head"
echo "slowly sideways to your $A, and then to your $B. Keep facing the camera; do not turn away."
printf "Press Enter to start: "; read -r _
/usr/bin/python3 -I - "$A" "$B" <<'PY'
import sys, time
sys.path.insert(0, "/usr/lib/linxai-trusted")
try:
    from security import face_capture as fc
    fc.Challenge, fc.collect, fc.MOVE_MIN, fc.GOOD_NEEDED, fc.CHALLENGE_BUDGET_S, fc.MAX_READS
except Exception as exc:
    sys.exit("cannot load the check's own state machine from /usr/lib/linxai-trusted (%s: %s). Deploy the current bundle first; "
             "this rehearsal will not guess at the logic." % (type(exc).__name__, exc))
import cv2
own = sys.argv[1:3]
sequence = ["left" if side == "right" else "right" for side in own]      # the camera's words: your own left is image-right
cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
camera = cv2.VideoCapture(0); camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640); camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
if not camera.isOpened():
    sys.exit("camera 0 cannot be opened")
challenge, bright, marks, state, started = fc.Challenge(sequence), [], [], {"seen": 0, "stage": None, "reads": 0}, time.time()
def gray_of(frame):
    gray = cv2.cvtColor(cv2.resize(frame, (640, 480)), cv2.COLOR_BGR2GRAY)
    bright.append(float(gray.mean()))
    return gray
def locate(gray):
    found = cascade.detectMultiScale(gray, 1.1, 5, minSize=(60, 60))
    state["seen"] = len(found)
    if len(found) != 1:
        return None, None, None
    x, y, w, h = found[0]
    return gray, float(x + w / 2) / gray.shape[1], (int(x), int(y), int(w), int(h))
def say_stage():
    stage = challenge.stage
    if stage == state["stage"]:
        return
    state["stage"] = stage
    if stage == "settle":
        print("RECORDING - hold still, look at the camera")
    elif stage == "step1":
        print("  hold still seen. Move your head slowly to your %s" % own[0])
    elif stage == "step2":
        print("  step 1 seen at frame %d. Good. Now %s your %s" % (challenge.seen[0], "further to" if own[0] == own[1] else "to", own[1]))
    elif stage == "done":
        print("  step 2 seen at frame %d. Done." % challenge.seen[1])
    elif stage == "wrong_way":
        print("  WRONG WAY at frame %d (the first/next movement went to the opposite side)" % challenge.reads)
def observe(phase, step, good, count, box, gray):
    if phase == "warmup":
        if not marks and state["reads"] == 0:
            print("camera open, getting ready (2.5 s) ...")
        state["reads"] += 1
        return
    if phase == "capture":
        marks.append("#" if good and box is not None else str(min(count, 9)))
        say_stage()
try:
    frames, faces, centres, boxes = fc.collect(camera.read, gray_of, locate, lambda: state["seen"], observe, challenge=challenge)
finally:
    camera.release()
print("done in %.1f s (the real check gives up at 15 s; its own capture budget is %.0f s after the get-ready wait)" % (time.time() - started, fc.CHALLENGE_BUDGET_S))
print("reads, in order (# = exactly one face, 0 = no face seen, 2+ = several):", "".join(marks))
print("frames with exactly one face: %d (needs %d); camera reads: %d of at most %d" % (len(faces), fc.GOOD_NEEDED, len(marks), fc.MAX_READS))
if bright:
    level = sum(bright) / len(bright)
    print("picture brightness: %.0f of 255 (%s)" % (level, "BLACK: the camera is sending no picture; is another program using the webcam, or is it covered?" if level < 12 else "very dark: add light on your face" if level < 50 else "ok"))
verdict = fc.evaluate(centres, sequence)
if centres:
    print("face position in the picture (0 = image left edge, 1 = image right edge): first %.3f, last %.3f; a movement counts above %.2f of the width"
          % (centres[0], centres[-1], fc.MOVE_MIN))
print("step 1 seen at frame: %s   step 2 seen at frame: %s" % tuple(n if n else "never" for n in verdict["seen"]))
if len(faces) < fc.GOOD_NEEDED:
    sys.exit("WOULD FAIL: too few face frames (%d of %d). Keep the whole face in the picture; move sideways rather than turning away." % (len(faces), fc.GOOD_NEEDED))
if verdict["challenge"]:
    print("WOULD PASS the direction check (the real check also needs your recorded face, natural movement and the depth check)")
elif verdict["why"] == "wrong_way":
    print("WOULD FAIL the direction check: wrong way. Start with your %s, then your %s." % tuple(own))
else:
    print("WOULD FAIL the direction check: ran out of time before both movements were seen. Move a little further or a little sooner.")
PY
