#!/bin/bash
# Rehearsal for the face check, OWNER runs with sudo (the camera device is root/video only):
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-rehearse.sh left left"
# It repeats the capture timing of security/face_capture.py (2.5 s wait, 30 frames, same detector settings) and
# prints what the real check would have measured: how many frames had exactly one face (20 needed) and how far
# the face moved between the three thirds of the capture (more than 0.04 of the picture width per step, in the
# asked direction). It reads no template, recognises nobody, saves no picture and authorizes nothing.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
A="${1:-left}"; B="${2:-left}"
case "$A$B" in leftleft|leftright|rightleft|rightright) ;; *) echo "usage: $0 left|right left|right"; exit 1;; esac
echo "Directions for this rehearsal: $A, then $B."
echo "Face the camera. After you press Enter: wait about 2 seconds, then move as asked over about 4 seconds."
printf "Press Enter to start: "; read -r _
/usr/bin/python3 -I - "$A" "$B" <<'PY'
import sys, time
import cv2, numpy as np
sequence = sys.argv[1:3]
cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
camera = cv2.VideoCapture(0); camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640); camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
if not camera.isOpened():
    sys.exit("camera 0 cannot be opened")
centres, marks, started, bright = [], "", time.time(), []
try:
    print("camera open, waiting 2.5 s ..."); time.sleep(2.5); print("RECORDING - move now")
    for _ in range(30):
        ok, frame = camera.read()
        if not ok:
            marks += "!"; break
        gray = cv2.cvtColor(cv2.resize(frame, (640, 480)), cv2.COLOR_BGR2GRAY)
        bright.append(float(gray.mean()))
        found = cascade.detectMultiScale(gray, 1.1, 5, minSize=(60, 60))
        if len(found) == 1:
            x, y, w, h = found[0]; centres.append(float(x + w / 2) / 640); marks += "#"
        else:
            marks += str(min(len(found), 9))
        time.sleep(0.08)
finally:
    camera.release()
print("done in %.1f s (the real check gives up at 15 s)" % (time.time() - started))
print("frames, in order (# = exactly one face, 0 = no face seen, 2+ = several):", marks)
print("frames with exactly one face: %d of 30 (needs 20)" % len(centres))
if bright:
    level = sum(bright) / len(bright)
    print("picture brightness: %.0f of 255 (%s)" % (level, "BLACK: the camera is sending no picture; is another program using the webcam, or is it covered?" if level < 12 else "very dark: add light on your face" if level < 50 else "ok"))
if len(centres) < 20:
    sys.exit("WOULD FAIL: too few face frames. Turn less far, slower, keep the whole face in the picture.")
groups = [float(np.mean(part)) for part in np.array_split(centres, 3)]
print("face position in the picture (0 = left edge, 1 = right edge) in each third: %.3f  %.3f  %.3f" % tuple(groups))
steps = [groups[1] - groups[0], groups[2] - groups[1]]
print("movement per step: %+.3f  %+.3f   (asked: %s, %s; right means more than +0.04, left means less than -0.04)" % (steps[0], steps[1], *sequence))
passed = all((step > 0.04) if turn == "right" else (step < -0.04) for step, turn in zip(steps, sequence))
print("WOULD PASS the direction check" if passed else "WOULD FAIL the direction check")
PY
