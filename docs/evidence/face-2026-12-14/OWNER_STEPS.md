# Face authorization on the lab VM: owner steps (14 Dec 2026)

Status: scripts written and syntax/dry-checked only. **Nothing below has been run as root, at the console, or on the camera.**
Everything runs from `~/linxai-lab/face-2026-12-14/` on the VM (copies already placed there; copy again with
`tr -d '\r' < file | ssh -p 2222 linxai@127.0.0.1 'cat > ~/linxai-lab/face-2026-12-14/file'` if you change them). Run them as
`bash <script>`. Every script prints a final `RESULT:` line and writes a transcript into `~/linxai-lab/face-2026-12-14/runs/`.
You type passwords yourself, always into the VM's or sudo's own prompt.

## Before you start
- The VM is on and the webcam is attached to it: VirtualBox window menu **Devices > Webcams > (your webcam) ticked**
  (`/dev/video0` already exists). Do not run anything heavy on the VM meanwhile.
- Use a snapshot or accept that the system OpenCV package is replaced (undo below).

## 1. Root setup (over ssh, about 1-2 minutes)
```
ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-root-setup.sh"
```
It swaps `opencv-python-headless` for `opencv-contrib-python-headless` (same version 4.13.0.92; contrib has `cv2.face`),
checks it under `/usr/bin/python3 -I` and puts the old one back by itself if the check fails, installs the face unit
and `/etc/linxai/face.json` (primary off), starts it, and prints the four root units, `face.json`, `/var/lib/linxai-face`
and whether `/etc/pam.d` changed. Add `--enable` only if you want the face service at boot (not recommended yet).
The two user units may show degraded for a while; do not restart them as root.
Expected last line: `RESULT: PASS: face service active ...`.

## 2. Open the VM's own console (needed for enroll, revoke, admin-trial)
On the Windows PC: open VirtualBox Manager, select the VM `LINxAI`, press **Show** (or Start > Normal Start). If you see a
black screen or another text screen, press **Right Ctrl + F1** to get to tty1. Log in as `linxai` with your password.
(How the VM was started, headless or windowed, is not recorded; "Show" works for both.)

## 3. Record your face (console, not ssh)
```
bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh enroll
```
It refuses over ssh. Read the summary, type `yes`, press Enter when ready, type your password at polkit's prompt, then sit facing
the camera alone in good light and keep still for 15 seconds. It prints the outcome in plain words and restarts your agent unit.
If it says "Insufficient single-face samples", more light / closer / hold still, and run it again (safe to repeat).

## 4. Qualify the face (over ssh -t or at the console, with sudo)
```
ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-qualify.sh"
```
Five cases, in this order; each prints two head-turn directions (left/right) and captures for up to 15 s. Press Enter, then
immediately turn your head slowly in that order while looking at the camera:

| Case | You present | Counts as pass |
| --- | --- | --- |
| owner_live | yourself | camera result bound to your enrollment AND match AND live AND challenge all true |
| wrong_user | a different person alone in front of the camera | the result is NOT accepted (any of match/live/challenge false) |
| photo_replay | a printed photo of you | NOT accepted |
| video_replay | a phone or tablet playing a video of you | NOT accepted |
| missing_camera | nothing: at the prompt detach the webcam (Devices > Webcams, untick) then Enter | the capture raises an error |

An error or crash in cases 1-4 counts as a FAIL. All five must pass in one run; the record lasts 24 h and the face service
reads it at once. Re-attach the webcam afterwards. These are single labelled trials, not biometric assurance.

## 5. Switch face on as the primary method
```
ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-primary.sh on"
```
Restarts only `linxai-face` (the file is read at start). Face is then offered only for administrator actions requested from an
active LOCAL login session of yours, while enrolled and qualified; otherwise the password is used.

## 6. Trial: face instead of the password (console)
```
bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh admin-trial
```
Restarts `linxai-lab-acceptance.service`. You should NOT be asked for a password; look at the camera and turn your head as the
printed `>>> FACE CHECK <<<` line says. Being asked for the password instead means face was not accepted; that fallback is correct.

## Undo (any time, in this order)
1. Console: `bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh revoke` (deletes the recorded face; password asked).
2. `ssh -t ... "sudo bash ~/linxai-lab/face-2026-12-14/face-primary.sh off"` (always works; stops the face service if it cannot restart it).
3. `sudo systemctl disable --now linxai-face; sudo rm /etc/systemd/system/linxai-face.service /etc/linxai/face.json; sudo systemctl daemon-reload`
   (or the lab `uninstall.sh`, which also removes face but ALSO removes broker/sensor/policy; use the three lines instead). Template and
   audit stay in `/var/lib/linxai-face` until you delete that folder.
4. Put the old OpenCV back (offline, from the wheel kept in the newest `runs/root-setup-*/wheels`):
   `sudo /usr/bin/python3 -m pip uninstall -y --break-system-packages opencv-contrib-python-headless`
   `sudo /usr/bin/python3 -m pip install --break-system-packages --no-deps --no-index --find-links <that wheels folder> opencv-python-headless==4.13.0.92`

## What is still unknown (not verified by any run)
- That polkit accepts the console agent (tty1 session) and shows the prompt through `pkttyagent` on the same terminal. The same
  pattern (`console-run.sh`) was used for earlier gates, but not today.
- That `pip` puts the contrib wheel in `/usr/local/lib/python3.12/dist-packages` and the VirtualBox webcam gives a usable picture
  (the script's step 4 reports frames, brightness and face counts).
- Whether the face unit's hardening (`LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID`) lets the capture worker run on this kernel.
  The policy unit had to drop exactly these options on this VM. If enrollment fails with "Camera/provider unavailable", read
  `journalctl -u linxai-face` and `/var/lib/linxai-face/audit.jsonl`.
- Whether the head-turn check (which compares the face box's horizontal movement, in unmirrored image space, between thirds of ~4 s)
  can be passed reliably by a person on this camera. The thresholds are provisional in the code.
- Whether a user-unit agent could ever count as an active local session (it depends on which login session systemd elects as the
  user's display session); the console script avoids the question by running its own agent inside the console session.
- Face is not ready for production use: it is a lab trial.
