# Deploying the live face preview to the lab VM (bundle 97b77b3), owner steps

Bundle label `97b77b3` = commit 97b77b3 (the `feat/face-window` code plus the lab-script changes of this deploy). Prepared on
14 Dec 2026 by an ordinary-user session: the bundle folder `~/linxai-lab/97b77b3/` is on the VM and its 25 files match
`BUNDLE.json`; the user source tree `~/linxai-lab/97b77b3-user/src` exists, imports `PySide6`, `ui.desktop`, `ui.face_view`,
`security.face_preview`, `operations.agent` (offscreen, no window), and the two user units already run from it (monitor reported
ready). `~/linxai-lab/face-2026-12-14/LABEL` contains `97b77b3`; the face/desktop scripts read their bundle and source folders
from it. The root side (broker, sensor, policy, face) is still the old cf4f49d code until step 1.

What step 1 does to face state: `deploy.sh` does not touch `linxai-face.service`, `/etc/linxai/face.json` or
`/var/lib/linxai-face`. It replaces `/usr/lib/linxai-trusted` (the face service keeps running the OLD code in memory), so
`root-final.sh` restarts the face service, re-enables it at boot and prints its status. `face.json` is kept as it is
(`primary_enabled false`), the unit is installed only if absent or different (it is identical now), and the enrolled template
state is not deleted. The new face provider hash will not match the old template: expect `enrolled=True` but every face
check to fail until you record your face again (step 4). That is the intended behaviour, not a fault.

## 1. Root deploy (one command, from Windows)
```
ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/97b77b3/root-final.sh"
```
Type your password at the sudo prompt. It takes several minutes (it compiles the probes first; do nothing else on the VM).
You should see, in order: `bundle copy verified against BUNDLE.json`, `PRE-CHECK PASSED`, `bundle files verified`,
`trusted manifest verified`, `DEPLOYED 97b77b3 ...`, the four units, `exit=0` for the probe compile check and for the LSM check,
`=== 5b face service`, `face status: enrolled=True qualified=False primary_enabled=False pending=None` (qualified is False
because the old record belongs to the old provider or has expired), `/etc/pam.d UNCHANGED`, all four units
`active=active enabled=enabled`, and the last line `RESULT: PASS: deployed 97b77b3; ...`. Anything else: `RESULT: FAIL`,
send `~/linxai-lab/97b77b3/runs/root-final.log` back. If the pre-check fails, nothing was deployed.

## 2. User units (already done; only if step 1 left them degraded)
```
ssh -p 2222 linxai@127.0.0.1 "bash ~/linxai-lab/97b77b3/user-switch.sh 97b77b3"
```
No sudo. It is idempotent: it restarts the two user units and waits up to 20 minutes for the monitor to report ready; last line
`RESULT: PASS: both user units active on 97b77b3-user/src, monitor ready`. After the sensor was restarted in step 1 the monitor may
report degraded for a short while; check `systemctl --user is-active linxai-agent-lab linxai-monitor-lab` before step 3.

## 3. Start the desktop window (VM console, tty1)
In the VirtualBox window (Show; Right Ctrl + F1 if the screen is another text screen) log in as `linxai`, then:
```
bash ~/linxai-lab/face-2026-12-14/start-desktop.sh
```
Not over ssh, not with sudo. A plain dark screen with the LINxAI window appears (X + openbox + lxpolkit). It stops the user-unit
agent, runs the same agent inside the graphical session, and starts it again when you close the window. Last line `RESULT: PASS`.
Make sure the webcam is attached (VirtualBox Devices > Webcams).

## 4. Record your face again, in the window
In the sign-in section of the window press **Set up face sign-in...** (or **Record again...**), read the preview, confirm it,
type your password in the polkit prompt (lxpolkit), then face the camera. You should see the live camera picture (mirrored), the
outline of your face, one instruction, a progress bar and a plain result ("Face recorded."). If it says there were too few good
pictures, more light and hold still, and try again. Do not confirm anything you did not start yourself.

## 5. Qualify (five cases, with sudo, window closed so the camera is free)
Close the LINxAI window (the session ends), then from Windows:
```
ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-qualify.sh"
```
Have a second person, a printed photo, a phone video of you, and the Devices > Webcams menu ready (case 5). Last line
`RESULT: PASS: all five cases passed; qualified for 24 h`. Otherwise nothing is switched on. Re-attach the webcam afterwards.

## 6. Primary on
```
ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-primary.sh on"
```
Last line `RESULT: PASS`; it restarts only `linxai-face`. Face is then offered only for administrator actions from your local
session while enrolled and qualified; otherwise the password is used.

## 7. Trial
On tty1 start the window again (step 3) and ask for an administrator action in it, or run
`bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh admin-trial` on tty1 (restarts the harmless fixture
`linxai-lab-acceptance.service`; you should not be asked for a password; look at the camera and turn your head as shown).
The live preview window opens while the camera is in use.

## Undo
Switch face off: `ssh -t ... "sudo bash ~/linxai-lab/face-2026-12-14/face-primary.sh off"`. Put the user units back: copy the two
files from `~/linxai-lab/97b77b3-user/runs/unit-backup/` over `~/.config/systemd/user/`, then
`systemctl --user daemon-reload && systemctl --user restart linxai-monitor-lab linxai-agent-lab`. Putting the old root code back is `sudo bash ~/linxai-lab/cf4f49d/root-final.sh`; that older script does not restart the face
service, so follow it with `sudo systemctl restart linxai-face`.

## Not verified before this hand-over
`root-final.sh` and `user-switch.sh` were syntax-checked (`bash -n`) and their refusal paths run (no sudo, bad label, ssh session);
the root path (pre-check, deploy, face restart, enable) has not been run because it needs sudo. The window, the preview and the
camera have not been run on the VM.
