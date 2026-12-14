# Face authorization on the lab VM: what ran on 13 and 14 December 2026

Scope: the owner's real webcam (attached to the lab VM through VirtualBox), the face service, enrollment and a first spoof run.
Result in one line: **the face is not qualified, `primary_enabled` is false, and the password is used for every administrator action.**
This file records what was observed. Anything not listed was not observed, and a missing detail is written "not recorded".
The steps themselves are in `OWNER_STEPS.md` and `DEPLOY_STEPS.md`; `dry-checks.txt` is the earlier check of the agent tool before the face service existed.

## 13 December

| Time (UTC) | What ran | Outcome |
| --- | --- | --- |
| 22:58 | Owner ran `face-root-setup.sh` | The system OpenCV was swapped to `opencv-contrib-python-headless` 4.13.0.92; camera test 20 of 20 frames with exactly one face; face service active; PAM unchanged; RESULT PASS |
| 23:16 | Console enrollment (polkit password typed at tty1) | Succeeded |

First enrollment attempt failed before the one above. The helper was run from the home folder and raised `ModuleNotFoundError: 'operations'`; the helper reported that as "face service not running", which was wrong. Fixed by exporting `LINXAI_SRC`. Wording of the misleading message: not recorded as changed.

### First five-case spoof run (blind, old fixed-timing check): NOT qualified

| Case | Observed | What it shows |
| --- | --- | --- |
| owner_live | RuntimeError; cause not surfaced (probably too few face frames) | The run failed; no judgement on the owner case |
| wrong_user | Challenge failed while the face match was true | Uninformative: the owner sat in front of the camera, no second person was there |
| photo_replay | Rejected (planar check true) | One rejection, one run |
| video_replay | RuntimeError | The run failed; no judgement on video |
| missing_camera | Failed | The webcam was not detached, so the case did not test what it names |

Four of five cases did not test their purpose. Only photo_replay gave a usable result, once. The face was not qualified.

## Graphical session on the lab VM

The owner installed a minimal graphical session on the lab VM: Xorg, openbox, lxpolkit, 48 packages, no display manager, so that the face window can open. VM snapshot `before-desktop-20261214` was taken first, with the VM powered off. Package list: not recorded here.

## 14 December

- Root deploy of 97b77b3: RESULT PASS.
- Enrollment from the desktop then failed with "Command exited 1: timed out". The face bridge waited 10 s for the service, and the service needed about 10 s after polkit accepted the password. Fixed with `FACE_REPLY_WAIT_S=18` (a78acad); redeploy PASS.
- Enrollment through the guided window succeeded at 00:51 UTC. Status afterwards: "recorded face: yes; camera-qualified: no; primary: off".
- The owner reported that the live preview window worked. **No screenshot of the preview was captured**, so this rests on the owner's report only.
- Rehearsal runs (they authorize nothing):
  - run 1: 0 of 30 face frames;
  - run 2: 22 of 30 frames, brightness 93, movement +0.000 and +0.033, "WOULD FAIL".
- That led to the self-paced challenge (f589b09, face provider tag v4): the person settles first, then makes two directed head turns, with forgiving timing. Thresholds were not changed (movement 0.04, 20 good frames, the match rule, parallax 0.12 over 3 pairs). It was tested **offline only** (`test_face_challenge.py`).
- 09:51 UTC: root deploy of 383b89b, RESULT PASS (probe check and LSM check exit 0, four root units active and enabled, PAM unchanged).
- The provider change invalidates the stored template. The owner has **not** re-enrolled and has deferred the five-case test.

## Findings still open

1. Enrollment has no liveness check: whatever is in front of the camera during enrollment becomes the recorded face.
2. A long pre-recorded video that contains every movement in every order is stopped only by the parallax check, which is unproven on hardware.
3. A qualification lasts 24 hours.
4. The first spoof run showed that a case can fail without saying why (owner_live and video_replay raised RuntimeError and the cause was not surfaced).

## Not shown

- The self-paced (v4) challenge has never run on hardware.
- No successful owner_live case, no true wrong-user case (needs a second person), no video_replay verdict, no missing_camera case with the webcam detached.
- The parallax threshold has no calibration data.
- No screenshot of the live preview.
- Face as primary has never been enabled, and no root action was authorized by a face. Face qualification: **not passed**.
