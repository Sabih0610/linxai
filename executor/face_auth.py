# executor/face_auth.py
# OpenCV face recognition engine (FaceAuthEngine), reused by security/face_capture.py.
# The June PAM module and its /tmp socket server were retired on 6 Dec 2026 (see the end of
# this file); face authorization is now the root daemon in security/face.py.
#
# Engine pipeline:
#       → OpenCV camera capture
#       → Haar cascade face detection
#       → Lucas-Kanade optical flow liveness detection
#       → LBPH face recognizer (enrolled face comparison)
#
# Liveness detection rationale:
#   A photograph has zero motion between frames.
#   A real face has micro-movements: blinking, breathing, slight head drift.
#   Lucas-Kanade tracks feature points across 5 frames.
#   If mean optical flow magnitude < LIVENESS_THRESHOLD → photo spoof → reject.
#   (Moving a photo also produces flow; this is a heuristic, not spoof resistance.)

import os
import sys
import cv2
import time
import logging
import numpy as np
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

FACE_DATA_DIR    = os.path.expanduser("~/.linxai/face")
TEMPLATE_PATH    = os.path.join(FACE_DATA_DIR, "face_template.yml")
# executor/face_auth.py (Line ~33)

# Update the CASCADE_PATH resolution to check system paths first:
SYSTEM_CASCADE = "/usr/share/opencv4/haarcascades/haarcascade_frontalface_default.xml"
if os.path.exists(SYSTEM_CASCADE):
    CASCADE_PATH = SYSTEM_CASCADE
else:
    CASCADE_PATH = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"

NUM_FRAMES       = 5          # frames to capture per auth attempt
FRAME_DELAY_S    = 0.12       # seconds between frames (total ~600ms)
LIVENESS_THRESHOLD = 0.8      # minimum mean optical flow to pass liveness
AUTH_CONFIDENCE_THRESHOLD = 80.0  # LBPH confidence (lower = better match)
CAMERA_INDEX     = 0          # default camera device


# ── Face detector and recognizer ─────────────────────────────────────────────

class FaceAuthEngine:
    """
    Core face authentication logic.
    Handles enrollment, liveness detection, and identity verification.
    """

    def __init__(self):
        self.cascade = cv2.CascadeClassifier(CASCADE_PATH)
        if self.cascade.empty():
            raise RuntimeError(
                f"Haar cascade not found at {CASCADE_PATH}. "
                "Reinstall OpenCV: pip3 install opencv-python-headless"
            )
        self.recognizer = cv2.face.LBPHFaceRecognizer_create()
        self._template_loaded = False
        self._load_template()

    def _load_template(self):
        """Load stored face template if it exists."""
        if os.path.exists(TEMPLATE_PATH):
            try:
                self.recognizer.read(TEMPLATE_PATH)
                self._template_loaded = True
                logger.info("Face template loaded from disk.")
            except Exception as e:
                logger.warning(f"Could not load face template: {e}")

    def _detect_face(self, frame_gray: np.ndarray) -> Optional[np.ndarray]:
        """
        Detects the largest face in a grayscale frame.
        Returns cropped 100x100 face ROI or None if no face found.
        """
        faces = self.cascade.detectMultiScale(
            frame_gray,
            scaleFactor=1.1,
            minNeighbors=5,
            minSize=(60, 60),
            flags=cv2.CASCADE_SCALE_IMAGE
        )
        if len(faces) == 0:
            return None

        # Use largest detected face
        x, y, w, h = sorted(faces, key=lambda f: f[2] * f[3], reverse=True)[0]
        face_roi = frame_gray[y:y+h, x:x+w]
        return cv2.resize(face_roi, (100, 100))

    def _check_liveness(self, frames_gray: list) -> Tuple[bool, float]:
        """
        Liveness detection using Lucas-Kanade optical flow.

        Tracks Shi-Tomasi corner feature points across consecutive frames.
        A real face produces non-zero optical flow due to micro-movements.
        A static photograph produces near-zero flow.

        Args:
            frames_gray: list of consecutive grayscale frames

        Returns:
            (is_live, mean_flow_magnitude)
        """
        if len(frames_gray) < 2:
            return False, 0.0

        lk_params = dict(
            winSize=(15, 15),
            maxLevel=2,
            criteria=(cv2.TERM_CRITERIA_EPS | cv2.TERM_CRITERIA_COUNT, 10, 0.03)
        )

        # Detect feature points in first frame
        feature_params = dict(
            maxCorners=50,
            qualityLevel=0.3,
            minDistance=7,
            blockSize=7
        )

        p0 = cv2.goodFeaturesToTrack(frames_gray[0], mask=None, **feature_params)
        if p0 is None or len(p0) == 0:
            return False, 0.0

        flow_magnitudes = []

        for i in range(len(frames_gray) - 1):
            p1, st, err = cv2.calcOpticalFlowPyrLK(
                frames_gray[i], frames_gray[i+1], p0, None, **lk_params
            )
            if p1 is None:
                continue

            # Keep only successfully tracked points
            good_new = p1[st == 1]
            good_old = p0[st == 1]

            if len(good_new) == 0:
                continue

            # Calculate displacement magnitudes
            diffs = good_new - good_old
            magnitudes = np.sqrt(diffs[:, 0]**2 + diffs[:, 1]**2)
            flow_magnitudes.append(np.mean(magnitudes))

            # Use tracked points as new base
            p0 = good_new.reshape(-1, 1, 2)

        if not flow_magnitudes:
            return False, 0.0

        mean_flow = np.mean(flow_magnitudes)
        is_live = mean_flow >= LIVENESS_THRESHOLD

        logger.debug(
            f"Liveness: mean_flow={mean_flow:.3f}, "
            f"threshold={LIVENESS_THRESHOLD}, live={is_live}"
        )

        return is_live, float(mean_flow)

    def enroll(self, camera_index: int = CAMERA_INDEX) -> bool:
        """
        Captures the authorised user's face and saves a template.
        Must be run once before face auth can work.

        Returns True on successful enrollment.
        """
        os.makedirs(FACE_DATA_DIR, exist_ok=True)
        cap = cv2.VideoCapture(camera_index)

        if not cap.isOpened():
            logger.error(f"Cannot open camera {camera_index}")
            return False

        print("\n  Face enrollment for LINxAI")
        print("  ─────────────────────────────")
        print("  Look directly at the camera.")
        print("  Keep your face centred and still.")
        print("  Capturing 20 training frames...\n")

        face_samples = []
        labels = []
        frame_count = 0
        target = 20

        try:
            while frame_count < target:
                ret, frame = cap.read()
                if not ret:
                    break

                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                face = self._detect_face(gray)

                if face is not None:
                    face_samples.append(face)
                    labels.append(0)  # label 0 = authorised user
                    frame_count += 1
                    print(f"\r  Captured: {frame_count}/{target}  ", end="", flush=True)
                    time.sleep(0.15)
                else:
                    print(f"\r  No face detected — adjust position...  ", end="", flush=True)
                    time.sleep(0.1)

        finally:
            cap.release()

        if len(face_samples) < target:
            print(f"\n  Only captured {len(face_samples)} frames. Enrollment failed.")
            return False

        print(f"\n  Training face recognizer on {len(face_samples)} samples...")
        self.recognizer.train(face_samples, np.array(labels))
        self.recognizer.save(TEMPLATE_PATH)
        self._template_loaded = True

        print(f"  Face template saved to {TEMPLATE_PATH}")
        print("  Enrollment complete. Face authentication is ready.\n")
        return True

    def authenticate(self, camera_index: int = CAMERA_INDEX) -> Tuple[bool, str]:
        """
        Performs a full face authentication attempt.

        Steps:
          1. Capture NUM_FRAMES consecutive frames
          2. Detect face in each frame
          3. Run liveness detection (optical flow)
          4. Compare face against stored template (LBPH)

        Returns:
            (success: bool, reason: str)
        """
        if not self._template_loaded:
            return False, "No face template enrolled. Enroll through the desktop (auth.face.enroll)."

        cap = cv2.VideoCapture(camera_index)
        if not cap.isOpened():
            return False, f"Cannot open camera {camera_index}. Check camera connection."

        logger.info("Starting face authentication capture...")
        frames_gray = []
        faces_detected = []

        try:
            for i in range(NUM_FRAMES):
                ret, frame = cap.read()
                if not ret:
                    break

                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                frames_gray.append(gray)

                face = self._detect_face(gray)
                if face is not None:
                    faces_detected.append(face)

                time.sleep(FRAME_DELAY_S)
        finally:
            cap.release()

        # Must have detected face in majority of frames
        if len(faces_detected) < (NUM_FRAMES // 2 + 1):
            return False, (
                f"Face not detected in enough frames "
                f"({len(faces_detected)}/{NUM_FRAMES}). "
                f"Ensure your face is well-lit and centred."
            )

        # Liveness check
        is_live, flow_magnitude = self._check_liveness(frames_gray)
        if not is_live:
            logger.warning(
                f"Liveness check failed: flow={flow_magnitude:.3f} < "
                f"threshold={LIVENESS_THRESHOLD}"
            )
            return False, (
                f"Liveness check failed (flow={flow_magnitude:.2f}). "
                f"Please move slightly and try again."
            )

        # Identity verification using LBPH
        confidences = []
        for face in faces_detected:
            label, confidence = self.recognizer.predict(face)
            if label == 0:  # label 0 = authorised user
                confidences.append(confidence)

        if not confidences:
            return False, "Could not extract face features for comparison."

        mean_confidence = np.mean(confidences)
        logger.info(
            f"LBPH confidence: {mean_confidence:.1f} "
            f"(threshold: {AUTH_CONFIDENCE_THRESHOLD})"
        )

        # LBPH: lower confidence = better match
        if mean_confidence <= AUTH_CONFIDENCE_THRESHOLD:
            return True, (
                f"Authentication successful "
                f"(confidence={mean_confidence:.1f}, flow={flow_magnitude:.2f})"
            )

        return False, (
            f"Face not recognised (confidence={mean_confidence:.1f} > "
            f"threshold={AUTH_CONFIDENCE_THRESHOLD}). Access denied."
        )


# Legacy PAM socket server and client: retired 6 Dec 2026.
# The C PAM module trusted a world-writable socket in /tmp (mode 0666) and decided success by a
# substring search, while install_pam.sh made it `auth sufficient` for sudo: any local user who
# bound the socket first could approve sudo. Face authorization now lives in security/face.py
# (root daemon, account-bound, broker-verified). The engine above is still used by
# security/face_capture.py.

def request_face_auth(timeout_s: float = 10.0) -> Tuple[bool, str]:
    """Legacy entry point kept so the June controller fails closed instead of crashing."""
    return False, (
        "Legacy face authentication server was retired; "
        "use the broker's face authorization (security/face.py)."
    )
