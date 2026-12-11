"""Planar-motion (parallax) check for face liveness (requirement 28).

The existing check only asks for optical flow and a left/right turn, so a printed photo or a
phone screen moved left and right passes (PROJECT_ANALYSIS_2026-12-06). A flat picture moves as
one plane: one homography maps its tracked points from frame to frame with almost no error. A
real head turning in depth does not: the nose moves differently from the cheeks and ears, and
the best single homography leaves a residual. This module measures that residual relative to
the motion. It can only make liveness stricter; it never makes a failed check pass.

Threshold status: PROVISIONAL. PARALLAX_MIN must be calibrated in the camera spoof trials
(accept_face.py: owner, printed photo, phone video). Until then a genuine user may be refused
and fall back to the OS password, which is the safe direction.
"""
import numpy as np

MIN_POINTS = 8          # a homography needs 4; more makes the residual meaningful
MIN_MOTION_PX = 1.0     # frame pairs with less mean motion say nothing about depth
PARALLAX_MIN = 0.12     # PROVISIONAL: residual / mean motion below this looks planar
MIN_PAIRS = 3


def homography(source, target):
    """Least-squares homography (DLT, Hartley-normalised) mapping source points to target points."""
    def normalise(points):
        centre = points.mean(axis=0)
        scale = np.sqrt(2) / max(np.sqrt(((points - centre) ** 2).sum(axis=1)).mean(), 1e-9)
        transform = np.array([[scale, 0, -scale * centre[0]], [0, scale, -scale * centre[1]], [0, 0, 1]])
        return (np.c_[points, np.ones(len(points))] @ transform.T)[:, :2], transform
    a, ta = normalise(np.asarray(source, float))
    b, tb = normalise(np.asarray(target, float))
    rows = []
    for (x, y), (u, v) in zip(a, b):
        rows.append([-x, -y, -1, 0, 0, 0, u * x, u * y, u])
        rows.append([0, 0, 0, -x, -y, -1, v * x, v * y, v])
    h = np.linalg.svd(np.asarray(rows))[2][-1].reshape(3, 3)
    h = np.linalg.inv(tb) @ h @ ta
    return h / h[2, 2] if abs(h[2, 2]) > 1e-12 else h


def parallax_ratio(source, target):
    """Residual of the best single-plane fit divided by the mean point motion, or None."""
    source, target = np.asarray(source, float).reshape(-1, 2), np.asarray(target, float).reshape(-1, 2)
    if len(source) < MIN_POINTS or len(source) != len(target):
        return None
    motion = float(np.linalg.norm(target - source, axis=1).mean())
    if motion < MIN_MOTION_PX:
        return None
    projected = np.c_[source, np.ones(len(source))] @ homography(source, target).T
    projected = projected[:, :2] / projected[:, 2:3]
    residual = float(np.linalg.norm(projected - target, axis=1).mean())
    return residual / motion


def verdict(pairs):
    """pairs: [(points_before, points_after), ...] from tracked face points.

    Returns (planar, median_ratio). planar is True when enough informative frame pairs exist and
    their median ratio is below PARALLAX_MIN, or when there are too few to judge (fail closed)."""
    ratios = [r for r in (parallax_ratio(a, b) for a, b in pairs) if r is not None]
    if len(ratios) < MIN_PAIRS:
        return True, None
    median = float(np.median(ratios))
    return median < PARALLAX_MIN, round(median, 4)


def track(frames, cv2):
    """Shi-Tomasi points tracked with Lucas-Kanade across grayscale frames -> point pairs."""
    pairs = []
    points = cv2.goodFeaturesToTrack(frames[0], maxCorners=80, qualityLevel=0.2, minDistance=5, blockSize=7) if frames else None
    for before, after in zip(frames, frames[1:]):
        if points is None or len(points) < MIN_POINTS:
            break
        moved, status, _ = cv2.calcOpticalFlowPyrLK(before, after, points, None, winSize=(15, 15), maxLevel=2,
                                                    criteria=(cv2.TERM_CRITERIA_EPS | cv2.TERM_CRITERIA_COUNT, 10, 0.03))
        if moved is None:
            break
        keep = status.reshape(-1) == 1
        pairs.append((points.reshape(-1, 2)[keep], moved.reshape(-1, 2)[keep]))
        points = moved[keep].reshape(-1, 1, 2)
    return pairs
