"""Requirement 28: a flat picture moved as one plane is refused; a turning 3-D head is not."""
import unittest

try:
    import numpy as np
    from security import face_liveness as liveness
except ImportError:                       # numpy comes with the hardware extra / OS OpenCV
    np = liveness = None


def project(points, yaw=0.0, shift=(0.0, 0.0, 0.0), focal=600.0, depth=600.0):
    """Pinhole projection of 3-D points (mm) after a yaw rotation and a shift, in pixels."""
    c, s = np.cos(yaw), np.sin(yaw)
    rotated = points @ np.array([[c, 0, s], [0, 1, 0], [-s, 0, c]]).T + np.asarray(shift)
    z = rotated[:, 2] + depth
    return np.c_[focal * rotated[:, 0] / z + 320, focal * rotated[:, 1] / z + 240]


def head(n=60, seed=7):
    """Points on a face-like surface: a half ellipsoid with a protruding nose."""
    rng = np.random.default_rng(seed)
    angle, height = rng.uniform(-1.2, 1.2, n), rng.uniform(-1, 1, n)
    x, y = 75 * np.sin(angle), 100 * height
    z = -90 * np.cos(angle) * np.sqrt(np.clip(1 - 0.5 * height ** 2, 0, 1))
    nose = (np.abs(x) < 15) & (np.abs(y) < 25)
    z[nose] -= 30
    return np.c_[x, y, z]


def photo(n=60, seed=7):
    rng = np.random.default_rng(seed)
    return np.c_[rng.uniform(-75, 75, n), rng.uniform(-100, 100, n), np.zeros(n)]


def frames_of(points, steps):
    return [project(points, **step) for step in steps]


def steps(count=8):
    span = [i / (count - 1) for i in range(count)]
    turn = [{"yaw": -0.35 + 0.7 * t} for t in span]
    slide = [{"shift": (-60 + 120 * t, 0.0, 0.0)} for t in span]
    tilted = [{"yaw": -0.35 + 0.7 * t, "shift": (-40 + 80 * t, 0.0, 0.0)} for t in span]
    return turn, slide, tilted


TURN, SLIDE, TILTED_PHOTO = steps()


@unittest.skipIf(np is None, "numpy not installed (setup_dev.py --extra hardware)")
class ParallaxTests(unittest.TestCase):
    def verdict(self, points, steps):
        views = frames_of(points, steps)
        return liveness.verdict(list(zip(views, views[1:])))

    def test_turning_head_shows_parallax(self):
        planar, ratio = self.verdict(head(), TURN)
        self.assertFalse(planar, ratio)
        self.assertGreater(ratio, liveness.PARALLAX_MIN)

    def test_photo_slid_or_turned_is_planar(self):
        for steps in (SLIDE, TILTED_PHOTO):
            planar, ratio = self.verdict(photo(), steps)
            self.assertTrue(planar, ratio)
            self.assertLess(ratio, 0.01)               # a plane fits a homography almost exactly
        # Turned about its own centre a photo hardly moves in the image: too little evidence,
        # which is refused (fail closed) rather than passed.
        self.assertTrue(self.verdict(photo(), TURN)[0])

    def test_head_slid_sideways_without_turning_is_weak_evidence(self):
        # Translation alone gives little depth signal; the check should not call it strongly 3-D.
        _, slid = self.verdict(head(), SLIDE)
        _, turned = self.verdict(head(), TURN)
        self.assertLess(slid, turned)

    def test_too_little_motion_or_too_few_points_fails_closed(self):
        still = [project(head())] * 6
        self.assertEqual(liveness.verdict(list(zip(still, still[1:]))), (True, None))
        few = head(n=5)
        views = frames_of(few, TURN)
        self.assertEqual(liveness.verdict(list(zip(views, views[1:]))), (True, None))
        self.assertIsNone(liveness.parallax_ratio(np.zeros((10, 2)), np.zeros((9, 2))))

    def test_homography_recovers_a_known_transform(self):
        source = photo()[:, :2]
        known = np.array([[1.02, 0.05, 3.0], [-0.04, 0.98, -2.0], [1e-4, -2e-4, 1.0]])
        mapped = np.c_[source, np.ones(len(source))] @ known.T
        mapped = mapped[:, :2] / mapped[:, 2:3]
        estimate = liveness.homography(source, mapped)
        self.assertTrue(np.allclose(estimate, known, atol=1e-6))


if __name__ == "__main__":
    unittest.main()
