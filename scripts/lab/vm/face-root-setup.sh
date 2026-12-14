#!/bin/bash
# Bring up the root FACE service on the lab VM for the first time. OWNER runs it, over ssh -t or at the console:
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-root-setup.sh"
#     (add  --enable  to also start the face service at boot; default is NOT at boot, see below)
# What it changes: (1) the system OpenCV package under /usr/local (headless -> contrib-headless, same version 4.13.0.92, because
# only contrib has cv2.face); (2) installs /etc/systemd/system/linxai-face.service, writes /etc/linxai/face.json
# {owner_uid, camera_index 0, primary_enabled false} only if absent, starts the unit. It does NOT touch PAM, sudoers, the
# polkit rules, the broker/sensor/policy units, or the kernel; it does not restart broker/sensor/policy.
#
# Why not "install_system.py install --components face"? The running broker/sensor/policy were put there by deploy.sh of the
# cf4f49d bundle (it never ran install_system.py), and install_system.py would STOP and RESTART all of broker, sensor and
# policy (resolve() adds the components the install record already holds) and recompile the BPF probes on a 2-vCPU VM
# that hangs under load. This script does the face-only part by hand, with the same checks deploy.sh makes: bundle hashes,
# manifest hashes, and a comparison with the code that is already installed. Undo: OWNER_STEPS.md "Undo".
#
# Boot: without --enable the face service is NOT started at boot. Nothing depends on it: with it down every administrator
# action uses the OS password, which is the safe direction. Turn it on after the first successful enrollment/qualification:
#     sudo systemctl enable linxai-face
set -uo pipefail
RESULT="FAIL (not finished)"
finish() { echo; echo "RESULT: $RESULT"; }
trap finish EXIT
die() { RESULT="FAIL: $*"; echo "$*"; exit 1; }

[ "$(id -u)" = 0 ] || die "run with sudo:  sudo bash $0   (nothing was changed)"
OWNER_UID="${SUDO_UID:-}"
[ -n "$OWNER_UID" ] && [ "$OWNER_UID" -gt 0 ] 2>/dev/null || die "run via sudo from the owner account (SUDO_UID missing); nothing was changed"
OWNER_HOME="$(getent passwd "$OWNER_UID" | cut -d: -f6)"
ENABLE=0; [ "${1:-}" = "--enable" ] && ENABLE=1
if [ -z "${BUNDLE:-}" ]; then      # default: the bundle named in ~/linxai-lab/face-2026-12-14/LABEL (or LABEL=... in the environment)
  L="${LABEL:-$(tr -d '[:space:]' < "$OWNER_HOME/linxai-lab/face-2026-12-14/LABEL" 2>/dev/null)}"
  case "$L" in ''|*[!0-9a-z-]*) die "no bundle: set BUNDLE=<folder> or write the bundle label into ~/linxai-lab/face-2026-12-14/LABEL; nothing was changed";; esac
  BUNDLE="$OWNER_HOME/linxai-lab/$L"
fi
FACE_DIR="$OWNER_HOME/linxai-lab/face-2026-12-14"
RUN="$FACE_DIR/runs/root-setup-$(date +%Y%m%d-%H%M%S)"
install -d -o "$OWNER_UID" -m 0700 "$FACE_DIR" "$FACE_DIR/runs" "$RUN"
exec > >(tee -a "$RUN/transcript.txt") 2>&1
echo "face-root-setup $(date -u +%FT%TZ)  owner uid $OWNER_UID  bundle $BUNDLE  run folder $RUN"
[ -f "$BUNDLE/linxai-trusted.tar" ] && [ -f "$BUNDLE/BUNDLE.json" ] || die "missing $BUNDLE/linxai-trusted.tar or BUNDLE.json; nothing was changed"
for d in "$BUNDLE" "$(dirname "$BUNDLE")" "$BUNDLE/linxai-trusted.tar" "$BUNDLE/BUNDLE.json"; do
  read -r mode uid < <(stat -c '%a %u' "$d")
  { [ "$uid" = "$OWNER_UID" ] || [ "$uid" = 0 ]; } || die "$d is not owned by the owner or root; nothing was changed"
  [ $(( 8#$mode & 8#022 )) -eq 0 ] || die "$d is group/world-writable (run: chmod go-w '$d'); nothing was changed"
done
for c in /usr/bin/python3 /usr/bin/systemctl /usr/bin/pkcheck /usr/bin/pkttyagent; do [ -x "$c" ] || die "missing $c"; done

PIP=(/usr/bin/python3 -m pip --disable-pip-version-check)
pam_sum() { find /etc/pam.d -type f -print0 | sort -z | xargs -0 sha256sum; }
verify_cv2() {
  /usr/bin/python3 -I - <<'PY'
import cv2, numpy
cv2.face.LBPHFaceRecognizer_create()
cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
assert not cascade.empty(), "haar cascade did not load"
print("OK: cv2", cv2.__version__, "numpy", numpy.__version__, "cv2.face present, cascade loads, from", cv2.__file__)
PY
}
face_status() {
  /usr/bin/python3 -I - <<'PY'
import socket, sys
sys.path.insert(0, "/usr/lib/linxai-trusted")
from operations import ipc
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10); s.connect("/run/linxai-face/control.sock")
        ipc.send(s, {"version": 1, "method": "status"}); v = ipc.receive(s, timeout=10)
    r = v.get("result", {})
    print("face status: enrolled=%s qualified=%s primary_enabled=%s pending=%s" % (r.get("enrolled"), r.get("qualified"), r.get("primary_enabled"), r.get("pending")))
except Exception as e:
    print("face status: not reachable (%s: %s)" % (type(e).__name__, e))
PY
}

echo; echo "=== 1 before-state"
pam_sum > "$RUN/pam-before.txt"; PAM_BEFORE="$(sha256sum < "$RUN/pam-before.txt")"
echo "/etc/pam.d checksum before: ${PAM_BEFORE%% *}"
"${PIP[@]}" freeze > "$RUN/pip-freeze-before.txt" 2>&1; grep -i -E 'opencv|numpy' "$RUN/pip-freeze-before.txt"
"${PIP[@]}" show opencv-python-headless 2>&1 | grep -E '^(Name|Version|Location)'
for u in linxai-broker linxai-sensor linxai-policy linxai-face; do echo "$u active=$(systemctl is-active $u) enabled=$(systemctl is-enabled $u 2>&1)"; done
echo "cv2 before:"; verify_cv2 2>&1 | tail -2
echo "camera devices:"; ls -l /dev/video* 2>&1

echo; echo "=== 2 check the bundle and that the INSTALLED trusted code is exactly this bundle's"
STAGE="$(mktemp -d /run/linxai-face-setup.XXXXXX)"; chmod 0700 "$STAGE"; trap 'rm -rf "$STAGE"; finish' EXIT
tar -xf "$BUNDLE/linxai-trusted.tar" -C "$STAGE" --no-same-owner || die "could not extract the trusted tar; nothing was changed"
/usr/bin/python3 -I - "$BUNDLE" "$STAGE" <<'PY' || die "bundle/installed-code check failed (above); nothing was changed. If the installed code is from another bundle, run that bundle's deploy.sh first, or set BUNDLE=."
import hashlib, json, pathlib, sys
bundle, stage = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
want = json.loads((bundle / "BUNDLE.json").read_text())["files"]
if hashlib.sha256((bundle / "linxai-trusted.tar").read_bytes()).hexdigest() != want["linxai-trusted.tar"]:
    sys.exit("BUNDLE.json mismatch: linxai-trusted.tar")
manifest = json.loads((stage / "usr/share/doc/linxai/broker-manifest.json").read_text())
for name, digest in manifest.items():
    if hashlib.sha256((stage / name).read_bytes()).hexdigest() != digest:
        sys.exit("manifest mismatch: " + name)
print("bundle tar and manifest verified:", len(manifest), "files")
bad = []
for name, digest in manifest.items():
    if name.startswith("usr/lib/linxai-trusted/") or name == "usr/share/polkit-1/actions/org.linxai.service.policy":
        try:
            if hashlib.sha256(pathlib.Path("/" + name).read_bytes()).hexdigest() != digest:
                bad.append(name)
        except OSError:
            bad.append(name + " (missing)")
if bad:
    sys.exit("installed files differ from this bundle: " + ", ".join(bad[:8]))
print("installed trusted code and polkit policy equal this bundle")
PY
grep -q 'org.linxai.face.manage' /usr/share/polkit-1/actions/org.linxai.service.policy || die "installed polkit policy has no org.linxai.face.manage"

echo; echo "=== 3 swap the system OpenCV: opencv-python-headless -> opencv-contrib-python-headless (same version)"
W="$RUN/wheels"; mkdir "$W"
echo "downloading both wheels first (the old one is kept so it can be put back without a network); nothing is removed yet"
"${PIP[@]}" download --only-binary=:all: --no-deps -d "$W" opencv-contrib-python-headless==4.13.0.92 2>&1 | tail -2 || true
"${PIP[@]}" download --only-binary=:all: --no-deps -d "$W" opencv-python-headless==4.13.0.92 2>&1 | tail -2 || true
ls "$W" | grep -q '^opencv_contrib_python_headless' && ls "$W" | grep -q '^opencv_python_headless' || die "could not download both wheels (network?); nothing was changed"
ls -l "$W"
restore_old() {
  echo "PUTTING THE OLD PACKAGE BACK"
  "${PIP[@]}" uninstall -y --break-system-packages opencv-contrib-python-headless 2>&1 | tail -1
  "${PIP[@]}" install --break-system-packages --no-deps --no-index --find-links "$W" opencv-python-headless==4.13.0.92 2>&1 | tail -1
  /usr/bin/python3 -I -c 'import cv2; print("restored: cv2", cv2.__version__)'
}
"${PIP[@]}" uninstall -y --break-system-packages opencv-python-headless 2>&1 | tail -2
"${PIP[@]}" install --break-system-packages --no-deps --no-index --find-links "$W" opencv-contrib-python-headless==4.13.0.92 2>&1 | tail -2
"${PIP[@]}" show opencv-contrib-python-headless 2>&1 | grep -E '^(Name|Version|Location)'
if ! verify_cv2; then
  restore_old
  die "the contrib OpenCV does not give cv2.face/cascade under /usr/bin/python3 -I; the OLD package was put back (check above). LINxAI was not touched."
fi
"${PIP[@]}" freeze > "$RUN/pip-freeze-after.txt" 2>&1
diff "$RUN/pip-freeze-before.txt" "$RUN/pip-freeze-after.txt" > "$RUN/pip-freeze.diff"; echo "pip freeze difference:"; cat "$RUN/pip-freeze.diff"
chown -R "$OWNER_UID" "$W"

echo; echo "=== 4 camera check (opens /dev/video0 for about 3 s; saves nothing)"
timeout 40 /usr/bin/python3 -I - <<'PY' || echo "camera check did not finish (warning only)"
import time, cv2
cap = cv2.VideoCapture(0)
if not cap.isOpened():
    print("WARNING: camera 0 cannot be opened (is the VirtualBox webcam attached: Devices > Webcams?)"); raise SystemExit
cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
read = one = 0; bright = 0.0
for _ in range(20):
    ok, frame = cap.read()
    if not ok: break
    read += 1
    gray = cv2.cvtColor(cv2.resize(frame, (640, 480)), cv2.COLOR_BGR2GRAY); bright = float(gray.mean())
    one += len(cascade.detectMultiScale(gray, 1.1, 5, minSize=(60, 60))) == 1
    time.sleep(0.1)
cap.release()
print("camera 0: %d of 20 frames read, last-frame brightness %.0f/255, frames with exactly one face: %d (enrollment needs 20 of 30; 0 is fine if you are not in front of the camera now)" % (read, bright, one))
PY

echo; echo "=== 5 install the face unit and config (face-only; broker/sensor/policy are not touched)"
install -o root -g root -m 0644 "$STAGE/usr/lib/systemd/system/linxai-face.service" /etc/systemd/system/linxai-face.service || die "could not install the unit"
install -d -o root -g root -m 0755 /etc/linxai
if [ -e /etc/linxai/face.json ]; then
  echo "kept existing /etc/linxai/face.json:"; /usr/bin/python3 -I -c 'import json,sys; c=json.load(open("/etc/linxai/face.json")); assert c.get("owner_uid")==int(sys.argv[1]), "owner_uid differs from the sudo caller"' "$OWNER_UID" || die "existing face.json has another owner_uid; fix it yourself"
else
  printf '{\n  "owner_uid": %s,\n  "camera_index": 0,\n  "primary_enabled": false\n}\n' "$OWNER_UID" > /etc/linxai/face.json.new
  chown root:root /etc/linxai/face.json.new; chmod 0644 /etc/linxai/face.json.new; mv /etc/linxai/face.json.new /etc/linxai/face.json
  echo "wrote /etc/linxai/face.json"
fi
systemctl daemon-reload
systemctl start linxai-face.service
for i in $(seq 1 30); do [ -S /run/linxai-face/control.sock ] && break; sleep 1; done
if [ ! -S /run/linxai-face/control.sock ]; then
  journalctl -u linxai-face --no-pager -n 25 2>&1
  systemctl stop linxai-face.service
  die "the face service did not open its socket (journal above); it was stopped. The new OpenCV stays; see OWNER_STEPS.md Undo."
fi
[ "$ENABLE" = 1 ] && systemctl enable linxai-face.service

echo; echo "=== 6 result"
for u in linxai-broker linxai-sensor linxai-policy linxai-face; do echo "$u active=$(systemctl is-active $u) enabled=$(systemctl is-enabled $u 2>&1)"; done
echo "--- /etc/linxai/face.json"; cat /etc/linxai/face.json; ls -l /etc/linxai/face.json
echo "--- /var/lib/linxai-face"; ls -l /var/lib/linxai-face
face_status
pam_sum > "$RUN/pam-after.txt"; PAM_AFTER="$(sha256sum < "$RUN/pam-after.txt")"
echo "/etc/pam.d checksum after:  ${PAM_AFTER%% *}"
PAMOK=0; [ "$PAM_BEFORE" = "$PAM_AFTER" ] && { PAMOK=1; echo "/etc/pam.d UNCHANGED"; } || echo "WARNING: /etc/pam.d CHANGED (diff $RUN/pam-before.txt $RUN/pam-after.txt)"
echo
echo "NOTE: the two user units (linxai-agent-lab, linxai-monitor-lab) may report degraded for a while. That is expected; do not"
echo "restart them as root. Check later as the owner:  systemctl --user is-active linxai-agent-lab linxai-monitor-lab"
chown -R "$OWNER_UID" "$RUN"
if [ "$PAMOK" = 1 ] && [ "$(systemctl is-active linxai-face)" = active ]; then RESULT="PASS: face service active (primary stays OFF; $( [ "$ENABLE" = 1 ] && echo enabled at boot || echo not enabled at boot)); run folder $RUN"
else RESULT="FAIL: see the lines above; run folder $RUN"; fi
