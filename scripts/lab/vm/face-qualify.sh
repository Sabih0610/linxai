#!/bin/bash
# Camera qualification of the recorded face (scripts/accept_face.py -> security/face_qualification.py). OWNER runs it with
# sudo, sitting in front of the VM's camera, over ssh -t or at the console (no polkit is involved, so ssh is fine):
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-qualify.sh"
# accept_face.py needs: root, LINXAI_TEST_HARDWARE=1 and `python3 -I` (it refuses otherwise). sudo drops the environment, so
# THIS script (already root) sets LINXAI_TEST_HARDWARE=1 itself. The runner is taken from the bundle's source tar after the
# tar is checked against BUNDLE.json, into a root-owned temp folder, so root never runs a file the owner could change; it then
# execs the installed /usr/lib/linxai-trusted/broker_entry.py face-qualify. The 24 h record is written by the root code to
# /var/lib/linxai-face/state.sqlite; the face service reads it on every request (no restart needed).
# It prompts you for five cases (see OWNER_STEPS.md). All five must pass, in one run. Valid for 24 h.
set -uo pipefail
RESULT="FAIL (not finished)"
finish() { echo; echo "RESULT: $RESULT"; }
trap finish EXIT
die() { RESULT="FAIL: $*"; echo "$*"; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo:  sudo bash $0   (nothing was changed)"
OWNER_UID="${SUDO_UID:-}"
[ -n "$OWNER_UID" ] && [ "$OWNER_UID" -gt 0 ] 2>/dev/null || die "run via sudo from the owner account (SUDO_UID missing); nothing was changed"
[ -t 0 ] || die "run in a terminal (ssh -t or the console): the trial asks you questions"
OWNER_HOME="$(getent passwd "$OWNER_UID" | cut -d: -f6)"
if [ -z "${BUNDLE:-}" ]; then      # default: the bundle named in ~/linxai-lab/face-2026-12-14/LABEL (or LABEL=... in the environment)
  L="${LABEL:-$(tr -d '[:space:]' < "$OWNER_HOME/linxai-lab/face-2026-12-14/LABEL" 2>/dev/null)}"
  case "$L" in ''|*[!0-9a-z-]*) die "no bundle: set BUNDLE=<folder> or write the bundle label into ~/linxai-lab/face-2026-12-14/LABEL; nothing was changed";; esac
  BUNDLE="$OWNER_HOME/linxai-lab/$L"
fi
RUN="$OWNER_HOME/linxai-lab/face-2026-12-14/runs"
install -d -o "$OWNER_UID" -m 0700 "$RUN"
STAMP="$(date +%Y%m%d-%H%M%S)"
exec > >(tee -a "$RUN/qualify-$STAMP.txt") 2>&1
echo "face-qualify $(date -u +%FT%TZ)"
[ "$(systemctl is-active linxai-face)" = active ] || die "linxai-face is not running (run face-root-setup.sh first)"
[ -f "$BUNDLE/linxai-src.tar" ] && [ -f "$BUNDLE/BUNDLE.json" ] || die "missing $BUNDLE/linxai-src.tar or BUNDLE.json"

STAGE="$(mktemp -d /run/linxai-face-qualify.XXXXXX)"; chmod 0700 "$STAGE"; trap 'rm -rf "$STAGE"; finish' EXIT
/usr/bin/python3 -I - "$BUNDLE" "$STAGE" <<'PY' || die "could not take accept_face.py from the verified bundle"
import hashlib, json, pathlib, sys, tarfile
bundle, stage = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
want = json.loads((bundle / "BUNDLE.json").read_text())["files"]["linxai-src.tar"]
tar = bundle / "linxai-src.tar"
if hashlib.sha256(tar.read_bytes()).hexdigest() != want:
    sys.exit("BUNDLE.json mismatch: linxai-src.tar")
with tarfile.open(tar) as archive:
    member = archive.getmember("scripts/accept_face.py")
    if not member.isfile():
        sys.exit("scripts/accept_face.py is not a regular file")
    (stage / "accept_face.py").write_bytes(archive.extractfile(member).read())
print("accept_face.py taken from the hash-checked source tar")
PY
chown root:root "$STAGE/accept_face.py"; chmod 0644 "$STAGE/accept_face.py"

echo
echo "Before you start: have the camera aimed at you, good light. You need: yourself; a SECOND PERSON (or you cannot do case 2);"
echo "a printed photo of you; a phone/tablet playing a video of you; and access to the host's VirtualBox menu Devices > Webcams"
echo "(case 5 asks you to detach the webcam; re-attach it afterwards)."
echo "Each case asks you to press Enter, prints two sideways-movement directions (your own left/right; keep facing the camera) and runs a camera capture of up to 15 s."
echo "If the owner desktop is open, its face window shows the live picture and the directions; the result of each case is also printed here."
echo
LINXAI_TEST_HARDWARE=1 /usr/bin/python3 -I -B "$STAGE/accept_face.py"
RC=$?
echo "accept_face.py exit code: $RC (0 = all five cases passed, 2 = some case failed, 3 = not opted in)"
echo
echo "=== the stored qualification record"
/usr/bin/python3 -I - "$RUN/qualification-record-$STAMP.json" <<'PY'
import json, socket, sys, time
sys.path.insert(0, "/usr/lib/linxai-trusted")
from operations import ipc
from operations.store import Store
try:
    config = json.load(open("/etc/linxai/face.json"))
    record = Store("/var/lib/linxai-face/state.sqlite", uid=0).get("face_qualification", str(config["owner_uid"]))
    open(sys.argv[1], "w").write(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print("cases:", json.dumps((record or {}).get("cases")), " origin:", (record or {}).get("origin"))
    print("expires in %.1f h" % (((record or {}).get("expires", 0) - time.time()) / 3600))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10); s.connect("/run/linxai-face/control.sock")
        ipc.send(s, {"version": 1, "method": "status"}); r = ipc.receive(s, timeout=10).get("result", {})
    print("face service now says: enrolled=%s qualified=%s primary_enabled=%s" % (r.get("enrolled"), r.get("qualified"), r.get("primary_enabled")))
except Exception as exc:
    print("could not read the record: %s: %s" % (type(exc).__name__, exc))
PY
chown -R "$OWNER_UID" "$RUN"
echo "Re-attach the webcam now (VirtualBox: Devices > Webcams) if you detached it for case 5."
if [ "$RC" = 0 ]; then RESULT="PASS: all five cases passed; qualified for 24 h (then: face-primary.sh on)"
elif [ "$RC" = 3 ]; then RESULT="NOT RUN (opt-in missing)"
else RESULT="FAIL: exit $RC; a case did not pass or the trial stopped. Read the JSON above. Nothing is switched on."; fi
