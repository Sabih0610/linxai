#!/bin/bash
# Switch face on or off as the PRIMARY way to approve administrator actions. OWNER runs it with sudo:
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-primary.sh on"
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/face-primary.sh off"
# It edits ONLY "primary_enabled" in /etc/linxai/face.json (backup in the run folder first; owner root, mode kept) and restarts
# ONLY linxai-face.service: security/face.py main() reads face.json once at start and keeps it in memory, so a restart is
# required and nothing else reads the file (the broker only asks the face service). Face is used only when ALL hold:
# primary_enabled is true, a recorded face exists, a camera qualification (face-qualify.sh) passed in the last 24 h, and
# the request comes from an active LOCAL login session; anything else uses the password. "off" always works: if the file
# is unreadable it is rewritten, and if the restart fails the face service is stopped (no face service means password only).
set -uo pipefail
RESULT="FAIL (not finished)"
finish() { echo; echo "RESULT: $RESULT"; }
trap finish EXIT
die() { RESULT="FAIL: $*"; echo "$*"; exit 1; }
MODE="${1:-}"
case "$MODE" in on|off) ;; *) die "usage: sudo bash $0 on|off (nothing was changed)";; esac
[ "$(id -u)" = 0 ] || die "run with sudo (nothing was changed)"
OWNER_UID="${SUDO_UID:-}"
[ -n "$OWNER_UID" ] && [ "$OWNER_UID" -gt 0 ] 2>/dev/null || die "run via sudo from the owner account (SUDO_UID missing); nothing was changed"
OWNER_HOME="$(getent passwd "$OWNER_UID" | cut -d: -f6)"
RUN="$OWNER_HOME/linxai-lab/face-2026-12-14/runs"
install -d -o "$OWNER_UID" -m 0700 "$RUN"
exec > >(tee -a "$RUN/primary-$MODE-$(date +%Y%m%d-%H%M%S).txt") 2>&1
echo "face-primary $MODE $(date -u +%FT%TZ)"
CFG=/etc/linxai/face.json
if [ "$MODE" = on ]; then
  [ -f "$CFG" ] || die "$CFG does not exist: run face-root-setup.sh first (nothing was changed)"
  [ "$(systemctl is-active linxai-face)" = active ] || die "linxai-face is not running; run face-root-setup.sh first (nothing was changed)"
fi
if [ -e "$CFG" ]; then cp -p "$CFG" "$RUN/face.json.backup-$(date +%Y%m%d-%H%M%S)"; chown "$OWNER_UID" "$RUN"/face.json.backup-* ; echo "backup of the old file is in $RUN"; fi

/usr/bin/python3 -I - "$CFG" "$MODE" "$OWNER_UID" <<'PY'
import json, os, stat, sys
path, mode, uid = sys.argv[1], sys.argv[2], int(sys.argv[3])
want = mode == "on"
try:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("not a root-owned, non-writable regular file")
    config = json.load(open(path))
    if set(config) != {"owner_uid", "camera_index", "primary_enabled"} or config["owner_uid"] != uid:
        raise ValueError("unexpected keys or another owner_uid")
    permissions = stat.S_IMODE(info.st_mode)
except Exception as exc:
    if want:
        sys.exit("refusing to turn face ON with a damaged or unexpected face.json (%s: %s); nothing was changed" % (type(exc).__name__, exc))
    print("face.json was damaged (%s); rewriting it with primary_enabled=false" % exc)
    config, permissions = {"owner_uid": uid, "camera_index": 0, "primary_enabled": False}, 0o644
config["primary_enabled"] = want
temporary = path + ".new"
with open(temporary, "w") as handle:
    json.dump(config, handle, indent=2); handle.write("\n")
os.chown(temporary, 0, 0); os.chmod(temporary, permissions)
os.replace(temporary, path)
print("face.json now:", json.dumps(config))
PY
rc=$?
[ "$rc" = 0 ] || { [ "$MODE" = on ] && die "face.json was not changed"; }
if [ "$rc" != 0 ] && [ "$MODE" = off ]; then echo "could not edit the file; stopping the face service instead (then only the password is used)"; fi

echo "restarting ONLY linxai-face (it reads face.json at start)"
if ! systemctl restart linxai-face.service; then
  if [ "$MODE" = off ]; then systemctl stop linxai-face.service; RESULT="PASS (off): restart failed, so the face service was STOPPED; only the password is used"; exit 0; fi
  die "restart failed; check: journalctl -u linxai-face -n 30"
fi
for i in $(seq 1 20); do [ -S /run/linxai-face/control.sock ] && break; sleep 1; done
/usr/bin/python3 -I - <<'PY'
import socket, sys
sys.path.insert(0, "/usr/lib/linxai-trusted")
from operations import ipc
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10); s.connect("/run/linxai-face/control.sock")
        ipc.send(s, {"version": 1, "method": "status"}); r = ipc.receive(s, timeout=10).get("result", {})
    print("face status: enrolled=%s qualified=%s primary_enabled=%s" % (r.get("enrolled"), r.get("qualified"), r.get("primary_enabled")))
    if r.get("primary_enabled") and not (r.get("enrolled") and r.get("qualified")):
        print("NOTE: primary is on but face is NOT used yet: it needs a recorded face and a passing face-qualify.sh (valid 24 h). The password is used meanwhile.")
except Exception as e:
    print("face status not reachable: %s: %s" % (type(e).__name__, e))
PY
echo "linxai-face active=$(systemctl is-active linxai-face)"
chown -R "$OWNER_UID" "$RUN"
RESULT="PASS: face primary is $MODE (face.json edited, linxai-face restarted)"
