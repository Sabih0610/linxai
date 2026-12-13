#!/bin/bash
# Ordinary-user side of a lab deploy. NO sudo, no root file is touched. Run it as linxai (ssh is fine):
#     bash ~/linxai-lab/<label>/user-switch.sh [<label>] [--tree-only]
# 1. checks linxai-src.tar against BUNDLE.json and extracts it to ~/linxai-lab/<label>-user/src (kept if it is already there and
#    came from the same tar); the .venv there is a SYMLINK to the venv the running units use now (never copied, never deleted);
# 2. import check with that tree (PySide6, ui.desktop, ui.face_view, security.face_preview, operations.agent; offscreen, no window);
# 3. writes <label> into ~/linxai-lab/face-2026-12-14/LABEL (the face/desktop scripts read it for BUNDLE and LINXAI_SRC);
# 4. unless --tree-only: backs up the two user unit files, points them at the new tree, restarts the two USER units (systemctl --user)
#    and waits (up to 20 min) until both are active and the monitor status is ready and fresh (the same test resume-after-root.sh uses).
# Nothing here checks a version against the root side: the agent and the monitor do not handshake on one, and the earlier user
# trees already ran ahead of the root tree. A new window talking to an OLD root face service only gets "preview not available".
# It refuses to start while the 1-minute load is above 2.5 (it waits up to 10 minutes for the load to fall).
# Roll back: copy the two files from <label>-user/runs/unit-backup/ over ~/.config/systemd/user/, then
#     systemctl --user daemon-reload && systemctl --user restart linxai-monitor-lab linxai-agent-lab
set -uo pipefail
RESULT="FAIL (not finished)"
trap 'echo; echo "RESULT: $RESULT"' EXIT
die() { RESULT="FAIL: $*"; echo "$*"; exit 1; }
[ "$(id -u)" != 0 ] || { RESULT="REFUSED: run as the ordinary account, not root"; echo "$RESULT"; exit 1; }

L=""; TREE_ONLY=0
for a in "$@"; do case "$a" in --tree-only) TREE_ONLY=1;; -*) die "unknown option $a (usage: user-switch.sh [<label>] [--tree-only])";; *) L="$a";; esac; done
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -n "$L" ] || { [ -f "$HERE/BUNDLE.json" ] && L="$(basename "$HERE")"; }
case "$L" in ''|*[!0-9a-z-]*) die "usage: bash user-switch.sh <label> [--tree-only]   (label like 1a2b3c4 or 1a2b3c4-dirty-20261214120000; nothing was changed)";; esac
LAB="$HOME/linxai-lab"; BUNDLE="$LAB/$L"; NEW="$LAB/$L-user"; SRC="$NEW/src"
FACE_DIR="$LAB/face-2026-12-14"; UNITS="$HOME/.config/systemd/user"
[ -f "$BUNDLE/BUNDLE.json" ] && [ -f "$BUNDLE/linxai-src.tar" ] || die "missing $BUNDLE/BUNDLE.json or linxai-src.tar; nothing was changed"

wait_load() {   # 1-minute load must be at or below 2.5 (the lab VM hangs under CPU load)
  local i la
  for i in $(seq 1 60); do
    la="$(cut -d' ' -f1 /proc/loadavg)"
    awk -v l="$la" 'BEGIN{exit !(l<=2.5)}' && return 0
    [ "$i" = 1 ] && echo "load $la is above 2.5; waiting up to 10 minutes"
    sleep 10
  done
  return 1
}
cur_tree() { sed -n 's|^WorkingDirectory=%h/linxai-lab/\(.*\)-user/src$|\1|p' "$UNITS/linxai-agent-lab.service" | head -1; }

echo "user-switch $L $(date -u +%FT%TZ)   load: $(cut -d' ' -f1-3 /proc/loadavg)"
OLD="$(cur_tree)"; [ -n "$OLD" ] || die "cannot read the current tree from $UNITS/linxai-agent-lab.service; nothing was changed"
echo "units point at $OLD-user/src now"
VENV="$(readlink -f "$LAB/$OLD-user/src/.venv")"; [ -x "$VENV/bin/python" ] || die "the current tree's .venv ($VENV) has no bin/python; nothing was changed"

echo "=== 1 source tree"
SHA="$(python3 -I -c '
import hashlib, json, sys
want = json.load(open(sys.argv[1] + "/BUNDLE.json"))["files"]["linxai-src.tar"]
got = hashlib.sha256(open(sys.argv[1] + "/linxai-src.tar", "rb").read()).hexdigest()
sys.exit("BUNDLE.json mismatch: linxai-src.tar") if got != want else print(got)' "$BUNDLE")" || die "linxai-src.tar does not match BUNDLE.json; nothing was changed"
echo "linxai-src.tar verified: $SHA"
mkdir -p "$NEW/runs"; chmod 700 "$NEW"
if [ -f "$SRC/.src-tar-sha256" ] && [ "$(cat "$SRC/.src-tar-sha256")" = "$SHA" ]; then echo "tree already extracted from this tar; kept"
else
  [ ! -e "$SRC" ] || die "$SRC exists but does not come from this tar; move it away (nothing was changed)"
  mkdir "$SRC.tmp" && tar -xf "$BUNDLE/linxai-src.tar" -C "$SRC.tmp" --no-same-owner && printf '%s\n' "$SHA" > "$SRC.tmp/.src-tar-sha256" && mv "$SRC.tmp" "$SRC" || die "could not extract the source tar"
fi
[ -L "$SRC/.venv" ] || ln -s "$VENV" "$SRC/.venv"
echo ".venv -> $(readlink "$SRC/.venv")"

echo "=== 2 import check (offscreen, no window)"
wait_load || die "load stayed above 2.5; nothing else was done"
(cd "$SRC" && QT_QPA_PLATFORM=offscreen PYTHONPATH="$SRC" "$SRC/.venv/bin/python" -B -c '
import PySide6, ui.desktop, ui.face_view, security.face_preview, operations.agent
print("imports ok: PySide6", PySide6.__version__, "from", ui.desktop.__file__)') || die "the import check failed (above); units were not touched"

echo "=== 3 label"
install -d -m 0700 "$FACE_DIR"; printf '%s\n' "$L" > "$FACE_DIR/LABEL"; echo "LABEL = $(cat "$FACE_DIR/LABEL")"
if [ "$TREE_ONLY" = 1 ]; then RESULT="PASS: tree $SRC ready, imports ok, LABEL written; user units NOT repointed (--tree-only)"; exit 0; fi

echo "=== 4 repoint and restart the two user units"
if [ "$OLD" = "$L" ]; then echo "units already point at $L; restarting only"
else
  [ ! -e "$NEW/runs/unit-backup" ] || [ -z "$(ls -A "$NEW/runs/unit-backup" 2>/dev/null)" ] || die "$NEW/runs/unit-backup is not empty; refusing to overwrite a backup (units untouched)"
  mkdir -p "$NEW/runs/unit-backup"
  for u in linxai-agent-lab linxai-monitor-lab; do
    cp -p "$UNITS/$u.service" "$NEW/runs/unit-backup/$u.service"
    sed -i "s|%h/linxai-lab/$OLD-user/src|%h/linxai-lab/$L-user/src|g" "$UNITS/$u.service"
    grep -q "linxai-lab/$L-user/src" "$UNITS/$u.service" || die "could not edit $u.service; restore from $NEW/runs/unit-backup"
  done
  echo "backup: $NEW/runs/unit-backup"
fi
wait_load || die "load stayed above 2.5; unit files were edited but the units were NOT restarted (they still run the old code); restart them later with systemctl --user"
systemctl --user daemon-reload
for u in linxai-monitor-lab linxai-agent-lab; do systemctl --user reset-failed "$u" 2>/dev/null || true; done
systemctl --user restart linxai-monitor-lab && systemctl --user restart linxai-agent-lab || die "systemctl --user restart failed"
ready=0
for _ in $(seq 1 600); do      # up to 20 minutes, one look every 2 s
  if [ "$(systemctl --user is-active linxai-monitor-lab)" = active ] && [ "$(systemctl --user is-active linxai-agent-lab)" = active ] \
     && (cd "$SRC" && PYTHONPATH="$SRC" "$SRC/.venv/bin/python" -B -c '
import sys, time
from pathlib import Path
from operations.store import Store
s = Store(Path.home() / ".linxai" / "security.sqlite")
st = s.get("monitor", "status") or {}
s.close()
sys.exit(0 if st.get("state") == "ready" and time.time() - st.get("updated", 0) < 15 else 1)') 2>/dev/null; then ready=1; break; fi
  sleep 2
done
for u in linxai-monitor-lab linxai-agent-lab; do echo "$u $(systemctl --user is-active "$u")"; done
if [ "$ready" = 1 ]; then RESULT="PASS: both user units active on $L-user/src, monitor ready; LABEL written"
else RESULT="DEGRADED: units restarted on $L-user/src but the monitor was not ready within 20 minutes (a restart after a root deploy can take a while); check again, or roll back (see the header)"; exit 1; fi
