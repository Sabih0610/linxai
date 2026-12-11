#!/bin/bash
# WSL lab (owner): copy the current Windows checkout into ~/linxai-dev for the NETCONF, IoT,
# recipe and Linux test runs. Replaces lab-user-prep.sh's copy step, which hard-coded
# /mnt/e (the repo is on F: since the Dec 2026 reinstall) and ran rm -rf on ~/linxai-dev.
#     bash scripts/lab/wsl/sync-src.sh                  # default source below
#     LINXAI_REPO="/mnt/f/FYP/code 2/linxai" bash scripts/lab/wsl/sync-src.sh
set -euo pipefail
SRC="${LINXAI_REPO:-/mnt/f/FYP/code 2/linxai}"
DST="${LINXAI_DEV:-$HOME/linxai-dev}"
MARK=".linxai-dev-copy"
[ -d "$SRC/.git" ] || { echo "no checkout at $SRC (set LINXAI_REPO)"; exit 1; }
# Only a folder this script created is ever replaced.
if [ -e "$DST" ] && [ ! -f "$DST/$MARK" ]; then
  echo "$DST exists but was not created by this script; move it aside first"; exit 1
fi
NEW="$(mktemp -d "$HOME/.linxai-dev.XXXXXX")"
cd "$SRC"
# docs/ is included: offline tests read fixtures from docs/evidence and the requirements inventory.
git -c core.autocrlf=false ls-files -co --exclude-standard | tar --ignore-failed-read -cf - -T - 2>/dev/null | tar -xf - -C "$NEW"   # files deleted in the worktree are skipped
# Windows checkouts may carry CRLF; Linux tools need LF.
find "$NEW" -type f \( -name '*.py' -o -name '*.sh' -o -name '*.json' -o -name '*.c' -o -name '*.toml' \) -exec sed -i 's/\r$//' {} +
date -u +%Y-%m-%dT%H:%M:%SZ > "$NEW/$MARK"
git -C "$SRC" rev-parse HEAD >> "$NEW/$MARK"
git -C "$SRC" status --porcelain | wc -l | sed 's/^/uncommitted files: /' >> "$NEW/$MARK"
if [ -e "$DST" ]; then rm -rf "$DST.prev"; mv "$DST" "$DST.prev"; fi
mv "$NEW" "$DST"
# Keep the setup_dev.py venv: it ends up at the same absolute path, so its scripts still work.
if [ -d "$DST.prev/.venv" ]; then mv "$DST.prev/.venv" "$DST/.venv"; echo "kept $DST/.venv (rerun setup_dev.py if dependencies changed)"; fi
echo "synced $SRC -> $DST"; cat "$DST/$MARK"
