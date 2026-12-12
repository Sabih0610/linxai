#!/bin/bash
# Run the hand-reviewed Atomic Red Team allow-list as the ORDINARY user and write a coverage table.
#     bash ~/linxai-lab/<label>/src/scripts/lab/vm/atomic-run.sh [--list] [--only T1033-2] [--settle 6] [--out-dir DIR]
# Refuses unless the root sensor (system unit) and the monitor (user unit linxai-monitor-lab) are active and the monitor
# is ready. --list / --dry-run prints the allow-list and the exact commands and needs neither. No sudo, no network,
# nothing installed; every test runs in its own mktemp -d directory under /tmp with a private HOME inside it.
# Atomics: ~/linxai-lab/atomic-red-team/atomics (git clone --depth 1; the commit is recorded in the result).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
case " $* " in *" --list "*|*" --dry-run "*) LIST=1 ;; *) LIST=0 ;; esac
[ "$(id -u)" != 0 ] || { echo "run as the ordinary user, not root"; exit 1; }
PY="$ROOT/.venv/bin/python"; [ -x "$PY" ] || PY=/usr/bin/python3
OUT="${ATOMIC_OUT:-$ROOT/../runs}"
if [ "$LIST" = 0 ]; then
    systemctl is-active --quiet linxai-sensor || { echo "linxai-sensor is not active: nothing was run (a root step starts it)"; exit 1; }
    systemctl --user is-active --quiet linxai-monitor-lab || { echo "the monitor unit linxai-monitor-lab is not active: nothing was run"; exit 1; }
fi
mkdir -p "$OUT" 2>/dev/null || OUT="$PWD"
cd "$ROOT" || exit 1
PYTHONPATH="$ROOT" exec "$PY" -B scripts/lab/atomic_run.py --out-dir "$OUT" "$@"
