#!/bin/bash
# After the root services are running: start the monitor and agent (transient USER units) from the b1a8a39 tree, wait for
# the monitor to be ready, then run the bypass list, the rule reproductions and the Atomic Red Team allow-list.
#     bash ~/linxai-lab/b1a8a39-user/src/scripts/lab/vm/resume-after-root.sh
# User level only: no sudo, no password. Refuses to start when linxai-sensor is not active. Results go to
# ~/linxai-lab/b1a8a39-user/runs/. The user units stop when the last login of this account ends (no lingering): keep the
# console (tty1) session logged in, see docs/VM_LAB.md.
set -uo pipefail
[ "$(id -u)" != 0 ] || { echo "run as the ordinary user, not root"; exit 1; }
BASE="$HOME/linxai-lab/b1a8a39-user"
SRC="$BASE/src"
RUNS="$BASE/runs"
mkdir -p "$RUNS" "$HOME/linxai-ws"
systemctl is-active --quiet linxai-sensor || { echo "linxai-sensor is not active: nothing was started (a root step starts it)"; exit 1; }
for u in linxai-monitor-lab linxai-agent-lab; do
    if systemctl --user is-active --quiet "$u"; then echo "$u already active"; else systemctl --user reset-failed "$u" 2>/dev/null || true; fi
done
systemctl --user is-active --quiet linxai-monitor-lab || \
systemd-run --user --quiet --unit=linxai-monitor-lab --working-directory=$HOME/linxai-lab/b1a8a39-user/src $HOME/linxai-lab/b1a8a39-user/src/.venv/bin/python -B -m security.monitor || exit 1
systemctl --user is-active --quiet linxai-agent-lab || \
systemd-run --user --quiet --unit=linxai-agent-lab --working-directory=$HOME/linxai-lab/b1a8a39-user/src $HOME/linxai-lab/b1a8a39-user/src/.venv/bin/python -B -m operations.agent --workspace $HOME/linxai-ws || exit 1
# wait (up to 120 s) until the monitor status is ready and fresh
ready=0
for _ in $(seq 1 60); do
    if (cd "$SRC" && PYTHONPATH="$SRC" "$SRC/.venv/bin/python" -B -c '
import sys, time
from pathlib import Path
from operations.store import Store
s = Store(Path.home() / ".linxai" / "security.sqlite")
st = s.get("monitor", "status") or {}
s.close()
sys.exit(0 if st.get("state") == "ready" and time.time() - st.get("updated", 0) < 15 else 1)'); then ready=1; break; fi
    sleep 2
done
[ "$ready" = 1 ] || { echo "the monitor did not become ready within 120 s; the units are left running, nothing else was run"; systemctl --user status linxai-monitor-lab --no-pager | head -12; exit 1; }
echo "monitor ready; starting runs (one at a time)"
STAMP="$(date +%Y%m%d-%H%M%S)"
rc=0
# The three runners write their own result files into $RUNS (bypass-run.sh: BYPASS_OUT; atomic-run.sh: ATOMIC_OUT).
BYPASS_OUT="$RUNS" bash "$SRC/scripts/lab/vm/bypass-run.sh" > "$RUNS/bypass-run-$STAMP.txt" 2>&1; echo "bypass-run exit $?"
bash "$SRC/scripts/lab/vm/rules-run.sh" > "$RUNS/rules-run-$STAMP.txt" 2>&1; echo "rules-run exit $?"
sleep 10
(cd "$SRC" && PYTHONPATH="$SRC" "$SRC/.venv/bin/python" -B -m operations.cli --timeline 80) > "$RUNS/timeline-after-rules-$STAMP.txt" 2>&1
ATOMIC_OUT="$RUNS" bash "$SRC/scripts/lab/vm/atomic-run.sh" > "$RUNS/atomic-run-$STAMP.txt" 2>&1; echo "atomic-run exit $?"
echo "results in $RUNS (*-$STAMP.txt, atomic-run-*.json/.md, bypass-run-*.json)"
exit $rc
