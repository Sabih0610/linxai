#!/bin/bash
# Priority-policy measurement as the ordinary user (no root): monitor detection latency for a probe event, idle and under
# a two-process CPU load, with the owner's priority policy off and on (docs/PRIORITY_POLICY.md).
#     bash ~/linxai-lab/0a0b459-user/src/scripts/lab/vm/priority-run.sh OUTDIR
# Conditions, each N=20 probes spaced 3 s (scripts/lab/vm/priority-probe.py):
#   idle_off   no load, no policy file
#   load_off   two `yes` processes in a transient user unit (no terminal, RuntimeMaxSec bound), no policy file
#   load_on    same load, ~/.linxai/priority_policy.json enabled (window 20 s, interval 5 s), probes start after the policy decided
# The policy file is created only for load_on and removed at the end. No model request is made.
set -uo pipefail
[ "$(id -u)" != 0 ] || { echo "run as the ordinary user"; exit 1; }
OUT="${1:?output directory}"; mkdir -p "$OUT"
SRC="$HOME/linxai-lab/0a0b459-user/src"
PY="$SRC/.venv/bin/python"
CFG="$HOME/.linxai/priority_policy.json"
[ ! -e "$CFG" ] || { echo "$CFG already exists: not touched, nothing run"; exit 1; }
N=20; SP=3
snap() { { date -u +%T; uptime; systemctl --user show linxai-monitor-lab linxai-agent-lab -p MemoryCurrent -p NRestarts --no-pager; ps -o pid,ni,pcpu,comm -u "$USER" --sort=-pcpu | head -8; } > "$OUT/$1.txt" 2>&1; }
start_load() { systemd-run --user --quiet --unit=prio-load --property=RuntimeMaxSec=240 /bin/sh -c 'yes > /dev/null & yes > /dev/null & wait'; }
stop_load() { systemctl --user stop prio-load 2>/dev/null; systemctl --user reset-failed prio-load 2>/dev/null; }
trap 'stop_load; rm -f "$CFG"' EXIT
snap idle_before
"$PY" -B "$SRC/scripts/lab/vm/priority-probe.py" idle_off $N $SP "$OUT/idle_off.json" | tee "$OUT/idle_off.out"
sleep 5
start_load; sleep 15; snap load_off_before
"$PY" -B "$SRC/scripts/lab/vm/priority-probe.py" load_off $N $SP "$OUT/load_off.json" | tee "$OUT/load_off.out"
snap load_off_after; stop_load; sleep 20
# policy on
umask 077; mkdir -p "$HOME/.linxai"; chmod 700 "$HOME/.linxai"
printf '{"schema": 1, "enabled": true, "window_s": 20, "interval_s": 5}\n' > "$CFG"; chmod 600 "$CFG"
sleep 6
start_load; LOAD_T0=$(date +%s)
for _ in $(seq 1 12); do   # up to 60 s for the policy to lower the load processes
    sleep 5
    if ps -o ni= -C yes | grep -qE '^ *[1-9]'; then break; fi
done
snap load_on_before; echo "load started at $LOAD_T0 (epoch); policy-lowered check: $(ps -o pid,ni,comm -C yes | tr '\n' ';')" > "$OUT/load_on_nice.txt"
"$PY" -B "$SRC/scripts/lab/vm/priority-probe.py" load_on $N $SP "$OUT/load_on.json" | tee "$OUT/load_on.out"
snap load_on_after; ps -o pid,ni,comm -C yes >> "$OUT/load_on_nice.txt" 2>&1
stop_load; rm -f "$CFG"; sleep 10; snap end
grep -h "\"priority\"" "$HOME/.linxai/operations.jsonl" 2>/dev/null | tail -60 > "$OUT/priority-ledger-tail.txt" || true
echo DONE
