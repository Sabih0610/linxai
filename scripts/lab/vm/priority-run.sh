#!/bin/bash
# Priority-policy measurement as the ordinary user (no root): monitor detection latency for a probe event, idle and under
# ONE light CPU loop, with the owner's priority policy off and on (docs/PRIORITY_POLICY.md).
#     bash ~/linxai-lab/<label>-user/src/scripts/lab/vm/priority-run.sh OUTDIR
# LOAD SAFETY (the 2-vCPU lab VM hung three times under two busy loops; load average reached 19.7 and sshd stopped answering):
#   * never more than ONE busy loop, at nice 19, in a transient user unit with CPUQuota=60% and RuntimeMaxSec=120;
#   * a watchdog checks every 2 s: if the 1-minute load average exceeds 6, or one 2 s tick took more than 8 s (the machine is
#     starved), it stops the load unit and the probe (by name / explicit PID), records why in OUT/watchdog.txt and the script
#     exits 3 without running further conditions;
#   * a load phase is only started when the load average is at most 2 (waits up to 120 s, otherwise aborts);
#   * nothing else runs during a load phase (no offline suite, no atomics, no model request).
# Conditions, each N=20 probes spaced 2.5 s (scripts/lab/vm/priority-probe.py):
#   idle_off   no load, no policy file
#   load_off   the loop, no policy file
#   load_on    the loop, ~/.linxai/priority_policy.json enabled with the lowest thresholds the validator allows
# The policy file is created only for load_on and removed at the end (also on abort). No model request is made.
# Note: a nice-19 loop is already at the policy's nice cap and one loop at 60% of one CPU is about 30% of two CPUs, below the
# policy's lowest allowed pressure threshold (50%): the policy is therefore expected NOT to act in this safe configuration.
set -uo pipefail
[ "$(id -u)" != 0 ] || { echo "run as the ordinary user"; exit 1; }
OUT="${1:?output directory}"; mkdir -p "$OUT"
SRC="$(cd "$(dirname "$0")/../../.." && pwd)"
PY="$SRC/.venv/bin/python"
CFG="$HOME/.linxai/priority_policy.json"
[ ! -e "$CFG" ] || { echo "$CFG already exists: not touched, nothing run"; exit 1; }
N=20; SP=2.5
UNIT=prio-load
PROBEPID_FILE="$OUT/.probe.pid"
ABORT="$OUT/.abort"; rm -f "$ABORT" "$PROBEPID_FILE"
loadavg() { cut -d" " -f1 /proc/loadavg; }
over() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a>b)}'; }
snap() { { date -u +%T; echo "loadavg $(cat /proc/loadavg)"; systemctl --user show linxai-monitor-lab linxai-agent-lab -p MemoryCurrent -p NRestarts --no-pager; ps -o pid,ni,pcpu,comm -u "$USER" --sort=-pcpu | head -8; } > "$OUT/$1.txt" 2>&1; }
start_load() {
    # the only busy loop: nice 19, 60% of one CPU, at most 120 s, no terminal
    systemd-run --user --quiet --unit="$UNIT" --property=RuntimeMaxSec=120 --property=CPUQuota=60% --property=Nice=19 \
        /bin/sh -c 'exec nice -n 19 yes > /dev/null'
}
stop_load() { systemctl --user stop "$UNIT" 2>/dev/null; systemctl --user reset-failed "$UNIT" 2>/dev/null; return 0; }
WD=""
watchdog() {   # $1 = phase name
    local t now la
    while :; do
        t=$(date +%s); sleep 2; now=$(date +%s); la=$(loadavg)
        echo "$(date -u +%T) $1 loadavg1=$la tick=$((now - t))s" >> "$OUT/watchdog.txt"
        if over "$la" 6 || [ $((now - t)) -gt 8 ]; then
            echo "ABORT $(date -u +%T) phase=$1 loadavg1=$la tick=$((now - t))s (limits: load 6, tick 8 s)" >> "$OUT/watchdog.txt"
            : > "$ABORT"; stop_load
            [ -s "$PROBEPID_FILE" ] && kill "$(cat "$PROBEPID_FILE")" 2>/dev/null
            exit 0
        fi
    done
}
finish() { [ -n "$WD" ] && kill "$WD" 2>/dev/null; stop_load; rm -f "$CFG" "$PROBEPID_FILE"; }
trap finish EXIT
wait_calm() {
    local i
    for i in $(seq 1 60); do over "$(loadavg)" 2 || return 0; sleep 2; done
    echo "load average still above 2 after 120 s: phase $1 not started" | tee -a "$OUT/watchdog.txt"; exit 3
}
phase() {      # $1 name, $2 yes|no (load)
    wait_calm "$1"
    [ "$2" = yes ] && { start_load || { echo "could not start load"; exit 3; }; sleep 5; }
    watchdog "$1" & WD=$!
    snap "$1_before"
    "$PY" -B "$SRC/scripts/lab/vm/priority-probe.py" "$1" $N $SP "$OUT/$1.json" 30 > "$OUT/$1.out" 2>&1 &
    echo $! > "$PROBEPID_FILE"; wait "$(cat "$PROBEPID_FILE")"
    snap "$1_after"
    ps -o pid,ni,pcpu,comm -C yes > "$OUT/$1_nice.txt" 2>&1
    kill "$WD" 2>/dev/null; wait "$WD" 2>/dev/null; WD=""
    stop_load; rm -f "$PROBEPID_FILE"
    cat "$OUT/$1.out"
    if [ -e "$ABORT" ]; then echo "ABORTED by the watchdog, see $OUT/watchdog.txt"; exit 3; fi
}
snap idle_before
phase idle_off no
phase load_off yes
umask 077; mkdir -p "$HOME/.linxai"; chmod 700 "$HOME/.linxai"
printf '{"schema": 1, "enabled": true, "window_s": 20, "interval_s": 5, "system_cpu_high_percent": 50, "system_cpu_low_percent": 30, "process_cpu_percent": 10, "max_nice": 19}\n' > "$CFG"
chmod 600 "$CFG"; sleep 6
phase load_on yes
rm -f "$CFG"; sleep 5
grep -h "priority" "$HOME/.linxai/operations.jsonl" 2>/dev/null | tail -60 > "$OUT/priority-ledger-tail.txt" || true
snap end
echo "DONE load average $(cat /proc/loadavg)"
