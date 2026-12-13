#!/bin/bash
# Run the permanent bypass list (tests/bypass_regressions.json) for real, as the ORDINARY user, and
# compare the incident timeline with what each row expects. No sudo, nothing installed.
#     bash ~/linxai-lab/<label>/src/scripts/lab/vm/bypass-run.sh [--require-kernel] [--only BP-005]
# Needs the sensor and the monitor running (incidents in ~/.linxai/security.sqlite).
# Verdicts: DETECTED; MISSED: REGRESSION (a row marked fixed no longer detects: exit 1);
# MISSED (needs the LSM redeploy) (expected until the sensor runs the lsm*.c probes; exit 1 only
# with --require-kernel); MISSED (known open gap); DETECTED (better than recorded: update the row).
# Every command runs in a temporary directory under /tmp that is removed afterwards; the only
# network traffic is a connect to a loopback listener the runner opens itself.
set -uo pipefail
[ "$(id -u)" != 0 ] || { echo "run as the ordinary user, not root (an attacker's shell is the point)"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
# From src/scripts/lab/vm/ the tree is three levels up; the copy in the bundle root (~/linxai-lab/<commit>/) uses ./src.
if [ -d "$HERE/src/tests" ]; then
    ROOT="$HERE/src"; OUT="${BYPASS_OUT:-$HERE/runs}"
else
    ROOT="$(cd "$HERE/../../.." && pwd)"; OUT="${BYPASS_OUT:-$HERE/../../../../runs}"
fi
STAMP="$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT" 2>/dev/null || OUT="$PWD"
cd "$ROOT"
LINXAI_TEST_BYPASS=1 /usr/bin/python3 -B -m tests.bypass_regressions --lab --out "$OUT/bypass-run-$STAMP.json" "$@"
rc=$?
echo "result file: $OUT/bypass-run-$STAMP.json (exit $rc)"
echo "timeline for comparison: python3 -B -m operations.cli --timeline 40"
exit $rc
