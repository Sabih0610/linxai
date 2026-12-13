#!/bin/bash
# Run one acceptance runner from this bundle's source tree with a polkit text agent, at the
# VM's own console (polkit's allow_active=auth_admin needs the local seat, not SSH).
#     bash ~/linxai-lab/<label>/console-run.sh accept_broker.py
#     bash ~/linxai-lab/<label>/console-run.sh accept_restore.py
#     LINXAI_TEST_REDTEAM=1 bash ~/linxai-lab/<label>/console-run.sh redteam_block.py --duration 120 --restart-policy
# The opt-in variable for broker runners (LINXAI_TEST_BROKER_LAB=1) is set here; other runners
# keep their own opt-in, which you pass in front of this command as shown.
# The result file is copied to ./runs/ with a timestamp.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RUNNER="${1:?runner name, e.g. accept_broker.py}"; shift
[ -f "$HERE/src/scripts/$RUNNER" ] || { echo "no $HERE/src/scripts/$RUNNER (run deploy.sh first)"; exit 1; }
[ "$(id -u)" != 0 ] || { echo "run as the ordinary owner, not root"; exit 1; }
loginctl show-session "${XDG_SESSION_ID:-}" -p Type -p Remote -p Active 2>/dev/null | tr '\n' ' '; echo
cd "$HERE/src"
before="$(date +%s)"
# polkit asks the agent registered for the exact requesting process (pid + start time): the
# inner shell registers a text agent for its own pid, then execs the runner with that pid.
LINXAI_TEST_BROKER_LAB=1 RUNNER="$RUNNER" /bin/bash -c '
  pkttyagent --process $$ --fallback &
  sleep 1
  exec /usr/bin/python3 -B "scripts/$RUNNER" "$@"
' bash "$@"
rc=$?
pkill -u "$(id -u)" -x pkttyagent 2>/dev/null
stamp="$(date +%Y%m%d-%H%M%S)"
for f in *.json; do
  [ -f "$f" ] && [ "$(stat -c %Y "$f")" -ge "$before" ] && cp "$f" "$HERE/runs/${f%.json}-$stamp.json" && echo "result: $HERE/runs/${f%.json}-$stamp.json"
done
echo "== $RUNNER exit code: $rc (0 = PASS, 3 = not opted in)"
exit $rc
