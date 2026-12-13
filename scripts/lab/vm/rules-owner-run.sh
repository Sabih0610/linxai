#!/bin/bash
# Owner-run reproduction of the four detection rules an ordinary user cannot trigger from the lab account alone
# (ssh_unusual_port, malware_callback_port, web_account_command_execution, sudoers_write). The OWNER runs it once:
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/rules-owner/rules-owner-run.sh"
# It is written so that it can be read before it is run; every command it executes is in this file.
#
#   1. web_account_command_execution  `runuser -u www-data -- /bin/sh -c id`, started from / (uid 33 runs sh, then id)
#   2. sudoers_write                  root writes ONE comment line into /etc/sudoers.d/zz-linxai.rule-test, then removes it.
#                                     The name contains a dot, so sudo skips the file entirely (sudoers.d(5): files whose
#                                     names contain '.' or end in '~' are not read), and its only content is a comment:
#                                     it cannot grant anything even if it were read. /etc/sudoers itself is never opened.
#   3. malware_callback_port          the lab user's python3 tries one TCP connect to 203.0.113.7 port 6789 (TEST-NET-3,
#                                     documentation space, not routed anywhere), 2 s limit, no byte sent
#   4. ssh_unusual_port               the lab user runs `ssh -p 443 ... 203.0.113.7` with a 2 s connect timeout: ssh only
#                                     attempts the connect; no login, no data, nothing is installed or trusted
#   The two network cases do not need root; they run as the lab user here only so that the result is in one place.
# Then it waits for the monitor, lists the incidents raised during the run (read from the monitor's own store, as the lab user),
# and writes the result to ~linxai/linxai-lab/rules-owner/result-<time>.txt owned by the lab user.
# Nothing else is changed: no PAM, no firewall, no service, no package, no setting. A trap restores everything.
set -u
LAB_USER="${LAB_USER:-linxai}"
[ "$(id -u)" = 0 ] || { echo "run with: sudo bash $0   (nothing was done)"; exit 1; }
LAB_UID="$(id -u "$LAB_USER" 2>/dev/null)" || { echo "no user $LAB_USER; nothing was done"; exit 1; }
LAB_HOME="$(getent passwd "$LAB_USER" | cut -d: -f6)"
OUT_DIR="$LAB_HOME/linxai-lab/rules-owner"
WEB_USER="$(getent passwd 33 | cut -d: -f1)"
SUDOERS_TEST="/etc/sudoers.d/zz-linxai.rule-test"
TARGET_IP="203.0.113.7"
as_lab() { runuser -u "$LAB_USER" -- env XDG_RUNTIME_DIR="/run/user/$LAB_UID" "$@"; }

for unit in linxai-sensor linxai-policy linxai-broker; do
    systemctl is-active --quiet "$unit" || { echo "$unit is not active; nothing was done"; exit 1; }
done
as_lab systemctl --user is-active --quiet linxai-monitor-lab || { echo "the monitor unit linxai-monitor-lab is not active; nothing was done"; exit 1; }
[ -n "$WEB_USER" ] || { echo "no account with uid 33 (web_uids default); nothing was done"; exit 1; }
[ ! -e "$SUDOERS_TEST" ] && [ ! -L "$SUDOERS_TEST" ] || { echo "$SUDOERS_TEST already exists; remove it yourself first; nothing was done"; exit 1; }
[ -d /etc/sudoers.d ] || { echo "no /etc/sudoers.d; nothing was done"; exit 1; }

# The tree the monitor runs from: the working directory of the monitor process (so the same rules and store reader are used).
MON_PID="$(as_lab systemctl --user show -p MainPID --value linxai-monitor-lab)"
SRC="${LINXAI_SRC:-$(readlink "/proc/$MON_PID/cwd" 2>/dev/null)}"
PY="$SRC/.venv/bin/python"; [ -x "$PY" ] || PY=/usr/bin/python3
[ -d "$SRC/security" ] || { echo "cannot find the monitor's source tree ($SRC); set LINXAI_SRC; nothing was done"; exit 1; }

install -d -o "$LAB_USER" -g "$LAB_USER" -m 0755 "$OUT_DIR" || exit 1
STAMP="$(date -u +%Y%m%d-%H%M%S)"
RESULT="$OUT_DIR/result-$STAMP.txt"
START="$(date +%s)"
: > "$RESULT"; chown "$LAB_USER:$LAB_USER" "$RESULT"; chmod 0644 "$RESULT"
say() { echo "$*" | tee -a "$RESULT"; }

cleanup() {                       # restore: only the one file this script created can exist
    rm -f -- "$SUDOERS_TEST"
    if [ -e "$SUDOERS_TEST" ] || [ -L "$SUDOERS_TEST" ]; then echo "WARNING: $SUDOERS_TEST is still there; remove it" | tee -a "$RESULT"; fi
    chown "$LAB_USER:$LAB_USER" "$RESULT" 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

say "rules-owner-run $STAMP UTC  source tree: $SRC  monitor pid: $MON_PID  start epoch: $START"

say "[1/4] web_account_command_execution: $WEB_USER (uid 33) runs /bin/sh -c id"
( cd / && runuser -u "$WEB_USER" -- /bin/sh -c id ) > /dev/null 2>&1
say "      exit $?"
sleep 2

say "[2/4] sudoers_write: one comment line written to $SUDOERS_TEST, then removed"
( umask 277; printf '%s\n' '# linxai rule test: a comment only; the name contains a dot, so sudo never reads this file' > "$SUDOERS_TEST" ) 2>&1 | tee -a "$RESULT"
if [ -f "$SUDOERS_TEST" ] && ! grep -qvE '^#' "$SUDOERS_TEST"; then
    say "      content check: comment lines only ($(wc -l < "$SUDOERS_TEST") line, mode $(stat -c %a "$SUDOERS_TEST"))"
else
    say "      content check FAILED: removing the file"
fi
sleep 1
rm -f -- "$SUDOERS_TEST"
say "      removed: $( [ -e "$SUDOERS_TEST" ] && echo NO || echo yes )"
sleep 2

say "[3/4] malware_callback_port: one TCP connect to $TARGET_IP:6789 as $LAB_USER, 2 s limit, nothing sent"
# python3, not bash /dev/tcp: a connect made by a shell is taken first by the built-in rule shell_network_connection
as_lab timeout 3 python3 -c "import socket; s = socket.socket(); s.settimeout(2); s.connect(('$TARGET_IP', 6789))" > /dev/null 2>&1
say "      exit $? (1 = timed out or unreachable; the attempt is what the sensor sees)"
sleep 2

say "[4/4] ssh_unusual_port: ssh -p 443 to $TARGET_IP as $LAB_USER, 2 s connect timeout, no login"
as_lab timeout 4 ssh -p 443 -o BatchMode=yes -o ConnectTimeout=2 -o ConnectionAttempts=1 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o IdentityFile=/dev/null -o IdentitiesOnly=yes "nobody@$TARGET_IP" true > /dev/null 2>&1
say "      exit $? (255 = could not connect, 124 = timed out)"

say "waiting 15 s for the sensor and the monitor to settle ..."
sleep 15

say "--- incidents raised since the start (read-only, from $LAB_HOME/.linxai/security.sqlite) ---"
as_lab env PYTHONPATH="$SRC" PYTHONDONTWRITEBYTECODE=1 START="$START" "$PY" -B -c '
import json, os, sys
from pathlib import Path
from operations.store import Store
start = float(os.environ["START"]) - 2
store = Store(Path.home() / ".linxai" / "security.sqlite")
try: rows = store.list("incident", 300)
finally: store.close()
want = {"web_account_command_execution", "sudoers_write", "malware_callback_port", "ssh_unusual_port"}
seen = set()
for r in sorted(rows, key=lambda r: r.get("created", 0)):
    if r.get("created", 0) < start: continue
    ev = r.get("evidence") or {}
    tgt = ev.get("target") or ev.get("path") or ""
    print("  %+6.1fs  %-34s %-10s %s" % (r["created"] - start - 2, r.get("rule"), r.get("severity", ""), json.dumps({k: ev.get(k) for k in ("process", "uid", "target") if k in ev})[:200]))
    seen.add(r.get("rule"))
for rule in sorted(want):
    print("RESULT %-32s %s" % (rule, "INCIDENT RAISED" if rule in seen else "no incident found"))
' 2>&1 | tee -a "$RESULT"
chown "$LAB_USER:$LAB_USER" "$RESULT"
say "result file: $RESULT"
