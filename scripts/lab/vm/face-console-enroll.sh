#!/bin/bash
# Face enrollment / revocation / admin trial, run by the OWNER at the VM's LOCAL CONSOLE (the VirtualBox window,
# logged in as linxai on tty1). NOT over ssh, NOT as root, NOT with sudo.
#     bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh enroll        record your face (camera + password)
#     bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh revoke        delete the recorded face (password)
#     bash ~/linxai-lab/face-2026-12-14/face-console-enroll.sh admin-trial   restart the harmless lab fixture; with face ON
#                                                                            you should NOT be asked for a password
# Why the console: polkit's org.linxai.face.manage is allow_active=auth_admin only; an ssh session is remote, so polkit
# refuses it. And the agent that asks must belong to the console session, so this script stops the user-unit agent
# (systemctl --user, no root), starts the SAME agent command in THIS session, registers a polkit text agent (pkttyagent) for
# that agent process, makes one typed preview, confirms it with its exact id and digest, and prints the outcome.
# On exit, however it ends, it stops what it started (by pid) and starts linxai-agent-lab again.
# The password is typed into polkit's own prompt on this terminal; nothing here reads, passes on or stores it.
set -u
ACTION="${1:-}"
RESULT="FAIL (not finished)"
STOPPED_UNIT=0; AGENT_PID=""; TTY_PID=""; CLEANED=0
say() { printf '%s\n' "$*"; }
refuse() { RESULT="REFUSED: $*"; say "$*"; say "Nothing was changed."; say; say "RESULT: $RESULT"; exit 1; }

case "$ACTION" in enroll|revoke|admin-trial) ;; *) refuse "usage: bash $0 enroll|revoke|admin-trial";; esac
[ "$(id -u)" != 0 ] || refuse "run as the ordinary account linxai, not root and not with sudo."
if [ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]; then
  refuse "this is an ssh session. Face setup needs the VM's own console (the VirtualBox window): polkit refuses to ask for an administrator password from a remote session. Open the VM window, log in on tty1 and run this there."
fi
[ -t 0 ] && [ -t 1 ] || refuse "run this in a terminal (the console), not from a pipe or a background job."
SID="${XDG_SESSION_ID:-}"
[ -n "$SID" ] || refuse "no login session id (XDG_SESSION_ID is empty). Log in at the VM console and try again."
PROPS="$(loginctl show-session "$SID" -p Type -p Remote -p Active -p State -p Seat -p TTY -p Class 2>&1)" || refuse "could not read the login session: $PROPS"
say "login session $SID: $(printf '%s' "$PROPS" | tr '\n' ' ')"
prop() { printf '%s\n' "$PROPS" | sed -n "s/^$1=//p"; }
[ "$(prop Remote)" = no ]  || refuse "this login session is remote. Use the VM's own console window."
[ "$(prop Active)" = yes ] || refuse "this login session is not the active one (switch to it: in the VM window press Right-Ctrl+F1 for tty1)."
[ "$(prop Class)" = user ] || refuse "this is not an ordinary user login session."

H="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${LINXAI_SRC:-}" ]; then   # default: the user source tree of the bundle named in ~/linxai-lab/face-2026-12-14/LABEL
  L="${LABEL:-$(tr -d '[:space:]' < "$HOME/linxai-lab/face-2026-12-14/LABEL" 2>/dev/null)}"
  case "$L" in ''|*[!0-9a-z-]*) refuse "no source tree: set LINXAI_SRC=<folder> or write the bundle label into ~/linxai-lab/face-2026-12-14/LABEL (user-switch.sh does it).";; esac
  LINXAI_SRC="$HOME/linxai-lab/$L-user/src"
fi
SRC="$LINXAI_SRC"
export LINXAI_SRC="$SRC"   # the helper tool imports the application from here, whatever the current folder is
PY="$SRC/.venv/bin/python"
TOOL="$H/face-agent-tool.py"
UNIT=linxai-agent-lab
[ -x "$PY" ] && [ -f "$TOOL" ] || refuse "missing $PY or $TOOL"
RUN="$HOME/linxai-lab/face-2026-12-14/runs"; mkdir -p "$RUN"; chmod 700 "$RUN"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="$RUN/console-$ACTION-$STAMP.txt"
exec > >(tee -a "$LOG") 2>&1
say "face-console-enroll $ACTION $(date -u +%FT%TZ) transcript: $LOG"

start_time() { sed 's/.*) //' "/proc/$1/stat" | cut -d' ' -f20; }
is_ours() { [ -n "$1" ] && [ -r "/proc/$1/cmdline" ] && tr '\0' ' ' < "/proc/$1/cmdline" | grep -q -- "$2"; }
stop_pid() {   # stop one process we started, by pid, only if the pid still runs what we started
  local pid="$1" what="$2" i
  is_ours "$pid" "$what" || return 0
  kill "$pid" 2>/dev/null
  for i in 1 2 3 4 5 6 7 8 9 10; do is_ours "$pid" "$what" || return 0; sleep 0.5; done
  kill -9 "$pid" 2>/dev/null
}
cleanup() {
  [ "$CLEANED" = 0 ] || return 0; CLEANED=1
  say; say "== cleanup (always runs)"
  [ -z "$TTY_PID" ] || { stop_pid "$TTY_PID" pkttyagent; say "stopped pkttyagent pid $TTY_PID"; }
  [ -z "$AGENT_PID" ] || { stop_pid "$AGENT_PID" operations.agent; say "stopped the console agent pid $AGENT_PID"; }
  if [ "$STOPPED_UNIT" = 1 ]; then
    systemctl --user start "$UNIT" && say "started $UNIT again" || say "COULD NOT START $UNIT: run  systemctl --user start $UNIT"
    for i in 1 2 3 4 5 6 7 8 9 10; do [ "$(systemctl --user is-active "$UNIT")" = active ] && break; sleep 1; done
    say "$UNIT is now: $(systemctl --user is-active "$UNIT")"
  fi
}
finish() { cleanup; say; say "RESULT: $RESULT"; sleep 0.5; }
trap 'finish' EXIT
trap 'RESULT="FAIL (interrupted)"; exit 1' INT TERM HUP

case "$ACTION" in
  enroll) cat <<'EOF'

WHAT THIS DOES: records your face from the VM's camera so LINxAI can later approve administrator actions with your face
instead of your password. You will be asked for your account password (polkit's own prompt, on this screen).
WHAT YOU DO: sit facing the camera, ALONE in the picture, in good light, and KEEP STILL for 15 seconds after you type the
password. The camera starts recording right after the password is accepted (needs 20 good frames; gives up after 15 s).
Afterwards face is NOT yet used for anything: it still needs the camera qualification (face-qualify.sh) and 'face-primary.sh on'.
The password always keeps working.
EOF
  ;;
  revoke) cat <<'EOF'

WHAT THIS DOES: deletes your recorded face and its qualification. You will be asked for your password; the camera is not used.
After this, administrator actions use the password only.
EOF
  ;;
  admin-trial) cat <<'EOF'

WHAT THIS DOES: restarts linxai-lab-acceptance.service, a harmless lab fixture (a sleep), as an administrator action.
If face is ON and qualified you should NOT be asked for a password: look at the camera, and the sideways-movement directions
will be printed on this screen (">>> FACE CHECK ... <<<"): move your head slowly sideways, keeping your face to the camera, in that order. If you ARE asked for a
password, face was not used (the reason is in the face service's audit); typing the password is the correct fallback.
EOF
  ;;
esac

if ! "$PY" -B "$TOOL" status < /dev/null; then
  say "The face service must be running first (sudo bash face-root-setup.sh over ssh). Nothing was changed."
  RESULT="FAIL: face service not running"; exit 1
fi
printf '\nType  yes  and press Enter to start (anything else cancels): '
read -r ANSWER < /dev/tty
[ "$ANSWER" = yes ] || { RESULT="CANCELLED by the owner; nothing was changed"; exit 1; }

say; say "== 1 stop the user-unit agent (systemctl --user, no root)"
systemctl --user stop "$UNIT" && STOPPED_UNIT=1 || { RESULT="FAIL: could not stop $UNIT"; exit 1; }
STOPPED_UNIT=1
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ "$(systemctl --user is-active "$UNIT")" != active ] && break; sleep 0.5; done

say "== 2 start the same agent command in THIS console session, in the background"
cd "$SRC" || { RESULT="FAIL: cannot enter $SRC"; exit 1; }
mkdir -p "$HOME/linxai-ws"
"$PY" -B -m operations.agent --workspace "$HOME/linxai-ws" < /dev/null > "$RUN/console-agent-$STAMP.txt" 2>&1 &
AGENT_PID=$!
READY=0
for i in $(seq 1 60); do
  kill -0 "$AGENT_PID" 2>/dev/null || break
  OUT="$("$PY" -B "$TOOL" ping 2>&1)" && [ "$OUT" = "agent pid=$AGENT_PID" ] && { READY=1; break; }
  sleep 0.5
done
if [ "$READY" != 1 ]; then
  say "the console agent did not come up as pid $AGENT_PID (last answer: ${OUT:-none}); its log: $RUN/console-agent-$STAMP.txt"
  tail -5 "$RUN/console-agent-$STAMP.txt" 2>/dev/null
  RESULT="FAIL: console agent did not start"; exit 1
fi
say "console agent running as pid $AGENT_PID, in session $SID"

say "== 3 register polkit's text agent (pkttyagent) for that agent process"
pkttyagent --process "$AGENT_PID,$(start_time "$AGENT_PID")" < /dev/tty &
TTY_PID=$!
sleep 2
kill -0 "$TTY_PID" 2>/dev/null || { TTY_PID=""; RESULT="FAIL: pkttyagent did not stay registered (another polkit agent may already own this session)"; say "$RESULT"; exit 1; }
say "pkttyagent running as pid $TTY_PID"

if [ "$ACTION" = enroll ]; then
  say; say "GET READY: face the camera, alone, in good light, and stay still. Press Enter, type your password when asked,"
  say "then keep still and look at the camera for 15 seconds."
else
  say; say "Press Enter to continue."
fi
read -r _ < /dev/tty

say "== 4 preview, confirm with its exact id and digest, wait for the verified outcome"
"$PY" -B "$TOOL" run "$ACTION" < /dev/null
RC=$?
case "$RC" in
  0) RESULT="PASS: $ACTION succeeded and the broker verified it";;
  *) RESULT="FAIL: $ACTION did not succeed (exit $RC); read the outcome above. Nothing else was changed.";;
esac
exit "$RC"
