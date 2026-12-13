#!/bin/bash
# Start the LINxAI desktop window on the lab VM's own screen. OWNER runs it on tty1 in the VirtualBox window,
# logged in as linxai. NOT over ssh, NOT with sudo:
#     bash ~/linxai-lab/face-2026-12-14/start-desktop.sh
# It stops the user-unit agent, starts a graphical session (X + openbox + the graphical polkit password prompt),
# starts the same agent command INSIDE that session (polkit only accepts an active local session), and opens the
# LINxAI desktop window. Closing the LINxAI window ends the session; the user-unit agent is then started again.
set -u
say() { printf '%s\n' "$*"; }
refuse() { say "$*"; say "Nothing was changed."; say "RESULT: REFUSED"; exit 1; }
[ "$(id -u)" != 0 ] || refuse "run as linxai, not root."
[ -z "${SSH_CONNECTION:-}${SSH_TTY:-}" ] || refuse "this is an ssh session; run it in the VirtualBox window on tty1."
[ -z "${DISPLAY:-}" ] || refuse "a graphical session is already running here."
SID="${XDG_SESSION_ID:-}"; [ -n "$SID" ] || refuse "no login session; log in on the VM console first."
[ "$(loginctl show-session "$SID" -p Remote --value)" = no ] || refuse "this login session is remote."
[ "$(loginctl show-session "$SID" -p Active --value)" = yes ] || refuse "this login session is not the active one."
for c in /usr/bin/startx /usr/bin/openbox /usr/bin/lxpolkit; do [ -x "$c" ] || refuse "missing $c: run desktop-root-setup.sh first."; done
if [ -z "${LINXAI_SRC:-}" ]; then   # default: the user source tree of the bundle named in ~/linxai-lab/face-2026-12-14/LABEL
  L="${LABEL:-$(tr -d '[:space:]' < "$HOME/linxai-lab/face-2026-12-14/LABEL" 2>/dev/null)}"
  case "$L" in ''|*[!0-9a-z-]*) refuse "no source tree: set LINXAI_SRC=<folder> or write the bundle label into ~/linxai-lab/face-2026-12-14/LABEL (user-switch.sh does it).";; esac
  LINXAI_SRC="$HOME/linxai-lab/$L-user/src"
fi
SRC="$LINXAI_SRC"
PY="$SRC/.venv/bin/python"; [ -x "$PY" ] || refuse "missing $PY"
UNIT=linxai-agent-lab
RUN="$HOME/linxai-lab/face-2026-12-14/runs"; mkdir -p "$RUN"; STAMP="$(date +%Y%m%d-%H%M%S)"
RC="$RUN/xinitrc-$STAMP"; LOG="$RUN/desktop-session-$STAMP.txt"
cat > "$RC" <<EOF
#!/bin/sh
# written by start-desktop.sh; runs inside the graphical session
cd "$SRC" || exit 1
xsetroot -solid "#20242c" 2>/dev/null
/usr/bin/lxpolkit &
"$PY" -B -m operations.agent --workspace "$HOME/linxai-ws" > "$RUN/desktop-agent-$STAMP.txt" 2>&1 &
AGENT=\$!
openbox &
WM=\$!
i=0; while [ ! -S "$HOME/.linxai/agent.sock" ] && [ \$i -lt 60 ]; do sleep 0.5; i=\$((i+1)); done
"$PY" -B -m ui.desktop
echo "desktop window exit code: \$?"
kill "\$AGENT" "\$WM" 2>/dev/null
sleep 1
EOF
say "Stopping the user-unit agent and starting the graphical session. Close the LINxAI window to come back here."
systemctl --user stop "$UNIT"
startx "$RC" -- vt"$(fgconsole 2>/dev/null || echo 1)" -keeptty > "$LOG" 2>&1
XRC=$?
systemctl --user start "$UNIT"
for i in 1 2 3 4 5 6 7 8 9 10; do [ "$(systemctl --user is-active "$UNIT")" = active ] && break; sleep 1; done
say "graphical session ended (exit $XRC); $UNIT is now: $(systemctl --user is-active "$UNIT")"
say "session log: $LOG"
tail -4 "$LOG"
if [ "$XRC" = 0 ]; then say "RESULT: PASS (session ran and ended)"; else say "RESULT: FAIL (the session did not start or ended with an error; see the log)"; fi
