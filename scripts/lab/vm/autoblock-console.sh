#!/bin/bash
# Automatic SSH blocking, switched on/off and unblocked by the OWNER at the VM's LOCAL CONSOLE (the VirtualBox window, logged in
# as linxai on tty1). NOT over ssh, NOT as root, NOT with sudo (except `status`, which only reads and also works over ssh).
#     bash ~/linxai-lab/<label>/autoblock-console.sh on                  threshold 6 failures in 120 s, block 60 s, 1 day, no allow list
#     bash ~/linxai-lab/<label>/autoblock-console.sh off                 switch the policy off (password)
#     bash ~/linxai-lab/<label>/autoblock-console.sh status              the daemon's state, blocks, and whether the inbound blocker is ready
#     bash ~/linxai-lab/<label>/autoblock-console.sh unblock 10.77.0.2   remove one block early (password)
# Built like face-console-enroll.sh: polkit's org.linxai.autopolicy.manage is auth_admin for an ACTIVE LOCAL session only, so an
# ssh session is refused. This script stops the user-unit agent (systemctl --user, no root), starts the SAME agent command in THIS
# console session, registers pkttyagent for it, makes the typed preview, PRINTS IT IN FULL, asks you to type yes, confirms with the
# exact id and digest (a preview lasts 60 s), and the broker then asks for your password at pkttyagent's own prompt. Nothing here
# reads, passes on or stores a password. On exit, however it ends, it stops what it started (by pid) and starts linxai-agent-lab again.
# It never writes /etc/linxai/autopolicy.json itself and touches no PAM, firewall, sshd or VM setting.
set -u
ACTION="${1:-}"
ADDRESS="${2:-}"
RESULT="FAIL (not finished)"
STOPPED_UNIT=0; AGENT_PID=""; TTY_PID=""; CLEANED=0; TOOL=""
say() { printf '%s\n' "$*"; }
refuse() { RESULT="REFUSED: $*"; say "$*"; say "Nothing was changed."; say; say "RESULT: $RESULT"; exit 1; }

case "$ACTION" in
  on|off|status) [ -z "$ADDRESS" ] || refuse "usage: bash $0 on|off|status|unblock <address>";;
  unblock) printf '%s' "$ADDRESS" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || refuse "usage: bash $0 unblock <IPv4 address>";;
  *) refuse "usage: bash $0 on|off|status|unblock <address>";;
esac
[ "$(id -u)" != 0 ] || refuse "run as the ordinary account linxai, not root and not with sudo."
if [ "$ACTION" != status ]; then
  if [ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]; then
    refuse "this is an ssh session. Switching automatic blocking needs the VM's own console (the VirtualBox window): polkit refuses to ask for an administrator password from a remote session. Open the VM window, log in on tty1 and run this there."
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
fi

H="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${LINXAI_SRC:-}" ]; then   # default: the user source tree of the bundle named in ~/linxai-lab/face-2026-12-14/LABEL
  L="${LABEL:-$(tr -d '[:space:]' < "$HOME/linxai-lab/face-2026-12-14/LABEL" 2>/dev/null)}"
  case "$L" in ''|*[!0-9a-z-]*) refuse "no source tree: set LINXAI_SRC=<folder> or write the bundle label into ~/linxai-lab/face-2026-12-14/LABEL (user-switch.sh does it).";; esac
  LINXAI_SRC="$HOME/linxai-lab/$L-user/src"
fi
SRC="$LINXAI_SRC"
export LINXAI_SRC="$SRC"   # the helper tool imports the application from here, whatever the current folder is
PY="$SRC/.venv/bin/python"
UNIT=linxai-agent-lab
[ -x "$PY" ] || refuse "missing $PY"
RUN="$HOME/linxai-lab/face-2026-12-14/runs"; mkdir -p "$RUN"; chmod 700 "$RUN"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="$RUN/autoblock-$ACTION-$STAMP.txt"
TOOL="$RUN/autoblock-tool-$STAMP.py"
exec > >(tee -a "$LOG") 2>&1
say "autoblock-console $ACTION $(date -u +%FT%TZ) transcript: $LOG"

start_time() { sed 's/.*) //' "/proc/$1/stat" | cut -d' ' -f20; }
is_ours() { [ -n "$1" ] && [ -r "/proc/$1/cmdline" ] && tr '\0' ' ' 2>/dev/null < "/proc/$1/cmdline" | grep -q -- "$2"; } 2>/dev/null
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
  [ -z "$TOOL" ] || rm -f "$TOOL"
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

cat > "$TOOL" <<'PYEOF'
"""Ordinary-user helper written by autoblock-console.sh (deleted on exit). Builds only the typed request for the agent;
the agent, the root broker and polkit decide. Holds no credentials and never reads a password. The one thing it reads from
the terminal is your 'yes' to the preview."""
import json, os, sys, time
sys.path.insert(0, os.environ.get("LINXAI_SRC") or os.getcwd())
LAB_ON = {"enabled": True, "threshold": 6, "window_s": 120, "block_s": 60, "days": 1}
WAIT_S = 240


def say(text=""):
    print(text, flush=True)


def daemon_status():
    from security.policy_daemon import PolicyClient
    return PolicyClient().call("autopolicy_status")


def show_status():
    from ui.plain import autoblock_lines
    try:
        status = daemon_status()
    except Exception as exc:
        say("Automatic SSH blocking: the blocking service did not answer (" + type(exc).__name__ + ": " + str(exc)[:200] + ").")
        return None
    for line in autoblock_lines(status):
        say(line)
    ingress = status.get("ingress") or {}
    say("inbound blocker: " + str(ingress.get("state")) + (" - " + str(ingress.get("reason")) if ingress.get("reason") else "")
        + "; policy state: " + str(status.get("state")))
    return status


def request_for(action, address):
    if action == "on":
        return {"action": "response.autopolicy.set", "parameters": dict(LAB_ON)}
    if action == "off":
        return {"action": "response.autopolicy.set", "parameters": {"enabled": False}}
    if action != "unblock":
        raise ValueError("unknown action " + repr(action))
    from operations.autopolicy_contracts import canonical_ipv4
    return {"action": "response.autopolicy.unblock", "parameters": {"address": canonical_ipv4(address)}}


def print_preview(row):
    from ui.plain import describe_request
    request = row.get("request") or {}
    say("")
    say("================ PREVIEW (read it all) ================")
    say("In plain words : " + str(describe_request(request)))
    say("  job id        : " + str(row.get("id")))
    say("  digest        : " + str(row.get("digest")))
    say("  action        : " + str(request.get("action")) + "  " + json.dumps(request.get("parameters"), sort_keys=True))
    say("  privilege     : " + str(row.get("privilege")) + " (polkit will ask for your password)")
    say("  mandatory checks (run by the root broker at confirm time): " + ", ".join(row.get("mandatory_checks") or []))
    say("  postconditions: " + ", ".join(row.get("postconditions") or []))
    conflicts = row.get("conflicts") if isinstance(row.get("conflicts"), dict) else {}
    say("  decision      : " + str(conflicts.get("decision", "none recorded")) + "  (state=" + str(row.get("state")) + ")")
    say("  expires in    : " + str(int(row.get("expires", 0) - time.time())) + " s")
    say("========================================================")


def run(client, action, address):
    from operations.cli import IN_PROGRESS, result_lines
    say("State before:")
    show_status()
    try:
        row = client.call("typed_preview", request=request_for(action, address))
    except Exception as exc:
        say("PREVIEW REFUSED: " + str(exc)[:400])
        return 2
    print_preview(row)
    say("The preview is valid for 60 s. Type  yes  and press Enter to confirm it (anything else cancels): ")
    try:
        with open("/dev/tty") as tty:
            answer = tty.readline().strip()
    except OSError:
        answer = ""
    if answer != "yes":
        try:
            client.call("cancel", id=row["id"])
        except Exception:
            pass
        say("Cancelled by you; nothing was changed.")
        return 3
    try:
        client.call("confirm", id=row["id"], digest=row["digest"])
    except Exception as exc:
        say("CONFIRM REFUSED: " + str(exc)[:400] + " (if it says expired, run the command again and answer faster)")
        return 1
    say("Confirmed. Type your password at polkit's prompt when it appears. Waiting for the root broker...")
    deadline, last, final = time.monotonic() + WAIT_S, None, row
    try:
        while time.monotonic() < deadline:
            final = client.call("job", id=row["id"])
            if final.get("state") != last:
                last = final.get("state")
                say("  job state: " + str(last))
            if final.get("state") not in IN_PROGRESS:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        say("Interrupted. The job may still finish; check with: linxai --job " + row["id"])
        return 1
    if final.get("state") in IN_PROGRESS:
        say("Still not finished after " + str(WAIT_S) + " s. See it later with: linxai --job " + row["id"])
        return 1
    say("")
    say("OUTCOME (plain words) and the readable tail of the result:")
    for line in result_lines(final)[-20:]:
        say("  " + line)
    result = final.get("result") if isinstance(final.get("result"), dict) else {}
    if final.get("state") != "succeeded" and result.get("reason"):
        say("  reason recorded: " + str(result["reason"])[:300])
    if final.get("state") != "succeeded":
        return 1
    say("")
    if action == "on":
        status = {}
        end = time.monotonic() + 60            # the inbound blocker loads on a worker thread and self-tests first
        while time.monotonic() < end:
            try:
                status = daemon_status()
            except Exception:
                status = {}
            if (status.get("ingress") or {}).get("state") in ("ready", "unavailable"):
                break
            time.sleep(2)
        say("State after:")
        show_status()
        state = (status.get("ingress") or {}).get("state")
        say("Inbound blocker reports: " + str(state))
        return 0 if state == "ready" and status.get("state") == "active" else 4
    say("State after:")
    show_status()
    return 0


def main(argv):
    if hasattr(os, "getuid") and os.getuid() == 0:
        say("Run this as the ordinary account, not root. Nothing was done.")
        return 2
    action = argv[0] if argv else ""
    if action == "status":
        return 0 if show_status() is not None else 2
    from operations.agent import AgentClient
    client = AgentClient()
    try:
        if action == "ping":
            import socket
            from operations import ipc
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(5)
                sock.connect(os.path.expanduser("~/.linxai/agent.sock"))
                pid = ipc.credentials(sock)[0]
            client.call("jobs")
            say("agent pid=" + str(pid))
            return 0
        return run(client, action, argv[1] if len(argv) > 1 else "")
    except Exception as exc:
        say("The LINxAI agent did not answer: " + type(exc).__name__ + ": " + str(exc)[:300])
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PYEOF

if [ "$ACTION" = status ]; then
  "$PY" -B "$TOOL" status < /dev/null; RC=$?
  if [ "$RC" = 0 ]; then RESULT="PASS: status read from the policy daemon"; else RESULT="FAIL: the policy daemon did not answer"; fi
  exit "$RC"
fi

case "$ACTION" in
  on) cat <<'EOF'

WHAT THIS DOES: switches automatic SSH blocking ON for ONE day with fixed lab numbers: an address that fails to sign in 6 times
within 120 seconds is blocked from reaching SSH (port 22) for 60 seconds. No allow list. Never blocked: loopback, this machine,
the default gateway (10.0.2.2), addresses with a session open now or a login in the last 24 hours. The model takes no part.
You will be asked for your password. Afterwards this script prints the status and whether the inbound blocker reports ready.
Emergency stop (no restart), as root: touch /etc/linxai/autopolicy.off   Or switch it off here: autoblock-console.sh off
EOF
  ;;
  off) cat <<'EOF'

WHAT THIS DOES: switches automatic SSH blocking OFF. Every block is removed. You will be asked for your password.
EOF
  ;;
  unblock) cat <<EOF

WHAT THIS DOES: removes the automatic block on $ADDRESS early. You will be asked for your password.
EOF
  ;;
esac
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
"$PY" -B -m operations.agent --workspace "$HOME/linxai-ws" < /dev/null > "$RUN/autoblock-agent-$STAMP.txt" 2>&1 &
AGENT_PID=$!
READY=0
for i in $(seq 1 60); do
  kill -0 "$AGENT_PID" 2>/dev/null || break
  OUT="$("$PY" -B "$TOOL" ping 2>&1)" && [ "$OUT" = "agent pid=$AGENT_PID" ] && { READY=1; break; }
  sleep 0.5
done
if [ "$READY" != 1 ]; then
  say "the console agent did not come up as pid $AGENT_PID (last answer: ${OUT:-none}); its log: $RUN/autoblock-agent-$STAMP.txt"
  tail -5 "$RUN/autoblock-agent-$STAMP.txt" 2>/dev/null
  RESULT="FAIL: console agent did not start"; exit 1
fi
say "console agent running as pid $AGENT_PID, in session $SID"

say "== 3 register polkit's text agent (pkttyagent) for that agent process"
pkttyagent --process "$AGENT_PID,$(start_time "$AGENT_PID")" < /dev/tty &
TTY_PID=$!
sleep 2
kill -0 "$TTY_PID" 2>/dev/null || { TTY_PID=""; RESULT="FAIL: pkttyagent did not stay registered (another polkit agent may already own this session)"; say "$RESULT"; exit 1; }
say "pkttyagent running as pid $TTY_PID"

say; say "Press Enter to continue to the preview."
read -r _ < /dev/tty

say "== 4 preview (printed in full), your yes, confirm with its exact id and digest, wait for the verified outcome"
"$PY" -B "$TOOL" "$ACTION" "$ADDRESS" < /dev/null
RC=$?
case "$RC" in
  0) RESULT="PASS: $ACTION succeeded and the broker verified it";;
  3) RESULT="CANCELLED by the owner; nothing was changed";;
  4) RESULT="FAIL: the policy is on but the inbound blocker did not report ready; read the state above, then run: off";;
  *) RESULT="FAIL: $ACTION did not succeed (exit $RC); read the outcome above. Nothing else was changed.";;
esac
[ "$RC" = 0 ] || RC=1
exit "$RC"
