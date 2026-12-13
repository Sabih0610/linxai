#!/bin/bash
# One owner command after a new bundle is copied to the lab VM. It fails SAFE: the new probes are compiled (and the execve
# programs run through the verifier) from a root-owned copy of the bundle's trusted tree FIRST; only if every one passes is
# deploy.sh run. If anything fails nothing is deployed, nothing is restarted and the running services are left as they are.
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/<label>/root-final.sh"
# Order: pre-check -> deploy.sh -> wait -> is-active -> policy qualification line -> sensor journal -> probe compile check ->
# lsm observe check -> enable the three services at boot -> face service (unit installed from the verified tree if absent or
# different, face.json written ONLY if absent, then RESTARTED because deploy.sh replaces the trusted code the running face
# process was started from; /var/lib/linxai-face, which holds the enrolled template, is never touched) -> enable face at boot ->
# final is-active/is-enabled for all four, /etc/pam.d checksum before and after, face status line, final RESULT: line.
# Log: <bundle>/runs/root-final.log (owned by the owner). Works for any bundle label; nothing here is bundle-specific.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
OWNER_UID="${SUDO_UID:?run via sudo from the owner account}"
[ "$OWNER_UID" -gt 0 ] || { echo "owner must be an ordinary user"; exit 1; }
H="$(cd "$(dirname "$0")" && pwd)"
install -d -o "$OWNER_UID" -m 0700 "$H/runs"
LOG="$H/runs/root-final.log"
: > "$LOG"; chown "$OWNER_UID" "$LOG"; chmod 0600 "$LOG"
exec > >(tee -a "$LOG") 2>&1
echo "root-final $(basename "$H") $(date -u +%FT%TZ)"
RESULT="FAIL: pre-check did not pass; NOTHING DEPLOYED, running services untouched (see the lines above)"
trap 'echo; echo "RESULT: $RESULT"' EXIT
pam_sum() { find /etc/pam.d -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1; }
PAM_BEFORE="$(pam_sum)"; echo "/etc/pam.d checksum before: $PAM_BEFORE"

echo "=== 0 pre-check: compile and verify the new probes before deploying anything"
for f in linxai-trusted.tar BUNDLE.json probe-compile-check.sh deploy.sh; do
  [ -f "$H/$f" ] || { echo "PRE-CHECK FAILED: missing $H/$f. NOTHING DEPLOYED; running services untouched."; exit 2; }
done
CHECK="$(mktemp -d /run/linxai-rootfinal.XXXXXX)" || { echo "PRE-CHECK FAILED: no temp dir. NOTHING DEPLOYED."; exit 2; }
chmod 0700 "$CHECK"
trap 'rm -rf "$CHECK"; echo; echo "RESULT: $RESULT"' EXIT
cp "$H/linxai-trusted.tar" "$H/BUNDLE.json" "$H/probe-compile-check.sh" "$CHECK/"       # root-owned copies: what is checked is what is hashed
if ! /usr/bin/python3 -I - "$CHECK" <<'PY'
import hashlib, json, pathlib, sys
here = pathlib.Path(sys.argv[1])
want = json.loads((here / "BUNDLE.json").read_text())["files"]
for name in ("linxai-trusted.tar", "probe-compile-check.sh"):
    if hashlib.sha256((here / name).read_bytes()).hexdigest() != want[name]:
        sys.exit("BUNDLE.json mismatch: " + name)
print("bundle copy verified against BUNDLE.json")
PY
then echo "PRE-CHECK FAILED (bundle hash). NOTHING DEPLOYED; running services untouched."; exit 2; fi
mkdir "$CHECK/tree"
if ! tar -xf "$CHECK/linxai-trusted.tar" -C "$CHECK/tree" --no-same-owner; then
  echo "PRE-CHECK FAILED (tar). NOTHING DEPLOYED; running services untouched."; exit 2; fi
PROBES="$CHECK/tree/usr/lib/linxai-trusted/ebpf/probes"
[ -d "$PROBES" ] || { echo "PRE-CHECK FAILED: $PROBES missing. NOTHING DEPLOYED; running services untouched."; exit 2; }
if ! LINXAI_CHECK_LOAD=1 timeout 300 bash "$CHECK/probe-compile-check.sh" "$PROBES"; then
  echo
  echo "PRE-CHECK FAILED: at least one probe does not compile or the verifier refuses it (lines marked FAIL above)."
  echo "NOTHING DEPLOYED. The running linxai-broker/sensor/policy were not touched. Send $LOG to the developer."
  exit 2
fi
echo "PRE-CHECK PASSED: every probe compiles (current and baseline) and the execve programs pass the verifier."

RESULT="FAIL (not finished)"
echo "=== 1 redeploy"
bash "$H/deploy.sh"; DEPLOY_RC=$?; echo "deploy exit=$DEPLOY_RC"
echo "waiting 20 s"; sleep 20
echo "=== 2 services"
for u in linxai-broker linxai-sensor linxai-policy; do printf '%s ' "$u"; systemctl is-active "$u"; done
journalctl -u linxai-policy --no-pager -n 40 2>/dev/null | grep "kernel qualification" | tail -1
echo "-- sensor journal"; journalctl -u linxai-sensor --no-pager -n 15 2>/dev/null
echo "=== 3 probe compile check (installed tree)"
timeout 300 bash "$H/probe-compile-check.sh"; PROBE_RC=$?; echo "exit=$PROBE_RC"
echo "=== 4 LSM observe check"
timeout 300 bash "$H/lsm-observe-check.sh"; LSM_RC=$?; echo "exit=$LSM_RC"
echo "=== 5 enable at boot"
systemctl enable linxai-broker linxai-sensor linxai-policy
echo "=== 5b face service (restart: the trusted code it runs from was just replaced)"
FUNIT="$CHECK/tree/usr/lib/systemd/system/linxai-face.service"
if [ -f "$FUNIT" ]; then
  if ! cmp -s "$FUNIT" /etc/systemd/system/linxai-face.service; then
    install -o root -g root -m 0644 "$FUNIT" /etc/systemd/system/linxai-face.service && echo "installed /etc/systemd/system/linxai-face.service from the verified bundle"
  else echo "linxai-face.service unchanged"; fi
else echo "the bundle has no linxai-face.service; face not handled"; fi
install -d -o root -g root -m 0755 /etc/linxai
if [ -e /etc/linxai/face.json ]; then echo "kept /etc/linxai/face.json: $(tr -d '\n ' < /etc/linxai/face.json)"
else
  printf '{\n  "owner_uid": %s,\n  "camera_index": 0,\n  "primary_enabled": false\n}\n' "$OWNER_UID" > /etc/linxai/face.json.new
  chown root:root /etc/linxai/face.json.new; chmod 0644 /etc/linxai/face.json.new; mv /etc/linxai/face.json.new /etc/linxai/face.json
  echo "wrote /etc/linxai/face.json (primary_enabled false)"
fi
systemctl daemon-reload
systemctl restart linxai-face.service
for i in $(seq 1 30); do [ -S /run/linxai-face/control.sock ] && break; sleep 1; done
[ -S /run/linxai-face/control.sock ] || { echo "face socket did not appear; journal:"; journalctl -u linxai-face --no-pager -n 25 2>&1; }
systemctl enable linxai-face.service
echo "-- /var/lib/linxai-face (enrolled template state, untouched by this script)"; ls -l /var/lib/linxai-face 2>&1
/usr/bin/python3 -I - <<'PY'
import socket, sys
sys.path.insert(0, "/usr/lib/linxai-trusted")
from operations import ipc
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10); s.connect("/run/linxai-face/control.sock")
        ipc.send(s, {"version": 1, "method": "status"}); r = ipc.receive(s, timeout=10).get("result", {})
    print("face status: enrolled=%s qualified=%s primary_enabled=%s pending=%s" % (r.get("enrolled"), r.get("qualified"), r.get("primary_enabled"), r.get("pending")))
except Exception as e:
    print("face status: not reachable (%s: %s)" % (type(e).__name__, e))
PY
echo "=== 6 final"
ALLOK=1
for u in linxai-broker linxai-sensor linxai-policy linxai-face; do
  A="$(systemctl is-active "$u")"; E="$(systemctl is-enabled "$u")"
  printf '%s active=%s enabled=%s\n' "$u" "$A" "$E"
  [ "$A" = active ] && [ "$E" = enabled ] || ALLOK=0
done
PAM_AFTER="$(pam_sum)"; echo "/etc/pam.d checksum after:  $PAM_AFTER"
PAMOK=0; [ "$PAM_BEFORE" = "$PAM_AFTER" ] && { PAMOK=1; echo "/etc/pam.d UNCHANGED"; } || echo "WARNING: /etc/pam.d CHANGED"
chown "$OWNER_UID" "$LOG"
echo "ROOT-FINAL DONE $(date -u +%FT%TZ); log $LOG"
if [ "$DEPLOY_RC" = 0 ] && [ "$PROBE_RC" = 0 ] && [ "$LSM_RC" = 0 ] && [ "$ALLOK" = 1 ] && [ "$PAMOK" = 1 ]; then
  RESULT="PASS: deployed $(basename "$H"); broker, sensor, policy, face active and enabled at boot; PAM unchanged; probe check and LSM check exit 0; face primary stays as in face.json; log $LOG"
else
  RESULT="FAIL: deploy=$DEPLOY_RC probe-check=$PROBE_RC lsm-check=$LSM_RC all-four-active-and-enabled=$ALLOK pam-unchanged=$PAMOK; read the lines above; log $LOG"
fi
