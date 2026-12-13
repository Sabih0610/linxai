#!/bin/bash
# One owner command after a new bundle is copied to the lab VM. It fails SAFE: the new probes are compiled (and the execve
# programs run through the verifier) from a root-owned copy of the bundle's trusted tree FIRST; only if every one passes is
# deploy.sh run. If anything fails nothing is deployed, nothing is restarted and the running services are left as they are.
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/<label>/root-final.sh"
# Order: pre-check -> deploy.sh -> wait -> is-active -> policy qualification line -> sensor journal -> probe compile check ->
# lsm observe check -> enable the three services at boot -> final is-active. Log: <bundle>/runs/root-final.log (owned by the owner).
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

echo "=== 0 pre-check: compile and verify the new probes before deploying anything"
for f in linxai-trusted.tar BUNDLE.json probe-compile-check.sh deploy.sh; do
  [ -f "$H/$f" ] || { echo "PRE-CHECK FAILED: missing $H/$f. NOTHING DEPLOYED; running services untouched."; exit 2; }
done
CHECK="$(mktemp -d /run/linxai-rootfinal.XXXXXX)" || { echo "PRE-CHECK FAILED: no temp dir. NOTHING DEPLOYED."; exit 2; }
chmod 0700 "$CHECK"
trap 'rm -rf "$CHECK"' EXIT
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

echo "=== 1 redeploy"
bash "$H/deploy.sh"; echo "deploy exit=$?"
echo "waiting 20 s"; sleep 20
echo "=== 2 services"
for u in linxai-broker linxai-sensor linxai-policy; do printf '%s ' "$u"; systemctl is-active "$u"; done
journalctl -u linxai-policy --no-pager -n 40 2>/dev/null | grep "kernel qualification" | tail -1
echo "-- sensor journal"; journalctl -u linxai-sensor --no-pager -n 15 2>/dev/null
echo "=== 3 probe compile check (installed tree)"
timeout 300 bash "$H/probe-compile-check.sh"; echo "exit=$?"
echo "=== 4 LSM observe check"
timeout 300 bash "$H/lsm-observe-check.sh"; echo "exit=$?"
echo "=== 5 enable at boot"
systemctl enable linxai-broker linxai-sensor linxai-policy
echo "=== 6 final"
for u in linxai-broker linxai-sensor linxai-policy; do printf '%s active=%s enabled=%s\n' "$u" "$(systemctl is-active "$u")" "$(systemctl is-enabled "$u")"; done
chown "$OWNER_UID" "$LOG"
echo "ROOT-FINAL DONE $(date -u +%FT%TZ); log $LOG"
