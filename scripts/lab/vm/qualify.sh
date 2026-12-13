#!/bin/bash
# Gate E: ask the running policy daemon for a fresh real-kernel qualification and save it.
#     sudo bash ~/linxai-lab/<label>/qualify.sh
# The daemon already qualifies once per boot at start; this records the evidence file.
# Cases: scoped deny; IPv6 IPv4-mapped, MPTCP and TCP Fast Open denies (or not_applicable
# when the kernel lacks that path); uid/port/address/UDP near-matches; revoke; expiry.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
OWNER_UID="${SUDO_UID:?run via sudo from the owner account}"
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -S /run/linxai-policy/control.sock ] || { echo "policy daemon not running (deploy.sh)"; exit 1; }
install -d -o "$OWNER_UID" -m 0700 "$HERE/runs"
out="$HERE/runs/gate-e-qualify-$(date +%Y%m%d-%H%M%S).json"
cd "$HERE/src"
LINXAI_TEST_KERNEL=1 /usr/bin/python3 -I -B scripts/accept_policy.py > "$out" 2> "$out.err"
rc=$?
chown "$OWNER_UID" "$out" "$out.err"
cat "$out"; tail -3 "$out.err"
echo "== Gate E qualification exit code: $rc (0 = PASS); evidence: $out"
exit $rc
