#!/bin/bash
# Read-only status of the deployed lab (works over SSH; root only for the policy status line).
#     bash ~/linxai-lab/<label>/status.sh        or   sudo bash .../status.sh
set -uo pipefail
echo "== kernel $(uname -r); LSMs: $(cat /sys/kernel/security/lsm)"
for u in linxai-broker linxai-sensor linxai-policy linxai-face linxai-core linxai-ebpf; do
  printf '%-16s active=%-9s enabled=%s\n' "$u" "$(systemctl is-active "$u.service" 2>/dev/null)" "$(systemctl is-enabled "$u.service" 2>/dev/null)"
done
ls -l /run/linxai/broker.sock /run/linxai-sensor/events.sock /run/linxai-policy/control.sock 2>&1 | sed 's/^/socket: /'
if [ "$(id -u)" = 0 ]; then
  bpftool prog show 2>/dev/null | grep -cE "kprobe" | sed 's/^/kprobe programs: /'
  bpftool prog show 2>/dev/null | grep -cE "lsm" | sed 's/^/lsm programs: /'
  cd /usr/lib/linxai-trusted && /usr/bin/python3 -I -B -c '
import sys; sys.path.insert(0, "/usr/lib/linxai-trusted")
from security.policy_daemon import PolicyClient
s = PolicyClient().call("status")
print("policy: qualified=%s auto_enabled=%s policies=%d" % (s["qualified"], s["auto_enabled"], len(s["policies"])))
for p in s["policies"][:5]: print("  ", p["state"], p["address"], p["port"], p["id"][:8])
' 2>&1 | sed 's/^/  /'
  journalctl -u linxai-policy.service -b --no-pager 2>/dev/null | grep -E "qualification" | tail -2
fi
