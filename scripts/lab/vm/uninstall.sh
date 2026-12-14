#!/bin/bash
# Remove everything deploy.sh installed from the lab VM.
#     sudo bash ~/linxai-lab/<label>/uninstall.sh            keeps root state (audit, evidence)
#     sudo bash ~/linxai-lab/<label>/uninstall.sh --purge    also deletes /var/lib/linxai-*
# The old uninstall-broker.sh/uninstall-sensor.sh left the policy and face units and configs.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
for u in linxai-policy linxai-sensor linxai-broker linxai-face linxai-lab-acceptance; do
  systemctl disable --now "$u.service" 2>/dev/null || true
  rm -f "/etc/systemd/system/$u.service"
done
rm -f /usr/share/polkit-1/actions/org.linxai.service.policy
rm -f /etc/linxai/broker.json /etc/linxai/response.json /etc/linxai/face.json /etc/linxai/autopolicy.json /etc/linxai/autopolicy.json.new /etc/linxai/autopolicy.off
rm -rf /usr/lib/linxai-trusted
if [ "${1:-}" = "--purge" ]; then
  rm -rf /var/lib/linxai-broker /var/lib/linxai-sensor /var/lib/linxai-policy /var/lib/linxai-face
fi
systemctl daemon-reload
echo "removed$( [ "${1:-}" = "--purge" ] && echo ' (state purged)'). /etc/linxai/config.yaml and servers.yaml (legacy) were left in place."
