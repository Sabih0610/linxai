#!/bin/bash
# WSL lab only (root): put ethernet-1/1 on srl1 in a known state and hand the lab key to the owner.
#     sudo bash scripts/lab/wsl/netconf-root-prep.sh
# Same as docs/evidence/netconf-lab-2026-11-09/lab-scripts/lab-root-prep.sh without the
# hard-coded /home/sabih: the owner is the account that ran sudo.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
OWNER="${SUDO_USER:?run via sudo from the owner account}"
HOME_DIR="$(getent passwd "$OWNER" | cut -d: -f6)"
[ -f /root/linxai-netlab/id_ed25519 ] || { echo "missing /root/linxai-netlab/id_ed25519 (srl-up.sh)"; exit 1; }
printf 'enter candidate\nset / interface ethernet-1/1 admin-state disable\ncommit now\n' > /tmp/srl-if.cfg
docker cp /tmp/srl-if.cfg srl1:/tmp/srl-if.cfg
timeout 60 docker exec -i srl1 sudo sr_cli -ed < /tmp/srl-if.cfg | tail -1
install -d -o "$OWNER" -g "$OWNER" -m 700 "$HOME_DIR/.linxai-netlab" "$HOME_DIR/.linxai-netlab/state"
install -o "$OWNER" -g "$OWNER" -m 600 /root/linxai-netlab/id_ed25519 "$HOME_DIR/.linxai-netlab/id_ed25519"
echo "netconf lab prepared for $OWNER"
