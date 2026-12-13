#!/bin/bash
# WSL lab only (root): Mosquitto with password auth and per-user topic ACLs on loopback.
#     sudo bash scripts/lab/wsl/iot-root-prep.sh
# Same as docs/evidence/iot-lab-2026-11-09/lab-scripts/iot-root-prep.sh without the
# hard-coded /home/sabih: the owner is the account that ran sudo.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
OWNER="${SUDO_USER:?run via sudo from the owner account}"
H="$(getent passwd "$OWNER" | cut -d: -f6)/.linxai-iot"
install -d -o "$OWNER" -g "$OWNER" -m 700 "$H" "$H/state"
for u in linxai lab-device; do
  f="$H/$([ "$u" = linxai ] && echo mqtt || echo device).pass"
  [ -f "$f" ] || (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$f")
  chown "$OWNER:$OWNER" "$f"; chmod 600 "$f"
done
rm -f /etc/mosquitto/linxai-lab.passwd
mosquitto_passwd -c -b /etc/mosquitto/linxai-lab.passwd linxai "$(cat "$H/mqtt.pass")"
mosquitto_passwd -b /etc/mosquitto/linxai-lab.passwd lab-device "$(cat "$H/device.pass")"
cat > /etc/mosquitto/linxai-lab.acl <<ACL
user linxai
topic read lab/+/state
topic read lab/humidity
topic write lab/+/set
user lab-device
topic readwrite lab/#
ACL
chown mosquitto:mosquitto /etc/mosquitto/linxai-lab.passwd /etc/mosquitto/linxai-lab.acl
chmod 600 /etc/mosquitto/linxai-lab.passwd /etc/mosquitto/linxai-lab.acl
cat > /etc/mosquitto/conf.d/linxai-lab.conf <<CONF
listener 1883 127.0.0.1
allow_anonymous false
password_file /etc/mosquitto/linxai-lab.passwd
acl_file /etc/mosquitto/linxai-lab.acl
CONF
systemctl restart mosquitto && systemctl is-active mosquitto
