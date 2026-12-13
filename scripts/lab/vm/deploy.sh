#!/bin/bash
# Deploy THIS bundle folder to the isolated LINxAI lab VM (never a production host).
#     sudo bash ~/linxai-lab/<label>/deploy.sh
# Replaces deploy-broker.sh + deploy-sensor.sh + the install half of gate-e-2-qualify.sh from
# docs/evidence/vm-lab-2026-11-08/lab-scripts, which always used older tar names.
# Installs the trusted code, polkit policy, broker/sensor/policy units and the lab fixture,
# extracts the matching source tree to ./src for the acceptance runners, and (re)starts the
# daemons. Nothing is enabled at boot. The policy daemon qualifies the kernel by itself.
# Undo: sudo bash uninstall.sh [--purge]
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
OWNER_UID="${SUDO_UID:?run via sudo from the owner account}"
[ "$OWNER_UID" -gt 0 ] || { echo "owner must be an ordinary user"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
# Root installs from this folder, so nobody but the owner (or root) may be able to change it
# between the hash check and the install. scp -r from Windows creates it mode 0707.
for d in "$HERE" "$(dirname "$HERE")" "$HERE"/*.tar "$HERE"/*.sh "$HERE"/BUNDLE.json; do
  read -r mode uid < <(stat -c '%a %u' "$d")
  if [ "$uid" != "$OWNER_UID" ] && [ "$uid" != 0 ]; then echo "$d is not owned by uid $OWNER_UID"; exit 1; fi
  if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then echo "$d is group/world-writable; run: chmod go-w '$d'"; exit 1; fi
done
for f in linxai-trusted.tar linxai-src.tar BUNDLE.json; do
  [ -f "$HERE/$f" ] || { echo "missing $HERE/$f (build with scripts/lab/build_lab_bundle.py)"; exit 1; }
done
echo "== bundle: $(python3 -I -c 'import json,sys; b=json.load(open(sys.argv[1])); print(b["label"], "commit", b["commit"][:12], "dirty" if b["dirty"] else "clean")' "$HERE/BUNDLE.json")"

python3 -I - "$HERE" <<'PY'
import hashlib, json, pathlib, sys
here = pathlib.Path(sys.argv[1])
bundle = json.loads((here / "BUNDLE.json").read_text())
for name, digest in bundle["files"].items():
    if hashlib.sha256((here / name).read_bytes()).hexdigest() != digest:
        sys.exit("BUNDLE.json mismatch: " + name)
print("bundle files verified:", len(bundle["files"]))
PY

if [ ! -x /usr/bin/pkcheck ] || [ ! -x /usr/bin/pkttyagent ]; then
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq polkitd pkexec
fi
for c in /usr/bin/python3 /usr/bin/pkcheck /usr/bin/pkttyagent /usr/bin/systemctl /usr/bin/ss; do
  [ -x "$c" ] || { echo "missing $c"; exit 1; }
done
/usr/bin/python3 -I -c "import bcc" || { echo "OS BCC (python3-bpfcc) missing"; exit 1; }
[ -d "/lib/modules/$(uname -r)/build" ] || { echo "missing kernel headers for $(uname -r)"; exit 1; }
case ",$(cat /sys/kernel/security/lsm)," in *,bpf,*) ;; *) echo "WARNING: bpf LSM not active; responses stay refused (gate-e-1 + reboot)";; esac

STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
tar -xf "$HERE/linxai-trusted.tar" -C "$STAGE" --no-same-owner
python3 -I - "$STAGE" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / "usr/share/doc/linxai/broker-manifest.json").read_text())
for name, digest in manifest.items():
    if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
        sys.exit("manifest mismatch: " + name)
print("trusted manifest verified:", len(manifest), "files")
PY

# Legacy June daemons attach their own probes and auto-kill; they were disabled on 6 Dec 2026.
for u in linxai-core.service linxai-ebpf.service; do
  systemctl is-active --quiet "$u" && systemctl stop "$u" && echo "stopped legacy $u"
done
systemctl stop linxai-policy.service linxai-sensor.service linxai-broker.service 2>/dev/null || true

rm -rf /usr/lib/linxai-trusted
cp -r "$STAGE/usr/lib/linxai-trusted" /usr/lib/linxai-trusted
chown -R root:root /usr/lib/linxai-trusted
find /usr/lib/linxai-trusted -type d -exec chmod 0755 {} +
find /usr/lib/linxai-trusted -type f -exec chmod 0644 {} +
install -o root -g root -m 0644 "$STAGE/usr/share/polkit-1/actions/org.linxai.service.policy" /usr/share/polkit-1/actions/
for unit in linxai-broker linxai-sensor linxai-policy; do
  install -o root -g root -m 0644 "$STAGE/usr/lib/systemd/system/$unit.service" "/etc/systemd/system/$unit.service"
done
install -d -o root -g root -m 0755 /etc/linxai
[ -f /etc/linxai/broker.json ] || printf '{"owner_uid":%s,"services":["linxai-lab-acceptance.service"]}\n' "$OWNER_UID" > /etc/linxai/broker.json
[ -f /etc/linxai/response.json ] || printf '{"owner_uid":%s,"targets":[{"address":"127.0.0.1","port":4444}],"max_duration":300,"max_active":16,"auto_enabled":false}\n' "$OWNER_UID" > /etc/linxai/response.json
chown root:root /etc/linxai/broker.json /etc/linxai/response.json
chmod 0644 /etc/linxai/broker.json /etc/linxai/response.json
cat > /etc/systemd/system/linxai-lab-acceptance.service <<'UNIT'
[Unit]
Description=LINxAI harmless broker acceptance fixture
[Service]
Type=simple
ExecStart=/usr/bin/sleep infinity
DynamicUser=yes
UNIT

# Source tree for the acceptance runners, owned by the owner, matching the trusted code.
rm -rf "$HERE/src"; install -d -o "$OWNER_UID" -m 0700 "$HERE/src"
tar -xf "$HERE/linxai-src.tar" -C "$HERE/src" --no-same-owner
chown -R "$OWNER_UID" "$HERE/src"
install -d -o "$OWNER_UID" -m 0700 "$HERE/runs"

systemctl daemon-reload
systemctl start linxai-broker.service linxai-sensor.service
echo "waiting for probe compilation/attachment..."
for i in $(seq 1 90); do [ -S /run/linxai-sensor/events.sock ] && break; sleep 1; done
systemctl start linxai-policy.service
for i in $(seq 1 90); do [ -S /run/linxai-policy/control.sock ] && break; sleep 1; done
sleep 3
bash "$HERE/status.sh" || true
echo "DEPLOYED $(basename "$HERE") for owner uid $OWNER_UID. Not enabled at boot."
