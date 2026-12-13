#!/bin/bash
# Minimal graphical session for the lab VM, so the LINxAI desktop window can be shown on the VM's own screen.
# OWNER runs it with sudo:
#     ssh -t -p 2222 linxai@127.0.0.1 "sudo bash ~/linxai-lab/face-2026-12-14/desktop-root-setup.sh"
# It installs (apt, no recommended extras): the X server, a bare window manager (openbox), a graphical polkit
# password prompt (lxpolkit), a terminal, one font and the libraries Qt needs. NO display manager: nothing graphical
# starts at boot; the owner starts it by hand on tty1 with start-desktop.sh. It also starts the face service and
# enables it at boot. It does not touch PAM, sudoers, the firewall, the network, or the broker/sensor/policy units.
# Undo: sudo apt-get remove --purge $(cat <run folder>/installed-now.txt) ; sudo systemctl disable --now linxai-face
set -uo pipefail
RESULT="FAIL (not finished)"
trap 'echo; echo "RESULT: $RESULT"' EXIT
die() { RESULT="FAIL: $*"; echo "$*"; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo (nothing was changed)"
OWNER_UID="${SUDO_UID:-}"
[ -n "$OWNER_UID" ] && [ "$OWNER_UID" -gt 0 ] 2>/dev/null || die "run via sudo from the owner account; nothing was changed"
OWNER_HOME="$(getent passwd "$OWNER_UID" | cut -d: -f6)"
RUN="$OWNER_HOME/linxai-lab/face-2026-12-14/runs/desktop-setup-$(date +%Y%m%d-%H%M%S)"
install -d -o "$OWNER_UID" -m 0700 "$RUN"
exec > >(tee -a "$RUN/transcript.txt") 2>&1
PACKAGES="xserver-xorg-core xserver-xorg-input-libinput xinit x11-xserver-utils openbox lxpolkit xterm fonts-dejavu-core
libgl1 libegl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0
libxcb-shape0 libxcb-xinerama0 libxcb-xkb1 libxcb-randr0 libxcb-xfixes0 libfontconfig1 libdbus-1-3"
pam_sum() { find /etc/pam.d -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1; }
units() { for u in linxai-broker linxai-sensor linxai-policy linxai-face; do echo "$u active=$(systemctl is-active $u) enabled=$(systemctl is-enabled $u 2>&1)"; done; }

echo "=== 1 before"
PAM_BEFORE="$(pam_sum)"; echo "/etc/pam.d checksum: $PAM_BEFORE"
echo "boot target: $(systemctl get-default)"; units
dpkg-query -W -f '${Package}\n' | sort > "$RUN/packages-before.txt"
free -m | sed -n 2p; df -h / | tail -1

echo; echo "=== 2 install (this can take a few minutes)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q 2>&1 | tail -2
# shellcheck disable=SC2086
nice -n 10 apt-get install -y -q --no-install-recommends $PACKAGES 2>&1 | tail -15
[ "${PIPESTATUS[0]}" = 0 ] || die "apt-get install failed (above). Packages already installed stay; see packages-before.txt."
dpkg-query -W -f '${Package}\n' | sort > "$RUN/packages-after.txt"
comm -13 "$RUN/packages-before.txt" "$RUN/packages-after.txt" > "$RUN/installed-now.txt"
echo "newly installed packages: $(wc -l < "$RUN/installed-now.txt") (list: $RUN/installed-now.txt)"
if grep -q -E '^(gdm3|lightdm|sddm|xdm|lxdm)$' "$RUN/installed-now.txt"; then echo "WARNING: a display manager was installed"; fi

echo; echo "=== 3 face service: start now and at boot (face as the first method stays as it is in /etc/linxai/face.json)"
if [ -f /etc/systemd/system/linxai-face.service ]; then systemctl enable --now linxai-face.service 2>&1 | tail -1; else echo "face unit not installed; skipped"; fi

echo; echo "=== 4 after"
for c in /usr/bin/Xorg /usr/bin/startx /usr/bin/openbox /usr/bin/lxpolkit /usr/bin/xterm; do [ -x "$c" ] && echo "ok $c" || echo "MISSING $c"; done
echo "boot target: $(systemctl get-default)"; units
PAM_AFTER="$(pam_sum)"; echo "/etc/pam.d checksum: $PAM_AFTER"
free -m | sed -n 2p; df -h / | tail -1
chown -R "$OWNER_UID" "$RUN"
if [ "$PAM_BEFORE" != "$PAM_AFTER" ]; then RESULT="FAIL: /etc/pam.d changed; tell Claude before going on"
elif [ -x /usr/bin/Xorg ] && [ -x /usr/bin/startx ] && [ -x /usr/bin/openbox ] && [ -x /usr/bin/lxpolkit ]; then RESULT="PASS: graphical session installed (not started at boot); PAM unchanged; run folder $RUN"
else RESULT="FAIL: something is missing (above)"; fi
