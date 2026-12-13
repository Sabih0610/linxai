#!/bin/bash
# modules/install-voice.sh: RETIRED on 11 December 2026 (audit CP-12).
# The June version of this script ran apt-get, pip3 --break-system-packages and systemctl
# as root and edited /etc/linxai. It now changes nothing: it prints where the supported
# installation lives and fails, so nothing that still calls it can believe it worked.

echo "modules/install-voice.sh is retired and installs nothing." >&2
echo "Voice is part of the ordinary-user application install: sh install.sh (never with sudo)." >&2
echo "See docs/INSTALLATION.md." >&2
exit 1
