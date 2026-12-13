#!/bin/bash
# modules/install-security.sh: RETIRED on 11 December 2026 (audit CP-12).
# The June version of this script ran apt-get, pip3 --break-system-packages and systemctl
# as root and edited /etc/linxai. It now changes nothing: it prints where the supported
# installation lives and fails, so nothing that still calls it can believe it worked.

echo "modules/install-security.sh is retired and installs nothing." >&2
echo "The root security components are installed by: sudo /usr/bin/python3 -I scripts/install_system.py install (the owner runs it)." >&2
echo "See docs/INSTALLATION.md." >&2
exit 1
