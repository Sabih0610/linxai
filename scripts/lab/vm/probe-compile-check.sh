#!/bin/bash
# Compile each eBPF probe (incl. the optional LSM probes), current and baseline variant, as root, and print the result and the
# compiler's error text. Loads nothing into the kernel for execve/openat beyond what BCC does
# while compiling (map creation); it attaches no probe. Read-only otherwise.
#     sudo bash ~/linxai-lab/<label>/src/scripts/lab/vm/probe-compile-check.sh [probe-dir]
# With LINXAI_CHECK_LOAD=1 the current execve probe's two programs are also LOADED (verifier run, nothing attached, freed
# when the process exits). root-final.sh sets it so a probe the verifier refuses is found before anything is deployed.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DIR="${1:-$HERE/../../../ebpf/probes}"
[ -d "$DIR" ] || DIR=/usr/lib/linxai-trusted/ebpf/probes
echo "probes: $DIR; kernel $(uname -r)"
/usr/bin/python3 -I - "$DIR" <<'PY'
import os, sys
from bcc import BPF
rc = 0
for name in ("execve", "connect", "openat", "lsm", "lsm_open", "lsm_rename", "lsm_inode", "inode_attempt"):
    text = open(os.path.join(sys.argv[1], name + ".c")).read()
    for label, flags in (("current", []), ("baseline", ["-DLINXAI_BASELINE=1"])):
        try:
            BPF(text=text, cflags=flags)
            print(f"{name:8} {label:9} OK")
            if name == "execve" and label == "current" and os.environ.get("LINXAI_CHECK_LOAD") == "1":
                probe = BPF(text=text, cflags=flags)
                for func in ("trace_execve", "trace_execveat"):
                    probe.load_func(func, BPF.KPROBE)
                    print(f"{name:8} {func:14} verifier OK (loaded, not attached)")
        except Exception as exc:
            rc = 1
            print(f"{name:8} {label:9} FAIL {type(exc).__name__}: {str(exc)[:300]}")
sys.exit(rc)
PY
