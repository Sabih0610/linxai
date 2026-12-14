#!/bin/bash
# Root diagnostic for the INBOUND connection hook (security/enforce_ingress.c), in OBSERVE-ONLY mode.
# Run ONCE by the owner, with sudo, on the lab VM (kernel 6.8.0-155, BPF LSM active):
#     sudo bash ~/linxai-lab/<label>/ingress-observe-check.sh [path-to-enforce_ingress.c]
#
# It compiles the program with -DLINXAI_INGRESS_OBSERVE_ONLY=1 and loads it in THIS process only. In that mode the
# hook counts what it WOULD drop and always allows the connection, so nothing can be blocked, locked out or left
# behind: not your SSH session, not the policy daemon. It uses only new loopback sockets (127.0.0.0/8 addresses) and
# does not touch sshd, PAM, the firewall, any unit, the outbound blocker (enforce.c) or VM settings. The program is
# detached when the process exits. What it checks, in order:
#   1. prerequisites: bpf in the LSM list, BTF, kernel headers for BCC;
#   2. compile + load + attach of enforce_ingress.c (the verifier's message is shown if it refuses);
#   3. the hook MATCHES a blocked {source, local port} on a plain IPv4 listener (counter rises, connection still succeeds);
#   4. the hook ALSO matches on a dual-stack listener on [::] (how ssh.socket listens: an IPv4 SYN arrives on an AF_INET6
#      socket) -- the main doubt about this program;
#   5. near matches do not count (other source, other port, an entry that has expired, an IPv6 connection);
#   6. the system keeps working with the program attached.
# Prints PASS or FAIL per case and a RESULT line; exit status 0 only when every case passed.
# First owner run on the lab VM (kernel 6.8.0-155): RESULT PASS, see docs/evidence/autoblock-2026-12-15/RESULTS.md. A FAIL on another
# kernel is a useful finding; the output is what to send back.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo (id -u must be 0)"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${1:-}"
if [ -z "$SRC" ]; then
  for c in "$HERE/../../../security/enforce_ingress.c" "$HERE/src/security/enforce_ingress.c" /usr/lib/linxai-trusted/security/enforce_ingress.c; do
    [ -f "$c" ] && { SRC="$c"; break; }
  done
fi
[ -f "$SRC" ] || { echo "enforce_ingress.c not found; pass its path as the first argument"; exit 1; }
echo "program: $SRC; kernel $(uname -r); sha256 $(sha256sum "$SRC" | cut -d' ' -f1)"

echo "--- prerequisites"
if tr ',' '\n' < /sys/kernel/security/lsm | grep -qx bpf; then echo "PASS bpf is in /sys/kernel/security/lsm ($(cat /sys/kernel/security/lsm))"
else echo "FAIL bpf is not in the active LSM list: $(cat /sys/kernel/security/lsm)"; fi
if [ -r /sys/kernel/btf/vmlinux ]; then echo "PASS BTF present (/sys/kernel/btf/vmlinux)"; else echo "FAIL no BTF"; fi
if [ -d "/lib/modules/$(uname -r)/build" ]; then echo "PASS kernel headers present for BCC"; else echo "FAIL no /lib/modules/$(uname -r)/build (the linux-headers package for this kernel is missing)"; fi
if grep -qw bpf_lsm_inet_conn_request /proc/kallsyms 2>/dev/null; then echo "PASS kernel symbol bpf_lsm_inet_conn_request exists"
else echo "FAIL kernel symbol bpf_lsm_inet_conn_request not found in /proc/kallsyms (the LSM hook cannot be attached)"; fi

/usr/bin/python3 -I - "$SRC" <<'PY'
import ctypes, socket, struct, subprocess, sys, time

status = {"fail": 0}
def verdict(ok, name, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" - " + detail if detail else ""))
    if not ok:
        status["fail"] += 1

text = open(sys.argv[1]).read()
try:
    from bcc import BPF
except Exception as exc:
    verdict(False, "import bcc", f"{type(exc).__name__}: {exc}")
    print("RESULT: FAIL (cannot continue)")
    sys.exit(1)

print("--- compile + load + attach (observe-only)")
try:
    b = BPF(text=text, cflags=["-DLINXAI_INGRESS_OBSERVE_ONLY=1"])
    verdict(True, "compile, load and attach enforce_ingress.c in observe-only mode")
except Exception as exc:
    verdict(False, "compile, load and attach enforce_ingress.c", f"{type(exc).__name__}: {str(exc)[:600]}")
    for label in ("compiler_text", "verifier_tail"):
        if getattr(exc, label, ""):
            print(f"     {label}: {getattr(exc, label)}")
    print("RESULT: FAIL (the program did not load; nothing else was run)")
    sys.exit(1)
blocks, denied = b["iblocks"], b["idenied"]

def key(address, port):
    return blocks.Key(struct.unpack("=I", socket.inet_aton(address))[0], port, 0)

def put(address, port, expires_ns):
    blocks[key(address, port)] = blocks.Leaf(expires_ns, 1)

def hits(address, port):
    try:
        return denied[key(address, port)].value
    except KeyError:
        return 0

def boot_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)

def connect(source, family, listen_port, host):
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.settimeout(2.5)
        s.bind((source, 0))
        s.connect((host, listen_port))
        return True
    except OSError:
        return False
    finally:
        s.close()

def listener(family, host, dual=False):
    s = socket.socket(family, socket.SOCK_STREAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0 if dual else 1)
    s.bind((host, 0))
    s.listen(16)
    return s, s.getsockname()[1]

keep = []
try:
    print("--- plain IPv4 listener on 127.0.0.1 (the hook reads the address from the SYN's IPv4 header)")
    plain, port = listener(socket.AF_INET, "127.0.0.1"); keep.append(plain)
    verdict(connect("127.0.0.2", socket.AF_INET, port, "127.0.0.1") and hits("127.0.0.2", port) == 0,
            "baseline: no entry, the connection succeeds and nothing is counted")
    put("127.0.0.2", port, boot_ns() + 60_000_000_000)
    ok = connect("127.0.0.2", socket.AF_INET, port, "127.0.0.1")
    verdict(ok, "observe-only: a matching entry still lets the connection through")
    verdict(hits("127.0.0.2", port) >= 1, "the hook matched {127.0.0.2, local port} (would deny)", f"counter {hits('127.0.0.2', port)}")
    before = hits("127.0.0.2", port)
    connect("127.0.0.3", socket.AF_INET, port, "127.0.0.1")
    verdict(hits("127.0.0.3", port) == 0 and hits("127.0.0.2", port) == before, "another source address is not counted")
    put("127.0.0.2", port + 1, boot_ns() + 60_000_000_000)
    other, other_port = listener(socket.AF_INET, "127.0.0.1"); keep.append(other)
    connect("127.0.0.2", socket.AF_INET, other_port, "127.0.0.1")
    verdict(hits("127.0.0.2", other_port) == 0, "the same source on another local port is not counted (the key includes the port)")
    del blocks[key("127.0.0.2", port)]
    put("127.0.0.2", port, 1)                                  # an expiry in the far past
    connect("127.0.0.2", socket.AF_INET, port, "127.0.0.1")
    verdict(hits("127.0.0.2", port) == before, "an expired entry is not counted (the hook checks the expiry itself)")
    print("--- dual-stack listener on [::] (an IPv4 SYN reaches an AF_INET6 socket, as with ssh.socket)")
    try:
        dual, dual_port = listener(socket.AF_INET6, "::", dual=True); keep.append(dual)
    except OSError as exc:
        verdict(False, "open a dual-stack listener", str(exc))
    else:
        put("127.0.0.2", dual_port, boot_ns() + 60_000_000_000)
        ok = connect("127.0.0.2", socket.AF_INET, dual_port, "127.0.0.1")
        verdict(ok, "the connection to the dual-stack listener succeeds in observe-only mode")
        verdict(hits("127.0.0.2", dual_port) >= 1, "the hook matched an IPv4 SYN that reached the dual-stack listener",
                f"counter {hits('127.0.0.2', dual_port)}; if 0 the hook does not see these SYNs and the design must change")
    print("--- IPv6 and system health")
    six, six_port = listener(socket.AF_INET6, "::1"); keep.append(six)
    verdict(connect("::1", socket.AF_INET6, six_port, "::1") and not [k for k in denied.keys() if k.port == six_port],
            "an IPv6 connection passes and is not counted (IPv4 only in this milestone)")
    verdict(subprocess.run(["/bin/true"]).returncode == 0, "the system keeps working with the program attached")
finally:
    for s in keep:
        s.close()
    try:
        for k in list(blocks.keys()):
            del blocks[k]
    except Exception:
        pass
    b.cleanup()
print("RESULT:", "FAIL" if status["fail"] else "PASS", f"({status['fail']} failing check(s))")
sys.exit(1 if status["fail"] else 0)
PY
RC=$?
echo "--- done (exit $RC); the program was detached with the process; nothing was installed or changed"
exit $RC
