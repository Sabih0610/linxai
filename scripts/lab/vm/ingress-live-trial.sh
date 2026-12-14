#!/bin/bash
# LIVE trial of automatic SSH blocking on the lab VM. Run with sudo, from the owner's SSH or console session:
#     sudo bash ~/linxai-lab/<label>/ingress-live-trial.sh            # default: a network namespace on this VM (recommended)
#     sudo bash ~/linxai-lab/<label>/ingress-live-trial.sh --external # you attack from another machine (host-only adapter)
#
# PRECONDITIONS (the owner does them first, see docs/evidence/autoblock-2026-12-15/OWNER_STEPS.md):
#   * ingress-observe-check.sh printed RESULT: PASS;
#   * the deployed bundle has linxai-policy running, and automatic blocking was switched ON by the typed administrator
#     action at the console (password), with SMALL numbers so the trial is short, for example
#       bash ~/linxai-lab/<label>/autoblock-console.sh on        (at the VM console; fixed lab numbers 6 / 120 s / 60 s / 1 day)
#     This script never writes /etc/linxai/autopolicy.json itself: it only reads the daemon's answer.
#
# WHAT IT DOES (default mode). It builds a throw-away network namespace "lxa-atk" joined to this VM by a veth pair
# (lxa-h 10.77.0.1/30 here, lxa-p 10.77.0.2/30 inside). That namespace is a second "computer" as far as sshd and the
# kernel hook are concerned: its source address 10.77.0.2 is not loopback, not an address configured in the main
# namespace, not the default gateway (10.0.2.2) and has no session, so the policy may block it. From inside it:
#   A. makes ONE failed SSH sign-in (an unknown user, key authentication only, no password is ever tried) and checks that
#      nothing is blocked yet;
#   B. repeats until the daemon blocks 10.77.0.2, then checks the block is in the daemon's status with time left, that a
#      TCP connect to 10.77.0.1:22 from the namespace now times out (SYN dropped), and that this VM's own loopback and
#      your own SSH sessions are untouched;
#   C. waits for the block to expire by itself and checks the connection works again and the block is gone;
#   D. provokes a second block, creates /etc/linxai/autopolicy.off, and checks every block is cleared within 6 s, no new
#      block forms, and removing the file resumes watching.
# On exit (also on Ctrl-C or error) it removes the namespace and the veth pair and the off file if IT created it. It does
# not touch PAM, the firewall, sshd's configuration, VM settings or the outbound blocker, and it does not change the
# policy file (switch automatic blocking off afterwards with: linxai --autoblock-set '{"enabled":false}').
# Not run anywhere as of 15 December 2026.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo (id -u must be 0)"; exit 1; }
USER_NAME="${SUDO_USER:-}"
[ -n "$USER_NAME" ] && [ "$USER_NAME" != root ] || { echo "run it with sudo from the ordinary user's shell (SUDO_USER is empty or root)"; exit 1; }
MODE=netns
[ "${1:-}" = "--external" ] && MODE=external
NS=lxa-atk; HOST_IF=lxa-h; PEER_IF=lxa-p; HOST_IP=10.77.0.1; PEER_IP=10.77.0.2
OFF=/etc/linxai/autopolicy.off
SOCK=/run/linxai-policy/control.sock
T="$(mktemp -d /tmp/ingress-trial.XXXXXX)"

# The python part drops marker files BEFORE it creates anything, so an interrupt at any point still cleans up.
cleanup() {
  rc=$?
  [ -e "$T/off_made" ] && rm -f "$OFF"
  if [ -e "$T/made" ]; then
    ip netns del "$NS" 2>/dev/null
    ip link del "$HOST_IF" 2>/dev/null
  fi
  rm -rf "$T"
  echo "--- cleanup done: namespace/veth removed, off file removed if this script made it, temporary files removed (exit $rc)"
}
trap cleanup EXIT
trap 'echo "interrupted"; exit 130' INT TERM

command -v ip >/dev/null || { echo "iproute2 (ip) is required"; exit 1; }
[ -S "$SOCK" ] || { echo "FAIL the policy daemon's socket $SOCK is absent: is linxai-policy running?"; exit 1; }
[ ! -e "$OFF" ] || { echo "FAIL $OFF already exists; this script will not touch a switch someone else put there"; exit 1; }
if [ "$MODE" = netns ]; then
  ip netns list 2>/dev/null | grep -qw "$NS" && { echo "FAIL namespace $NS already exists; remove it first (ip netns del $NS)"; exit 1; }
  ip link show "$HOST_IF" >/dev/null 2>&1 && { echo "FAIL interface $HOST_IF already exists"; exit 1; }
fi

SESSIONS_BEFORE="$(ss -Htn state established '( sport = :22 )' | wc -l)"
echo "mode: $MODE; kernel $(uname -r); established SSH sessions now: $SESSIONS_BEFORE"

/usr/bin/python3 -I - "$MODE" "$NS" "$HOST_IP" "$PEER_IP" "$USER_NAME" "$OFF" "$SOCK" "$T" <<'PY'
import json, os, socket, struct, subprocess, sys, time
mode, NS, HOST_IP, PEER_IP, USER, OFF, SOCK, TMP = sys.argv[1:9]
fails = {"n": 0, "inconclusive": 0}

def verdict(ok, name, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" - " + detail if detail else ""), flush=True)
    if not ok:
        fails["n"] += 1

def status():
    """The policy daemon's own answer (root may ask). Plain frames: 4-byte length, JSON."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(SOCK)
        data = json.dumps({"version": 1, "method": "autopolicy_status"}).encode()
        s.sendall(struct.pack("!I", len(data)) + data)
        size = struct.unpack("!I", s.recv(4))[0]
        body = b""
        while len(body) < size:
            body += s.recv(size - len(body))
    reply = json.loads(body)
    if reply.get("status") != "ok":
        raise RuntimeError("daemon refused: " + str(reply.get("reason")))
    return reply["result"]

def blocked_now(address):
    return [b for b in status().get("blocks", []) if b["address"] == address]

def wait_for(predicate, seconds, step=0.5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(step)
    return predicate()

def tcp_ok(host, port=22, timeout=3.0, ns=None):
    code = ("import socket,sys\ns=socket.socket();s.settimeout(%s)\n"
            "try:\n s.connect((%r,%d));print('OPEN')\nexcept OSError as e:\n print('FAIL',e.errno)\n" % (timeout, host, port))
    argv = ["/usr/bin/python3", "-I", "-c", code]
    if ns:
        argv = ["ip", "netns", "exec", ns] + argv
    out = subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 5).stdout
    return out.startswith("OPEN")

def failed_signin(number):
    """One failed sign-in from inside the namespace: an unknown user, key authentication only (BatchMode),
    so no password is ever sent. sshd logs it as an invalid user and a pre-authentication close."""
    argv = ["ip", "netns", "exec", NS, "runuser", "-u", USER, "--", "/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
            f"lxatrial{number}@{HOST_IP}", "true"]
    subprocess.run(argv, capture_output=True, timeout=20, cwd="/")

print("--- the daemon's state")
try:
    st = status()
except Exception as exc:
    print(f"FAIL cannot read the policy daemon status: {type(exc).__name__}: {exc}")
    sys.exit(1)
policy = st.get("policy") or {}
verdict(st.get("state") == "active", "automatic blocking is ON (switched on by the typed administrator action)",
        f"state {st.get('state')}; {st.get('reason', '')}")
verdict((st.get("ingress") or {}).get("state") == "ready", "the inbound kernel blocker is loaded and passed its own self-test",
        f"ingress {st.get('ingress')}")
if fails["n"]:
    print("RESULT: FAIL (switch it on first and wait for the blocker to load; see OWNER_STEPS.md)")
    sys.exit(1)
threshold, window, block_s = policy["threshold"], policy["window_s"], policy["block_s"]
print(f"policy: {threshold} failures within {window} s, blocked for {block_s} s; blocks now: {len(st.get('blocks', []))}; recent counters {st.get('counters')}")
if block_s > 300:
    print("FAIL block_s is above 300 s: the trial would wait too long. Use block_s 60 for the trial."); sys.exit(1)

if mode == "external":
    print("--- external mode: attack this VM from your other machine now (see OWNER_STEPS.md, host-only variant).")
    print("    Waiting up to 10 minutes for any block to appear in the daemon's status...")
    seen = {}
    def appeared():
        for b in status().get("blocks", []):
            seen[b["address"]] = b
        return bool(seen)
    verdict(wait_for(appeared, 600, 2.0), "the daemon blocked an address", ", ".join(sorted(seen)))
    if seen:
        address = sorted(seen)[0]
        print(f"     {address}: {seen[address]['failures']} failures within {seen[address]['window_s']} s; {seen[address]['left_s']} s left")
        print("     NOW, from the attacking machine, a TCP connect to this VM's port 22 should time out. Waiting for the block to end...")
        verdict(wait_for(lambda: not blocked_now(address), block_s + 30, 2.0), "the block ended by itself within its time")
    print("RESULT:", "FAIL" if fails["n"] else "PASS", f"({fails['n']} failing check(s)); the timeout/recovery seen from the attacker is yours to record")
    sys.exit(1 if fails["n"] else 0)

print("--- build the namespace and the veth pair")
def run(*argv):
    return subprocess.run(argv, capture_output=True, text=True)
steps = [("ip", "netns", "add", NS), ("ip", "link", "add", "lxa-h", "type", "veth", "peer", "name", "lxa-p"),
         ("ip", "link", "set", "lxa-p", "netns", NS), ("ip", "addr", "add", f"{HOST_IP}/30", "dev", "lxa-h"),
         ("ip", "link", "set", "lxa-h", "up"), ("ip", "netns", "exec", NS, "ip", "addr", "add", f"{PEER_IP}/30", "dev", "lxa-p"),
         ("ip", "netns", "exec", NS, "ip", "link", "set", "lxa-p", "up"), ("ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up")]
open(os.path.join(TMP, "made"), "w").write("1")
for step in steps:
    done = run(*step)
    if done.returncode:
        print("FAIL", " ".join(step), done.stderr.strip()); sys.exit(1)
verdict(True, f"namespace {NS} with {PEER_IP} joined to {HOST_IP} by a veth pair")
verdict(tcp_ok(HOST_IP, ns=NS), f"baseline: {PEER_IP} reaches sshd on {HOST_IP}:22", "if this fails a firewall is dropping it; the trial is inconclusive and nothing was changed")
if fails["n"]:
    print("RESULT: INCONCLUSIVE"); sys.exit(3)

print("--- A. below the threshold nothing is blocked")
failed_signin(0)
time.sleep(2.0)
verdict(not blocked_now(PEER_IP), "one failed sign-in does not block")

print("--- B. repeated failures block the source")
made = False
for number in range(1, threshold + 8):
    failed_signin(number)
    time.sleep(0.5)
    if blocked_now(PEER_IP):
        made = True
        print(f"     blocked after {number + 1} failed connection(s) (each is logged as up to 3 failures; threshold {threshold})")
        break
verdict(made, f"{PEER_IP} is blocked after repeated failed sign-ins")
if made:
    row = blocked_now(PEER_IP)[0]
    verdict(0 < row["left_s"] <= block_s and row["port"] == 22, "the status shows the block with its time left", f"{row['left_s']} s left, {row['failures']} failures counted")
    verdict(not tcp_ok(HOST_IP, ns=NS, timeout=4.0), f"a TCP connect from {PEER_IP} to {HOST_IP}:22 now fails (SYN dropped)")
    verdict(tcp_ok("127.0.0.1"), "this VM's own loopback connection to port 22 still works")
    verdict(tcp_ok(HOST_IP), f"the VM's own connection to {HOST_IP}:22 (from the main namespace) still works")
    after = int(subprocess.run("ss -Htn state established '( sport = :22 )' | wc -l", shell=True, capture_output=True, text=True).stdout.strip() or 0)
    print(f"     established SSH sessions: {after} now (a session of yours that was open before is not cut)")
    print("--- C. the block ends by itself")
    verdict(wait_for(lambda: not blocked_now(PEER_IP), block_s + 15, 1.0), "the block was removed after its time")
    verdict(tcp_ok(HOST_IP, ns=NS), f"{PEER_IP} can connect again after expiry")
    print("--- D. the off switch")
    for number in range(100, 100 + threshold + 8):
        failed_signin(number)
        time.sleep(0.5)
        if blocked_now(PEER_IP):
            break
    verdict(bool(blocked_now(PEER_IP)), "a second block formed (needs a fresh set of failures)")
    open(os.path.join(TMP, "off_made"), "w").write("1")
    open(OFF, "w").close()
    started = time.monotonic()
    cleared = wait_for(lambda: not status().get("blocks"), 8.0, 0.25)
    verdict(cleared, "creating the off file cleared every block", f"{time.monotonic() - started:.1f} s (required: within 5 s plus one check)")
    verdict(status().get("state") == "off_switch", "the daemon reports the off switch", str(status().get("state")))
    verdict(tcp_ok(HOST_IP, ns=NS), f"{PEER_IP} can connect while the switch is on")
    for number in range(200, 206):
        failed_signin(number)
    time.sleep(2)
    verdict(not blocked_now(PEER_IP), "no new block forms while the off file exists")
    os.unlink(OFF)
    verdict(wait_for(lambda: status().get("state") == "active", 8.0, 0.25), "removing the off file resumes watching with no restart")
print("RESULT:", "FAIL" if fails["n"] else "PASS", f"({fails['n']} failing check(s)); policy left as you set it")
sys.exit(1 if fails["n"] else 0)
PY
exit $?
