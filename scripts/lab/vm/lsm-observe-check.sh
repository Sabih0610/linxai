#!/bin/bash
# Root diagnostic for the BPF LSM observation probes (ebpf/probes/lsm.c, lsm_rename.c, lsm_inode.c).
# Run ONCE by the owner, with sudo, from a user shell on the lab VM:
#     sudo bash ~/linxai-lab/<label>/src/scripts/lab/vm/lsm-observe-check.sh [probe-dir]
#
# Hooks covered: bprm_check_security, file_open (lsm_open.c), path_rename (lsm_rename.c), inode_permission
# (lsm_inode.c); lsm_open.c holds file_open. inode_attempt.c is a kprobe on the entry of inode_permission
# (the DAC check that refuses an ordinary user's read of /etc/shadow runs before any LSM hook, so only a
# probe at the function entry can see that attempt). Each program is loaded alone first, so one rejection is
# reported by name with the verifier's last lines. What it does, in order:
#   1. checks the kernel prerequisites (bpf in the LSM list, BTF);
#   2. compiles every LSM probe in the current and the baseline variant (compiler error shown);
#   3. loads and attaches the three programs through the sensor's own loader (ebpf/daemon.py
#      _load_lsm), in THIS process only: nothing is installed, no unit is touched or restarted;
#   4. runs harmless commands as the ordinary user (SUDO_USER) in a temporary directory and
#      prints PASS or FAIL per case, comparing what the hooks reported with what the kernel
#      should have resolved;
#   5. detaches (the process exits), removes the temporary directory, prints the loader report.
# The hooks only observe: they return 0 and never deny. The commands read no secret (the
# attempts on /etc/shadow are refused by ordinary file permissions, as they always are) and write
# only under the temporary directory. A FAIL in step 2 or 3 means the sensor will fall back to the
# reconstructed paths and say so (journalctl shows "eBPF lsm... probe did not load" with the
# compiler or verifier text); the output of this script is what to send back.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo (id -u must be 0)"; exit 1; }
USER_NAME="${SUDO_USER:-}"
[ -n "$USER_NAME" ] && [ "$USER_NAME" != root ] || { echo "run it with sudo from the ordinary user's shell (SUDO_USER is empty or root)"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DIR="${1:-$ROOT/ebpf/probes}"
[ -f "$DIR/lsm.c" ] || { DIR=/usr/lib/linxai-trusted/ebpf/probes; ROOT=/usr/lib/linxai-trusted; }
echo "probes: $DIR; kernel $(uname -r); user $USER_NAME"

echo "--- prerequisites"
if tr ',' '\n' < /sys/kernel/security/lsm | grep -qx bpf; then echo "PASS bpf is in /sys/kernel/security/lsm ($(cat /sys/kernel/security/lsm))"
else echo "FAIL bpf is not in the active LSM list: $(cat /sys/kernel/security/lsm)"; fi
if [ -r /sys/kernel/btf/vmlinux ]; then echo "PASS BTF present (/sys/kernel/btf/vmlinux)"; else echo "FAIL no BTF: bpf_d_path cannot be used"; fi

T="$(mktemp -d /tmp/lsm-check.XXXXXX)"
chown "$USER_NAME" "$T"; chmod 755 "$T"
trap 'rm -rf "$T"' EXIT

/usr/bin/python3 -I - "$ROOT" "$DIR" "$USER_NAME" "$T" <<'PY'
import json, os, pwd, subprocess, sys, time, types
root, probes, user, tmp = sys.argv[1:5]
sys.path.insert(0, root)
from bcc import BPF
import ebpf.daemon as daemon

def cpu_total(value):
    """One per-CPU counter value as a plain integer. BCC hands back a ctypes array of c_ulong, a single ctypes
    value (.value), raw bytes (8 little-endian bytes per CPU) or an iterable of those: never call int() on bytes."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return sum(int.from_bytes(raw[k:k + 8], "little") for k in range(0, len(raw), 8))
    if isinstance(value, int):
        return value
    if hasattr(value, "value"):
        return cpu_total(value.value)
    return sum(cpu_total(item) for item in value)


status = {"fail": 0}
def verdict(ok, name, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" - " + detail if detail else ""))
    if not ok: status["fail"] += 1

print("--- one program at a time: load + attach alone (current variant), then compile the baseline variant")
for name, spec in daemon.LSM_PROGRAMS.items():
    text = open(os.path.join(probes, name + ".c")).read()
    try:
        alone = daemon._bpf_load_silent(text)          # verifier runs here; LSM programs attach on load
        if spec.get("kprobe"):                          # a kprobe program is verified when it is attached
            fn = daemon.eBPFDaemon._attach_first_kprobe(alone, spec)
            verdict(True, f"load+attach {name} current", f"kprobe on {fn}")
        else:
            verdict(True, f"load+attach {name} current")
        alone.cleanup()
    except Exception as exc:
        verdict(False, f"load+attach {name} current", f"{type(exc).__name__}: {str(exc)[:200]}")
        for label in ("compiler_text", "verifier_tail"):
            if getattr(exc, label, ""):
                print(f"     {label}: {getattr(exc, label)}")   # the verifier's last lines say why (complexity, BTF, helper not allowed)
    try:
        BPF(text=text, cflags=["-DLINXAI_BASELINE=1"]).cleanup()
        verdict(True, f"compile {name} baseline")
    except Exception as exc:
        verdict(False, f"compile {name} baseline", f"{type(exc).__name__}: {str(exc)[:300]}")

print("--- load and attach through the sensor's loader (this process only)")
made = object.__new__(daemon.eBPFDaemon)
made._init_state()
records = []
made._write_event = lambda kind, payload: records.append((kind, payload))
made._load_lsm()
for name, spec in daemon.LSM_PROGRAMS.items():
    verdict(name in made._lsm, f"attach {name} ({', '.join(spec['functions'])})",
            next((n for n in made.notes if n.startswith(name + ":")), ""))
if not made._lsm:
    print("nothing attached: the cases below cannot run"); sys.exit(1)

uid = pwd.getpwnam(user).pw_uid
def pump(rounds=4):
    for _ in range(rounds):
        daemon.drain(list(made._lsm.values()))
        made._pairer.flush()
        time.sleep(0.08)

def run(command, expect_rc=None):
    done = subprocess.run(["runuser", "-u", user, "--", "/bin/sh", "-c", command], capture_output=True, timeout=20, cwd="/")
    pump()
    return done.returncode

def seen(kind, path, how="kernel"):
    return [p for k, p in records if k == kind and p.get("path") == path and p.get("path_how") == how and p["uid"] == uid]

print("--- watched inode map (what the kernel filters compare with)")
for pname in ("lsm_inode", "inode_attempt"):
    if pname in made._lsm:
        keys = sorted((int(k.ino), int(k.dev), int(v.value)) for k, v in made._lsm[pname]["watched_inodes"].items())
        print(f"watched_inodes in {pname}: {keys}")
for path in daemon.WATCHED_OBJECTS.values():
    try:
        info = os.stat(path)
        print(f"stat {path}: ino {info.st_ino} dev {(os.major(info.st_dev) << 20) | os.minor(info.st_dev)}")
    except OSError as exc:
        print(f"stat {path}: {exc}")
print("--- cases (ordinary user, harmless commands)")
run(f"cp /bin/true {tmp}/rt-x && cd {tmp} && ./rt-x")
verdict(bool(seen("process_exec", f"{tmp}/rt-x")), "exec ./name after cd from a temporary directory", f"expect kernel path {tmp}/rt-x")
run(f"ln -s /bin/true {tmp}/lnk && {tmp}/lnk")
verdict(bool(seen("process_exec", os.path.realpath("/bin/true"))), "exec through a symlink reports the real file", os.path.realpath("/bin/true"))
run(f"cp /bin/bash {tmp}/kw && {tmp}/kw -c true")
verdict(any(k == "process_exec" and p.get("path") == f"{tmp}/kw" and p.get("exe_shell") == "size" for k, p in records),
        "a copy of bash named kw is marked as a shell by its size (exe_shell)", f"{len(made._shell_sizes)} host shell sizes known")
run("/proc/self/root/bin/true")
verdict(bool(seen("process_exec", os.path.realpath("/bin/true"))), "exec through /proc/self/root", os.path.realpath("/bin/true"))
before = len(records)
rc = run("cd /etc && cat shadow")
verdict(bool(seen("file_open", "/etc/shadow")), "refused read of shadow after cd (inode_permission)", f"cat exit status {rc}")
verdict("inode_attempt" in made._lsm, "the refused attempt is observed by the kprobe program, not an LSM hook (inode_attempt loaded)",
        "; ".join(made.hooks.get("inode_attempt", [])))
verdict(rc != 0, "the observation did not change the outcome (cat is refused by file permissions, as without the probe)")
run(f"ln -s /etc/shadow {tmp}/s && cat {tmp}/s")
verdict(len(seen("file_open", "/etc/shadow")) >= 2, "symlink to shadow reports /etc/shadow")
n = len(seen("file_open", "/etc/shadow"))
run("cat /tmp/../etc/shadow")
verdict(len(seen("file_open", "/etc/shadow")) > n, "'..' traversal to shadow")
n = len(seen("file_open", "/etc/shadow"))
run("cat /proc/self/root/etc/shadow")
verdict(len(seen("file_open", "/etc/shadow")) > n, "/proc/self/root path to shadow")
run(f"echo x > {tmp}/.bashrc")
verdict(bool(seen("file_open", f"{tmp}/.bashrc")), "write open of a start-up file (file_open, filtered in the kernel)")
run(f"echo x > {tmp}/evil && mv {tmp}/evil {tmp}/.profile")
rename = [p for k, p in records if p.get("via") == "rename" and p.get("path") == f"{tmp}/.profile"]
verdict(bool(rename), "rename of a file onto a start-up file name (path_rename)")
before = len(records)
rc = run("cat /etc/hostname /etc/os-release > /dev/null")
verdict(rc == 0 and not seen("file_open", "/etc/hostname") and not seen("file_open", "/etc/os-release"),
        "control: ordinary files are neither denied nor reported (kernel filter)")
verdict(run("true") == 0, "control: the system keeps working with the probes attached")

print("--- loader report")
print(json.dumps(made.report(), indent=1))
print("kernel records seen:", made._lsm_seen, "| superseded typed twins:", made._pairer.superseded)
for name, bpf in made._lsm.items():
    try: print(f"ring drops {name}:", daemon.dropped_count(bpf))
    except Exception as exc: print(f"ring drops {name}: unreadable ({exc})")
if "inode_attempt" in made._lsm:
    try: print("kernel rate-limited reports (inode_attempt):", sum(cpu_total(v) for v in made._lsm["inode_attempt"]["attempt_limited"].values()))   # per-CPU array: one counter per CPU
    except Exception as exc: print(f"rate-limited count unreadable ({exc})")
print("RESULT:", "FAIL" if status["fail"] else "PASS", f"({status['fail']} failing check(s))")
sys.exit(1 if status["fail"] else 0)
PY
RC=$?
echo "--- done (exit $RC); temporary directory removed, programs detached with the process"
exit $RC
