"""Native BCC LSM provider. Constructed only by the protected kernel daemon."""
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import time
from uuid import uuid4

PROBE = """import errno,json,os,select,socket,sys
address,port=sys.argv[1],int(sys.argv[2])
mode=sys.argv[3] if len(sys.argv)>3 else "tcp"
# A kernel without IPv6, MPTCP or client TCP Fast Open cannot open that path at all.
UNSUPPORTED={errno.EAFNOSUPPORT,errno.EPROTONOSUPPORT,errno.ENOPROTOOPT,errno.EOPNOTSUPP}
s=None
try:
    if mode=="udp":s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    elif mode=="v4mapped":s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
    elif mode=="mptcp":s=socket.socket(socket.AF_INET,socket.SOCK_STREAM,262)
    else:s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    s.settimeout(1)
    if mode=="v4mapped":s.connect(("::ffff:"+address,port))
    elif mode=="fastopen":
        # The timeout makes the socket non-blocking, so a fast-open send that has to complete the
        # handshake first reports EINPROGRESS; wait for that handshake and take its real result.
        # A denial by the socket_sendmsg hook fails the send itself with EPERM.
        try:s.sendto(b"q",getattr(socket,"MSG_FASTOPEN",0x20000000),(address,port))
        except OSError as e:
            if e.errno!=errno.EINPROGRESS:raise
            if not select.select([],[s],[],1)[1]:raise OSError(errno.ETIMEDOUT,"fast open timed out")
            err=s.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)
            if err:raise OSError(err,os.strerror(err))
    else:s.connect((address,port))
    result=0
except OSError as e:
    result="unsupported" if mode in ("v4mapped","mptcp","fastopen") and e.errno in UNSUPPORTED else e.errno
finally:
    if s:s.close()
print(json.dumps({'errno':result}))
"""
# Other ways to open the same IPv4 TCP connection; each must be denied by the same scoped policy.
BYPASS_MODES = ("v4mapped", "mptcp", "fastopen")


class Kernel:
    real = True
    def __init__(self, store, owner_uid):
        if os.getuid() != 0 or os.geteuid() != 0: raise PermissionError("Protected root kernel provider required")
        if "bpf" not in Path("/sys/kernel/security/lsm").read_text().strip().split(","):
            raise RuntimeError("Active BPF LSM is unavailable; configuration flags alone are insufficient")
        from bcc import BPF
        self.store, self.owner_uid = store, owner_uid
        self.host = hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        source = Path(__file__).with_name("enforce.c").read_text()
        self.digest = hashlib.sha256(source.encode()).hexdigest()
        self.bpf = BPF(text=source)
        self.blocks, self.denied = self.bpf["blocks"], self.bpf["denied"]

    def now(self):
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    def key(self, policy):
        return self.blocks.Key(policy["uid"], struct.unpack("=I", socket.inet_aton(policy["address"]))[0], policy["port"], 0)

    def token(self, policy):
        from uuid import UUID
        return int(UUID(policy["id"])) & ((1 << 64)-1) or 1

    def qualified(self):
        row = self.store.get("qualification", self.boot)
        return bool(row and row.get("program") == self.digest and row.get("origin") == "actual_kernel_probe" and row.get("passed") is True)

    def contains(self, policy):
        try:
            value = self.blocks[self.key(policy)]
            return value.token == self.token(policy) and value.expires_ns == policy["expires_ns"]
        except KeyError:
            return False

    def scope_available(self, uid, address, port):
        try:
            value = self.blocks[self.key({"uid":uid,"address":address,"port":port})]
            return self.now() >= value.expires_ns
        except KeyError:
            return True

    def install(self, policy):
        key = self.key(policy)
        try:
            value = self.blocks[key]
            if self.now() < value.expires_ns and value.token != self.token(policy):
                raise PermissionError("An existing kernel policy owns this exact scope")
        except KeyError:
            pass
        self.denied[key] = self.denied.Leaf(0)
        self.blocks[key] = self.blocks.Leaf(policy["expires_ns"], self.token(policy))
        if not self.contains(policy): raise RuntimeError("Kernel map readback failed")

    def remove(self, policy):
        if self.contains(policy):
            del self.blocks[self.key(policy)]
            try: del self.denied[self.key(policy)]
            except KeyError: pass

    def count(self, policy):
        try: return self.denied[self.key(policy)].value
        except KeyError: return 0

    def probe(self, uid, address, port, protocol="tcp"):
        import pwd
        account = pwd.getpwuid(uid)
        result = subprocess.run(["/usr/bin/python3", "-I", "-c", PROBE, address, str(port), protocol],
                                shell=False, user=uid, group=account.pw_gid, extra_groups=[], cwd="/",
                                env={"PATH":"/usr/bin:/bin","LANG":"C"}, capture_output=True, timeout=3)
        if result.returncode != 0 or len(result.stdout) > 1024: raise RuntimeError("Native probe failed")
        return json.loads(result.stdout)["errno"]

    def verify_denial(self, policy):
        import errno
        before = self.count(policy)
        outcome = self.probe(policy["uid"], policy["address"], policy["port"])
        return outcome == errno.EPERM and self.count(policy) > before

    def qualify(self):
        # Root-only explicit target lab; all sockets are newly created loopback fixtures.
        sockets = []
        policy = None
        try:
            for address in ("127.0.0.1", "127.0.0.1"):
                server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server.bind((address, 0)); server.listen(64); sockets.append(server)
            port, near_port = sockets[0].getsockname()[1], sockets[1].getsockname()[1]
            near = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            near.bind(("127.0.0.2", port)); near.listen(64); sockets.append(near)
            if self.probe(self.owner_uid,"127.0.0.1",port) != 0: raise RuntimeError("Baseline fixture unavailable")
            baseline = {mode: self.probe(self.owner_uid,"127.0.0.1",port,mode) for mode in BYPASS_MODES}
            if any(value not in (0, "unsupported") for value in baseline.values()):
                raise RuntimeError("Baseline fixture unavailable for an alternate connection path")
            covered = [mode for mode in BYPASS_MODES if baseline[mode] == 0]
            # VM 7 Dec 2026: the expiry was set before the four baseline probes (one process each),
            # so on a freshly booted VM the policy had expired before it was installed and the
            # kernel rightly allowed the connection. Start the clock at install, and leave room
            # for the deny probes; the finally block always removes the policy.
            policy = {"id":str(uuid4()),"uid":self.owner_uid,"address":"127.0.0.1","port":port,
                      "expires_ns":self.now()+60_000_000_000}
            self.install(policy)
            if not self.verify_denial(policy): raise RuntimeError("Actual scoped kernel denial not observed")
            for mode in covered:
                if self.probe(self.owner_uid,"127.0.0.1",port,mode) != errno.EPERM:
                    raise RuntimeError(f"Scoped kernel denial bypassed through {mode}")
            if "v4mapped" in covered and self.probe(self.owner_uid,"127.0.0.2",port,"v4mapped") != 0:
                raise RuntimeError("Benign mapped-address near-match blocked")
            if self.probe(0,"127.0.0.1",port) != 0: raise RuntimeError("Benign UID near-match blocked")
            if self.probe(self.owner_uid,"127.0.0.1",near_port) != 0: raise RuntimeError("Benign port near-match blocked")
            if self.probe(self.owner_uid,"127.0.0.2",port) != 0: raise RuntimeError("Benign address near-match blocked")
            if self.probe(self.owner_uid,"127.0.0.1",port,"udp") != 0: raise RuntimeError("Benign UDP near-match blocked")
            self.remove(policy)
            if self.probe(self.owner_uid,"127.0.0.1",port) != 0: raise RuntimeError("Revocation did not restore fixture")
            policy["expires_ns"] = self.now()+20_000_000
            self.install(policy)
            time.sleep(0.05)
            if self.probe(self.owner_uid,"127.0.0.1",port) != 0: raise RuntimeError("Kernel expiry did not allow fixture")
            result = {"passed":True,"origin":"actual_kernel_probe","program":self.digest,"boot":self.boot,
                      "cases":["deny",*[f"deny-{mode}" for mode in covered],"uid-near-match","port-near-match",
                               "address-near-match",*(["v4mapped-address-near-match"] if "v4mapped" in covered else []),
                               "udp-near-match","revoke","expiry"],
                      "not_applicable":[mode for mode in BYPASS_MODES if mode not in covered]}
            self.store.put("qualification", self.boot, result)
            return result
        finally:
            if policy: self.remove(policy)
            for server in sockets: server.close()
