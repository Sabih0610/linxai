"""BCC provider for the inbound-connection block (security/enforce_ingress.c).

Kept apart from security.kernel.Kernel on purpose: this program is compiled and attached by itself,
only when the automatic policy is switched on, and in the background. If it cannot be built or
attached, IngressLoader reports "unavailable" and the policy daemon, and the outbound blocker in
enforce.c, carry on unchanged. Constructed only by the root policy daemon.
"""
import hashlib
import os
from pathlib import Path
import socket
import struct
import threading
import time

SOURCE = Path(__file__).with_name("enforce_ingress.c")
OBSERVE_FLAG = "-DLINXAI_INGRESS_OBSERVE_ONLY=1"


class IngressKernel:
    real = True

    def __init__(self, *, observe_only=False, source=None):
        if os.getuid() != 0 or os.geteuid() != 0:
            raise PermissionError("Protected root kernel provider required")
        if "bpf" not in Path("/sys/kernel/security/lsm").read_text().strip().split(","):
            raise RuntimeError("Active BPF LSM is unavailable")
        from bcc import BPF
        text = Path(source or SOURCE).read_text()
        self.digest = hashlib.sha256(text.encode()).hexdigest()
        self.observe_only = bool(observe_only)
        self.bpf = BPF(text=text, cflags=[OBSERVE_FLAG] if observe_only else [])
        self.blocks, self.denied_map = self.bpf["iblocks"], self.bpf["idenied"]

    @staticmethod
    def now_ns():
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    def _key(self, address, port):
        return self.blocks.Key(struct.unpack("=I", socket.inet_aton(address))[0], port, 0)

    def block(self, address, port, expires_ns, token):
        key = self._key(address, port)
        self.denied_map[key] = self.denied_map.Leaf(0)
        self.blocks[key] = self.blocks.Leaf(expires_ns, token)

    def unblock(self, address, port):
        key = self._key(address, port)
        for table in (self.blocks, self.denied_map):
            try:
                del table[key]
            except KeyError:
                pass

    def contains(self, address, port):
        try:
            return self.blocks[self._key(address, port)].expires_ns > 0
        except KeyError:
            return False

    def entries(self):
        return [(socket.inet_ntoa(struct.pack("=I", key.addr)), key.port, value.expires_ns, value.token)
                for key, value in self.blocks.items()]

    def denied(self, address, port):
        try:
            return self.denied_map[self._key(address, port)].value
        except KeyError:
            return 0

    def clear(self):
        for address, port, _expires, _token in self.entries():
            self.unblock(address, port)

    def close(self):
        try:
            self.clear()
        finally:
            self.bpf.cleanup()

    def selftest(self, connect=None):
        """Prove the hook decides, using only new loopback sockets (127.0.0.2 as the 'remote' source).

        Raises when the hook does not drop the blocked source, drops another source, or keeps dropping
        after the entry is removed. In observe-only mode the connection must still succeed while the
        would-deny counter rises. The entries it adds are always removed."""
        connect = connect or _loopback_connect
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(8)
            port = listener.getsockname()[1]
            if not connect("127.0.0.2", port):
                raise RuntimeError("baseline connection failed")
            self.block("127.0.0.2", port, self.now_ns() + 30_000_000_000, 1)
            try:
                reached = connect("127.0.0.2", port)
                if reached != self.observe_only:
                    raise RuntimeError("blocked source was " + ("not dropped" if reached else "dropped in observe-only mode"))
                if self.denied("127.0.0.2", port) < 1:
                    raise RuntimeError("hook did not count the matching SYN")
                if not connect("127.0.0.3", port):
                    raise RuntimeError("an address that is not blocked was dropped")
            finally:
                self.unblock("127.0.0.2", port)
            if not connect("127.0.0.2", port):
                raise RuntimeError("connection still dropped after the block was removed")
        finally:
            listener.close()


def _loopback_connect(source, port, timeout=1.5):
    """True when a TCP connection from `source` to 127.0.0.1:port completes within the timeout."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.bind((source, 0))
        sock.connect(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


class IngressLoader:
    """Builds the program on a worker thread when it is first needed.

    State: idle -> loading -> ready | unavailable. After a failure it tries again no sooner than RETRY_S.
    `kernel` is the provider once it is ready, otherwise None."""
    RETRY_S = 300.0

    def __init__(self, factory=IngressKernel, *, clock=time.monotonic, log=print):
        self.factory, self.clock, self.log = factory, clock, log
        self.state, self.reason, self._kernel, self.failed_at = "idle", "", None, 0.0
        self.lock = threading.Lock()

    @property
    def kernel(self):
        return self._kernel if self.state == "ready" else None

    def request(self):
        with self.lock:
            if self.state == "loading" or self.state == "ready":
                return
            if self.state == "unavailable" and self.clock() - self.failed_at < self.RETRY_S:
                return
            self.state = "loading"
        threading.Thread(target=self._load, name="linxai-ingress-load", daemon=True).start()

    def _load(self):
        kernel = None
        try:
            kernel = self.factory()
            kernel.selftest()
            self._kernel = kernel
            self.reason = ""
            self.state = "ready"
            self.log("linxai-policy: inbound SSH block loaded and self-tested", flush=True)
        except Exception as exc:
            if kernel is not None:
                try:
                    kernel.close()
                except Exception:
                    pass
            self.reason = f"{type(exc).__name__}: {str(exc).splitlines()[0][:140] if str(exc) else ''}".rstrip(": ")
            self.failed_at = self.clock()
            self.state = "unavailable"
            self.log(f"linxai-policy: inbound SSH block unavailable ({self.reason}); outbound blocking is unaffected", flush=True)

    def close(self):
        kernel, self._kernel = self._kernel, None
        self.state = "idle"
        if kernel is not None:
            try:
                kernel.close()
            except Exception:
                pass
