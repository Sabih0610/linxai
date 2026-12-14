"""Protected independently supervised policy lifecycle and root-only mutation API."""
import json
import os
from pathlib import Path
import signal
import socket
import stat
import threading
import time

from operations import ipc
from operations.broker import RootAudit
from operations.store import Store
from operations.supervised import SupervisedLinuxAdapter
from .kernel import Kernel
from .policy import Authority
from .sensor import CLIENT_DEADLINE, Connections, SensorClient

TICK_INTERVAL_S = 0.25     # policy lifecycle pass (expiry, restoration)
QUALIFY_RETRY_S = 60.0     # first retry of a failed start-up qualification; doubles up to 16 minutes


class PolicyClient:
    def __init__(self, path="/run/linxai-policy/control.sock"):
        self.path = Path(path)
    def call(self, method, **fields):
        SupervisedLinuxAdapter()._directories(self.path.parent, 0)
        info = self.path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0: raise PermissionError("Untrusted policy socket")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(15);sock.connect(str(self.path))
            if ipc.credentials(sock)[1] != 0: raise PermissionError("Untrusted policy peer")
            ipc.send(sock,{"version":1,"method":method,**fields})
            result=ipc.receive(sock,timeout=15)
        if result.get("status")!="ok": raise PermissionError(result.get("reason","Policy request failed"))
        return result["result"]


def handle(authority, uid, request, audit):
    if not isinstance(request,dict) or request.get("version")!=1 or type(request.get("version")) is not int:
        raise ValueError("Policy protocol version required")
    method=request.get("method")
    fields={"status":set(),"preview":{"actor_uid","parameters","revoke"},
            "apply":{"actor_uid","parameters","operation_id"},"revoke":{"actor_uid","parameters","operation_id"},
            "verify":{"policy_id"},"qualify":set(),"automatic":{"actor_uid","parameters","operation_id","digest"},
            "autopolicy_status":set(),"autopolicy_preview":{"actor_uid","parameters","unblock"},
            "autopolicy_set":{"actor_uid","parameters","operation_id"},"autopolicy_unblock":{"actor_uid","parameters","operation_id"}}
    if method not in fields or set(request)!={"version","method"}|fields[method]: raise ValueError("Unsupported policy request")
    if uid not in {0,authority.config["owner_uid"]}: raise PermissionError("Wrong policy peer")
    blocker=getattr(authority,"autoblock",None)
    if method=="autopolicy_status":
        return blocker.status() if blocker is not None else {"state":"unavailable","reason":"not running in this daemon"}
    if method=="status":
        # max_duration lets the unprivileged response worker ask for a duration root will accept;
        # the two counters make contained failures visible (linxai --status). None grants anything.
        return {"owner_uid":authority.config["owner_uid"],"qualified":authority.kernel.qualified(),
                "auto_enabled":authority.config["auto_enabled"],"policies":authority.store.list("policy",32),
                "max_duration":authority.config["max_duration"],"tick_errors":getattr(authority,"tick_errors",0),
                "qualify_attempts":getattr(authority,"qualify_attempts",0),
                "autopolicy":blocker.status() if blocker is not None else {"state":"unavailable","reason":"not running in this daemon"}}
    if uid!=0: raise PermissionError("Only the independently authorized root broker may request mutation/evidence checks")
    if method.startswith("autopolicy_"):
        # Automatic SSH blocking (docs/RESPONSE_POLICIES.md). Only the root broker reaches these, after
        # OS authorization of the exact typed action; the numbers are validated and capped again here.
        if blocker is None: raise RuntimeError("Automatic blocking is not available")
        if method=="autopolicy_preview":
            if type(request["unblock"]) is not bool: raise ValueError("Invalid selector")
            return blocker.preview(request["actor_uid"],request["parameters"],unblock=request["unblock"])
        operation_id=ipc.request_id(request["operation_id"])
        audit.append({"operation_id":operation_id,"phase":"policy","status":"starting","fingerprint":"",
                      "details":{"method":method}})
        result=(blocker.apply_set if method=="autopolicy_set" else blocker.unblock)(request["actor_uid"],request["parameters"],operation_id)
        audit.append({"operation_id":operation_id,"phase":"policy","status":"completed","fingerprint":"",
                      "details":{"method":method}})
        return result
    if method=="preview":
        if type(request["revoke"]) is not bool: raise ValueError("Invalid revocation selector")
        return authority.preview(request["actor_uid"],request["parameters"],revoke=request["revoke"])
    if method=="automatic":return authority.automatic(request["actor_uid"],request["parameters"],request["operation_id"],request["digest"])
    if method=="verify": return authority.verify(request["policy_id"])
    if method=="qualify": return authority.kernel.qualify()
    operation_id=ipc.request_id(request["operation_id"])
    audit.append({"operation_id":operation_id,"phase":"policy","status":"starting","fingerprint":"",
                  "details":{"method":method,"policy_id":request["parameters"].get("policy_id")}})
    result=(authority.apply(request["actor_uid"],request["parameters"],operation_id) if method=="apply" else
            authority.revoke(request["actor_uid"],request["parameters"],operation_id))
    audit.append({"operation_id":operation_id,"phase":"policy","status":"completed","fingerprint":"",
                  "details":{"method":method,"policy_id":result["id"],"state":result["state"]}})
    return result


def startup_qualify(kernel, log=print):
    """Qualify the loaded program once per boot when the daemon starts.

    Qualification is bound to the boot and the program digest, so before this every reboot
    or program change refused all blocks until someone ran the root qualification by hand.
    The probes use only new loopback fixtures and a 10 s policy that is removed afterwards.
    A failure leaves the daemon unqualified (blocks refused), never partly enforcing."""
    try:
        if kernel.qualified():
            return True
        result = kernel.qualify()
        log("linxai-policy: kernel qualification passed: " + ",".join(result.get("cases", [])), flush=True)
        return True
    except Exception as exc:
        log(f"linxai-policy: kernel qualification failed ({type(exc).__name__}: {exc}); blocks stay refused", flush=True)
        return False


class Requalifier:
    """Retry a failed start-up qualification (audit CS-11).

    The probes run as the owner's uid, so a process of that account can kill one and make the
    single start-up attempt fail; every block was then refused until the daemon was restarted.
    While unqualified, qualification is tried again after QUALIFY_RETRY_S, then at doubling
    intervals. Once it has passed for this boot and program it is never run again."""
    def __init__(self, kernel, *, passed=False, log=print, now=0.0):
        self.kernel, self.log, self.passed, self.attempts = kernel, log, bool(passed), 0
        self.next = now + QUALIFY_RETRY_S

    def due(self, now):
        """Call from the daemon loop; returns whether the kernel is qualified."""
        if self.passed or now < self.next:
            return self.passed
        self.attempts += 1
        self.next = now + QUALIFY_RETRY_S * 2 ** min(self.attempts, 4)
        self.passed = startup_qualify(self.kernel, self.log)
        return self.passed


def safe_tick(authority, log=print):
    """One lifecycle pass that cannot end the daemon (audit CS-11).

    authority.tick() ran outside any guard in the accept loop, so one exception stopped the
    daemon and with it every kernel block until systemd restarted it. The failure is counted
    (status reports tick_errors) and logged at 1, 10, 100, ... so the journal is not flooded."""
    try:
        authority.tick()
        return True
    except Exception as exc:
        authority.tick_errors = count = getattr(authority, "tick_errors", 0) + 1
        if count in {1, 10, 100} or count % 1000 == 0:
            log(f"linxai-policy: lifecycle pass failed ({type(exc).__name__}); {count} failure(s) so far, still running", flush=True)
        return False


def safe_blocker_tick(blocker, log=print):
    """The automatic-blocking pass; like safe_tick it can never end the daemon, and its failures are counted."""
    try:
        blocker.tick()
        return True
    except Exception as exc:
        blocker.tick_errors = count = getattr(blocker, "tick_errors", 0) + 1
        if count in {1, 10, 100} or count % 1000 == 0:
            log(f"linxai-policy: automatic blocking pass failed ({type(exc).__name__}); {count} failure(s) so far, still running", flush=True)
        return False


def serve(conn, uid, authority, audit, lock):
    """One policy request on its own thread. Reading from the peer happens outside the lock, so a
    client that connects and sends nothing delays nobody (audit CS-07); the request itself runs
    under the lock, one at a time, exactly as before, because it touches the kernel maps."""
    try:
        conn.settimeout(CLIENT_DEADLINE)
        request=ipc.receive(conn,timeout=CLIENT_DEADLINE)
        with lock:
            result=handle(authority,uid,request,audit)
        response={"status":"ok","result":result}
    except Exception as exc:
        response={"status":"error","reason":type(exc).__name__}
    try:
        conn.settimeout(CLIENT_DEADLINE);ipc.send(conn,response)
    except Exception:pass


def main():
    from broker_entry import verify_bundle
    verify_bundle(Path(__file__).absolute().parent.parent)
    path=Path("/etc/linxai/response.json")
    system=SupervisedLinuxAdapter();system._directories(path.parent,0)
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022: raise PermissionError("Unsafe response configuration")
    config=json.loads(path.read_text())
    store=Store("/var/lib/linxai-policy/policies.sqlite",uid=0)
    stop=threading.Event();signal.signal(signal.SIGTERM,lambda *_:stop.set())
    socket_path=Path("/run/linxai-policy/control.sock");system._directories(socket_path.parent,0)
    import fcntl
    lock=os.open(socket_path.parent/"policy.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if os.path.lexists(socket_path):
        info=socket_path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=0: raise PermissionError("Unknown policy socket entry")
        socket_path.unlink()
    kernel=Kernel(store,config["owner_uid"])
    retry=Requalifier(kernel,passed=startup_qualify(kernel),now=time.monotonic())
    source=SensorClient()
    authority=Authority(config,store,kernel,lambda key:source.call("event",id=key)["event"])
    audit=RootAudit("/var/lib/linxai-policy/audit.jsonl", module="policy")
    # Automatic SSH blocking: off unless /etc/linxai/autopolicy.json says otherwise. Its kernel program is
    # separate from enforce.c and loaded only when the policy is on; a failure there never affects this daemon.
    from .autopolicy import AutoBlocker
    from .ingress import IngressLoader
    loader=IngressLoader()
    blocker=authority.autoblock=AutoBlocker(loader=loader,audit=audit,owner_uid=config["owner_uid"])
    busy=threading.Lock()      # one request or lifecycle pass at a time touches the kernel maps
    clients=Connections(lambda conn,uid:serve(conn,uid,authority,audit,busy))
    next_tick=0.0
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(socket_path));socket_path.chmod(0o666);server.listen(16);server.settimeout(TICK_INTERVAL_S)
        try:
            while not stop.is_set():
                now=time.monotonic()
                if now>=next_tick:
                    next_tick=now+TICK_INTERVAL_S
                    with busy:
                        safe_tick(authority)
                        safe_blocker_tick(blocker)
                        retry.due(now);authority.qualify_attempts=retry.attempts
                try:conn,_=server.accept()
                except socket.timeout:continue
                try:
                    uid=ipc.credentials(conn)[1]   # a socket option: never waits for the peer
                    if uid not in {0,config["owner_uid"]}:
                        conn.settimeout(0)         # the refusal is sent only if it cannot block
                        try:ipc.send(conn,{"status":"error","reason":"PermissionError"})
                        finally:conn.close()
                    else:clients.submit(conn,uid)
                except Exception:
                    try:conn.close()
                    except Exception:pass
        finally:
            try:blocker.shutdown();loader.close()
            except Exception:pass
            socket_path.unlink(missing_ok=True);os.close(lock)
