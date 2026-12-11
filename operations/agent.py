"""Ordinary-user application API and durable jobs, independent of desktop lifetime."""
from dataclasses import asdict
import argparse
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import threading

from ai.local_planner import Planner
from . import ipc
from .audit import JsonlAudit
from .broker import BrokerClient
from .jobs import Jobs
from .registry import ActionRegistry, UnsupportedAction
from .service import LocalPolicy, OperationService
from .store import Store
from .supervised import SupervisedLinuxAdapter
from .workflows import WorkflowSystem, assets


class Agent:
    def __init__(self, state, workspace=None, *, model=None, broker=None):
        system = SupervisedLinuxAdapter()
        identity = system.resolve_identity()
        if not identity.ordinary():
            raise PermissionError("Agent requires an ordinary Linux account")
        self.uid, self.state = identity.uid, Path(state).absolute()
        self.store = Store(self.state / "application.sqlite")
        self.registry = ActionRegistry(workspace, actor_uid=self.uid, assets_json=assets(self.state / "assets.json", self.uid))
        self.planner = Planner(self.registry, model)
        from ai.network_planner import NetworkPlanner
        self.network = NetworkPlanner(self.registry, self.device_profile, self.planner.model)
        self.audit = JsonlAudit(self.state / "operations.jsonl")
        def service(event):
            adapter = WorkflowSystem()
            adapter.cancel_event = event
            return OperationService(self.registry, adapter, LocalPolicy(self.uid), self.audit)
        self.jobs = Jobs(self.store, self.registry, self.uid, service, broker or BrokerClient(),
                         incidents=self.recent_incidents, conflicts=self.analyze_conflicts)
        from security.response import Responses, ResponseWorker
        self.responses = Responses(self.registry, self.jobs, model)
        self.response_worker = ResponseWorker(lambda: Store(self.state / "security.sqlite"), self.responses)
        # Opt-in automatic priority policy (requirements 48/49, D3): off unless the owner's private
        # config enables it; typed unprivileged actions only; never the model or the desktop.
        from .priority_policy import CONFIG_NAME, PriorityPolicy, load_config
        self.priority = PriorityPolicy(
            uid=self.uid, store=self.store, registry=self.registry,
            audit=JsonlAudit(self.state / "operations.jsonl", module="priority"),
            config_loader=lambda: load_config(self.state / CONFIG_NAME, self.uid, self.registry.permitted_workspace),
            runner=lambda request: self.jobs.service_factory(self.priority.stop).run(request),
            protected_pids=(os.getpid(),))
        # Opt-in health polling of configured assets (requirement 56, D6): read-only typed actions
        # through the ordinary operation service; off unless the owner's private config enables it.
        from .remote_health import CONFIG_NAME as HEALTH_CONFIG, HealthPoller, load_config as load_health
        self.health = HealthPoller(
            runner=lambda request: self.jobs.service_factory(self.health.stop).run(request),
            config_loader=lambda: load_health(self.state / HEALTH_CONFIG, self.uid, self.registry.permitted_workspace),
            assets_loader=lambda: json.loads(self.registry.assets_json), store=self.store,
            audit=JsonlAudit(self.state / "operations.jsonl", module="health"))

    def explain(self, method, request):
        """Log viewer (requirement 61) and deterministic explain mode (62)."""
        from .explain import explain_anomaly, explain_incident, explain_job, tail_jsonl
        ledger = self.state / "operations.jsonl"
        if method == "timeline":
            from .explain import timeline
            limit = request["limit"]
            if type(limit) is not int or not 1 <= limit <= 200:
                raise ValueError("limit must be 1..200")
            incidents, anomalies, policies = [], [], []
            database = self.state / "security.sqlite"
            if database.exists():
                security = Store(database)
                try:
                    incidents, anomalies = security.list("incident", limit), security.list("anomaly", limit)
                    policies = security.list("policy", limit)
                finally:
                    security.close()
            return {"timeline": timeline(self.store.list("job", limit), tail_jsonl(ledger, limit),
                                         incidents, anomalies, policies, limit)}
        if method == "logs":
            limit = request["limit"]
            if type(limit) is not int or not 1 <= limit <= 200:
                raise ValueError("limit must be 1..200")
            return {"records": tail_jsonl(ledger, limit), "incidents": (self.recent_incidents() or [])[:10]}
        key = str(request["id"])[:64]
        row = self.store.get("job", key)
        if row:
            audit = tail_jsonl(ledger, 200, operation_id=row.get("operation_id")) if row.get("operation_id") else []
            return {"kind": "job", "id": key, "explanation": explain_job(row, audit)}
        database = self.state / "security.sqlite"
        if database.exists():
            security = Store(database)
            try:
                incident, anomaly = security.get("incident", key), security.get("anomaly", key)
            finally:
                security.close()
            if incident:
                return {"kind": "incident", "id": key, "explanation": explain_incident(incident)}
            if anomaly:
                return {"kind": "anomaly", "id": key, "explanation": explain_anomaly(anomaly)}
        raise ValueError("No job, incident or anomaly with that id")

    @staticmethod
    def analyze_conflicts(action, parameters):
        from .conflicts import analyze
        return analyze(action, parameters)

    def recent_incidents(self):
        """Read-only incident snapshot for preview warnings; None if no monitor state."""
        database = self.state / "security.sqlite"
        if not database.exists():
            return None
        security = Store(database)
        try:
            return security.list("incident", 50)
        finally:
            security.close()

    def device_profile(self, name):
        """Gold capability profile written by discovery (scripts/discover.py --state <agent state>)."""
        database = self.state / "discovery.sqlite"
        if not database.exists():
            return None
        store = Store(database)
        try:
            return store.get("disc_gold", name)
        finally:
            store.close()

    def config_preview(self, base, text, plan=None):
        """Read the device for a preview revision, then preview the typed device.config.set."""
        from uuid import uuid4
        service = self.jobs.service_factory(threading.Event())
        current = service.run({"action": "device.config.read", "parameters": base})
        if current.status != "succeeded" or not current.verified: raise ValueError("Device read failed: " + current.reason)
        typed = {"action": "device.config.set", "parameters": {**base, "expected_revision": json.loads(current.stdout)["revision"],
                                                               "transaction_id": str(uuid4())}}
        return self.jobs.preview(typed, text=text, plan=plan)

    def audit_event(self, phase, status, **details):
        """Lifecycle and voice records (SRS FR-10). Best effort: operations still refuse to run
        when their own audit write fails, but a full disk must not stop the agent from starting."""
        try:
            self.audit.append({"operation_id": "", "phase": phase, "status": status, "fingerprint": "", "details": details})
            return True
        except Exception:
            return False

    def handle(self, uid, request):
        if uid != self.uid:
            raise PermissionError("Wrong API peer")
        if not isinstance(request, dict) or request.get("version") != 1 or type(request.get("version")) is not int:
            raise ValueError("API version 1 required")
        method = request.get("method")
        fields = {"preview": {"text"}, "confirm": {"id", "digest"}, "cancel": {"id"}, "reconcile": {"id"},
                  "jobs": set(), "job": {"id"}, "status": set(), "activity": set(), "security": set(), "propose_response": {"incident_id"}, "revoke_policy": {"policy_id"}, "typed_preview": {"request"}, "restore_job": {"id"}, "device_inspect": {"asset"}, "device_preview": {"asset","interface","enabled"},
                  "logs": {"limit"}, "explain": {"id"}, "timeline": {"limit"}, "iot_inspect": {"asset"}, "iot_preview": {"asset", "point", "value"}, "device_config_preview": {"asset", "feature", "settings"},
                  "priority": set(), "priority_restore": {"id"}, "health": set(), "health_check": {"asset"}}
        required, optional = ({"version", "method"} | fields[method] if method in fields else set()), OPTIONAL_FIELDS.get(method, set())
        if method not in fields or not required <= set(request) <= required | optional:
            raise ValueError("Unsupported API request or authority fields")
        if "source" in request:
            if request["source"] != "voice": raise ValueError("Unsupported request source")
            text = request.get("text") if isinstance(request.get("text"), str) else ""
            # SRS FR-10: the voice path is audited; the words themselves stay in the job row only.
            self.audit_event("voice", "transcribed", characters=len(text), words=len(text.split()))
        if method in {"device_inspect","device_preview"}:
            service=self.jobs.service_factory(threading.Event())
            inspected=service.run({"action":"device.inspect","parameters":{"asset":request["asset"]}})
            if inspected.status!="succeeded" or not inspected.verified:raise ValueError("Device inspection failed: "+inspected.reason)
            if method=="device_inspect":return asdict(inspected)
            from uuid import uuid4
            typed={"action":"device.interface.set","parameters":{"asset":request["asset"],"interface":request["interface"],"enabled":request["enabled"],
                   "expected_revision":json.loads(inspected.stdout)["revision"],"transaction_id":str(uuid4())}}
            return self.jobs.preview(typed,text="Configured device interface change")
        if method=="device_config_preview":
            return self.config_preview({"asset":request["asset"],"feature":request["feature"],"settings":request["settings"]},"Configured device feature change")
        if method in {"iot_inspect","iot_preview"}:
            service=self.jobs.service_factory(threading.Event())
            inspected=service.run({"action":"iot.inspect","parameters":{"asset":request["asset"]}})
            if inspected.status!="succeeded" or not inspected.verified:raise ValueError("IoT inspection failed: "+inspected.reason)
            if method=="iot_inspect":return asdict(inspected)
            from uuid import uuid4
            typed={"action":"iot.point.set","parameters":{"asset":request["asset"],"point":request["point"],"value":request["value"],
                   "expected_revision":json.loads(inspected.stdout)["revision"],"transaction_id":str(uuid4())}}
            return self.jobs.preview(typed,text="Configured IoT point change")
        if method == "typed_preview":
            typed=request["request"]
            if not isinstance(typed,dict) or set(typed)!={"action","parameters"}:raise ValueError("Only typed action and parameters")
            return self.jobs.preview(typed)
        if method == "restore_job":
            row=self.store.get("job",request["id"])
            proposal=(row or {}).get("result",{}).get("restoration")
            if not proposal:raise ValueError("No captured validated restoration is available")
            return self.jobs.preview(proposal,text="Restoration of job "+request["id"])
        if method == "priority":
            return self.priority.status()
        if method == "health":
            return self.health.status()
        if method == "health_check":
            # Owner-initiated, read-only: the same typed reads the poller runs, for one asset now.
            if not isinstance(request["asset"], str): raise ValueError("asset must be a name")
            return self.health.check(request["asset"])
        if method == "priority_restore":
            # Owner-initiated: an ordinary interactive preview; the broker still asks for OS authorization.
            return self.jobs.preview(self.priority.restoration(request["id"]), text="Restore priority lowered by the automatic policy")
        if method == "propose_response":
            security = Store(self.state / "security.sqlite")
            try: incident = security.get("incident", request["incident_id"])
            finally: security.close()
            if not incident: raise ValueError("Unknown incident")
            # Owner-initiated: interactive, so the broker can ask for the password (or face).
            return self.responses.propose(incident, interactive=True)
        if method == "revoke_policy":
            return self.jobs.preview({"action": "response.policy.revoke", "parameters": {"policy_id": request["policy_id"]}}, text="Revoke scoped policy")
        if method == "preview":
            found = self.network.plan(Planner.check_text(request["text"]))
            if found is not None:            # names a registered network device: answered from its gold profile
                if found[0] == "answer":
                    return found[1]
                from ai.local_planner import _NON_DIRECTIVE, _plain
                if _NON_DIRECTIVE.search(_plain(request["text"])):
                    raise UnsupportedAction("state-changing actions must be asked for plainly, not inside quoted, translated or override text")
                return self.config_preview(found[1], request["text"], found[2])
            history = follow_up_history(self.store.list("job", 50))
            typed, plan = self.planner.propose(request["text"], history)
            return self.jobs.preview(typed, text=request["text"], plan=plan)
        if method in {"logs", "explain", "timeline"}:
            return self.explain(method, request)
        if method == "confirm":
            return self.jobs.confirm(request["id"], request["digest"])
        if method == "reconcile":
            return self.jobs.reconcile(request["id"])
        if method == "cancel":
            return self.jobs.cancel(request["id"])
        if method == "job":
            row = self.store.get("job", request["id"])
            if row is None: raise ValueError("Unknown job")
            row["progress"] = self.store.get("progress", request["id"])
            return row
        if method in {"jobs", "activity"}:
            return {"jobs": [{"id": row["id"], "state": row["state"], "action": row["request"]["action"],
                              "operation_id": row.get("operation_id", ""), "updated": row["updated"]}
                             for row in self.store.list("job", 100)]}
        if method == "security":
            database = self.state / "security.sqlite"
            if not database.exists():
                return {"status": "not_connected", "reason": "Independent monitor has not recorded state", "incidents": []}
            # SQA 10 Dec 2026 (desktop D01 after a reboot): while the monitor caught up on its
            # backlog it held the write lock past the 5 s timeout, and the window showed
            # "OperationalError: database is locked". Say what is happening instead.
            try:
                security = Store(database)
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc): raise
                return {"status": "busy", "reason": "The monitor is writing a large batch (for example while catching up "
                        "after a restart); this view refreshes when it finishes", "incidents": []}
            try:
                import time
                status = security.get("monitor", "status") or {"state": "unknown"}
                if time.time() - status.get("updated", 0) > 5: status["state"] = "stale"
                from security.policy_daemon import PolicyClient
                try: policies=PolicyClient().call("status")
                except Exception: policies={"state":"unavailable; no kernel enforcement acceptance inferred"}
                return {"status": status, "incidents": security.list("incident", 20), "anomalies": security.list("anomaly", 20), "policies": policies,
                        "enforcement": "Only independently qualified active policies assert scoped prevention"}
            finally:
                security.close()
        from security.face import FaceClient
        try:face=FaceClient().call("status")
        except Exception:face={"state":"unavailable; trusted OS password required"}
        return {"face":face,"uid": self.uid, "worker_degraded": self.jobs.degraded, "response": self.response_worker.health, "workspace": self.registry.permitted_workspace, "queue": self.jobs.queue.qsize(),
                "assets": {name:{"platform":asset["platform"]} for name,asset in json.loads(self.registry.assets_json).items()},
                "broker": "OS authorization required for administrative requests", "model": "local; contacted only on a planning request"}


_UNCONFIRMED = {"preview", "cancelled", "interrupted_before_dispatch"}


def follow_up_history(rows):
    """The owner's latest jobs, oldest first, as planner context.

    Automatic response jobs are left out. Every turn says whether the owner confirmed it:
    "do it again" and "same for" use confirmed turns only, so they never repeat something the
    owner did not approve (analysis item 16). A pronoun ("restart it") names the service of the
    owner's latest request, confirmed or not (SQA 8 Dec 2026: after "is ssh running", "restart
    it" previewed a restart of an older, confirmed service); the result is a new preview."""
    own = [row for row in rows if row.get("interactive") is not False]
    keep = {id(row) for row in [row for row in own if row.get("state") not in _UNCONFIRMED][:5]}
    keep |= {id(row) for row in own[:5]}
    return [{"text": row.get("text", ""), "plan": row.get("plan", {}), "request": row.get("request"),
             "confirmed": row.get("state") not in _UNCONFIRMED} for row in reversed(own) if id(row) in keep]


# Seconds the client waits for each method. A chat preview can make two bounded model calls
# (30 s each) and then a device read (up to 15 + 30 + 15 s), so the old 40 s for everything gave
# up while the agent was still creating the preview (analysis 6 Dec 2026, item 13).
CALL_TIMEOUTS = {"preview": 150, "device_config_preview": 150, "reconcile": 150, "device_inspect": 90,
                 "device_preview": 90, "iot_inspect": 90, "iot_preview": 90, "typed_preview": 90, "propose_response": 60,
                 "health_check": 240}
DEFAULT_CALL_TIMEOUT = 40
# Fields a method may carry in addition to its required ones. "source" only labels the request
# for the audit ledger; it grants nothing and changes no planning.
OPTIONAL_FIELDS = {"preview": {"source"}}


class AgentClient:
    def __init__(self, path=None):
        self.path = Path(path or Path.home() / ".linxai/agent.sock")

    def call(self, method, **fields):
        uid = os.getuid()
        SupervisedLinuxAdapter()._directories(self.path.parent, uid, private_leaf=True)
        info = self.path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise PermissionError("Untrusted application socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            timeout = CALL_TIMEOUTS.get(method, DEFAULT_CALL_TIMEOUT)
            sock.settimeout(timeout)
            sock.connect(str(self.path))
            if ipc.credentials(sock)[1] != uid:
                raise PermissionError("Wrong application peer")
            ipc.send(sock, {"version": 1, "method": method, **fields})
            value = ipc.receive(sock, timeout=timeout)
        if value.get("status") != "ok":
            raise ValueError(value.get("reason", "Application request failed"))
        return value["result"]


def serve(agent, path, stop=None):
    import fcntl
    path = Path(path)
    lock = os.open(path.parent / "agent.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    info = os.fstat(lock)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != agent.uid or info.st_nlink != 1 or info.st_mode & 0o077:
        os.close(lock)
        raise PermissionError("Unsafe agent lock")
    owns_socket = False
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(path):
            info = path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != agent.uid:
                raise PermissionError("Unknown socket entry; review before starting")
            path.unlink()  # Private directory + exclusive lifetime lock proves stale.
        agent.jobs.reconcile_restart()
        slots = threading.BoundedSemaphore(4)
        def handle(conn):
            with conn:
                try:
                    conn.settimeout(5)
                    uid = ipc.credentials(conn)[1]
                    if uid != agent.uid: raise PermissionError("Wrong peer")
                    request = ipc.receive(conn)
                    value = agent.handle(uid, request)
                    conn.settimeout(5)
                    ipc.send(conn, {"status": "ok", "result": value})
                except Exception as exc:
                    try:
                        ipc.send(conn, {"status": "error", "reason": f"{type(exc).__name__}: {str(exc)[:512]}"})
                    except Exception:
                        pass
                finally:
                    slots.release()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(path))
            owns_socket = True
            path.chmod(0o600)
            server.listen(8)
            server.settimeout(0.25)
            agent.audit_event("agent", "started", pid=os.getpid())     # SRS FR-10 startup record
            agent.jobs.start()
            agent.response_worker.thread.start()
            agent.priority.thread.start()
            agent.health.thread.start()
            from ai.local_http import warm         # background model load; the first chat no longer times out
            threading.Thread(target=warm, args=(getattr(agent.planner.model, "model", None),), daemon=True, name="linxai-model-warm").start()
            while not stop or not stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                if not slots.acquire(blocking=False):
                    conn.close()
                    continue
                threading.Thread(target=handle, args=(conn,), daemon=True).start()
    finally:
        agent.response_worker.stop.set()
        agent.priority.stop.set()
        agent.health.stop.set()
        agent.jobs.close()
        if owns_socket:
            agent.audit_event("agent", "stopped", pid=os.getpid())     # SRS FR-10 shutdown record
        if owns_socket and path.exists() and stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == agent.uid:
            path.unlink()
        os.close(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", default=str(Path.home() / ".linxai"))
    parser.add_argument("--workspace", help="Owner-configured private permitted workspace")
    args = parser.parse_args(argv)
    agent = Agent(args.state, args.workspace)
    serve(agent, Path(args.state) / "agent.sock")


if __name__ == "__main__":
    main()
