"""Durable bounded jobs; no automatic replay after uncertain dispatch."""
from dataclasses import asdict
import hashlib
import json
import queue
import threading
import time
from uuid import uuid4

from .registry import Privilege
from .service import Approval

READS = frozenset({"disk.usage", "memory.usage", "ports.listen", "service.status", "process.list", "resource.forecast",
                   "path.inspect", "user.lookup", "iot.inspect", "device.config.read", "device.discover", "device.inspect", "firewall.inspect", "response.autopolicy.status"})
REMOTE_READS = frozenset({"disk.usage", "memory.usage", "ports.listen", "service.status"})


def is_read(request):
    """Read-only jobs can be cancelled and an unverified read is a failed read, not a change to review.
    A remote.operation is a read when its nested typed action is one."""
    if request["action"] in READS:
        return True
    parameters = request.get("parameters") or {}
    return request["action"] == "remote.operation" and parameters.get("action") in REMOTE_READS


def _target(parameters):
    """What an administrative request acts on, for the owner's record (no secrets are parameters)."""
    for name in ("service", "policy_id", "asset", "path"):
        if isinstance(parameters.get(name), str):
            return f"{name} {parameters[name][:200]}"
    if "pid" in parameters:
        return f"process {parameters['pid']}"
    if "address" in parameters:
        return f"address {str(parameters['address'])[:64]} port {parameters.get('port')}"
    return "this machine"


def _broker_level(result):
    """A refused or unconfirmed administrative request is an error in the owner's log, whatever
    word the broker used for it; only a verified success is routine."""
    return "info" if result.status == "succeeded" else "error"


TERMINAL = frozenset({"succeeded", "failed", "cancelled", "unknown", "review_required", "interrupted_before_dispatch"})
# Never retired: work in flight and outcomes the owner still has to review.
RETAINED = frozenset({"queued", "validating", "approved", "dispatching", "cancelling", "unknown", "review_required"})


def digest(request, workspace, uid, prepared):
    # Bind the resolved backend target, fixed program/argv, server privilege,
    # mandatory checks and postconditions as well as the wire request.
    contract = prepared.contract
    binding = {"action": contract.identifier, "privilege": contract.privilege.value,
               "timeout": contract.timeout_s, "recovery": contract.recovery_supported,
               "parameters": asdict(prepared.parameters), "argv": prepared.argv,
               "stdin_sha256": hashlib.sha256(prepared.stdin).hexdigest(),
               "checks": [asdict(check) for check in prepared.mandatory_checks],
               "postconditions": [asdict(check) for check in prepared.postconditions]}
    return hashlib.sha256(json.dumps({"schema": 2, "request": request, "workspace": workspace,
        "uid": uid, "prepared": binding}, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


class Jobs:
    def __init__(self, store, registry, uid, service_factory, broker, *, clock=time.time, incidents=None, conflicts=None,
                 audit=None):
        self.store, self.registry, self.uid = store, registry, uid
        self.service_factory, self.broker, self.clock = service_factory, broker, clock
        # Optional owner ledger (append(record)). Audit 11 Dec 2026 (H-5): an administrative job
        # went only to the broker's root-only ledger, so the owner had no record of the attempt
        # or of the refusal. The agent passes its own ledger here.
        self.audit = audit
        # Optional read-only source of recent monitor incidents (requirement 41).
        self.incidents = incidents
        # Optional read-only conflict analysis (requirements 19-21): (action, parameters) -> dict.
        self.conflicts = conflicts
        self.queue, self.lock = queue.Queue(maxsize=128), threading.RLock()
        # Second lane for non-interactive jobs (automatic response). They never prompt, so they
        # must not wait behind an owner job that is sitting at a password prompt for up to
        # 160 s (audit 11 Dec 2026, CA-16). Same checks, same broker policy; only the queue differs.
        self.automatic = queue.Queue(maxsize=32)
        self.degraded = None
        self.stop_event, self.cancels = threading.Event(), {}
        self.worker = threading.Thread(target=self._loop, args=(self.queue,), daemon=True, name="linxai-jobs")
        self.automatic_worker = threading.Thread(target=self._loop, args=(self.automatic,), daemon=True,
                                                 name="linxai-jobs-automatic")

    def reconcile_restart(self):
        # Recovery never replays a mutation whose execution may have started.
        for row in self.store.list("job", 1000):
            if row["state"] in {"dispatching", "cancelling"}:
                row["state"] = "unknown"
                row["recovery"] = "Read-only reconciliation required; never auto-retry"
                self.save(row)
            elif row["state"] in {"preview", "queued", "validating", "approved"}:
                row["state"] = "interrupted_before_dispatch"
                self.save(row)

    def save(self, row):
        row["updated"] = self.clock()
        self.store.put("job", row["id"], row)

    def preview(self, request, *, text="", plan=None, interactive=True):
        """interactive=False (automatic response jobs) is restriction-only: the broker may then
        use the root automatic policy or refuse, never an OS password or face prompt."""
        prepared = self.registry.prepare(request["action"], request["parameters"])
        request = json.loads(json.dumps(request, allow_nan=False))
        target = {"account_uid": self.uid, "workspace": self.registry.permitted_workspace}
        asset_name = getattr(prepared.parameters, "asset", None)
        if asset_name is not None:
            asset = json.loads(self.registry.assets_json)[asset_name]
            target.update(asset=asset_name, **{key: asset[key] for key in ("platform", "host", "port", "username", "expected_uid", "path") if key in asset})
        row = {"id": str(uuid4()), "uid": self.uid, "state": "preview", "request": request, "target": target,
               "digest": digest(request, self.registry.permitted_workspace, self.uid, prepared),
               "plan": {key: plan[key] for key in ("intent", "target", "port", "pre_conditions", "workflow") if plan and key in plan},
               "expires": self.clock() + 60, "created": self.clock(), "text": text[:8192],
               "privilege": prepared.contract.privilege.value,
               "mandatory_checks": [r.identifier for r in prepared.mandatory_checks],
               "postconditions": [r.identifier for r in prepared.postconditions], "recovery": "unsupported"}
        if interactive is False:
            row["interactive"] = False
        row.update(self._security_context(prepared))
        if self.conflicts is not None:
            try:
                row["conflicts"] = self.conflicts(prepared.contract.identifier, request["parameters"])
            except Exception as exc:
                row["conflicts"] = {"decision": "warn", "findings": [{"level": "warn", "code": "analysis_unavailable",
                                                                     "detail": type(exc).__name__}], "alternatives": []}
        now = self.clock()                 # without retention the 1000-record cap stopped all previews for good
        self.store.retire("job", lambda old: old.get("state") not in RETAINED
                          and not (old.get("state") == "preview" and old.get("expires", 0) > now))
        # Progress tails are display-only; they were never retired and, once 1000 existed,
        # every later progress write failed silently (analysis 6 Dec 2026, item 11).
        self.store.retire("progress", lambda old: True)
        self.save(row)
        return row

    def _security_context(self, prepared):
        # Advisory only: not part of the digest, never blocks or authorizes.
        if self.incidents is None:
            return {"security_context": "not_configured", "security_warnings": []}
        from security.warnings import preview_warnings
        try:
            incidents = self.incidents()
        except Exception:
            return {"security_context": "unavailable", "security_warnings": []}
        if incidents is None:
            return {"security_context": "monitor_not_connected", "security_warnings": []}
        warnings = preview_warnings(incidents, action=prepared.contract.identifier,
                                    privilege=prepared.contract.privilege.value, now=self.clock())
        return {"security_context": "checked", "security_warnings": warnings}

    def confirm(self, key, approved_digest):
        with self.lock:
            if self.degraded or self.stop_event.is_set():
                raise ValueError("Job worker unavailable; admission disabled")
            row = self.store.get("job", key)
            if not row or row["state"] != "preview" or row["expires"] <= self.clock():
                raise ValueError("Preview expired, consumed or absent")
            # Each refusal names its own cause (audit 11 Dec 2026, H-10: a missing digest was
            # reported as "preview changed").
            if not isinstance(approved_digest, str) or not approved_digest:
                raise PermissionError("The preview's digest is required to confirm it; pass the digest shown with the preview")
            if approved_digest != row["digest"]:
                raise PermissionError("The digest does not match this preview; use the digest shown with it, or preview again")
            prepared = self.registry.prepare(row["request"]["action"], row["request"]["parameters"])
            expected = digest(row["request"], self.registry.permitted_workspace, self.uid, prepared)
            if expected != row["digest"] or row["uid"] != self.uid:
                raise PermissionError("Preview action/parameters/target changed; preview again")
            if (row.get("conflicts") or {}).get("decision") == "block":
                raise ValueError("Preview analysis found a certain failure; review its findings/alternatives and preview again")
            lane = self.automatic if row.get("interactive") is False else self.queue
            if lane.full():
                raise ValueError("Job admission queue is full")
            row["state"] = "queued"
            self.save(row)
            lane.put_nowait(key)
            return row

    def cancel(self, key):
        with self.lock:
            row = self.store.get("job", key)
            if not row:
                raise ValueError("Unknown job")
            if row["state"] in {"preview", "queued"}:
                row["state"] = "cancelled"
                self.save(row)
                return row
            if row["state"] in {"validating", "approved", "dispatching"} and is_read(row["request"]) and key in self.cancels:
                self.cancels[key].set()
                row["state"] = "cancelling"
                self.save(row)
                return row
            raise ValueError("This phase/action cannot be safely cancelled; inspect its result")

    def process(self, key):
        with self.lock:
            row = self.store.get("job", key)
            if not row or row["state"] != "queued":
                return
            event = self.cancels[key] = threading.Event()
            row["state"] = "validating"
            self.save(row)
        result, dispatching, broker_result = None, False, False
        try:
            prepared = self.registry.prepare(row["request"]["action"], row["request"]["parameters"])
            if row["uid"] != self.uid or digest(row["request"], self.registry.permitted_workspace, self.uid, prepared) != row["digest"]:
                raise PermissionError("Confirmed request or resolved target changed; preview again")
            if prepared.contract.privilege is Privilege.AUTHENTICATED_ADMIN:
                # The owner's record of the attempt comes first: no record, no dispatch.
                self._record(key, "dispatch", "sent", module="broker", job_id=key, action=prepared.contract.identifier,
                             target=_target(asdict(prepared.parameters)), interactive=row.get("interactive") is not False,
                             recorded_by="agent")
                row.update(state="dispatching", operation_id=key)
                self.save(row)  # Durable intent before sending a privileged request.
                dispatching = True
                if row.get("interactive") is False:
                    result = self.broker.run(row["request"], operation_id=key, interactive=False)
                else:
                    result = self.broker.run(row["request"], operation_id=key)
                broker_result = True
            else:
                service = self.service_factory(event)
                service_prepared = service.registry.prepare(row["request"]["action"], row["request"]["parameters"])
                if digest(row["request"], service.registry.permitted_workspace, self.uid, service_prepared) != row["digest"]:
                    raise PermissionError("Execution service target differs from confirmed preview")
                service.system.progress = lambda op_id, stream, tail: self.store.put("progress", key, {"operation_id": op_id, "stream": stream, "tail": tail})
                approval = service.prepare(row["request"])
                if isinstance(approval, Approval):
                    row.update(state="approved", operation_id=approval.operation.operation_id)
                    self.save(row)
                    row["state"] = "dispatching"
                    self.save(row)
                    dispatching = True
                    result = service.execute(approval)
                else:
                    result = approval
            data = asdict(result)
            for name in ("stdout", "stderr"):
                data[name] = data[name][:16384]
            state = "succeeded" if result.status == "succeeded" else "failed"
            if result.executed is None:
                state = "unknown"
            elif result.executed and not result.verified and not is_read(row["request"]):
                state = "review_required"
            elif event.is_set() and "Cancelled" in result.reason:
                state = "cancelled"
            # What came back, in the owner's ledger: the broker's answer (granted, refused, or
            # unconfirmed) for an administrative job, and for every job the link from the job id
            # the owner was shown to the audited operation id. Best effort after the fact; a
            # failed write is reported in the result, it cannot undo what already happened.
            try:
                if broker_result:
                    self._record(result.operation_id, "result", result.status, module="broker", level=_broker_level(result),
                                 job_id=key, action=prepared.contract.identifier, state=state,
                                 reason=str(result.reason)[:512], executed=result.executed, verified=result.verified,
                                 recorded_by="agent")
                else:
                    self._record(result.operation_id, "job", state, job_id=key, action=prepared.contract.identifier)
            except Exception:
                data["audit_complete"] = False
            row.update(state=state, result=data, operation_id=result.operation_id)
            self.save(row)
        except Exception as exc:
            row.update(state="unknown" if dispatching else "failed", error=type(exc).__name__, recovery="review_required" if dispatching else "unsupported")
            self.save(row)
            try:
                self._record(row.get("operation_id") or key, "job", row["state"], job_id=key,
                             action=row["request"]["action"], error=type(exc).__name__)
            except Exception:
                pass
        finally:
            with self.lock:
                self.cancels.pop(key, None)

    def _record(self, operation_id, phase, status, *, module=None, level=None, **details):
        """One record in the owner's ledger; a write failure propagates to the caller. Records
        about a broker dispatch carry module "broker" (`linxai --logs N --module broker`) and
        say they were written by the agent: the broker's own ledger is root-only and separate."""
        if self.audit is None:
            return
        record = {"operation_id": operation_id, "phase": phase, "status": status, "fingerprint": "", "details": details}
        if module:
            record["module"] = module
        if level:
            record["level"] = level
        self.audit.append(record)

    def reconcile(self, key):
        row = self.store.get("job", key)
        if not row or row["state"] not in {"unknown", "review_required"}:
            raise ValueError("Only uncertain jobs need reconciliation")
        service = self.service_factory(threading.Event())
        request = row["request"]
        if request["action"].startswith("service."):
            result = service.run({"action": "service.status", "parameters": {"service": request["parameters"]["service"]}})
            observation = {"current_state": asdict(result), "original_dispatch": "unknown; this read does not prove the original execution"}
        elif request["action"] in {"file.create", "directory.create"}:
            from .service import Execution
            prepared = self.registry.prepare(request["action"], request["parameters"])
            identity = service.system.resolve_identity()
            # These are filesystem observations, not fabricated command-exit evidence.
            observed = [service.system.verify(str(uuid4()), required, prepared,
                        Execution("not-dispatched", prepared.argv, None, started=False), identity)
                        for required in prepared.postconditions if required.identifier != "exit_code"]
            observation = {"current_postconditions_match": all(o.ok for o in observed),
                           "checks": [asdict(o) for o in observed], "original_dispatch": "unknown"}
        elif request["action"] == "remote.operation" and request["parameters"].get("action", "").startswith("service."):
            # Agentless/remote service change that timed out: read the same unit on the same asset.
            nested = json.loads(json.dumps(request["parameters"]["parameters"]))
            result = service.run({"action": "remote.operation", "parameters": {"asset": request["parameters"]["asset"],
                                  "action": "service.status", "parameters": {"service": nested["service"]}}})
            observation = {"current_state": asdict(result), "original_dispatch": "unknown; this read does not prove the original execution"}
        else:
            raise ValueError("No validated read-only reconciliation for this action")
        row["reconciliation"] = observation
        self.save(row)
        return row

    def _loop(self, lane=None):
        lane = self.queue if lane is None else lane
        while not self.stop_event.is_set():
            try:
                key = lane.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self.process(key)
            except Exception as exc:
                self.degraded = type(exc).__name__
                self.stop_event.set()
            finally:
                lane.task_done()

    def start(self):
        self.worker.start()
        self.automatic_worker.start()

    def close(self):
        self.stop_event.set()
        for worker in (self.worker, self.automatic_worker):
            if worker.is_alive():
                worker.join(timeout=2)
