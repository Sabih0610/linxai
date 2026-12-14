"""Shared local operation lifecycle. Registry declarations are never approvals."""
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from uuid import uuid4

from .workflow_contracts import WORKFLOWS, TYPES as WORKFLOW_TYPES
from .registry import ActionError, ActionRegistry, PreparedAction, Privilege, Requirement


@dataclass(frozen=True)
class Identity:
    uid: int
    euid: int
    name: str

    def ordinary(self):
        return (type(self.uid) is int and type(self.euid) is int and self.uid > 0
                and self.euid == self.uid and isinstance(self.name, str) and bool(self.name))


@dataclass(frozen=True)
class Observation:
    operation_id: str
    requirement: Requirement
    ok: bool
    reason: str
    evidence: str = ""
    # Raw failure text for the audit record only (for example a worker traceback); the owner
    # is shown `reason`, which adapters keep to one plain sentence.
    detail: str = ""


def error_block(text):
    """The final error of a Python traceback, class name included; other text unchanged."""
    text = text if isinstance(text, str) else ""
    marker = "Traceback (most recent call last)"
    if marker not in text:
        return text
    lines = text[text.rindex(marker):].splitlines()[1:]
    # Frames, source lines and carets are indented; the error starts at the first line that is not.
    start = next((i for i, line in enumerate(lines) if line[:1].strip()), len(lines))
    return "\n".join(lines[start:])


def plain_cause(text, limit=200):
    """One bounded line of printable text for the owner from a failure text.

    Audit 11 Dec 2026 (H-3 / RC-10): the first 200 characters of a worker traceback were shown
    ("...did not pass completely: Traceback (most recent..."), which cut the error itself off.
    A traceback is reduced to its final error; a class name in front of a worded message is
    dropped. Everything is flattened to printable characters on one line because the text can
    come from a remote device, a command or a file name. The full text belongs in the audit
    record, never here, and this text is display only: nothing decides on it.
    """
    block = error_block(text)
    if block != text:
        name, _, message = block.partition(":")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", name) and " " in message.strip():
            block = message
    text = " ".join("".join(c if c.isprintable() else " " for c in block).split())
    if len(text) > limit:
        text = text[:limit - 3].rstrip() + "..."
    return text or "no error text was reported"


@dataclass(frozen=True)
class Execution:
    operation_id: str
    argv: tuple[str, ...]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    started: bool | None = True
    error: str = ""


@dataclass(frozen=True)
class Operation:
    operation_id: str
    identity: Identity
    request_json: str
    prepared: PreparedAction


def fingerprint(operation: Operation) -> str:
    p = operation.prepared
    payload = {
        "version": 1, "operation_id": operation.operation_id,
        "identity": asdict(operation.identity), "request": operation.request_json,
        "action": p.contract.identifier, "privilege": p.contract.privilege.value,
        "timeout_s": p.contract.timeout_s, "recovery": p.contract.recovery_supported,
        "parameters": asdict(p.parameters), "argv": p.argv,
        "stdin_sha256": hashlib.sha256(p.stdin).hexdigest(),
        "stdin_bytes": len(p.stdin), "checks": [asdict(c) for c in p.mandatory_checks],
        "execution_supported": p.execution_supported,
        "postconditions": [asdict(c) for c in p.postconditions],
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Approval:
    operation: Operation
    token: str


@dataclass(frozen=True)
class OperationResult:
    operation_id: str
    status: str
    reason: str
    fingerprint: str = ""
    executed: bool | None = False
    verified: bool = False
    stdout: str = ""
    stderr: str = ""
    recovery: str = "unsupported"
    audit_complete: bool = True
    restoration: dict | None = None
    # Requirement 25 (audit 11 Dec 2026, RB-07). New keys are appended; none is renamed.
    # returncode: exit status of the dispatched command; None when nothing ran or it is unknown.
    # duration_s: wall-clock seconds the dispatched command took; None when nothing was dispatched.
    returncode: int | None = None
    duration_s: float | None = None


@dataclass(frozen=True)
class LocalPolicy:
    """Backend-owned local account/action allowlist, independent of client claims."""
    owner_uid: int
    allowed_actions: frozenset[str] = frozenset({
        "disk.usage", "memory.usage", "ports.listen", "service.status",
        "file.create", "directory.create", *WORKFLOWS,
        "process.list", "process.priority.lower", "resource.forecast", "path.inspect", "user.lookup",
        "response.autopolicy.status",
    })

    def allows(self, identity: Identity, action: str) -> bool:
        return identity.ordinary() and identity.uid == self.owner_uid and action in self.allowed_actions


@dataclass(frozen=True)
class _Pending:
    operation: Operation
    digest: str
    observations: tuple[Observation, ...]
    expires: float


class _Stop(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status, self.reason = status, reason


class OperationService:
    """In-process API for local CLI/desktop callers, not an authenticated IPC server.

    system, policy and audit are trusted server dependencies, never request fields.
    run() is the normal entry; prepare()/execute() permit reviewed delayed dispatch.
    """
    # Measures the dispatched command only. Separate from `clock`, which decides deadlines.
    timer = staticmethod(time.monotonic)

    def __init__(self, registry: ActionRegistry, system, policy: LocalPolicy, audit,
                 *, clock=time.monotonic, approval_ttl_s=30.0, validation_timeout_s=5.0):
        if not 0 < approval_ttl_s <= 60 or not 0 < validation_timeout_s <= 30:
            raise ValueError("invalid server deadline configuration")
        self.registry, self.system, self.policy, self.audit = registry, system, policy, audit
        self.clock, self.ttl, self.validation_timeout = clock, approval_ttl_s, validation_timeout_s
        self._pending = {}
        self._lock = threading.Lock()

    def _emit(self, op_id, phase, status, digest="", **details):
        try:
            self.audit.append({"operation_id": op_id, "phase": phase, "status": status,
                               "fingerprint": digest, "timestamp": datetime.now(timezone.utc).isoformat(),
                               "details": details})
        except Exception as exc:
            raise _Stop("audit_failed", f"Required {phase} audit write failed: {exc}") from exc

    def _finish(self, op_id, status, reason, digest="", execution=None, verified=False, duration=None):
        returncode = execution.returncode if execution and type(execution.returncode) is int else None
        result = OperationResult(op_id, status, reason, digest,
                                 execution.started if execution else False, verified,
                                 execution.stdout if execution else "", execution.stderr if execution else "",
                                 audit_complete=status != "audit_failed", returncode=returncode, duration_s=duration)
        if verified and execution and getattr(self, "_current_prepared", None) and self._current_prepared.contract.recovery_supported:
            try:
                from dataclasses import replace
                proposal = self.system.recovery_request(self._current_prepared, execution)
                restore = self.registry.prepare(proposal["action"], proposal["parameters"])
                identity = self._identity()
                # An admin restoration is only offered for review here; it still needs a
                # new preview, confirmation and broker OS authorization before dispatch.
                admin = restore.contract.privilege is Privilege.AUTHENTICATED_ADMIN
                if not admin and not self.policy.allows(identity, restore.contract.identifier): raise PermissionError("Restoration policy denied")
                current = [c for c in restore.mandatory_checks if not (admin and c.identifier == "authenticated_authorization")]
                if not all(self.system.check(op_id, check, identity).ok for check in current): raise ValueError("Restoration current checks failed")
                result = replace(result, recovery="available_for_review", restoration=proposal)
            except Exception:
                from dataclasses import replace
                result = replace(result, recovery="requires_review")
        try:
            self._emit(op_id, "result", status, digest, reason=reason, executed=result.executed,
                       verified=verified, recovery=result.recovery, returncode=returncode, duration_s=duration)
        except Exception as exc:
            return OperationResult(op_id, "audit_failed", f"{status}: {reason}; result audit failed: {exc}",
                                   digest, result.executed, verified, result.stdout, result.stderr,
                                   audit_complete=False, returncode=returncode, duration_s=duration)
        return result

    def _identity(self):
        try:
            identity = self.system.resolve_identity()
        except Exception as exc:
            raise _Stop("identity_unavailable", str(exc)) from exc
        if not isinstance(identity, Identity) or not identity.ordinary():
            raise _Stop("identity_denied", "Run as an ordinary account without sudo, root or setuid identity")
        return identity

    def _authorize(self, identity, prepared):
        # This gate is unconditional, even if a custom policy mistakenly allows admin.
        if prepared.contract.privilege is Privilege.AUTHENTICATED_ADMIN:
            # Audit 11 Dec 2026 (H-10): this said "Trusted privilege broker is unavailable" while the
            # broker was ready. The broker is never asked on this path; say that instead.
            raise _Stop("authentication_authorization_required",
                        "This direct typed request does not use the privilege broker, so administrative actions "
                        "cannot run here; use linxai --ask and confirm the preview")
        if self.policy.allows(identity, prepared.contract.identifier) is not True:
            raise _Stop("authorization_denied", "Account/action is not allowed by the independent operation policy")

    def _observations(self, operation, phase, execution=None):
        requirements = (operation.prepared.mandatory_checks if phase == "validation"
                        else operation.prepared.postconditions)
        digest = fingerprint(operation)
        if not requirements:
            raise _Stop("validation_failed", "Required observation list is empty")
        # Remote devices (contract timeout >= 20 s, e.g. routers across the internet) need a
        # proportionally larger observation budget; local actions keep the strict default.
        timeout_s = operation.prepared.contract.timeout_s
        budget = self.validation_timeout if timeout_s < 20 else max(self.validation_timeout, min(25.0, 0.8 * timeout_s))
        deadline = self.clock() + budget
        observations = []
        for required in requirements:
            if self.clock() >= deadline:
                raise _Stop(f"{phase}_failed", "Observation budget expired before completion")
            try:
                if phase == "validation":
                    observed = self.system.check(operation.operation_id, required, operation.identity)
                else:
                    observed = self.system.verify(operation.operation_id, required,
                                                  operation.prepared, execution, operation.identity)
            except Exception as exc:
                observed = Observation(operation.operation_id, required, False, f"Observation failed: {exc}")
            valid = (isinstance(observed, Observation) and observed.operation_id == operation.operation_id
                     and observed.requirement == required and type(observed.ok) is bool
                     and isinstance(observed.reason, str) and isinstance(observed.evidence, str)
                     and isinstance(observed.detail, str))
            passed = valid and observed.ok and self.clock() < deadline
            # The audit record keeps the adapter's full reason and, when given, its raw detail.
            extra = {"detail": observed.detail[:4096]} if valid and observed.detail else {}
            self._emit(operation.operation_id, phase, "passed" if passed else "failed", digest,
                       requirement=required.identifier,
                       reason=observed.reason if valid else "Missing, malformed or uncorrelated observation",
                       evidence_sha256=hashlib.sha256(observed.evidence.encode()).hexdigest() if valid else "",
                       **extra)
            if not passed:
                # SQA 7 Dec 2026: health showed only "did not pass completely" while the audit held
                # the cause ("Command deadline exceeded"). The owner now sees the cause too.
                # Audit 11 Dec 2026 (H-3): the cause comes first, as one plain line, because the
                # health view shows 80 characters and the old prefix used 57 of them.
                cause = ("Missing, malformed or uncorrelated observation" if not valid else
                         observed.reason if not observed.ok else "observation arrived after the deadline")
                raise _Stop(f"{phase}_failed", f"{plain_cause(cause)} (failed check: {required.identifier})")
            observations.append(observed)
        return tuple(observations)

    def _prepare_final(self, request, op_id):
        prepared = self.registry.prepare(request["action"], request["parameters"])
        from .face_contracts import FaceParameters
        from .response_contracts import NetworkResponse, RevokeResponse
        from .autopolicy_contracts import AutopolicySet, AutopolicyUnblock
        if isinstance(prepared.parameters, (NetworkResponse, RevokeResponse, FaceParameters, AutopolicySet, AutopolicyUnblock, *WORKFLOW_TYPES)):
            from dataclasses import replace
            payload = json.loads(prepared.stdin)
            payload["operation_id"] = op_id
            prepared = replace(prepared, stdin=json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        return prepared

    def _new_operation_id(self):
        return str(uuid4())

    def prepare(self, request: dict) -> Approval | OperationResult:
        op_id = self._new_operation_id()
        digest = ""
        try:
            self._emit(op_id, "received", "pending")
            if not isinstance(request, dict) or set(request) != {"action", "parameters"} or not isinstance(request["parameters"], dict):
                raise _Stop("invalid_request", "Expected only action and a parameters object; client identity/approval claims are forbidden")
            # Snapshot the JSON envelope and validate using the existing registry.
            request_json = json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False)
            snapshot = json.loads(request_json)
            preliminary = self._prepare_final(snapshot, op_id)
            identity = self._identity()
            self._emit(op_id, "identity", "resolved", uid=identity.uid, euid=identity.euid)
            self._authorize(identity, preliminary)
            self._emit(op_id, "authorization", "allowed", action=preliminary.contract.identifier, uid=identity.uid, source=getattr(self,"authorization_source","local_policy"))
            final = self._prepare_final(snapshot, op_id)
            self._current_prepared = final
            operation = Operation(op_id, identity, request_json, final)
            digest = fingerprint(operation)
            self._emit(op_id, "constructed", "ready", digest, action=final.contract.identifier)
            observations = self._observations(operation, "validation")
            token = secrets.token_urlsafe(32)
            self._emit(op_id, "approval", "issued", digest)
            with self._lock:
                # Expired approvals are removed; tokens never survive process restart.
                self._pending = {k: v for k, v in self._pending.items() if v.expires > self.clock()}
                self._pending[token] = _Pending(operation, digest, observations, self.clock() + self.ttl)
            return Approval(operation, token)
        except _Stop as exc:
            return self._finish(op_id, exc.status, exc.reason, digest)
        except (ActionError, TypeError, ValueError) as exc:
            return self._finish(op_id, "invalid_request", str(exc), digest)
        except Exception as exc:
            return self._finish(op_id, "preparation_failed", str(exc), digest)

    def execute(self, approval: Approval) -> OperationResult:
        execution = duration = None
        # Only server-issued tokens are recognized. Always use the server ID for audit.
        with self._lock:
            pending = (self._pending.pop(approval.token, None)
                       if isinstance(approval, Approval) and isinstance(approval.token, str) else None)
        if pending is None:
            return self._finish(str(uuid4()), "approval_invalid", "Unknown or already consumed approval")
        operation = pending.operation
        op_id, digest = operation.operation_id, pending.digest
        try:
            if self.clock() >= pending.expires:
                raise _Stop("approval_expired", "Approval expired; revalidation is required")
            if not hmac.compare_digest(fingerprint(approval.operation), digest):
                raise _Stop("approval_invalid", "Approved operation was altered; revalidation is required")
            if not hmac.compare_digest(fingerprint(operation), digest):
                raise _Stop("approval_invalid", "Stored operation changed; revalidation is required")
            identity = self._identity()
            if identity != operation.identity:
                raise _Stop("identity_denied", "Requesting identity changed since validation")
            self._authorize(identity, operation.prepared)
            snapshot = json.loads(operation.request_json)
            fresh = self._observations(operation, "validation")
            if fresh != pending.observations:
                raise _Stop("state_changed", "Required system state changed since approval; revalidation is required")
            reconstructed = self._prepare_final(snapshot, op_id)
            if reconstructed != operation.prepared or fingerprint(operation) != digest:
                raise _Stop("approval_invalid", "Operation/registry changed; revalidation is required")
            self._authorize(identity, operation.prepared)
            self._emit(op_id, "execution", "starting", digest, argv=list(operation.prepared.argv[:3]))
            if self.clock() >= pending.expires:
                raise _Stop("approval_expired", "Approval expired before dispatch; revalidation is required")
            began = self.timer()
            try:
                returned = self.system.execute(op_id, operation.prepared, identity)
            except Exception as exc:
                duration = round(self.timer() - began, 3)
                execution = Execution(op_id, operation.prepared.argv, None, started=None,
                                      error=f"Execution adapter failed; side effects are unconfirmed: {exc}")
                raise _Stop("execution_failed", execution.error) from exc
            duration = round(self.timer() - began, 3)
            if (not isinstance(returned, Execution) or returned.operation_id != op_id
                    or returned.argv != operation.prepared.argv
                    or type(returned.started) is not bool
                    or not all(isinstance(value, str) for value in (returned.stdout, returned.stderr, returned.error))):
                execution = Execution(op_id, operation.prepared.argv, None, started=None, error="Execution state is unconfirmed")
                raise _Stop("execution_failed", "Adapter returned an uncorrelated execution result")
            execution = returned
            self._emit(op_id, "execution", "completed", digest, returncode=execution.returncode,
                       started=execution.started, error=execution.error, duration_s=duration)
            if not execution.started or execution.error or type(execution.returncode) is not int or execution.returncode != 0:
                reason = execution.error or f"Command exited {execution.returncode}"
                if not execution.error and execution.stderr.strip():
                    # The command's own last error, as one line; all of stderr stays in the result.
                    reason += ": " + plain_cause(execution.stderr, 160)
                raise _Stop("execution_failed", reason)
            self._observations(operation, "verification", execution)
            return self._finish(op_id, "succeeded", "All required postconditions verified", digest, execution, True, duration)
        except _Stop as exc:
            return self._finish(op_id, exc.status, exc.reason, digest, execution, duration=duration)
        except Exception as exc:
            return self._finish(op_id, "operation_failed", str(exc), digest, execution, duration=duration)

    def run(self, request: dict) -> OperationResult:
        prepared = self.prepare(request)
        return self.execute(prepared) if isinstance(prepared, Approval) else prepared
