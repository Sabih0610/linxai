"""Ordinary-user application API and durable jobs, independent of desktop lifetime."""
from dataclasses import asdict
import argparse
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import threading
import time

from ai.local_planner import Planner
from . import ipc
from .audit import JsonlAudit, MemoryTrail
from .broker import BrokerClient
from .jobs import Jobs, is_read
from .registry import ActionRegistry, UnsupportedAction
from .service import LocalPolicy, OperationService
from .store import Store
from .supervised import SupervisedLinuxAdapter
from .workflows import WorkflowSystem, assets


BUSY = ("The security monitor is writing a large batch (for example while catching up after a restart); "
        "this view refreshes when it finishes. If it does not, try again in a few seconds")
ID_FIELD = re.compile(r"[0-9A-Za-z-]{8,64}")


def resolve_record_id(store, kinds, ident):
    """(kind, full id) of the stored record `ident` names, or None when none does.

    An exact id always wins. Otherwise only a prefix of 8 or more characters (what --timeline
    prints) may match, and only when exactly one record has it; a short or ambiguous prefix is
    refused with a sentence. Applied only to incident and anomaly ids where they are read:
    confirmation digests, job approvals and other identifiers are never matched this way."""
    for kind in kinds:
        if store.get(kind, ident):
            return kind, ident
    if not ID_FIELD.fullmatch(ident):
        if re.fullmatch(r"[0-9A-Za-z-]{1,7}", ident):
            raise ValueError("An id prefix needs at least 8 characters; copy more of the id from --timeline")
        return None
    matches = [(kind, full) for kind in kinds for full in store.match_prefix(kind, ident)]
    if len(matches) > 1:
        raise ValueError("That id prefix matches more than one record; give more characters of the id")
    return matches[0] if matches else None


class Busy(RuntimeError):
    """The monitor held its database's write lock longer than the 5 s wait; nothing is wrong."""


def _locked(exc):
    return isinstance(exc, sqlite3.OperationalError) and any(word in str(exc).lower() for word in ("locked", "busy"))


def error_reply(exc):
    """The reply for a refused or failed request. `reason` keeps its "Class: text" form for
    existing readers; `message` is the text alone, for people; `error` is the class name."""
    message = str(exc)[:512]
    return {"status": "error", "reason": f"{type(exc).__name__}: {message}", "error": type(exc).__name__, "message": message}


def background_runner(service, stop):
    """runner(request, trail=None) for the opt-in background workers (health polling and the
    priority policy).

    Their read-only observations go through the ordinary operation service, with every check,
    but the phase records go to `trail` (a MemoryTrail the worker reads, or one that is dropped)
    and not to the owner's ledger: each read wrote about 18 records, and that turned the whole
    32 MiB ledger over in about a day (audit 11 Dec 2026, CA-03 and RB-05). The workers record
    their own decisions and state changes. A request that is not a read (the priority policy
    lowering a process) always gets the ledger, whatever the caller passes.

    service(event, audit) -> OperationService; stop() -> the worker's stop event."""
    def run(request, trail=None):
        try:
            quiet = is_read(request)
        except (KeyError, TypeError):
            quiet = False
        sink = (MemoryTrail() if trail is None else trail) if quiet else None
        return service(stop(), sink).run(request)
    return run


def job_summary(row, now):
    """One line for a job list: the first line of its result, or where it stands."""
    from .explain import outcome, result_text
    lines = result_text(row)
    if not lines:
        return outcome(row, now)[:240]
    if lines[0].endswith(":") and len(lines) > 1:      # a heading: add its first entry
        return (lines[0] + " " + lines[1].strip())[:240]
    return lines[0][:240]


class Agent:
    def __init__(self, state, workspace=None, *, model=None, broker=None):
        system = SupervisedLinuxAdapter()
        identity = system.resolve_identity()
        if not identity.ordinary():
            raise PermissionError("Agent requires an ordinary Linux account")
        self.uid, self.state = identity.uid, Path(state).absolute()
        self.store = Store(self.state / "application.sqlite")
        self.registry = ActionRegistry(workspace, actor_uid=self.uid, assets_json=assets(self.state / "assets.json", self.uid))
        from ai.phrases import PhraseMatcher
        # The owner's learned wordings live beside the other per-user state (mode 600; see ai/phrases.py).
        from ai.plan_cache import PlanCache, FILE_NAME as PLAN_CACHE
        self.planner = Planner(self.registry, model, PhraseMatcher(self.state / "learned_phrases.json"),
                               PlanCache(self.state / PLAN_CACHE))
        self.offered, self.pending_learning = {}, {}
        from ai.conversation import Conversation
        self.conversation = Conversation()
        from ai.network_planner import NetworkPlanner
        self.network = NetworkPlanner(self.registry, self.device_profile, self.planner.model)
        self.audit = JsonlAudit(self.state / "operations.jsonl")
        def service(event, audit=None):
            adapter = WorkflowSystem()
            adapter.cancel_event = event
            return OperationService(self.registry, adapter, LocalPolicy(self.uid), self.audit if audit is None else audit)
        self.jobs = Jobs(self.store, self.registry, self.uid, service, broker or BrokerClient(),
                         incidents=self.recent_incidents, conflicts=self.analyze_conflicts, audit=self.audit)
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
            runner=background_runner(service, lambda: self.priority.stop),
            protected_pids=(os.getpid(),))
        # Requirement 46: one-second CPU and memory samples in a fixed window; unprivileged, read-only.
        from .system import ResourceSampler
        self.resources = ResourceSampler()
        # Opt-in health polling of configured assets (requirement 56, D6): read-only typed actions
        # through the ordinary operation service; off unless the owner's private config enables it.
        from .remote_health import CONFIG_NAME as HEALTH_CONFIG, HealthPoller, load_config as load_health
        self.health = HealthPoller(
            runner=lambda request: self.jobs.service_factory(self.health.stop).run(request),
            quiet_runner=background_runner(service, lambda: self.health.stop),
            config_loader=lambda: load_health(self.state / HEALTH_CONFIG, self.uid, self.registry.permitted_workspace),
            assets_loader=lambda: json.loads(self.registry.assets_json), store=self.store,
            audit=JsonlAudit(self.state / "operations.jsonl", module="health"))

    def security_read(self, reader):
        """reader(store) over the monitor's database, opened and closed here.

        None when the monitor has never written one. Busy when the monitor holds the write lock
        longer than the wait: audit 11 Dec 2026 (CA-02, RB-10), only the open in the `security`
        method was guarded, so a lock met by any later read, or by the timeline, the logs or an
        explanation, still reached the owner as "OperationalError: database is locked". Every
        read of that database now goes through here. Other database faults are not hidden."""
        database = self.state / "security.sqlite"
        if not database.exists():
            return None
        try:
            security = Store(database)
            try:
                return reader(security)
            finally:
                security.close()
        except sqlite3.OperationalError as exc:
            if not _locked(exc):
                raise
            raise Busy(BUSY) from None

    def explain(self, method, request):
        """Log viewer (requirement 61) and deterministic explain mode (62)."""
        from .explain import (LEVELS, explain_anomaly, explain_incident, explain_job, find_records, outcome,
                              recent_activity, result_text, tail_jsonl)
        ledger = self.state / "operations.jsonl"
        if method == "timeline":
            from .explain import timeline
            limit = request["limit"]
            if type(limit) is not int or not 1 <= limit <= 200:
                raise ValueError("limit must be 1..200")
            jobs = self.store.list("job", limit)
            incidents, anomalies, policies, busy = [], [], [], False
            try:
                found = self.security_read(lambda security: (security.list("incident", limit), security.list("anomaly", limit),
                                                             security.list("policy", limit)))
                if found:
                    incidents, anomalies, policies = found
            except Busy:
                busy = True                # show what can be read; say what is missing
            # A job is one row: its audited operation is not listed a second time.
            audit = recent_activity(ledger, limit, skip_operations={job.get("operation_id") for job in jobs if job.get("operation_id")})
            reply = {"timeline": timeline(jobs, audit, incidents, anomalies, policies, limit), "busy": busy}
            if busy:
                reply["note"] = BUSY
            return reply
        if method == "logs":
            limit = request["limit"]
            if type(limit) is not int or not 1 <= limit <= 200:
                raise ValueError("limit must be 1..200")
            module, level, ident = request.get("module"), request.get("level"), request.get("id")
            if module is not None and (not isinstance(module, str) or not 1 <= len(module) <= 64):
                raise ValueError("module must be a module or event name")
            if level is not None and (not isinstance(level, str) or level not in LEVELS):
                raise ValueError("level must be info, warning or error")
            if ident is not None and (not isinstance(ident, str) or not ID_FIELD.fullmatch(ident)):
                raise ValueError("id must be a job or operation id, or its first 8 or more characters")
            # Filters reach the whole retained ledger: the last `limit` records that match.
            records = (find_records(ledger, limit, module=module, level=level, ident=ident) if module or level or ident
                       else tail_jsonl(ledger, limit))
            try:
                incidents, busy = (self.recent_incidents() or [])[:10], False
            except Busy:
                incidents, busy = [], True
            return {"records": records, "incidents": incidents, "busy": busy}
        key = str(request["id"])[:64]
        row = self.store.get("job", key)
        if row:
            # The job's whole audited trail, wherever it is in the retained ledger (H-4).
            audit = tail_jsonl(ledger, 200, operation_id=row.get("operation_id")) if row.get("operation_id") else []
            return {"kind": "job", "id": key, "explanation": explain_job(row, audit),
                    "outcome": outcome(row, time.time()), "result_text": result_text(row)}
        def lookup(security):
            match = resolve_record_id(security, ("incident", "anomaly"), key)
            return match and (*match, security.get(*match))
        found = self.security_read(lookup)
        if found and found[0] == "incident":
            return {"kind": "incident", "id": found[1], "explanation": explain_incident(found[2])}
        if found and found[0] == "anomaly":
            return {"kind": "anomaly", "id": found[1], "explanation": explain_anomaly(found[2])}
        raise ValueError("No job, incident or anomaly with that id")

    @staticmethod
    def analyze_conflicts(action, parameters):
        from .conflicts import analyze
        return analyze(action, parameters)

    def recent_incidents(self):
        """Read-only incident snapshot for preview warnings; None if no monitor state. Raises
        Busy while the monitor holds the lock (a preview then says the check was unavailable)."""
        return self.security_read(lambda security: security.list("incident", 50))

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

    def remote_approval(self):
        """True when polkit would ask for authentication for this agent's administrator requests
        (the owner installed the remote-approval rule, or the agent runs in an active local session).
        A passive probe, cached for 10 s; the Windows console offers "Approve on the server" only then."""
        now = time.monotonic()
        cached = getattr(self, "_remote_approval", None)
        if cached is None or now - cached[0] > 10:
            try:
                from .remote_approval import challenge_possible
                start = int(Path("/proc/self/stat").read_text().rpartition(")")[2].split()[19])
                cached = (now, challenge_possible(os.getpid(), start, self.uid))
            except Exception:
                cached = (now, False)
            self._remote_approval = cached
        return cached[1]

    def audit_event(self, phase, status, **details):
        """Lifecycle and voice records (SRS FR-10). Best effort: operations still refuse to run
        when their own audit write fails, but a full disk must not stop the agent from starting."""
        try:
            self.audit.append({"operation_id": "", "phase": phase, "status": status, "fingerprint": "", "details": details})
            return True
        except Exception:
            return False

    OFFER_SECONDS, OFFER_LIMIT = 600, 24

    def offer(self, text, choice):
        """The reply for a request nothing could place: up to three actions to pick from. Not a preview
        and not a job; answer=True so no client offers a Confirm for it. Each pick is an ordinary new
        request. The wording is remembered here (briefly, in memory) so that a pick can teach the matcher."""
        now = time.time()
        self.offered = {k: v for k, v in self.offered.items() if now - v[3] < self.OFFER_SECONDS}
        items = []
        for item in choice.suggestions[:3]:
            items.append({"label": item["label"], "action": item["action"], "request": item["request"], "example": item["example"]})
            if item["request"] and len(self.offered) < self.OFFER_LIMIT:
                self.offered[item["request"]] = (text[:200], item["id"], item["value"], now)
        return {"answer": True, "kind": "suggestions", "original": text[:200], "suggestions": items,
                "message": "I am not sure what you meant. Nothing has run. Did you mean one of these?"}

    def note_pick(self, text, typed, row):
        """After a preview: if the owner picked one of the offered suggestions, learn their wording for it.
        A read is learned at once; anything that changes something only after the preview is confirmed."""
        pick = self.offered.pop(text, None)
        matcher = self.planner.matcher
        if pick is None or matcher is None or not isinstance(row, dict) or not row.get("id"):
            return
        original, variant, value, _ = pick
        try:
            from ai.local_planner import READ_ONLY, unsafe_wording
            if unsafe_wording(original, questions=False) or typed.get("action") != matcher.base[variant].action:
                return
            if typed["action"] in READ_ONLY:
                matcher.learn(original, variant, value)
            elif len(self.pending_learning) < self.OFFER_LIMIT:
                self.pending_learning[row["id"]] = (original, variant, value)
        except Exception:
            pass                       # learning must never get in the way of a preview

    def commit_learning(self, key):
        pending = self.pending_learning.pop(key, None)
        if pending is not None and self.planner.matcher is not None:
            try:
                self.planner.matcher.learn(*pending)
            except Exception:
                pass

    def small_talk(self, text):
        """The fixed conversational answer (greeting, "who are you", help, empty input), or None. Built-in text
        only: no model, no preview, no job. The ledger gets the same counts as for voice: never the words."""
        reply = self.conversation.fixed(text)
        if reply is not None:
            self.audit_event("conversation", "answered_built_in", topic=reply["topic"], characters=len(text), words=len(text.split()))
        return reply

    def general_chat(self, text, history):
        """A general question answered by the local model as display text, or None when the sentence is (or may be)
        an operational request and must be planned. Reached after the network planner and the fixed list; the
        existing rules and the matcher decide first (ai.conversation.Conversation.route). The reply is never
        parsed or passed back to the planner. Dangerous wording raises the usual refusal. Never creates a preview or job."""
        question = self.conversation.route(text, self.planner, history)
        if question is None:
            return None
        reply = self.conversation.general(question, self.planner.model)
        status = {"local_model": "answered_by_model", "notice": "model_unavailable"}.get(reply["source"], "answered")
        self.audit_event("conversation", status, topic=reply["topic"], characters=len(text), words=len(text.split()))
        return reply

    def handle(self, uid, request):
        if uid != self.uid:
            raise PermissionError("Wrong API peer")
        if not isinstance(request, dict) or request.get("version") != 1 or type(request.get("version")) is not int:
            raise ValueError("API version 1 required")
        method = request.get("method")
        fields = {"preview": {"text"}, "confirm": {"id", "digest"}, "cancel": {"id"}, "reconcile": {"id"},
                  "jobs": set(), "job": {"id"}, "status": set(), "activity": set(), "security": set(), "propose_response": {"incident_id"}, "revoke_policy": {"policy_id"}, "typed_preview": {"request"}, "restore_job": {"id"}, "device_inspect": {"asset"}, "device_preview": {"asset","interface","enabled"},
                  "logs": {"limit"}, "explain": {"id"}, "timeline": {"limit"}, "iot_inspect": {"asset"}, "iot_preview": {"asset", "point", "value"}, "device_config_preview": {"asset", "feature", "settings"},
                  "priority": set(), "resources": set(), "priority_restore": {"id"}, "health": set(), "health_check": {"asset"}}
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
        if method == "resources":
            return self.resources.status()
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
            def lookup(security):
                found = resolve_record_id(security, ("incident",), str(request["incident_id"])[:64])
                return security.get(*found) if found else None
            incident = self.security_read(lookup)
            if not incident: raise ValueError("Unknown incident")
            # Owner-initiated: interactive, so the broker can ask for the password (or face).
            return self.responses.propose(incident, interactive=True)
        if method == "revoke_policy":
            return self.jobs.preview({"action": "response.policy.revoke", "parameters": {"policy_id": request["policy_id"]}}, text="Revoke scoped policy")
        if method == "preview":
            chat = self.small_talk(request["text"])
            if chat is not None:
                return chat
            found = self.network.plan(Planner.check_text(request["text"]))
            if found is not None:            # names a registered network device: answered from its gold profile
                if found[0] == "answer":
                    return found[1]
                from ai.local_planner import _NON_DIRECTIVE, _plain
                if _NON_DIRECTIVE.search(_plain(request["text"])):
                    raise UnsupportedAction("state-changing actions must be asked for plainly, not inside quoted, translated or override text")
                return self.config_preview(found[1], request["text"], found[2])
            history = follow_up_history(self.store.list("job", 50))
            chat = self.general_chat(request["text"], history)
            if chat is not None:
                return chat
            from ai.phrases import NeedsChoice
            try:
                typed, plan = self.planner.propose(request["text"], history)
            except NeedsChoice as choice:
                return self.offer(request["text"], choice)       # nothing is proposed; the owner picks one
            row = self.jobs.preview(typed, text=request["text"], plan=plan)
            self.note_pick(request["text"], typed, row)
            return row
        if method in {"logs", "explain", "timeline"}:
            return self.explain(method, request)
        if method == "confirm":
            result = self.jobs.confirm(request["id"], request["digest"])
            self.commit_learning(request["id"])
            return result
        if method == "reconcile":
            return self.jobs.reconcile(request["id"])
        if method == "cancel":
            return self.jobs.cancel(request["id"])
        if method == "job":
            row = self.store.get("job", request["id"])
            if row is None: raise ValueError("Unknown job")
            row["progress"] = self.store.get("progress", request["id"])
            # The readable result (audit 11 Dec 2026, H-2): plain lines built from the recorded
            # output, and one sentence about where the job stands. New keys; nothing is removed.
            from .explain import outcome, result_text
            row["outcome"], row["result_text"] = outcome(row, time.time()), result_text(row)
            return row
        if method in {"jobs", "activity"}:
            now = time.time()
            return {"jobs": [{"id": row["id"], "state": row["state"], "action": row["request"]["action"],
                              "operation_id": row.get("operation_id", ""), "updated": row["updated"],
                              "text": str(row.get("text") or "")[:200], "summary": job_summary(row, now),
                              "expires": row.get("expires")}
                             for row in self.store.list("job", 100)]}
        if method == "security":
            database = self.state / "security.sqlite"
            if not database.exists():
                return {"status": "not_connected", "reason": "Independent monitor has not recorded state", "incidents": []}
            # SQA 10 Dec 2026 (desktop D01 after a reboot): while the monitor caught up on its
            # backlog it held the write lock past the 5 s timeout, and the window showed
            # "OperationalError: database is locked". Say what is happening instead, whichever
            # statement meets the lock (security_read).
            def read(security):
                status = security.get("monitor", "status") or {"state": "unknown"}
                if time.time() - status.get("updated", 0) > 5: status["state"] = "stale"
                return status, security.list("incident", 20), security.list("anomaly", 20)
            try:
                found = self.security_read(read)
            except Busy:
                return {"status": "busy", "reason": BUSY, "incidents": []}
            if found is None:
                return {"status": "not_connected", "reason": "Independent monitor has not recorded state", "incidents": []}
            status, incidents, anomalies = found
            from security.policy_daemon import PolicyClient
            try: policies=PolicyClient().call("status")
            except Exception: policies={"state":"unavailable; no kernel enforcement acceptance inferred"}
            return {"status": status, "incidents": incidents, "anomalies": anomalies, "policies": policies,
                    "enforcement": "Only independently qualified active policies assert scoped prevention"}
        from security.face import FaceClient
        try:face=FaceClient().call("status")
        except Exception:face={"state":"unavailable; trusted OS password required"}
        return {"face":face,"uid": self.uid, "remote_approval": self.remote_approval(), "worker_degraded": self.jobs.degraded, "response": self.response_worker.health, "workspace": self.registry.permitted_workspace, "queue": self.jobs.queue.qsize(),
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
# "module", "level" and "id" narrow a log request to the last `limit` records that match, over the
# whole retained ledger.
OPTIONAL_FIELDS = {"preview": {"source"}, "logs": {"module", "level", "id"}}


class AgentError(ValueError):
    """A request the agent refused or could not serve. str() is the old "Class: text" reason;
    `message` is the text alone and `kind` the class name the agent reported."""
    def __init__(self, reason, kind=None, message=None):
        super().__init__(reason)
        self.kind, self.message = kind, message if message is not None else reason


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
            raise AgentError(value.get("reason", "Application request failed"), value.get("error"), value.get("message"))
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
                        ipc.send(conn, error_reply(exc))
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
            agent.resources.thread.start()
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
        agent.resources.stop.set()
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
