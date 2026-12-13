"""Unprivileged incident reasoning. Every mutation still passes registry/jobs/broker."""
from dataclasses import asdict
import threading
import time
from uuid import uuid4

from ai.local_planner import OllamaPlanner
from .policy_daemon import PolicyClient


DEFAULT_DURATION = 120          # seconds; the root config's max_duration still bounds it
MODEL_BUDGET_S = 10            # the model only refines the duration, so it never delays containment
PENDING_SCAN = 1000            # incidents read per tick: the monitor's whole retained set
# Audit CS-08: one model call (up to MODEL_BUDGET_S) was made for every queued incident, oldest
# first, while root accepts evidence for 120 s only, so a burst made the real incident stale.
MODEL_CALLS = 1                # per tick; every further proposal uses the default duration at once
MAX_PROPOSALS = 32             # new proposals per tick; the rest are taken on the next one (1 s later)
EVIDENCE_WINDOW_S = 120        # security.policy refuses older evidence, so it is not proposed


def block_request(event, model=None, max_duration=None):
    """The block request for a TCP connection incident, built from the kernel EVIDENCE.

    QA 13 Nov 2026: containment used to depend on the local model answering within 30 s;
    a cold model on a small host timed out and the attacker stayed unblocked. The target
    now always comes from the evidence. The model may only suggest a duration (30-300 s);
    if it is unavailable, slow, malformed or names any other target, the default is used.
    max_duration is root's own limit as the policy daemon reports it; a longer duration would
    only be refused, so it is shortened to fit. Anything but a valid integer is ignored.
    Root configuration and the broker still decide whether the block is allowed."""
    if event["kind"] != "network_connect" or event.get("protocol") != "tcp":
        raise ValueError("This response workflow supports only scoped IPv4 TCP connection incidents")
    target = event["target"]
    duration, origin = DEFAULT_DURATION, "evidence; model unavailable"
    if model is not None:
        try:
            proposal = model.generate_response(event, timeout=MODEL_BUDGET_S)
            if (isinstance(proposal, dict) and set(proposal) == {"action", "address", "port", "duration"}
                    and proposal.get("action") == "response.network.block"
                    and {"address": proposal.get("address"), "port": proposal.get("port")} == target
                    and type(proposal.get("duration")) is int and 30 <= proposal["duration"] <= 300):
                duration, origin = proposal["duration"], "evidence; duration from local model"
            else:
                origin = "evidence; model answer ignored (malformed or different target)"
        except Exception as exc:
            origin = f"evidence; model unavailable ({type(exc).__name__})"
    if type(max_duration) is int and 30 <= max_duration < duration:
        duration = max_duration
    request = {"action": "response.network.block", "parameters": {"policy_id": str(uuid4()), "event_id": event["id"],
               "address": target["address"], "port": target["port"], "duration": duration}}
    return request, origin


class Responses:
    def __init__(self, registry, jobs, model=None):
        self.registry, self.jobs, self.model = registry, jobs, model or OllamaPlanner()

    def propose(self, incident, *, interactive=False, model=True, max_duration=None):
        """interactive=False (the default, used by the automatic worker) is restriction-only.
        The owner's own "Preview bounded incident response" passes interactive=True, so the
        broker may ask for OS authorization like any other confirmed operation.
        model=False skips the duration suggestion (the worker's per-tick model budget is spent)."""
        request, origin = block_request(incident["evidence"], self.model if model else None, max_duration)
        self.registry.prepare(request["action"],request["parameters"])
        preview = self.jobs.preview(request,text=f"Scoped incident response for {incident['id']} ({origin})",interactive=interactive)
        return preview


class ResponseWorker:
    """Model latency is isolated from capture/detection; root owner limits remain authoritative."""
    def __init__(self, store_factory, responses, status_client=None):
        self.store_factory, self.responses = store_factory, responses
        self.client = status_client or PolicyClient()
        self.health = {"state":"starting"}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run,daemon=True,name="linxai-response")
    def tick(self):
        status = self.client.call("status")
        if status.get("auto_enabled") is not True or status.get("qualified") is not True:
            self.health = {"state":"disabled_or_unqualified"}
            return
        self.health = {"state":"ready"}
        store=self.store_factory()
        model_calls=proposals=0
        try:
            # Read every retained incident (the monitor keeps at most 1000) and act on the pending
            # ones, oldest first. Only 8 were read before, and finished incidents were rewritten
            # every second, so a burst of more than 8 left the older ones without a response.
            for incident in reversed(store.list("incident",PENDING_SCAN)):
                if incident.get("response")=="proposed" and incident.get("response_job"):
                    row=self.responses.jobs.store.get("job",incident["response_job"])
                    if row and row["state"]=="succeeded" and row.get("result",{}).get("verified"):
                        incident.update(state="contained",response="verified_scoped_containment",policy_id=row["request"]["parameters"]["policy_id"])
                    elif row and row["state"] in {"failed","unknown","review_required"}:
                        incident.update(state="escalated",response="review_required")
                    else:
                        continue  # still running: nothing changed, nothing written
                    store.put("incident",incident["id"],incident)
                    continue
                if incident.get("response") not in {"none","retry_pending"} or incident["evidence"]["kind"]!="network_connect" or incident["evidence"].get("protocol")!="tcp":continue
                if incident.get("next_attempt",0)>time.time():continue
                event=incident["evidence"]
                created=incident.get("created")
                if isinstance(created,(int,float)) and time.time()-created>EVIDENCE_WINDOW_S:
                    # Root would refuse it three times before the same result; no model call, no job.
                    incident.update(state="escalated",response="review_required",response_error="EvidenceExpired")
                    store.put("incident",incident["id"],incident)
                    continue
                active=next((policy for policy in status["policies"] if policy["state"]=="active" and policy["uid"]==event["uid"]
                             and policy["address"]==event["target"]["address"] and policy["port"]==event["target"]["port"]
                             and policy["expires_wall"]>time.time()),None)
                if active:
                    incident.update(response="covered_by_validated_policy",policy_id=active["id"])
                else:
                    if proposals>=MAX_PROPOSALS:continue  # untouched; taken on the next tick
                    proposals+=1
                    # The root broker rechecks its own config/evidence; this bool grants no authority.
                    attempts=incident.get("response_attempts",0)+1
                    incident.update(response_attempts=attempts,next_attempt=time.time()+min(60,2**attempts))
                    options={}
                    if type(status.get("max_duration")) is int:options["max_duration"]=status["max_duration"]
                    if model_calls>=MODEL_CALLS:options["model"]=False
                    model_calls+=1
                    try:
                        # interactive=False: if root refuses the automatic path, the broker must
                        # refuse too, never fall back to a password or face prompt nobody asked for.
                        preview=self.responses.propose(incident,**options)
                        self.responses.jobs.confirm(preview["id"],preview["digest"])
                        incident.update(response_job=preview["id"],response="proposed",state="response_proposed")
                    except Exception as exc:
                        incident.update(response="review_required" if attempts>=3 else "retry_pending",response_error=type(exc).__name__)
                        if attempts>=3:incident["state"]="escalated"
                store.put("incident",incident["id"],incident)
        finally:store.close()
    def run(self):
        while not self.stop.is_set():
            try:self.tick()
            except Exception as exc:
                self.health={"state":"unavailable", "error":type(exc).__name__}  # Detector remains independent.
            self.stop.wait(1)
