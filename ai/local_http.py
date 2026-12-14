"""Bounded loopback-only HTTP with an absolute deadline and no proxy/redirect path.

Fix round 11 Dec 2026 (H-1). On the 2-vCPU, 4 GB lab VM every model request timed out: the
prompt filled the whole default context, a cold prompt needed about 90 s against one 30 s
deadline, Ollama took both cores from the security monitor, and the owner saw
"TimeoutError: timed out". This module now
  * sends the same runner options (num_ctx, num_thread) with every request, so Ollama never
    reloads the model between the planner, the network planner and the response proposer;
  * leaves one core free on machines with four cores or fewer (LINXAI_MODEL_THREADS);
  * allows one model request at a time from this process;
  * uses a short deadline when this process knows the prompt prefix is already evaluated and a
    long one when it is not (first request, another prompt in between, keep-alive expired);
  * reports "still loading", "not running" and "not installed" as plain sentences;
  * pre-evaluates the planner's exact system prompt in warm().
Configuration is by environment only; none of it can widen what the model may do.
"""
import hashlib
import http.client
import io
import json
import os
import socket
import threading
import time


ADDRESS = ("127.0.0.1", 11434)
WARM_DEADLINE = 30       # seconds: prompt prefix already evaluated, only the request and the answer remain
COLD_DEADLINE = 110      # seconds: model load plus first prompt evaluation; the agent client waits 150 s for a preview
WARMUP_DEADLINE = 300    # seconds: background warm-up at agent start, including waiting for Ollama to come up
WARMUP_RETRY = 15        # seconds between warm-up attempts while Ollama is not answering yet
SMALL_MACHINE_CORES = 4  # at or below this many cores the model leaves one core free


class ModelUnavailable(ValueError):
    """The local model cannot answer now. str() is one plain sentence for the owner."""
    def __init__(self, message, kind="unavailable"):
        super().__init__(message)
        self.kind = kind


class ModelNotReady(ModelUnavailable, TimeoutError):
    """The model did not answer inside the deadline (still loading, or busy)."""
    def __init__(self, message, kind="loading"):
        ModelUnavailable.__init__(self, message, kind)

    def __str__(self):
        return str(self.args[0]) if self.args else ""


_FAST_HINT = ("Requests the built-in rules recognise, for example \"show memory usage\" or \"restart nginx\", "
              "are answered without the model.")
_LOCK = threading.Lock()                       # one model request at a time from this process
_STATE = {"prefix": None, "until": 0.0}        # prompt prefix this process last had answered, and until when it stays loaded


def _env_int(name, low, high):
    value = os.environ.get(name, "").strip()
    return int(value) if value.isdigit() and low <= int(value) <= high else None


def _env_seconds(name, default):
    return _env_int(name, 1, 3600) or default


def usable_cores():
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 1


def model_threads(cores=None):
    """Threads the model may use, or None to let Ollama decide.
    LINXAI_MODEL_THREADS=N forces N (1..256); 0 or "auto" leaves the choice to Ollama. By default a
    machine with four cores or fewer keeps one core free for the security monitor and the desktop."""
    configured = os.environ.get("LINXAI_MODEL_THREADS", "").strip().lower()
    if configured in {"0", "auto"}:
        return None
    if configured.isdigit() and 1 <= int(configured) <= 256:
        return int(configured)
    cores = usable_cores() if cores is None else cores
    return max(1, cores - 1) if cores <= SMALL_MACHINE_CORES else None


def context_size(prompt=None):
    """Context window sent with every request. One value for the whole application: Ollama reloads
    the model whenever num_ctx changes. 4096 holds the compact planner prompt (about 1,200 tokens),
    the request and the answer; the full legacy prompt (about 4,100 tokens) needs 8192."""
    full = (prompt or os.environ.get("LINXAI_PLANNER_PROMPT", "")).strip().lower() == "full"
    return max(_env_int("LINXAI_MODEL_NUM_CTX", 1024, 32768) or 0, 8192 if full else 0) or 4096


def runner_options(prompt=None):
    options = {"num_ctx": context_size(prompt)}
    threads = model_threads()
    if threads:
        options["num_thread"] = threads
    return options


def keep_alive():
    """How long Ollama keeps the model, and with it the evaluated prompt, in memory after a request."""
    value = os.environ.get("LINXAI_MODEL_KEEP_ALIVE", "").strip()
    return value if value and len(value) <= 16 and value.replace("-", "", 1).isalnum() else "30m"


def _keep_alive_seconds():
    value = keep_alive()
    unit = {"s": 1, "m": 60, "h": 3600}.get(value[-1:])
    number = value[:-1] if unit else value
    if number.startswith("-"):
        return float("inf")                    # negative: Ollama keeps the model until it is told otherwise
    return int(number) * (unit or 1) if number.isdigit() else 1800


def estimate_tokens(text):
    """Conservative token estimate without a tokenizer: one token per three UTF-8 bytes. The legacy
    prompt measured 16,316 characters = about 4,050 tokens on the VM (four characters a token)."""
    return (len(str(text).encode("utf-8", errors="replace")) + 2) // 3


def _prefix(body):
    """Identity of the part of the prompt Ollama can reuse: the model and its first system message."""
    messages = body.get("messages") or [{}]
    first = messages[0] if isinstance(messages[0], dict) else {}
    system = str(first.get("content", "")) if first.get("role") == "system" else ""
    return hashlib.sha256((str(body.get("model")) + "\x00" + system).encode("utf-8", errors="replace")).hexdigest()


def is_warm(body, now=None):
    return _STATE["prefix"] == _prefix(body) and (time.monotonic() if now is None else now) < _STATE["until"]


def deadline_for(body):
    """Seconds allowed for this request when the caller names no deadline."""
    if is_warm(body):
        return _env_seconds("LINXAI_MODEL_DEADLINE", WARM_DEADLINE)
    return _env_seconds("LINXAI_MODEL_COLD_DEADLINE", COLD_DEADLINE)


def reset_state():
    _STATE.update(prefix=None, until=0.0)


def _not_ready(warm, budget):
    waited = f"{budget:.0f}" if budget >= 1 else f"{budget:.1f}"
    if warm:
        return ModelNotReady(f"The local model did not answer within {waited} seconds; the machine may be busy. "
                             "Try again in a moment. " + _FAST_HINT, "slow")
    return ModelNotReady(f"The local model is still loading and was not ready within {waited} seconds. It keeps what it "
                         "has loaded so far, so try again in about a minute. " + _FAST_HINT, "loading")


def _exchange(data, deadline, budget):
    wire=(b"POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "
          +str(len(data)).encode()+b"\r\n\r\n"+data)
    raw=bytearray()
    with socket.create_connection(ADDRESS,timeout=max(0.001,min(budget,5))) as conn:
        conn.settimeout(max(0.001,deadline-time.monotonic()))
        conn.sendall(wire)
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError("Model request deadline expired")
            conn.settimeout(remaining)
            chunk=conn.recv(8192)
            if not chunk:break
            raw.extend(chunk)
            if len(raw)>81920:raise ValueError("Model HTTP response exceeds bound")
    boundary=raw.find(b"\r\n\r\n")
    if not 0<boundary<=16384:raise ValueError("Invalid/big model HTTP headers")
    class Buffered:
        def makefile(self,*args,**kwargs):return io.BytesIO(raw)
    response=http.client.HTTPResponse(Buffered());response.begin()
    if response.status==404:
        raise ModelUnavailable("The local model is not installed in Ollama on this machine. The administrator can add it "
                               "with \"ollama pull\" and the model name. " + _FAST_HINT, "missing")
    if response.status!=200:raise ValueError("Local model unavailable; redirects are forbidden")
    payload=response.read(65537)
    if len(payload)>65536:raise ValueError("Model payload exceeds bound")
    return json.loads(payload)


def chat(body, *, timeout=None, polite=False):
    """One bounded request to the local Ollama. timeout=None picks the warm or the cold deadline.

    polite=True is for conversation (ai/conversation.py): it never waits for the model. When another
    request holds it, the call fails at once with kind "busy", so a chat turn can neither queue ahead of
    a planning request nor delay it by waiting; planning and everything else keep the waiting behaviour."""
    # Keep the model loaded between requests; Ollama unloads after 5 minutes by default and a
    # cold load on CPU can exceed the 30 s deadline (QA 13 Nov 2026: first two requests timed out).
    body={**body,"keep_alive":body.get("keep_alive",keep_alive()),
          "options":{**runner_options(),**(body.get("options") or {})}}
    data=json.dumps(body,allow_nan=False).encode()
    if len(data)>65536:raise ValueError("Model request exceeds bound")
    warm=is_warm(body)
    budget=deadline_for(body) if timeout is None else timeout
    deadline=time.monotonic()+budget
    # Waiting here instead of sending a second request keeps the model on its thread budget: two
    # requests at once were what took both cores of the lab VM from the monitor.
    if polite:
        if not _LOCK.acquire(blocking=False):
            raise ModelNotReady("The local model is busy with another request and was not asked. Try again in a moment. "+_FAST_HINT,"busy")
    elif not _LOCK.acquire(timeout=max(0,budget)):
        raise _not_ready(False,budget) if not warm else ModelNotReady(
            f"The local model is busy with another request and was not free within {budget:.0f} seconds. Try again in a moment. "
            + _FAST_HINT,"busy")
    try:
        try:
            result=_exchange(data,deadline,budget)
        except ModelUnavailable:
            raise
        except TimeoutError as exc:                       # socket.timeout is TimeoutError: "timed out"
            raise _not_ready(warm,budget) from exc
        except OSError as exc:
            raise ModelUnavailable("The local model server (Ollama) is not answering on this machine, so this request cannot be "
                                   "understood right now. Start Ollama and try again. " + _FAST_HINT,"unreachable") from exc
        _STATE.update(prefix=_prefix(body),until=time.monotonic()+_keep_alive_seconds())
        return result
    finally:
        _LOCK.release()


def warm(model, *, timeout=None, body=None):
    """Load the model and pre-evaluate the planner's exact system prompt, so the first request the
    owner types only has to evaluate its own words. Called once in the background at agent start
    (operations/agent.py); also `python -m ai.local_http`. Waits for Ollama when it is not up yet.
    Failures are harmless: the first real request then gets the cold deadline instead."""
    try:
        if body is None:
            from .local_planner import warm_body
            body=warm_body(model)
        deadline=time.monotonic()+(WARMUP_DEADLINE if timeout is None else timeout)
        while True:
            try:
                chat(body,timeout=max(0.001,deadline-time.monotonic()))
                return True
            except ModelUnavailable as exc:
                if exc.kind!="unreachable" or time.monotonic()+WARMUP_RETRY>=deadline:
                    return False
            time.sleep(WARMUP_RETRY)
    except Exception:
        return False


def main(argv=None):
    """`python -m ai.local_http [model]`: warm the planner prompt and say how long it took."""
    import sys
    arguments=sys.argv[1:] if argv is None else argv
    from .local_planner import OllamaPlanner
    planner=OllamaPlanner(*arguments[:1])
    started=time.monotonic()
    done=warm(planner.model)
    print(json.dumps({"warmed":done,"seconds":round(time.monotonic()-started,1),"model":planner.model,
                      "prompt":planner.prompt_name,"prompt_characters":len(planner.system),**runner_options(planner.prompt_name)}))
    return 0 if done else 1


if __name__=="__main__":
    raise SystemExit(main())
