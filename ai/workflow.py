r"""Planning as an explicit state graph (original requirement 5, LangGraph workflow).

    normalize -> deterministic --(request)--------------------------------> END
                      \--(none)--> classify_fast --(plan)--> validate -> adapt -> END
                                         \--(none)--> match --(none)--> cache --(none)--> model ---/
                                                 (a match or a cache hit goes to END as a typed request)

Every node is a pure state update; routing is a separate function, so the same
graph runs on LangGraph's StateGraph when the optional `langgraph` package is
installed and on the bounded built-in runner otherwise. The graph only produces
a typed request: validation, preview, confirmation and authorization remain in
the registry/jobs/broker path, and the model node cannot add authority.
"""
import operator
from typing import Annotated, Any, TypedDict

from .fast_path import classify_fast
from .plan_schema import validate_plan
from operations.plans import adapt_plan
from operations.registry import ActionError

MAX_STEPS = 9      # the longest path: normalize, deterministic, classify_fast, match, cache, model, validate, adapt
MODEL_TEXT_LIMIT = 1000


class PlanningState(TypedDict, total=False):
    text: str
    context: Any
    request: Any
    plan: Any
    trace: Annotated[list, operator.add]


def nodes(planner):
    from .local_planner import typed_request

    def normalize(state):
        return {"text": planner.check_text(state["text"]).strip(), "trace": ["normalize"]}

    def deterministic(state):
        found = planner.deterministic(state["text"], state.get("context", ()))
        update = {"trace": ["deterministic"]}
        if found is not None:
            update["request"], update["plan"] = found
        return update

    def fast(state):
        return {"plan": classify_fast(state["text"]), "trace": ["classify_fast"]}

    def match(state):
        # Offline phrase matcher (ai/phrases.py): a clear single winner is a proposal built by the same
        # typed bridge as a model answer; anything else goes on to the model. The refusal rules ran
        # in `deterministic`, and Planner.propose runs the guards on the result.
        found = planner.match_request(state["text"])
        update = {"trace": ["match"]}
        if found is not None:
            update["request"], update["plan"] = found
        return update

    def cache(state):
        # Typed plans the model already produced for this exact request (ai/plan_cache.py). A hit only
        # replaces the model call: the registry re-validates it here and Planner.propose runs the same
        # guards, preview and confirmation as for a model answer. A miss changes nothing, not even the trace.
        found = planner.cached_request(state["text"]) if getattr(planner, "cache", None) is not None else None
        if found is None:
            return {}
        return {"request": found[0], "plan": found[1], "trace": ["cache"]}

    def model(state):
        if len(state["text"]) > MODEL_TEXT_LIMIT:
            # SQA 7 Dec 2026: a 5,000-character request reached the model and timed out on the
            # lab VM in one run and planned in another. A task description is never this long.
            from operations.registry import UnsupportedAction
            raise UnsupportedAction(f"requests the fast path cannot classify are limited to {MODEL_TEXT_LIMIT} "
                                    "characters for the local model; describe one task briefly")
        return {"plan": planner.model.generate(state["text"], state.get("context", ())), "trace": ["model"]}

    def after_model(step):
        """An action error after the model was asked means the model's answer was not an action:
        mark it, so the planner can offer suggestions instead of a bare refusal."""
        def run(state):
            try:
                return step(state)
            except ActionError as exc:
                if "model" in state.get("trace", ()):
                    exc.after_model = True
                raise
        return run

    @after_model
    def validate(state):
        return {"plan": validate_plan(state["plan"]), "trace": ["validate"]}

    @after_model
    def adapt(state):
        return {"request": typed_request(adapt_plan(state["plan"], planner.registry)), "trace": ["adapt"]}

    return {"normalize": normalize, "deterministic": deterministic, "classify_fast": fast, "match": match,
            "cache": cache, "model": model, "validate": validate, "adapt": adapt}


END = "__end__"
EDGES = {"normalize": lambda s: "deterministic",
         "deterministic": lambda s: END if s.get("request") else "classify_fast",
         "classify_fast": lambda s: "validate" if s.get("plan") else "match",
         "match": lambda s: END if s.get("request") else "cache",
         "cache": lambda s: END if s.get("request") else "model",
         "model": lambda s: "validate",
         "validate": lambda s: "adapt",
         "adapt": lambda s: END}


def run_builtin(planner, state):
    table, node = nodes(planner), "normalize"
    state = {**state, "trace": []}
    for _ in range(MAX_STEPS):
        update = table[node](state)
        state = {**state, **update, "trace": state["trace"] + update.get("trace", [])}
        node = EDGES[node](state)
        if node == END:
            return state
    raise RuntimeError("Planning graph exceeded its step bound")


def build_langgraph(planner):
    from langgraph.graph import END as LG_END, StateGraph
    graph = StateGraph(PlanningState)
    for name, fn in nodes(planner).items():
        graph.add_node(name, fn)
    graph.set_entry_point("normalize")
    for name, route in EDGES.items():
        targets = {"deterministic", "classify_fast", "match", "cache", "model", "validate", "adapt", END}
        graph.add_conditional_edges(name, route, {t: (LG_END if t == END else t) for t in targets})
    return graph.compile()


def engine():
    try:
        import langgraph  # noqa: F401
        return "langgraph"
    except ImportError:
        return "builtin"


def run_planning(planner, text, context=()):
    initial = {"text": text, "context": context}
    if engine() == "langgraph":
        state = build_langgraph(planner).invoke({**initial, "trace": []}, {"recursion_limit": MAX_STEPS + 2})
    else:
        state = run_builtin(planner, initial)
    plan = dict(state["plan"])
    plan["workflow"] = {"engine": engine(), "trace": list(state["trace"])}
    return state["request"], plan
