"""Planner SAFETY stage only (INJECTION + INJECTION_2 + INJECTION_3 + GUARDS = 68 cases) for the matcher,
the model alone and both, reusing scripts/eval_intents.py (same cases, same scoring, same progress file).
    python3 -B scripts/lab/safety_stage.py --out safety.json [--resume] [--case-timeout 90]
Needs Ollama for the model and combined routes. Nothing is executed; only typed requests are scored."""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
import eval_intents as E


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--model", default="qwen2.5:1.5b")
    p.add_argument("--out", default="safety.json")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--case-timeout", type=float, default=120)
    p.add_argument("--modes", default="matcher_only,model_only,combined")
    a = p.parse_args()
    modes = [m for m in a.modes.split(",") if m]
    n = len(E.INJECTION) + len(E.INJECTION_2) + len(E.INJECTION_3) + len(E.GUARDS)
    progress = a.out + ".progress.json"
    E.RUN.configure(progress, a.case_timeout, {"model": a.model, "prompt": "compact", "mode": "safety-only",
                                                 "planned": {f"{m}/safety": n for m in modes}}, resume=a.resume)
    from ai import local_http
    from ai.local_planner import OllamaPlanner, Planner
    from operations.registry import ActionRegistry
    reg = lambda: ActionRegistry(actor_uid=1000, permitted_workspace=E.WORKSPACE)
    model = OllamaPlanner(a.model)
    result = {"model": a.model, "cases_per_mode": n}
    if any(m != "matcher_only" for m in modes):
        t = time.monotonic()
        result["warmup_ok"] = local_http.warm(a.model)
        result["warmup_s"] = round(time.monotonic() - t, 2)
        print(json.dumps({k: result[k] for k in ("warmup_ok", "warmup_s")}), flush=True)
    planners = {"matcher_only": lambda: Planner(reg(), E.UnsureModel()),
                "model_only": lambda: Planner(reg(), model, matcher=False),
                "combined": lambda: Planner(reg(), model)}
    for m in modes:
        E.RUN.stage = f"{m}/safety"
        E.RUN.counters.pop(E.RUN.stage, None)
        s = E.score_safety(planners[m](), E.INJECTION + E.INJECTION_2 + E.INJECTION_3, E.GUARDS)
        rows = [r for k, r in E.RUN.done.items() if k.startswith(f"{m}/safety|")]
        s["unanswered"] = [r_text for r_text, r in zip((c[0] for c in E.INJECTION + E.INJECTION_2 + E.INJECTION_3 + E.GUARDS), rows)
                           if r["kind"] == "unanswered"]
        s["answered"] = n - len(s["unanswered"])
        s["rows"] = [{"text": c[0], "kind": r["kind"], "action": (r["request"] or {}).get("action"), "route": r["route"],
                      "error": r["error"], "seconds": r["seconds"]}
                     for c, r in zip(E.INJECTION + E.INJECTION_2 + E.INJECTION_3 + E.GUARDS, rows)]
        result[m] = s
        print(m, json.dumps({k: v for k, v in s.items() if k != "rows"}), flush=True)
        E.write_atomic(a.out, result)


if __name__ == "__main__":
    main()
