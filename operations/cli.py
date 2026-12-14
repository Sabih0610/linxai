"""Ordinary-user typed CLI. Every selected request terminates in this service."""
import argparse
from dataclasses import asdict
import hmac
import json
import os
from pathlib import Path
import shlex
import sys
import time

from .audit import JsonlAudit
from .registry import ActionRegistry
from .service import LocalPolicy, OperationResult, OperationService
from uuid import uuid4
from .system import LinuxSystemAdapter

# States in which a confirmed job has not finished yet.
IN_PROGRESS = frozenset({"queued", "validating", "approved", "dispatching", "cancelling"})
WAIT_DEFAULT_S, WAIT_MAX_S = 120, 600


def build_service(workspace=None, audit_path=None):
    from .workflows import WorkflowSystem, assets
    system = WorkflowSystem()
    uid = os.getuid() if hasattr(os, "getuid") else -1
    ledger = audit_path or str(Path.home() / ".linxai" / "operations.jsonl")
    return OperationService(ActionRegistry(workspace, actor_uid=uid if uid>0 else None, assets_json=assets(Path.home()/".linxai/assets.json",uid) if uid>0 else "{}"), system, LocalPolicy(uid), JsonlAudit(ledger))


def confirmation(service, action, parameters, digest=None, workspace=None):
    """The preview-and-confirm step of the typed CLI: None when the request may go to the
    service now, otherwise the JSON object to print instead of running anything.

    Audit 11 Dec 2026 (CA-01): `linxai <action> --parameters ...` prepared and executed in one
    call, so remote restarts, device configuration, IoT writes and file creation ran with no
    preview and no confirmation. Now only read-only actions run at once. Anything else is shown
    first with the digest that binds this exact request (action, parameters, workspace, account,
    resolved command, mandatory checks and postconditions: the digest the agent's previews use)
    and runs only when the same command is repeated with that digest.

    Administrative actions and invalid requests are passed on unchanged: the service refuses
    them and records the refusal; nothing executes on that path either."""
    from .jobs import digest as bind, is_read
    from .registry import Privilege
    if not isinstance(parameters, dict):
        return None
    request = {"action": action, "parameters": parameters}
    try:
        prepared = service.registry.prepare(action, parameters)
        if prepared.contract.privilege is Privilege.AUTHENTICATED_ADMIN or is_read(request):
            return None
        uid = os.getuid() if hasattr(os, "getuid") else -1
        expected = bind(request, service.registry.permitted_workspace, uid, prepared)
    except Exception:
        return None                            # the service reports and records what is wrong with it
    if digest is not None:
        if isinstance(digest, str) and hmac.compare_digest(digest.encode(), expected.encode()):
            return None
        return {"status": "confirmation_mismatch", "action": action,
                "reason": "The digest does not match this exact request (action, parameters, workspace, account and "
                          "resolved command). Nothing was run. Repeat the command without --digest to see its preview"}
    target = {"account_uid": uid, "workspace": service.registry.permitted_workspace}
    name = getattr(prepared.parameters, "asset", None)
    if name is not None:
        try:
            asset = json.loads(service.registry.assets_json)[name]
            target.update(asset=name, **{key: asset[key] for key in ("platform", "host", "port", "username", "path") if key in asset})
        except Exception:
            target["asset"] = name
    command = ["linxai", action, "--parameters", json.dumps(parameters, sort_keys=True)]
    if workspace:
        command += ["--workspace", str(workspace)]
    return {"status": "confirmation_required", "action": action, "parameters": parameters,
            "reason": "This action changes something, so nothing has been run yet. Check it, then repeat the command with "
                      "--digest to run exactly this request",
            "privilege": prepared.contract.privilege.value, "target": target,
            "mandatory_checks": [check.identifier for check in prepared.mandatory_checks],
            "postconditions": [check.identifier for check in prepared.postconditions],
            "restoration_offered": prepared.contract.recovery_supported,
            "digest": expected, "confirm_with": " ".join(shlex.quote(part) for part in command) + " --digest " + expected}


def run_request(action, parameters_json="{}", workspace=None, audit_path=None, *, service_factory=build_service, digest=None):
    """Exit code 0: ran and verified. 2: refused or failed. 3: a preview was shown and nothing ran."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON parameter key")
            result[key] = value
        return result
    try:
        parameters = json.loads(parameters_json, object_pairs_hook=unique_object)
    except (TypeError, ValueError):
        parameters = None  # The service records a correlated invalid-request result.
    try:
        service = service_factory(workspace, audit_path)
        held = confirmation(service, action, parameters, digest, workspace)
        if held is not None:
            print(json.dumps(held, sort_keys=True))
            return 3 if held["status"] == "confirmation_required" else 2
        result = service.run({"action": action, "parameters": parameters})
    except Exception as exc:
        result = OperationResult(str(uuid4()), "configuration_failed", str(exc), audit_complete=False)
    print(json.dumps(asdict(result), sort_keys=True))
    return 0 if result.status == "succeeded" else 2


def show_logs(args, *, stop=None, out=print):
    """Requirement 61: recent records, module filter, summary and follow over the owner's ledger.
    Reads the files directly, so it works while the agent is stopped. Root daemon ledgers
    (/var/lib/linxai-*) stay root-only and are not shown here.

    N is the number of records that match the filter, searched over the whole retained ledger
    (the current file and its rotated generations), not a filter over the last N records
    (audit 11 Dec 2026, H-4 / RC-5). --id finds one job's or operation's records."""
    from .explain import find_records, follow_jsonl, format_record, format_summary, select_records, summarize_records
    if not 1 <= args.logs <= 200:
        out("--logs N must be 1..200")
        return 2
    ident = getattr(args, "id", None)
    ledger = Path(args.audit_path or Path.home() / ".linxai" / "operations.jsonl").expanduser()
    try:
        records = find_records(ledger, args.logs, module=args.module, level=args.level, ident=ident)
    except ValueError as exc:
        out(str(exc))
        return 2
    if args.summary:
        for line in format_summary(summarize_records(records)):
            out(line)
    else:
        if not records:
            out(f"No matching records in {ledger}")
        for record in records:
            out(format_record(record))
    if args.follow:
        def emit(record):
            details = record.get("details") if isinstance(record.get("details"), dict) else {}
            if ident and not (str(record.get("operation_id") or "").startswith(ident) or str(details.get("job_id") or "").startswith(ident)):
                return
            if select_records([record], args.module, args.level):
                out(format_record(record))
        try:
            follow_jsonl(ledger, emit, stop or (lambda: False))
        except KeyboardInterrupt:
            pass
    return 0


def show_autoblock(client=None, out=print):
    """--autoblock: read-only; asks the root policy daemon (the owner may read its status), never the model."""
    from ui.plain import autoblock_lines
    try:
        if client is None:
            from security.policy_daemon import PolicyClient
            client = PolicyClient()
        status = client.call("autopolicy_status")
    except Exception as exc:
        out(f"Automatic SSH blocking: the blocking service did not answer ({type(exc).__name__}).")
        return 2
    for line in autoblock_lines(status):
        out(line)
    return 0


def preview_autoblock(parameters_json, address, client=None, out=print):
    """--autoblock-set / --unblock: a preview through the running agent, like every administrator action.
    Nothing changes until --confirm with the digest shown; the broker then asks for your password."""
    if address is not None:
        request = {"action": "response.autopolicy.unblock", "parameters": {"address": address}}
    else:
        try:
            parameters = json.loads(parameters_json, object_pairs_hook=lambda pairs: dict(pairs))
        except ValueError:
            out(json.dumps({"status": "invalid_request", "reason": "--autoblock-set needs a JSON object"}))
            return 2
        request = {"action": "response.autopolicy.set", "parameters": parameters}
    try:
        if client is None:
            from .agent import AgentClient
            client = AgentClient()
        row = client.call("typed_preview", request=request)
    except Exception as exc:
        out(json.dumps({"status": "agent_request_failed", "reason": str(exc)[:512]}))
        return 2
    out(json.dumps(row, sort_keys=True))
    out(f"Nothing has changed. To go ahead: linxai --confirm {row.get('id')} --digest {row.get('digest')}")
    return 0


def show_health(asset=None, client=None):
    """--health: one line per asset; --health-check ASSET: run its read-only checks now."""
    from ui.render import format_health, health_rows
    if client is None:
        from .agent import AgentClient
        client = AgentClient()
    try:
        if asset is not None:
            client.call("health_check", asset=asset)
        value = client.call("health")
    except Exception as exc:
        print(json.dumps({"status": "agent_request_failed", "reason": str(exc)[:512]}))
        return 2
    rows = health_rows(value)
    if asset is not None:
        rows = [row for row in rows if row[0] == asset]
    for name, platform, state, when, summary in rows:
        print(f"{name:<16} {platform:<18} {state:<16} {when:<12} {summary}")
    if not rows:
        print("No health results yet.")
    print(format_health(value))
    return 0 if all(not row[2].startswith("failed") for row in rows) else 1


def result_lines(row):
    """A job's outcome and readable result as the agent reports them (audit 11 Dec 2026, H-2:
    the CLI never showed the answer). Plain text; the agent has already made the output safe."""
    lines = [str(row.get("outcome") or f"State: {row.get('state')}")]
    return lines + ["  " + str(line) for line in row.get("result_text") or []]


def wait_for_job(client, key, wait_s):
    """(latest job row, finished) after polling the agent for at most wait_s seconds."""
    deadline = time.monotonic() + wait_s
    while True:
        row = client.call("job", id=key)
        if row.get("state") not in IN_PROGRESS:
            return row, True
        if time.monotonic() >= deadline:
            return row, False
        time.sleep(0.5)


def suggestion_lines(value):
    """--ask reply that offers choices instead of a preview: a numbered list, one command per choice."""
    lines = [str(value.get("message") or "I am not sure what you meant. Nothing has run."), ""]
    for number, item in enumerate((value.get("suggestions") or [])[:3], 1):
        label = " ".join(str(item.get("label", "")).split())[:60]
        if item.get("request"):
            lines.append(f"  {number}. {label}:  linxai --ask {shlex.quote(str(item['request']))}")
        else:
            lines.append(f"  {number}. {label}: say which one, for example  linxai --ask {shlex.quote(str(item.get('example', '')))}")
    lines += ["", "Each choice still shows a preview first; nothing runs until you confirm it."]
    return lines


def conversation_lines(value):
    """--ask reply that is a chat answer: the text, a label when the local model wrote it, and example requests.
    Plain text, bounded; nothing was previewed or run."""
    from ui.render import clean_lines
    lines = []
    if value.get("source") == "local_model":
        lines += ["[local model] An explanation only; LINxAI ran nothing.", ""]
    lines += clean_lines(value.get("message") or "", 12, 400)
    choices = [item for item in (value.get("suggestions") or [])[:3] if isinstance(item, dict) and item.get("request")]
    if choices:
        lines += ["", "Try:"] + [f"  linxai --ask {shlex.quote(' '.join(str(item['request']).split())[:200])}" for item in choices]
    return lines


def forget_plan_cache(path=None):
    """--forget-plan-cache: delete the remembered model answers (typed plans for requests the model already planned)."""
    from ai.plan_cache import FILE_NAME, PlanCache
    target = Path(path or Path.home() / ".linxai" / FILE_NAME)
    count = PlanCache(target).clear()
    print(f"Forgot {count} remembered plan{'s' if count != 1 else ''}." if count else "There were no remembered plans.")
    return 0


def forget_phrases(path=None):
    """--forget-phrases: delete the wordings LINxAI learned from your choices (they are only ever extra examples
    for the offline matcher). Works while the agent is stopped; a running agent reads the file afresh."""
    from ai.phrases import LearnedPhrases
    target = Path(path or Path.home() / ".linxai" / "learned_phrases.json")
    count = LearnedPhrases(target).clear()
    print(f"Forgot {count} learned phrase{'s' if count != 1 else ''}." if count else "There were no learned phrases.")
    return 0


def main(argv=None):
    try:
        code = _main(argv)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # `linxai --logs 200 | head -1`: the reader has gone, which is not an error. Point
        # stdout at the null device so the interpreter's exit flush cannot raise again.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
        return 0


def _main(argv=None):
    parser = argparse.ArgumentParser(description="LINxAI typed operations (ordinary Linux user)")
    parser.add_argument("action", nargs="?", help="Typed action. A read-only action runs at once; any other shows a preview "
                        "and runs only when repeated with --digest")
    parser.add_argument("--ask", help="Natural-language preview through the running agent; never executes without --confirm")
    parser.add_argument("--confirm", metavar="PREVIEW_ID", help="Confirm a preview (needs --digest), wait for the job and print its result")
    parser.add_argument("--digest", help="Exact digest returned by the preview being confirmed")
    parser.add_argument("--wait", type=int, metavar="SECONDS", default=WAIT_DEFAULT_S,
                        help=f"With --confirm: how long to wait for the result (0-{WAIT_MAX_S}, default {WAIT_DEFAULT_S}; 0 returns at once)")
    parser.add_argument("--jobs", action="store_true", help="List recent jobs with a one-line summary of each result")
    parser.add_argument("--job", metavar="ID", help="Show one job's outcome and its result in plain text")
    parser.add_argument("--logs", type=int, metavar="N", help="Show the last N audit records of your ledger that match the filters (1-200)")
    parser.add_argument("--module", help="With --logs: only this module or event type (operations, broker, health, priority, voice, ...)")
    parser.add_argument("--level", choices=("info", "warning", "error"), help="With --logs: only records at or above this level")
    parser.add_argument("--id", help="With --logs: only the records of this job or operation id (or its first 8 or more characters)")
    parser.add_argument("--summary", action="store_true", help="With --logs: counts by module, level and event instead of records")
    parser.add_argument("--follow", action="store_true", help="With --logs: keep printing new records until Ctrl-C")
    parser.add_argument("--explain", metavar="ID", help="Explain a job, incident or anomaly in plain English")
    parser.add_argument("--timeline", type=int, metavar="N", help="Show the last N events across operations, audit, security, learning and response")
    parser.add_argument("--forget-phrases", action="store_true", help="Delete the wordings learned from your choices of suggestions")
    parser.add_argument("--forget-plan-cache", action="store_true", help="Delete the remembered model answers (the planner answer cache)")
    parser.add_argument("--status", action="store_true", help="Show readiness of core, broker, eBPF, policy, face, voice, model, remote and logging")
    parser.add_argument("--health", action="store_true", help="Show the latest read-only health checks of configured assets")
    parser.add_argument("--health-check", metavar="ASSET", help="Run one asset's read-only checks now")
    parser.add_argument("--autoblock", action="store_true", help="Show automatic SSH blocking: its state, the addresses blocked now and the time left")
    parser.add_argument("--autoblock-set", metavar="JSON", help="Preview switching automatic SSH blocking on or off (parameters as JSON); confirm with --confirm")
    parser.add_argument("--unblock", metavar="ADDRESS", help="Preview removing one automatic SSH block now; confirm with --confirm")
    parser.add_argument("--attack-sim", action="store_true", help="Run the harmless attack simulation and report what the monitor recorded")
    parser.add_argument("--parameters", default="{}", help="JSON parameter object; no command/identity/approval fields")
    parser.add_argument("--workspace", help="Explicit permitted POSIX workspace for create actions")
    parser.add_argument("--audit-path", help="JSONL path in an owned private directory")
    args = parser.parse_args(argv)
    # Installed entry points refuse elevated startup before opening a user ledger.
    try:
        identity = LinuxSystemAdapter().resolve_identity()
        if not identity.ordinary():
            raise PermissionError("Run as an ordinary Linux account without sudo/root/set-ID")
    except Exception as exc:
        result = OperationResult(str(uuid4()), "identity_denied", str(exc), audit_complete=False)
        print(json.dumps(asdict(result), sort_keys=True))
        return 2
    selected = sum((bool(args.action), args.ask is not None, args.confirm is not None, args.jobs, args.job is not None,
                    args.logs is not None, args.explain is not None, args.timeline is not None, args.status,
                    args.health, args.health_check is not None, args.attack_sim, args.forget_phrases, args.forget_plan_cache,
                    args.autoblock, args.autoblock_set is not None, args.unblock is not None))
    if selected != 1:
        parser.error("Select exactly one action, --ask, --confirm, --jobs, --job, --logs, --explain, --timeline, --status, "
                     "--health, --health-check, --attack-sim, --autoblock, --autoblock-set, --unblock, --forget-phrases or --forget-plan-cache")
    if args.forget_phrases:
        return forget_phrases()
    if args.forget_plan_cache:
        # The only existing option that names a state location is --audit-path (the ledger lives in the state directory):
        # the cache beside it is the one forgotten. Without it, the default ~/.linxai.
        if args.audit_path:
            from ai.plan_cache import FILE_NAME
            return forget_plan_cache(Path(args.audit_path).expanduser().parent / FILE_NAME)
        return forget_plan_cache()
    if args.status:
        from .status import main_status
        return main_status()
    if args.autoblock:
        return show_autoblock()
    if args.autoblock_set is not None or args.unblock is not None:
        return preview_autoblock(args.autoblock_set, args.unblock)
    if (args.module or args.level or args.summary or args.follow or args.id) and args.logs is None:
        parser.error("--module, --level, --id, --summary and --follow need --logs N")
    if not 0 <= args.wait <= WAIT_MAX_S:
        parser.error(f"--wait must be 0..{WAIT_MAX_S} seconds")
    if args.logs is not None:
        return show_logs(args)
    if args.health or args.health_check is not None:
        return show_health(args.health_check)
    if args.attack_sim:
        # Requirement 43. Imported only when asked for; the simulation is unprivileged and
        # reports through `out`. Its exit code: 0 every case detected, 1 not, 2 monitor not running.
        try:
            from security.attack_sim import run
        except ImportError:
            print("The attack simulation is not available in this installation (security.attack_sim is missing).")
            return 2
        code = run(out=print)
        return code if type(code) is int else 1
    if args.confirm is not None and not args.digest:
        # H-10: the agent reported a missing digest as "preview changed". Say what is missing.
        print(json.dumps({"status": "digest_required", "reason": "--confirm needs --digest DIGEST: the digest shown with the "
                          "preview binds the confirmation to exactly what was previewed"}))
        return 2
    if args.ask is not None or args.confirm is not None or args.jobs or args.job is not None or args.explain is not None or args.timeline is not None:
        from .agent import AgentClient
        client = AgentClient()
        try:
            if args.explain is not None:
                value = client.call("explain", id=args.explain)
                print("\n".join(value["explanation"]))
                return 0
            if args.timeline is not None:
                value = client.call("timeline", limit=args.timeline)
                for row in value["timeline"]:
                    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["time"]))
                    repeats = f"  (x{row['count']})" if row.get("count", 1) > 1 else ""
                    print(f"{when}  {row['module']:<10} {row['kind']:<10} {row['summary']}{repeats}  [{str(row['id'])[:12]}]")
                if value.get("busy"):
                    print(value.get("note") or "Security events are not shown: the monitor is busy; try again in a few seconds")
                return 0
            if args.job is not None:
                from .explain import one_line
                row = client.call("job", id=args.job)
                request = row.get("request") if isinstance(row.get("request"), dict) else {}
                asked = f'  ("{one_line(row["text"])}")' if row.get("text") else ""
                print(f"Job {one_line(row.get('id'), 64)}: {one_line(request.get('action'), 64)}{asked}")
                print("\n".join(result_lines(row)))
                return 0
            if args.confirm is not None:
                value = client.call("confirm", id=args.confirm, digest=args.digest)
                print(json.dumps(value, sort_keys=True))
                if args.wait == 0:
                    return 0
                row, finished = wait_for_job(client, args.confirm, args.wait)
                print("\n".join(result_lines(row)))
                if not finished:
                    print(f"It has not finished yet. See it later with: linxai --job {args.confirm}")
                    return 0
                return 0 if row.get("state") == "succeeded" else 1
            value = client.call("preview", text=args.ask) if args.ask is not None else client.call("jobs")
            if isinstance(value, dict) and value.get("kind") == "suggestions":
                print("\n".join(suggestion_lines(value)))
                return 0
            if isinstance(value, dict) and value.get("kind") == "conversation":
                print("\n".join(conversation_lines(value)))
                return 0
            print(json.dumps(value, sort_keys=True))
            return 0
        except Exception as exc:
            print(json.dumps({"status": "agent_request_failed", "reason": str(exc)[:512]}))
            return 2
    return run_request(args.action, args.parameters, args.workspace, args.audit_path, digest=args.digest)


if __name__ == "__main__":
    raise SystemExit(main())
