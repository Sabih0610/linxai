"""Ordinary-user typed CLI. Every selected request terminates in this service."""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path

from .audit import JsonlAudit
from .registry import ActionRegistry
from .service import LocalPolicy, OperationResult, OperationService
from uuid import uuid4
from .system import LinuxSystemAdapter


def build_service(workspace=None, audit_path=None):
    from .workflows import WorkflowSystem, assets
    system = WorkflowSystem()
    uid = os.getuid() if hasattr(os, "getuid") else -1
    ledger = audit_path or str(Path.home() / ".linxai" / "operations.jsonl")
    return OperationService(ActionRegistry(workspace, actor_uid=uid if uid>0 else None, assets_json=assets(Path.home()/".linxai/assets.json",uid) if uid>0 else "{}"), system, LocalPolicy(uid), JsonlAudit(ledger))


def run_request(action, parameters_json="{}", workspace=None, audit_path=None, *, service_factory=build_service):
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
        result = service.run({"action": action, "parameters": parameters})
    except Exception as exc:
        result = OperationResult(str(uuid4()), "configuration_failed", str(exc), audit_complete=False)
    print(json.dumps(asdict(result), sort_keys=True))
    return 0 if result.status == "succeeded" else 2


def show_logs(args, *, stop=None, out=print):
    """Requirement 61: recent records, module filter, summary and follow over the owner's ledger.
    Reads the file directly, so it works while the agent is stopped. Root daemon ledgers
    (/var/lib/linxai-*) stay root-only and are not shown here."""
    from .explain import follow_jsonl, format_record, format_summary, select_records, summarize_records, tail_jsonl
    if not 1 <= args.logs <= 200:
        out("--logs N must be 1..200")
        return 2
    ledger = Path(args.audit_path or Path.home() / ".linxai" / "operations.jsonl").expanduser()
    records = select_records(tail_jsonl(ledger, 200), args.module, args.level)[-args.logs:]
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
            if select_records([record], args.module, args.level):
                out(format_record(record))
        try:
            follow_jsonl(ledger, emit, stop or (lambda: False))
        except KeyboardInterrupt:
            pass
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="LINxAI typed operations (ordinary Linux user)")
    parser.add_argument("action", nargs="?")
    parser.add_argument("--ask", help="Natural-language preview through the running agent; never executes without --confirm")
    parser.add_argument("--confirm", metavar="PREVIEW_ID")
    parser.add_argument("--digest", help="Exact digest returned by preview")
    parser.add_argument("--jobs", action="store_true")
    parser.add_argument("--logs", type=int, metavar="N", help="Show the last N audit records of your ledger (1-200)")
    parser.add_argument("--module", help="With --logs: only this module or event type (operations, remote, agent, voice, ...)")
    parser.add_argument("--level", choices=("info", "warning", "error"), help="With --logs: only records at or above this level")
    parser.add_argument("--summary", action="store_true", help="With --logs: counts by module, level and event instead of records")
    parser.add_argument("--follow", action="store_true", help="With --logs: keep printing new records until Ctrl-C")
    parser.add_argument("--explain", metavar="ID", help="Explain a job, incident or anomaly in plain English")
    parser.add_argument("--timeline", type=int, metavar="N", help="Show the last N events across operations, audit, security, learning and response")
    parser.add_argument("--status", action="store_true", help="Show readiness of core, broker, eBPF, policy, face, voice, model, remote and logging")
    parser.add_argument("--health", action="store_true", help="Show the latest read-only health checks of configured assets")
    parser.add_argument("--health-check", metavar="ASSET", help="Run one asset's read-only health checks now")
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
    selected = sum((bool(args.action), args.ask is not None, args.confirm is not None, args.jobs,
                    args.logs is not None, args.explain is not None, args.timeline is not None, args.status,
                    args.health, args.health_check is not None))
    if selected != 1:
        parser.error("Select exactly one action, --ask, --confirm, --jobs, --logs, --explain, --timeline, --status, "
                     "--health or --health-check")
    if args.status:
        from .status import main_status
        return main_status()
    if (args.module or args.level or args.summary or args.follow) and args.logs is None:
        parser.error("--module, --level, --summary and --follow need --logs N")
    if args.logs is not None:
        return show_logs(args)
    if args.health or args.health_check is not None:
        return show_health(args.health_check)
    if args.ask is not None or args.confirm is not None or args.jobs or args.logs is not None or args.explain is not None or args.timeline is not None:
        from .agent import AgentClient
        client = AgentClient()
        try:
            if args.explain is not None:
                value = client.call("explain", id=args.explain)
                print("\n".join(value["explanation"]))
                return 0
            if args.timeline is not None:
                import time as _time
                for row in client.call("timeline", limit=args.timeline)["timeline"]:
                    when = _time.strftime("%Y-%m-%d %H:%M:%S", _time.localtime(row["time"]))
                    print(f"{when}  {row['module']:<10} {row['kind']:<10} {row['summary']}  [{str(row['id'])[:12]}]")
                return 0
            value = (client.call("preview", text=args.ask) if args.ask is not None else
                     client.call("confirm", id=args.confirm, digest=args.digest) if args.confirm else client.call("jobs"))
            print(json.dumps(value, sort_keys=True))
            return 0
        except Exception as exc:
            print(json.dumps({"status": "agent_request_failed", "reason": str(exc)[:512]}))
            return 2
    return run_request(args.action, args.parameters, args.workspace, args.audit_path)


if __name__ == "__main__":
    raise SystemExit(main())
