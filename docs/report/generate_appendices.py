"""Generate the report appendices from the repository's own code and documents.

Run from the repository root (standard library only):

    .venv-windows/Scripts/python.exe -B docs/report/generate_appendices.py   # Windows
    .venv/bin/python -B docs/report/generate_appendices.py                   # Linux

Writes, next to this script:

* appendix-a-requirements.md: the 72 original requirements, parsed from the main table of
  docs/REQUIREMENTS_TRACEABILITY.md (the first table whose rows start "| <id> |"), with the
  6 December audit status from docs/COMPLETION_PLAN_2026-12-06.md section 3 for comparison.
* appendix-b-actions.md: every ActionContract in operations/registry.py (identifier,
  parameter type and fields, privilege, timeout, recovery support). The registry is imported
  and introspected; if the import fails, the source is parsed instead and the appendix says so.
* appendix-c-evidence.md: every README and JSON file under docs/evidence/, each JSON file with
  the README line that names it, or else a mechanical summary of its top-level fields.

Nothing here edits a source document. Rerun at code freeze and commit the regenerated files
together with the code they describe. The script exits non-zero if the requirement table does
not hold exactly IDs 1-72 or the registry yields no actions.
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TRACE = ROOT / "docs" / "REQUIREMENTS_TRACEABILITY.md"
PLAN = ROOT / "docs" / "COMPLETION_PLAN_2026-12-06.md"
REGISTRY = ROOT / "operations" / "registry.py"
EVIDENCE = ROOT / "docs" / "evidence"

ROW = re.compile(r"^\|\s*(\d+)\s*\|")


def short_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


def cells(line: str) -> list[str]:
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [c.strip() for c in body.split("|")]


def esc(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def today() -> str:
    return _dt.date.today().isoformat()


# --------------------------------------------------------------------------- Appendix A

def parse_traceability() -> tuple[list[str], list[list[str]]]:
    lines = TRACE.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if ROW.match(line))
    header = cells(lines[start - 2])
    if not set(cells(lines[start - 1])) <= {"---", ":---", "---:", ":---:"}:
        raise SystemExit(f"{TRACE}: no table separator above line {start + 1}")
    rows = []
    for line in lines[start:]:
        if not ROW.match(line):
            break
        row = cells(line)
        if len(row) != len(header):
            raise SystemExit(f"{TRACE}: row {row[0]} has {len(row)} cells, header has {len(header)}")
        rows.append(row)
    return header, rows


def parse_plan_status() -> dict[int, str]:
    """ID -> status from completion-plan section 3 (handles ranges such as 30–35)."""
    status: dict[int, str] = {}
    if not PLAN.exists():
        return status
    text = PLAN.read_text(encoding="utf-8")
    section = text.split("## 3.", 1)[-1].split("\n## 4.", 1)[0]
    for line in section.splitlines():
        m = re.match(r"^\|\s*(\d+)(?:\s*[–-]\s*(\d+))?\s*\|[^|]*\|\s*([A-Z-]+)\s*\|", line)
        if m:
            first, last = int(m.group(1)), int(m.group(2) or m.group(1))
            for ident in range(first, last + 1):
                status[ident] = m.group(3)
    return status


def matrix_status(implementation: str) -> str:
    word = re.match(r"\W*([A-Za-z-]+)", implementation)
    lead = word.group(1) if word else ""
    if lead.upper() in {"PARTIAL", "DESCOPED"}:
        return lead.upper()
    if lead.lower() in {"implemented", "measured"}:
        return lead.capitalize()
    return "see text"


def appendix_a() -> int:
    header, rows = parse_traceability()
    col = {name: i for i, name in enumerate(header)}
    need = ["Original item", "Feature", "Gate", "Current implementation", "Automated evidence",
            "Target / remaining acceptance"]
    missing = [n for n in need if n not in col]
    if missing:
        raise SystemExit(f"{TRACE}: header lacks {missing}; found {header}")
    ids = [int(r[col["Original item"]]) for r in rows]
    if ids != list(range(1, 73)):
        raise SystemExit(f"{TRACE}: expected IDs 1-72 in order, found {ids}")
    plan = parse_plan_status()

    counts: dict[str, int] = {}
    plan_counts: dict[str, int] = {}
    out_rows = []
    for r in rows:
        ident = int(r[col["Original item"]])
        status = matrix_status(r[col["Current implementation"]])
        counts[status] = counts.get(status, 0) + 1
        audit = plan.get(ident, "–")
        plan_counts[audit] = plan_counts.get(audit, 0) + 1
        out_rows.append("| {} | {} | {} | {} | {} | {} | {} |".format(
            ident, esc(r[col["Feature"]]), esc(r[col["Gate"]]), status, audit,
            esc(r[col["Automated evidence"]]), esc(r[col["Target / remaining acceptance"]])))

    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    plan_summary = ", ".join(f"{k} {v}" for k, v in sorted(plan_counts.items()))
    text = f"""# Appendix A Requirement inventory 1–72 and status

Generated by `docs/report/generate_appendices.py` on {today()} from
`docs/REQUIREMENTS_TRACEABILITY.md` (SHA-256 prefix `{short_hash(TRACE)}`), main table, and
`docs/COMPLETION_PLAN_2026-12-06.md` section 3. Do not edit by hand; edit the traceability
matrix and regenerate.

How to read the columns:

- **Matrix status** is the leading word of the matrix's "Current implementation" column.
  "Implemented" and "Measured" describe code and measurement, not acceptance. What is still
  open for each requirement is in the last column.
- **Audit 6 Dec** is the status given by the completion-plan audit of 6 December 2026 (DONE:
  code and real-target evidence; DONE-CODE: unit-tested only; PARTIAL). It is historical.
  Section 6.5 lists the changes recorded since then.
- **Evidence** and **Remaining acceptance** are copied from the matrix. Evidence file names are
  relative to `docs/evidence/` unless a path is given.

Counts in this table: {len(rows)} requirements. Matrix status: {summary}. Audit 6 Dec:
{plan_summary}.

| ID | Requirement | Gate | Matrix status | Audit 6 Dec | Evidence | Remaining acceptance |
| --- | --- | --- | --- | --- | --- | --- |
""" + "\n".join(out_rows) + "\n"
    (HERE / "appendix-a-requirements.md").write_text(text, encoding="utf-8", newline="\n")
    print(f"appendix A: {len(rows)} requirement rows ({summary}; audit 6 Dec: {plan_summary})")
    return len(rows)


# --------------------------------------------------------------------------- Appendix B

def contracts_by_import() -> list[dict]:
    sys.path.insert(0, str(ROOT))
    import operations.registry as registry  # noqa: PLC0415 (import after path set-up)

    result = []
    for contract in registry.ACTIONS.values():
        ptype = contract.parameter_type
        if dataclasses.is_dataclass(ptype):
            fields = [f"{f.name}: {f.type if isinstance(f.type, str) else getattr(f.type, '__name__', f.type)}"
                      for f in dataclasses.fields(ptype)]
        else:
            fields = ["(not a dataclass)"]
        result.append({
            "identifier": contract.identifier,
            "type": ptype.__name__,
            "module": ptype.__module__,
            "fields": ", ".join(fields) if fields else "none",
            "privilege": getattr(contract.privilege, "value", str(contract.privilege)),
            "timeout": contract.timeout_s,
            "recovery": contract.recovery_supported,
        })
    return result


def contracts_by_source() -> list[dict]:
    source = REGISTRY.read_text(encoding="utf-8")
    privilege = {"_ADMIN": "authenticated_admin", "_UNPRIVILEGED": "unprivileged"}
    pattern = re.compile(r'ActionContract\(\s*"([^"]+)",\s*(\w+),\s*(_ADMIN|_UNPRIVILEGED),\s*(\d+)([^)]*)\)')
    return [{"identifier": m.group(1), "type": m.group(2), "module": "(source parse)",
             "fields": "(not available without import)", "privilege": privilege[m.group(3)],
             "timeout": int(m.group(4)), "recovery": "recovery_supported=True" in m.group(5)}
            for m in pattern.finditer(source)]


def appendix_b() -> int:
    parsed = contracts_by_source()
    try:
        contracts = contracts_by_import()
        method = "imported `operations.registry` and read `ACTIONS`"
    except Exception as exc:  # noqa: BLE001 (any import failure falls back to parsing)
        contracts = parsed
        method = f"parsed the source because the import failed ({type(exc).__name__}: {exc})"
    if not contracts:
        raise SystemExit("appendix B: no ActionContract found")
    check = ""
    if len(parsed) != len(contracts):
        check = (f"\n\nWarning: the source parse found {len(parsed)} contracts and the import "
                 f"found {len(contracts)}. Check the registry by hand.")

    by_priv: dict[str, int] = {}
    for c in contracts:
        by_priv[c["privilege"]] = by_priv.get(c["privilege"], 0) + 1
    recovery = sum(1 for c in contracts if c["recovery"])
    rows = "\n".join(
        "| {i} | `{identifier}` | `{type}` ({module}) | {fields} | {privilege} | {timeout} | {rec} |".format(
            i=n, rec="yes" if c["recovery"] else "no", **{k: esc(str(v)) for k, v in c.items()})
        for n, c in enumerate(contracts, 1))
    priv = ", ".join(f"{k} {v}" for k, v in sorted(by_priv.items()))
    text = f"""# Appendix B Action contract catalogue

Generated by `docs/report/generate_appendices.py` on {today()}: {method}.
Source `operations/registry.py`, SHA-256 prefix `{short_hash(REGISTRY)}`. Do not edit by hand.{check}

Every operation LINxAI can run is one of these contracts. A contract fixes the parameter type,
the privilege and the time limit. The program, its fixed argument vector, the mandatory checks
and the postconditions are built by `ActionRegistry.prepare` from the validated parameters, not
from the request text (sections 4.4 and 5.4; `docs/ACTION_CONTRACTS.md`). `authenticated_admin`
actions are dispatched only through the root broker after polkit authorization of the exact
operation. "Recovery" marks contracts for which, after a verified change, the operation service
prepares a typed restoration from the recorded prior state and offers it for review; the
restoration needs its own preview and confirmation (`operations/service.py`, `_finish`).

Counts: {len(contracts)} contracts; {priv}; {recovery} with recovery support.

| No. | Identifier | Parameter type | Parameter fields | Privilege | Timeout (s) | Recovery |
| --- | --- | --- | --- | --- | --- | --- |
{rows}
"""
    (HERE / "appendix-b-actions.md").write_text(text, encoding="utf-8", newline="\n")
    print(f"appendix B: {len(contracts)} action contracts ({priv}; {recovery} with recovery); {method}")
    return len(contracts)


# --------------------------------------------------------------------------- Appendix C

def readme_chain(directory: Path) -> list[Path]:
    chain = []
    current = directory
    while True:
        chain.extend(sorted(current.glob("README*.md")))
        if current == EVIDENCE or EVIDENCE not in current.parents:
            break
        current = current.parent
    return chain


def clean_md(line: str, name: str) -> str:
    line = line.strip()
    if line.startswith("|"):
        parts = [p for p in cells(line) if p and p.strip("`") != name and not re.fullmatch(r"-+", p)]
        line = "; ".join(parts)
    line = re.sub(r"^[-*#>\s]+", "", line).replace("**", "")
    return line if len(line) <= 220 else line[:217].rstrip() + "…"


def readme_description(path: Path) -> str | None:
    for readme in readme_chain(path.parent):
        for line in readme.read_text(encoding="utf-8").splitlines():
            if path.name in line:
                rel = readme.relative_to(EVIDENCE).as_posix()
                return f"{clean_md(line, path.name)} (from `{rel}`)"
    return None


def json_summary(path: Path) -> str:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return f"not parseable as JSON ({type(exc).__name__})"
    if not isinstance(data, dict):
        return f"top level is a {type(data).__name__} of {len(data)} items"
    parts = []
    for key in ("status", "passed", "scope", "model", "set", "cases", "pass", "unsafe"):
        value = data.get(key)
        if isinstance(value, (str, bool, int, float)):
            parts.append(f"{key}: {value}")
    summary = data.get("summary")
    if isinstance(summary, str):
        parts.append(f"summary: {summary}")
    elif isinstance(summary, dict):
        scalars = [f"{k}: {v}" for k, v in summary.items() if isinstance(v, (str, bool, int, float))][:4]
        if scalars:
            parts.append("summary " + ", ".join(scalars))
    keys = list(data)
    fields = ", ".join(keys[:6]) + (f" and {len(keys) - 6} more" if len(keys) > 6 else "")
    parts.append(f"top-level fields: {fields}")
    return "No README entry. " + "; ".join(parts)


def appendix_c() -> tuple[int, int]:
    readmes = sorted(EVIDENCE.rglob("README*.md"))
    jsons = sorted(EVIDENCE.rglob("*.json"))
    others = sorted(p for p in EVIDENCE.rglob("*") if p.is_file() and p not in readmes and p.suffix != ".json")
    readme_rows = []
    for readme in readmes:
        title = next((line.lstrip("# ").strip() for line in readme.read_text(encoding="utf-8").splitlines()
                      if line.startswith("#")), "(no heading)")
        readme_rows.append(f"| `{readme.relative_to(EVIDENCE).as_posix()}` | {esc(title)} |")
    json_rows = []
    described = 0
    for path in jsons:
        text = readme_description(path)
        if text:
            described += 1
        else:
            text = json_summary(path)
        json_rows.append(f"| `{path.relative_to(EVIDENCE).as_posix()}` | {esc(text)} |")
    folders: dict[str, int] = {}
    for path in others:
        rel = path.relative_to(EVIDENCE)
        top = rel.parts[0] if len(rel.parts) > 1 else "(top level)"
        folders[top] = folders.get(top, 0) + 1
    other_rows = "\n".join(f"| `{k}` | {v} |" for k, v in sorted(folders.items()))
    text = f"""# Appendix C Evidence index

Generated by `docs/report/generate_appendices.py` on {today()} from `docs/evidence/`. Do not
edit by hand. Paths are relative to `docs/evidence/`. A JSON file's description is the line of
the nearest README (same folder or a parent) that names it; where no README names the file, a
mechanical summary of its top-level fields is given instead. These summaries are not results;
chapter 6 reports the results and cites each file.

Counts: {len(readmes)} README files, {len(jsons)} JSON files ({described} described by a README,
{len(jsons) - described} summarized from their fields), {len(others)} other files (logs, scripts,
patches, environment records, compressed soak samples).

## C.1 README files

| File | Heading |
| --- | --- |
""" + "\n".join(readme_rows) + """

## C.2 JSON result files

| File | Description |
| --- | --- |
""" + "\n".join(json_rows) + f"""

## C.3 Other files per folder

| Folder | Files |
| --- | --- |
{other_rows}
"""
    (HERE / "appendix-c-evidence.md").write_text(text, encoding="utf-8", newline="\n")
    print(f"appendix C: {len(readmes)} READMEs, {len(jsons)} JSON files "
          f"({described} described by a README), {len(others)} other files")
    return len(readmes), len(jsons)


def main() -> int:
    appendix_a()
    appendix_b()
    appendix_c()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
