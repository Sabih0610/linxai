"""Concatenate the report chapters into one Markdown file and print word and marker counts.

Run from the repository root (standard library only):

    .venv-windows/Scripts/python.exe -B docs/report/build_report.py   # Windows
    .venv/bin/python -B docs/report/build_report.py                   # Linux

Order: 00-front-matter.md, 01- to 07- chapter files, then appendix-*.md in name order.
Nothing is renumbered or rewritten; files are joined with a blank line between them. The
output is dist/report/LINxAI-report.md (dist/ is git-ignored).

Regenerate the appendices first (docs/report/generate_appendices.py) at code freeze.

Conversion to Word or PDF is left to the author. One option is pandoc, for example:
    pandoc dist/report/LINxAI-report.md -o dist/report/LINxAI-report.docx --toc
(with --reference-doc=<template.docx> if the department supplies a template). This script
does not call pandoc.

Word counts: "all" counts every token that contains a letter or digit; "prose" leaves out
fenced code blocks, table rows and headings, which is closer to what a word limit counts.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "dist" / "report" / "LINxAI-report.md"

WORD = re.compile(r"\S*[A-Za-z0-9]\S*")
TODO = re.compile(r"\bTODO\b")
VERIFY = re.compile(r"\[verify\]", re.IGNORECASE)


def parts() -> list[Path]:
    chapters = sorted(p for p in HERE.glob("0[0-7]-*.md"))
    appendices = sorted(HERE.glob("appendix-*.md"))
    return chapters + appendices


def counts(text: str) -> tuple[int, int]:
    all_words = len(WORD.findall(text))
    prose = []
    in_code = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code or stripped.startswith("|") or stripped.startswith("#"):
            continue
        prose.append(line)
    return all_words, len(WORD.findall("\n".join(prose)))


def main() -> int:
    files = parts()
    if not files:
        print("no report files found", file=sys.stderr)
        return 1
    expected = ["00", "01", "02", "03", "04", "05", "06", "07"]
    present = [p.name[:2] for p in files if p.name[:2].isdigit()]
    missing = [n for n in expected if n not in present]

    texts = [p.read_text(encoding="utf-8").rstrip() + "\n" for p in files]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n\n".join(texts), encoding="utf-8", newline="\n")

    width = max(len(p.name) for p in files)
    print(f"{'file':<{width}}  {'all':>7}  {'prose':>7}  {'TODO':>5}  {'[verify]':>8}")
    totals = [0, 0, 0, 0]
    body = [0, 0]
    for path, text in zip(files, texts):
        all_words, prose = counts(text)
        todo, verify = len(TODO.findall(text)), len(VERIFY.findall(text))
        for i, value in enumerate((all_words, prose, todo, verify)):
            totals[i] += value
        if re.match(r"0[1-7]-", path.name):
            body[0] += all_words
            body[1] += prose
        print(f"{path.name:<{width}}  {all_words:>7}  {prose:>7}  {todo:>5}  {verify:>8}")
    print(f"{'total':<{width}}  {totals[0]:>7}  {totals[1]:>7}  {totals[2]:>5}  {totals[3]:>8}")
    print(f"{'chapters 1-7 only':<{width}}  {body[0]:>7}  {body[1]:>7}")
    print(f"remaining markers: {totals[2]} TODO, {totals[3]} [verify]")
    if missing:
        print(f"missing chapter files: {', '.join(missing)}")
    print(f"wrote {OUT.relative_to(ROOT).as_posix()} ({len(files)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
