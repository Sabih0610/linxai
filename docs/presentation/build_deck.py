#!/usr/bin/env python3
"""Build the LINxAI FYP deck from the HTML slide source in docs/presentation/project/.

Source of truth: project/deck.json (slide order), project/slides/*.html (one <section> per
slide; the <aside> is the speaker note) and project/deck.css (colours). Nothing else holds
slide text, so edit the HTML and rebuild.

Outputs (written next to this script, kept out of the source archive by .gitattributes):
  LINxAI-FYP-presentation.pptx   editable, native text, speaker notes
  LINxAI-FYP-presentation.pdf    exact HTML rendering, only if Microsoft Edge or Chrome is found

Rebuild (python-pptx and Pillow are needed; use a throwaway venv, never the project venvs):
  python -m venv <tmp>/pptxvenv && <tmp>/pptxvenv/Scripts/python -m pip install python-pptx
  <tmp>/pptxvenv/Scripts/python docs/presentation/build_deck.py          # build both
  <tmp>/pptxvenv/Scripts/python docs/presentation/build_deck.py --check  # build and verify
  add --no-pdf to skip the PDF.

Layout is measured with Arial metrics and text is shrunk per slide until it fits 16:9; the
shrink factor is printed. The check re-opens the .pptx and fails on a missing title, a shape
outside the slide, or text taller than its box.
"""
import argparse
import html
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

from PIL import ImageFont
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR
from pptx.oxml.ns import qn
from pptx.util import Emu, Pt
from lxml import etree

HERE = Path(__file__).resolve().parent
SRC = HERE / "project"
OUT_PPTX = HERE / "LINxAI-FYP-presentation.pptx"
OUT_PDF = HERE / "LINxAI-FYP-presentation.pdf"

PX = 6350  # EMU per CSS pixel: the 1920 px design width maps to a 13.333 in slide
SW, SH = 1920, 1080
X0, W = 100, 1720
TOP, BOTTOM = 80, 70
LH = 1.36  # line height in em (Arial single spacing is about 1.15 em, so 1.18 is set in PowerPoint)
FONTS = {False: "C:/Windows/Fonts/arial.ttf", True: "C:/Windows/Fonts/arialbd.ttf"}
MONO = "C:/Windows/Fonts/cour.ttf"

COL = {"ink": "121A2B", "paper": "F6F5F0", "amber": "F0A63A", "amber_deep": "8F5400",
       "muted": "4A5568", "muted_dark": "B9C3D3", "line": "DDD8CB", "panel": "FDFCF8",
       "panel_dark": "1C2740", "line_dark": "33425F"}


# ---------------------------------------------------------------- parsing
class Node:
    def __init__(self, tag, attrs):
        self.tag, self.attrs, self.kids = tag, dict(attrs), []

    @property
    def cls(self):
        return set(self.attrs.get("class", "").split())

    @property
    def style(self):
        out = {}
        for part in self.attrs.get("style", "").split(";"):
            if ":" in part:
                k, v = part.split(":", 1)
                out[k.strip()] = v.strip()
        return out

    def elements(self):
        return [k for k in self.kids if isinstance(k, Node)]

    def text(self):
        parts = []
        for k in self.kids:
            parts.append(k if isinstance(k, str) else k.text())
        return re.sub(r"\s+", " ", "".join(parts)).strip()


class Parser(HTMLParser):
    VOID = {"br", "img", "hr", "input", "meta", "link"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("root", {})
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        n = Node(tag, attrs)
        self.stack[-1].kids.append(n)
        if tag not in self.VOID:
            self.stack.append(n)

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].kids.append(data)


def px(value, default=None):
    m = re.match(r"\s*(-?\d+(?:\.\d+)?)px", value or "")
    return float(m.group(1)) if m else default


# ---------------------------------------------------------------- text style and measuring
class Item:
    def __init__(self, text, size, bold, color, mono=False, mt=0, mb=0, marker=None):
        self.text, self.size, self.bold, self.color = text, size, bold, color
        self.mono, self.mt, self.mb, self.marker = mono, mt, mb, marker


def style_item(el, ctx, dark, accent):
    """CSS from deck.css reduced to the properties the slides use."""
    tag, cls, st = el.tag, el.cls, el.style
    size, bold, color, mb = 28, False, "muted", 0
    if tag == "h1":
        size, bold, color, mb = 120, True, "ink", 0
    elif tag == "h2":
        size, bold, color, mb = 64, True, "ink", 56
    elif tag == "h3":
        size, bold, color, mb = 34, True, "ink", 14
        if ctx == "step":
            size = 32
    elif tag == "p":
        if ctx == "step":
            size = 24
    if "eyebrow" in cls:
        size, bold, color, mb = 24, True, "amber_deep", 28
    if "tag" in cls:
        size, bold, color, mb = 24, True, "amber_deep", 12
    if "lead" in cls:
        size, color = 40, "ink"
    if "small" in cls:
        size = 24
    if "num" in cls:
        size, bold, color, mb = 72, True, "ink", 12
    if "label" in cls:
        size, color = 24, "muted"
    if "n" in cls:
        size, bold, color, mb = 24, True, "amber_deep", 8
    if "source" in cls:
        size, color = 24, "muted"
    if dark and color in ("muted",):
        color = "muted_dark"
    if dark and color == "ink":
        color = "paper"
    if dark and color == "amber_deep":
        color = "amber"
    if accent:
        color = "ink"
    if "font-size" in st:
        size = px(st["font-size"], size)
    if "margin-bottom" in st:
        mb = px(st["margin-bottom"], mb)
    mt = px(st.get("margin-top"), 0)
    if "color" in st and re.match(r"#[0-9A-Fa-f]{6}$", st["color"]):
        color = st["color"][1:]
    return Item(el.text(), size, bold, color, mono="mono" in cls, mt=mt, mb=mb)


_font_cache = {}


def font(size, bold, mono=False):
    key = (round(size), bold, mono)
    if key not in _font_cache:
        _font_cache[key] = ImageFont.truetype(MONO if mono else FONTS[bold], max(1, round(size)))
    return _font_cache[key]


def count_lines(text, size, bold, width, mono=False):
    f = font(size, bold, mono)
    width = width * 0.96  # safety margin against renderer differences
    lines, cur = 1, ""
    for word in text.split(" "):
        trial = (cur + " " + word).strip()
        if cur and f.getlength(trial) > width:
            lines += 1
            cur = word
        else:
            cur = trial
    return lines


def item_height(it, width, s):
    size = it.size * s
    lines = count_lines(it.text, size, it.bold, width - (it.marker or 0), it.mono)
    return lines * size * LH + it.mt * s


def items_height(items, width, s):
    total = 0
    for i, it in enumerate(items):
        total += item_height(it, width, s)
        if i < len(items) - 1:
            total += it.mb * s
    return total


# ---------------------------------------------------------------- slide model
def extract(section, dark, accent):
    """Return dict(title, eyebrow, blocks, notes, source, bg)."""
    model = {"eyebrow": None, "title": None, "blocks": [], "notes": "", "source": None}
    for el in section.elements():
        cls = el.cls
        if el.tag == "aside":
            model["notes"] = el.text()
        elif "eyebrow" in cls:
            model["eyebrow"] = style_item(el, None, dark, accent)
            model["eyebrow"].text = model["eyebrow"].text.upper()
        elif el.tag in ("h1", "h2"):
            it = style_item(el, None, dark, accent)
            it.width = px(el.style.get("width"), W)
            model["title"] = it
        elif "spacer" in cls:
            model["blocks"].append(("spacer",))
        elif "source" in cls:
            model["source"] = style_item(el, None, dark, accent)
        elif el.tag == "p":
            it = style_item(el, None, dark, accent)
            it.width = px(el.style.get("width"), W)
            model["blocks"].append(("para", it))
        elif el.tag in ("ul", "ol"):
            model["blocks"].append(("list", el, dark, accent))
        elif el.tag == "table":
            model["blocks"].append(("table", el, dark, accent))
        elif el.tag == "div":
            model["blocks"].append(("grid", el, dark, accent))
    return model


def list_items(el, dark, accent):
    items = []
    ordered = el.tag == "ol"
    pad = 48 if ordered else 40
    for i, li in enumerate(el.elements(), 1):
        it = style_item(li, None, dark, accent)
        it.size = 30
        it.color = "paper" if dark else ("ink" if "color" not in li.style else it.color)
        it.mb = 18 if not ordered else 22
        it.marker = pad
        it.num = i if ordered else None
        items.append(it)
    return items


def grid_cells(el, dark, accent):
    kids = el.elements()
    cells = []
    for k in kids:
        cls = k.cls
        if k.tag == "ul":
            cells.append({"box": None, "items": list_items(k, dark, accent), "pad": 0, "bullets": True})
            continue
        boxed = cls & {"card", "stat", "step"}
        if not boxed:
            if not k.text() or k.text() in ("→",):
                continue
            boxed = {"card"}
        ctx = "step" if "step" in cls else ("stat" if "stat" in cls else "card")
        items = [style_item(c, ctx, dark, accent) for c in k.elements() if c.tag in ("p", "h3", "h1", "h2")]
        pad = px(k.style.get("padding"), {"card": 36, "stat": 30, "step": 28}[ctx])
        if "padding" in k.style and " " in k.style["padding"]:
            pad = px(k.style["padding"].split()[1], pad)
        cells.append({"box": ctx, "items": items, "pad": pad, "bullets": False,
                      "border": px(k.style.get("border-width"), 2),
                      "hot": "#F0A63A" in k.style.get("border-color", "")})
    return cells


def grid_shape(el, ncells):
    cls, st = el.cls, el.style
    cols = {"grid2": 2, "grid3": 3, "grid4": 4}
    n = next((v for k, v in cols.items() if k in cls), None)
    m = re.search(r"repeat\((\d+)", st.get("grid-template-columns", ""))
    if m:
        n = int(m.group(1))
    n = n or ncells
    n = min(n, ncells)
    gap = {"grid2": (48, 48), "grid3": (32, 32), "grid4": (28, 28)}
    rg, cg = next((v for k, v in gap.items() if k in cls), (20, 20))
    g = st.get("gap", "")
    parts = g.split()
    if parts:
        rg = px(parts[0], rg)
        cg = px(parts[-1], cg)
    if "grid-template-columns" in st and "64px" in st["grid-template-columns"]:
        cg = 40  # the arrow columns of the architecture slide become a plain gutter
    return n, rg, cg


def plan(model, s):
    """Vertical layout at shrink factor s. Returns (placements, bottom_overflow_px)."""
    flow = []
    if model["eyebrow"]:
        flow.append(("eyebrow", model["eyebrow"]))
    if model["title"]:
        flow.append(("title", model["title"]))
    flow.extend(model["blocks"])
    top_items, bottom_items, seen_spacer = [], [], False
    for b in flow:
        if b[0] == "spacer":
            seen_spacer = True
            continue
        (bottom_items if seen_spacer else top_items).append(b)

    def height(b):
        kind = b[0]
        if kind in ("eyebrow", "title"):
            it = b[1]
            w = getattr(it, "width", W)
            return item_height(it, w, s) + it.mb * s, None
        if kind == "para":
            it = b[1]
            return item_height(it, it.width, s) + it.mb * s, None
        if kind == "list":
            _, el, dark, accent = b
            items = list_items(el, dark, accent)
            if "demo" in el.cls:
                half = math.ceil(len(items) / 2)
                cw = (W - 72) / 2
                return max(items_height(items[:half], cw, s), items_height(items[half:], cw, s)), items
            return items_height(items, min(W, 1500), s), items
        if kind == "table":
            return table_height(b[1], s)[0], None
        if kind == "grid":
            _, el, dark, accent = b
            cells = grid_cells(el, dark, accent)
            n, rg, cg = grid_shape(el, len(cells))
            cw = (W - cg * (n - 1)) / n
            rows = [cells[i:i + n] for i in range(0, len(cells), n)]
            rh = []
            for r in rows:
                rh.append(max(2 * c["pad"] + items_height(c["items"], cw - 2 * c["pad"] if c["box"] else cw, s) for c in r))
            return sum(rh) + rg * (len(rows) - 1), (cells, n, rg, cg, cw, rows, rh)

    placed, y = [], TOP
    for b in top_items:
        h, extra = height(b)
        placed.append((b, y, h, extra))
        y += h
    top_end = y
    bottom_limit = SH - BOTTOM - (70 if model["source"] else 0)
    bh = [height(b) for b in bottom_items]
    yb = bottom_limit - sum(h for h, _ in bh)
    for b, (h, extra) in zip(bottom_items, bh):
        placed.append((b, yb, h, extra))
        yb += h
    last_end = max([top_end] + [p[1] + p[2] for p in placed])
    overflow = max(last_end - bottom_limit, top_end - (bottom_limit - sum(h for h, _ in bh)))
    return placed, overflow


def table_height(el, s):
    rows = [r for r in el.elements() if r.tag == "tr"]
    first = rows[0].elements()
    w0 = px(first[0].style.get("width"), None)
    frac = float(re.match(r"([\d.]+)%", first[0].style["width"]).group(1)) / 100 if w0 is None and "width" in first[0].style else 0.44
    c0, c1 = W * frac, W * (1 - frac)
    size = 26 * s
    total, hs = 0, []
    for ri, r in enumerate(rows):
        cells = r.elements()
        lines = [count_lines(c.text(), size, c.tag == "th", (c0 if i == 0 else c1) - 24) for i, c in enumerate(cells)]
        h = max(lines) * size * LH + (16 + 3 if ri == 0 else 36 + 2)
        hs.append(h)
        total += h
    return total, (rows, c0, c1, hs)


# ---------------------------------------------------------------- pptx drawing
def rgb(key_or_hex):
    return RGBColor.from_string(COL.get(key_or_hex, key_or_hex))


def rect(slide, x, y, w, h, fill=None, line=None, lw=0, rounded=False):
    shp = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE,
                                 Emu(int(x * PX)), Emu(int(y * PX)), Emu(int(w * PX)), Emu(int(h * PX)))
    if rounded:
        shp.adjustments[0] = min(0.5, 18 / max(1, min(w, h)))
    if fill:
        shp.fill.solid()
        shp.fill.fore_color.rgb = rgb(fill)
    else:
        shp.fill.background()
    if line:
        shp.line.color.rgb = rgb(line)
        shp.line.width = Emu(int(lw * PX))
    else:
        shp.line.fill.background()
    shp.shadow.inherit = False
    return shp


def fill_frame(tf, items, s, width):
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = MSO_ANCHOR.TOP
    first = True
    for it in items:
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        r = p.add_run()
        r.text = it.text
        f = r.font
        f.size = Pt(round(it.size * s * 0.5 * 2) / 2)
        f.bold = it.bold
        f.name = "Courier New" if it.mono else "Arial"
        f.color.rgb = rgb(it.color)
        p.line_spacing = 1.18
        p.space_before = Pt(it.mt * s * 0.5) if it.mt and not first else Pt(0)
        p.space_after = Pt(it.mb * s * 0.5)
        first = False
        if it.marker:
            pPr = p._p.get_or_add_pPr()
            pPr.set("marL", str(int(it.marker * PX)))
            pPr.set("indent", str(-int(it.marker * PX)))
            if getattr(it, "num", None):
                bu = etree.SubElement(pPr, qn("a:buAutoNum"))
                bu.set("type", "arabicPeriod")
                bu.set("startAt", str(it.num))
            else:
                bf = etree.SubElement(pPr, qn("a:buFont"))
                bf.set("typeface", "Arial")
                bc = etree.SubElement(pPr, qn("a:buChar"))
                bc.set("char", "\u2022")


def textbox(slide, x, y, w, h, items, s):
    tb = slide.shapes.add_textbox(Emu(int(x * PX)), Emu(int(y * PX)), Emu(int(w * PX)), Emu(int(h * PX)))
    fill_frame(tb.text_frame, items, s, w)
    return tb


def render_slide(prs, model, bg, dark, accent, s):
    slide = prs.slides.add_slide(prs.slide_layouts[5])  # Title Only: real title placeholder
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = rgb("amber" if accent else ("ink" if dark else "paper"))
    placed, _ = plan(model, s)
    for b, y, h, extra in placed:
        kind = b[0]
        if kind == "title":
            it = b[1]
            w = getattr(it, "width", W)
            t = slide.shapes.title
            t.left, t.top, t.width, t.height = Emu(X0 * PX), Emu(int(y * PX)), Emu(int(w * PX)), Emu(int((h - it.mb * s) * PX))
            fill_frame(t.text_frame, [it], s, w)
            t.text_frame.paragraphs[0].alignment = None
        elif kind in ("eyebrow", "para"):
            it = b[1]
            w = getattr(it, "width", W)
            textbox(slide, X0, y + it.mt * s, w, h - it.mb * s - it.mt * s, [it], s)
        elif kind == "list":
            _, el, d, a = b
            items = extra
            if "demo" in el.cls:
                half = math.ceil(len(items) / 2)
                cw = (W - 72) / 2
                textbox(slide, X0, y, cw, h, items[:half], s)
                textbox(slide, X0 + cw + 72, y, cw, h, items[half:], s)
            else:
                textbox(slide, X0, y, min(W, 1500), h, items, s)
        elif kind == "table":
            rows, c0, c1, hs = table_height(b[1], s)[1]
            yy = y
            for ri, (r, rh) in enumerate(zip(rows, hs)):
                for ci, c in enumerate(r.elements()):
                    it = Item(c.text(), 26, c.tag == "th", "amber_deep" if c.tag == "th" else ("muted" if ci else "ink"))
                    if dark:
                        it.color = {"muted": "muted_dark", "ink": "paper", "amber_deep": "amber"}[it.color]
                    top = yy + (0 if ri == 0 else 18 * s)
                    textbox(slide, X0 + (c0 if ci else 0), top, (c1 if ci else c0) - 24, rh, [it], s)
                rect(slide, X0, yy + rh - (3 if ri == 0 else 2), W, 3 if ri == 0 else 2, fill="ink" if ri == 0 else "line")
                yy += rh
        elif kind == "grid":
            cells, n, rg, cg, cw, rows, rh = extra
            yy = y
            for r, hh in zip(rows, rh):
                for ci, c in enumerate(r):
                    x = X0 + ci * (cw + cg)
                    if c["box"]:
                        rect(slide, x, yy, cw, hh,
                             fill="panel_dark" if dark else "panel",
                             line="amber" if c.get("hot") else ("line_dark" if dark else "line"),
                             lw=c.get("border", 2), rounded=True)
                        textbox(slide, x + c["pad"], yy + c["pad"], cw - 2 * c["pad"], hh - 2 * c["pad"], c["items"], s)
                    else:
                        textbox(slide, x, yy, cw, hh, c["items"], s)
                yy += hh + rg
    if model["source"]:
        it = model["source"]
        h = item_height(it, W, 1)
        textbox(slide, X0, SH - 60 - h, W, h, [it], 1)
    if model["notes"]:
        slide.notes_slide.notes_text_frame.text = model["notes"]
    return slide


def build_pptx():
    deck = json.loads((SRC / "deck.json").read_text(encoding="utf-8"))
    prs = Presentation()
    prs.slide_width, prs.slide_height = Emu(SW * PX), Emu(SH * PX)
    prs.core_properties.title = deck["title"]
    prs.core_properties.author = ""
    report = []
    for sid in deck["order"]:
        root = Parser()
        root.feed((SRC / "slides" / f"{sid}.html").read_text(encoding="utf-8"))
        section = next(k for k in root.root.elements() if k.tag == "section")
        dark, accent = "dark" in section.cls, "accent" in section.cls
        model = extract(section, dark, accent)
        s = 1.0
        while s > 0.55:
            if plan(model, s)[1] <= 0:
                break
            s = round(s - 0.02, 2)
        render_slide(prs, model, None, dark, accent, s)
        report.append((sid, s))
    prs.save(str(OUT_PPTX))
    return deck, report


# ---------------------------------------------------------------- pdf
def browser():
    for c in ("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
              "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
              "C:/Program Files/Google/Chrome/Application/chrome.exe"):
        if Path(c).exists():
            return c
    return shutil.which("msedge") or shutil.which("google-chrome") or shutil.which("chromium")


def build_pdf(deck):
    exe = browser()
    if not exe:
        return "skipped: no Edge/Chrome found"
    css = (SRC / "deck.css").read_text(encoding="utf-8")
    pages = []
    for sid in deck["order"]:
        body = (SRC / "slides" / f"{sid}.html").read_text(encoding="utf-8")
        body = re.sub(r"<aside>.*?</aside>", "", body, flags=re.S)
        pages.append(body)
    doc = ("<!doctype html><meta charset='utf-8'><style>" + css +
           "@page{size:1920px 1080px;margin:0}html,body{margin:0;padding:0}"
           "section{width:1920px;height:1080px;box-sizing:border-box;position:relative;overflow:hidden;"
           "page-break-after:always;break-after:page}"
           "*{animation:none!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}"
           "</style>" + "\n".join(pages))
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "deck.html"
        page.write_text(doc, encoding="utf-8")
        cmd = [exe, "--headless", "--disable-gpu", "--no-pdf-header-footer", "--no-sandbox",
               f"--user-data-dir={tmp}/profile", f"--print-to-pdf={OUT_PDF}", page.as_uri()]
        subprocess.run(cmd, check=True, timeout=180, capture_output=True)
    return "ok"


# ---------------------------------------------------------------- verification
def check():
    prs = Presentation(str(OUT_PPTX))
    problems = []
    n = len(prs.slides)
    for i, slide in enumerate(prs.slides, 1):
        title = slide.shapes.title.text_frame.text.strip() if slide.shapes.title is not None else ""
        if not title:
            problems.append(f"slide {i}: empty title")
        if not (slide.has_notes_slide and slide.notes_slide.notes_text_frame.text.strip()):
            problems.append(f"slide {i}: no speaker notes")
        for shp in slide.shapes:
            l, t, w, h = (shp.left or 0) / PX, (shp.top or 0) / PX, (shp.width or 0) / PX, (shp.height or 0) / PX
            if l < -1 or t < -1 or l + w > SW + 1 or t + h > SH + 1:
                problems.append(f"slide {i}: shape outside slide ({shp.name})")
            if shp.has_text_frame and shp.text_frame.text.strip():
                need = 0
                for p in shp.text_frame.paragraphs:
                    if not p.runs:
                        continue
                    r = p.runs[0]
                    size = r.font.size.pt * 2
                    mono = r.font.name == "Courier New"
                    marl = int(p._p.pPr.get("marL", 0)) / PX if p._p.pPr is not None else 0
                    lines = count_lines("".join(x.text for x in p.runs), size, bool(r.font.bold), w - marl, mono)
                    sa = p.space_after.pt * 2 if p.space_after is not None else 0
                    need += lines * size * LH + sa
                if need - sa > h + 3:
                    problems.append(f"slide {i}: text taller than box in '{shp.name}' ({need:.0f} > {h:.0f} px)")
    return n, problems


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="re-open the .pptx and verify it")
    ap.add_argument("--no-pdf", action="store_true")
    a = ap.parse_args()
    deck, report = build_pptx()
    print(f"wrote {OUT_PPTX.name}: {len(report)} slides")
    for sid, s in report:
        print(f"  {sid:13} text scale {s:.2f}")
    if not a.no_pdf:
        print("pdf:", build_pdf(deck))
    if a.check:
        n, problems = check()
        print(f"check: {n} slides, {len(problems)} problem(s)")
        for p in problems:
            print("  ", p)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
