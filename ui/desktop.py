"""Linux desktop client. All planning/dispatch runs in the ordinary-user agent.

Owner instruction, 11 Dec 2026: an ordinary, non-expert user gets the complete experience here.
The Assistant tab is a conversation (type a request, read a preview card, press Confirm, read the
result); the Protection tab says in words whether the machine is being watched and lists
incidents; a status strip above every tab shows the five core modules.

What has not changed: this window is unprivileged; every action is a preview made by the running
agent and runs only after the owner clicks Confirm on that exact preview; the window never holds
a password and never confirms by itself; all text that comes back is untrusted evidence, shown as
plain text with control characters escaped (ui.render.clean).
"""
import argparse
import json
from pathlib import Path
import sys
import time

from ui.plain import (ADVANCED_ACTIONS, ADVANCED_EXAMPLES, FINAL_STATES, HELP_LINES, SUGGESTIONS, default_voice_model,
                      fill_tokens, job_result, job_rows, local_answer, plain_failure, point_value_candidates, preview_card,
                      local_only, protection, readiness_lines, remote_not_approved, status_strip, threat_summary, voice_hint)
from ui import face_view
from ui.render import (clean, format_detail, format_explanation, format_health, format_inspection, format_log_records,
                       format_priority, format_status, format_timeline, health_rows, parse_settings)

ARM_MS = 500                # a new card's Confirm stays off this long, so a click meant for something else cannot land on it
TABS = ("Assistant", "Protection", "Jobs", "Devices", "Health", "Activity", "Settings")
LOG_MODULES = ("All modules", "operations", "security", "learning", "response", "broker", "health", "priority", "remote", "voice", "agent")
LOG_LEVELS = ("All levels", "warning", "error")


def stylesheet(dark):
    c = ({"card": "#262b33", "border": "#454c58", "user": "#1d3a5f", "muted": "#a9b1bd", "ok": "#4ac26b", "warn": "#e3b341",
          "bad": "#ff7b72", "old": "#7d8590"} if dark else
         {"card": "#ffffff", "border": "#c8ced8", "user": "#dbeafe", "muted": "#57606a", "ok": "#1a7f37", "warn": "#8a5a00",
          "bad": "#c62828", "old": "#8c959f"})
    return f"""
QFrame#card {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 8px; }}
QFrame#card[kind="user"] {{ background: {c['user']}; }}
QFrame#card[kind="preview"] {{ border-left: 4px solid #1f6feb; }}
QFrame#card[kind="bad"] {{ border-left: 4px solid {c['bad']}; }}
QFrame#card[kind="note"] {{ border-style: dashed; }}
QFrame#card QLabel, QFrame#row QLabel, QFrame#strip QLabel, QFrame#notice QLabel {{ border: none; background: transparent; }}
QFrame#card[old="true"] QLabel {{ color: {c['old']}; }}
QLabel#title {{ font-size: 12pt; font-weight: 600; }}
QLabel#heading {{ font-size: 11pt; font-weight: 600; padding-top: 6px; }}
QLabel#muted, QLabel#hint {{ color: {c['muted']}; }}
QLabel#who {{ color: {c['muted']}; font-size: 8pt; font-weight: 600; }}
QLabel[tone="ok"] {{ color: {c['ok']}; font-weight: 600; }}
QLabel[tone="warn"] {{ color: {c['warn']}; font-weight: 600; }}
QLabel[tone="bad"] {{ color: {c['bad']}; font-weight: 600; }}
QLabel[tone="muted"] {{ color: {c['muted']}; }}
QLabel#chip {{ color: #ffffff; border-radius: 8px; padding: 1px 8px; font-weight: 600; background: #6e7781; }}
QLabel#chip[tone="bad"] {{ background: #b42318; color: #ffffff; }}
QLabel#chip[tone="warn"] {{ background: #8a5a00; color: #ffffff; }}
QLabel#chip[tone="ok"] {{ background: #1a7f37; color: #ffffff; }}
QLabel#chip[tone="muted"] {{ background: #6e7781; color: #ffffff; }}
QFrame#strip {{ border: none; border-bottom: 1px solid {c['border']}; }}
QFrame#banner {{ border-radius: 8px; background: #b42318; }}
QFrame#banner[level="protected"] {{ background: #1a7f37; }}
QFrame#banner[level="attention"] {{ background: #8a5a00; }}
QFrame#banner QLabel {{ color: #ffffff; background: transparent; border: none; }}
QLabel#bannerTitle {{ font-size: 16pt; font-weight: 700; }}
QLabel#bannerReason {{ font-size: 10pt; }}
QFrame#notice {{ background: #8a5a00; border-radius: 6px; }}
QFrame#notice QLabel {{ color: #ffffff; font-weight: 600; }}
QFrame#row {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 6px; }}
QFrame#row[advisory="true"] {{ background: transparent; border: 1px dashed {c['border']}; }}
QPushButton#primary {{ background: #1f6feb; color: #ffffff; border: 1px solid #1a5fd0; border-radius: 5px; padding: 5px 18px; font-weight: 600; }}
QPushButton#primary:disabled {{ background: {c['border']}; color: {c['muted']}; border: 1px solid {c['border']}; }}
QPushButton#suggestion {{ padding: 6px 12px; }}
"""


def default_face_source():
    """The local face service's display preview for this account, or None where there is no such service.
    One-way: the window only asks for the latest picture; nothing it sends can reach a decision."""
    if not sys.platform.startswith("linux"):
        return None
    def source(after):
        from security.face import FaceClient
        return FaceClient().call("frame", after=after)
    return source


def build_window(client, voice_model=None, readiness=None, face_source=False):
    """`readiness` is a callable returning operations.status.collect()'s report (tests pass a double).

    `client` needs only call(method, **fields). A client that reaches an agent on another computer (the
    Windows console, ui.console) may also carry `client.chrome`, an object with label(), state(),
    problem(), admin_note, reconnect() and open_servers(parent): the window then shows which server it is
    talking to, a Reconnect button when the connection is lost and a Servers button. Nothing else in the
    window changes: it still shows what the agent says and confirms only what the owner clicked.

    `face_source(after)` returns the face service's display preview (see ui/face_view.py). It is local only:
    a remote console (client.chrome) never gets one, and the default reaches the face service's own socket,
    which answers only this account at the local screen."""
    from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Signal, Qt, QPointF
    from PySide6.QtGui import QColor, QFontDatabase, QImage, QPainter, QPen, QPixmap, QPolygonF
    from PySide6.QtWidgets import (QDialog, QProgressBar, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QTabWidget, QLineEdit,
                                   QPushButton, QPlainTextEdit, QLabel, QTableWidget, QTableWidgetItem, QFrame,
                                   QScrollArea, QGroupBox, QComboBox, QCheckBox, QSizePolicy, QHeaderView, QAbstractItemView)

    if readiness is None:
        def readiness():
            from operations.status import collect
            return collect()
    chrome = getattr(client, "chrome", None)
    if chrome is not None:
        face_source = None                       # Face stays local-only: no preview, no face buttons from a remote console
    elif face_source is False:
        face_source = default_face_source()
    mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    mono.setFamilies(["DejaVu Sans Mono", "Liberation Mono", "Noto Sans Mono", "Consolas", "Courier New", "monospace"])
    mono.setStyleHint(mono.StyleHint.Monospace)
    mono.setFixedPitch(True)

    class Signals(QObject):
        done = Signal(object)
        failed = Signal(str)

    class Call(QRunnable):
        def __init__(self, function):
            super().__init__()
            self.function, self.signals = function, Signals()
        def run(self):
            try:
                value, reason = self.function(), None
            except Exception as exc:
                value, reason = None, f"{type(exc).__name__}: {str(exc)[:512]}"
            # SQA 7 Dec 2026: a request that finished after the window closed raised
            # "Signal source has been deleted" in this worker thread. Nobody is left to tell.
            try:
                if reason is None: self.signals.done.emit(value)
                else: self.signals.failed.emit(reason)
            except RuntimeError:
                pass

    def text_label(text="", name=None, wrap=True, tone=None):
        widget = QLabel(text)
        widget.setTextFormat(Qt.TextFormat.PlainText)            # evidence is never parsed as rich text
        widget.setWordWrap(wrap)
        widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if name: widget.setObjectName(name)
        if tone: widget.setProperty("tone", tone)
        return widget

    def restyle(widget, **properties):
        for key, value in properties.items():
            widget.setProperty(key, value)
        widget.style().unpolish(widget); widget.style().polish(widget)
        for child in widget.findChildren(QLabel):
            child.style().unpolish(child); child.style().polish(child)

    def push(text, slot=None, name=None, tip=None):
        widget = QPushButton(text)
        if name: widget.setObjectName(name)
        if tip: widget.setToolTip(tip)
        if slot: widget.clicked.connect(lambda checked=False: slot())
        return widget

    def read_only_view(placeholder="", fixed=True):
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setPlaceholderText(placeholder)
        if fixed: view.setFont(mono)
        return view

    class Card(QFrame):
        """One entry in the conversation: what the owner said, an answer, a preview or a result."""
        def __init__(self, kind, who=None):
            super().__init__()
            self.setObjectName("card"); self.setProperty("kind", kind)
            self.box = QVBoxLayout(self)
            self.box.setContentsMargins(12, 8, 12, 10); self.box.setSpacing(4)
            self.labels, self.row, self.job, self.deadline, self.abandoned = [], None, None, None, False
            self.confirm = self.dismiss = self.stop = self.status = self.valid = self.details = None
            if who: self.add(who, "who")
        def add(self, text, name=None, tone=None, fixed=False):
            widget = text_label(text, name, wrap=not fixed, tone=tone)
            if fixed: widget.setFont(mono)
            self.box.addWidget(widget); self.labels.append(widget)
            return widget
        def plain(self):
            return "\n".join(widget.text() for widget in self.labels if not widget.isHidden() and widget.text())
        def with_details(self, text, row=None):
            self.details = read_only_view()
            self.details.setPlainText(text); self.details.setMinimumHeight(220); self.details.hide()
            toggle = push("Details")
            toggle.setToolTip("The complete technical preview, exactly as the background service recorded it.")
            toggle.clicked.connect(lambda checked=False: self.details.setVisible(not self.details.isVisible()))
            (self.box if row is None else row).addWidget(toggle)
            return toggle

    class FaceWindow(QDialog):
        """The Face-ID-style window: the camera picture (mirrored like a mirror), the outline of the detected
        face, one instruction, big arrows for the two directions, a progress bar and a plain result.
        Display only: it has no control that sends anything to the face service."""
        SIZE = (480, 360)
        def __init__(self, parent):
            super().__init__(parent)
            self.setWindowTitle("LINxAI face sign-in")
            self.setModal(False)
            box = QVBoxLayout(self)
            self.heading = text_label("", "title")
            self.who = text_label("", "muted")
            self.picture = QLabel(); self.picture.setFixedSize(*self.SIZE)
            self.picture.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.picture.setStyleSheet("background: #111; border-radius: 8px;")
            self.instruction = text_label("", "heading", wrap=True)
            self.instruction.setStyleSheet("font-size: 17pt; font-weight: 700;")
            self.instruction.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.bar = QProgressBar(); self.bar.setTextVisible(False)
            self.progress = text_label("", "muted"); self.progress.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.detail = text_label("")
            row = QHBoxLayout(); row.addStretch(1); row.addWidget(push("Close", self.close)); row.addStretch(1)
            for widget in (self.heading, self.who, self.picture, self.instruction, self.bar, self.progress, self.detail):
                box.addWidget(widget)
            box.addLayout(row)
            self.session, self.dismissed = -1, -1
            self.closer = QTimer(self); self.closer.setSingleShot(True); self.closer.timeout.connect(self.close)
            self.base = None
        def closeEvent(self, event):
            self.dismissed = self.session
            super().closeEvent(event)
        def paint(self, view):
            image = QImage.fromData(view["frame"], "JPEG") if view.get("frame") else None
            if image is not None and not image.isNull():
                self.base = QPixmap.fromImage(image)
            if self.base is None:
                self.picture.setText("Waiting for the camera…"); return
            shown = self.base.scaled(*self.SIZE, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            painter = QPainter(shown)
            width, height = view.get("size") or (0, 0)
            if view.get("box") and width and height:
                x, y, w, h = view["box"]
                ratio = shown.width() / width
                painter.setPen(QPen(QColor("#2ea043" if view["tone"] == "ok" else "#d29922"), 3))
                painter.drawRoundedRect(int(x * ratio), int(y * ratio), int(w * ratio), int(h * ratio), 10, 10)
            if view.get("arrow") in ("left", "right"):
                # The preview is mirrored like a mirror, so the person's own left is the left of the screen.
                d, cx, cy, size = (-1 if view["arrow"] == "left" else 1), shown.width() / 2, shown.height() * 0.84, shown.width()
                tip, base, tail = cx + d * size * 0.24, cx + d * size * 0.08, cx - d * size * 0.24      # low in the picture, off the face
                head, shaft = size * 0.09, size * 0.04
                painter.setPen(Qt.PenStyle.NoPen); painter.setBrush(QColor(255, 255, 255, 215))
                painter.drawPolygon(QPolygonF([QPointF(tip, cy), QPointF(base, cy - head), QPointF(base, cy - shaft), QPointF(tail, cy - shaft),
                                               QPointF(tail, cy + shaft), QPointF(base, cy + shaft), QPointF(base, cy + head)]))
            painter.end()
            self.picture.setPixmap(shown)
        def show_view(self, view, session):
            self.session = session
            if view["kind"] == "live":
                self.closer.stop()
                self.heading.setText(view["title"]); self.who.setText((view["label"] if view["label"].startswith("Camera qualification") else "Approving: " + view["label"]) if view["label"] else "")
                self.who.setVisible(bool(view["label"]))
                arrow = view["arrow"]
                self.instruction.setStyleSheet("font-size: 17pt; font-weight: 700;")
                self.instruction.setText(("◀  " if arrow == "left" else "") + view["instruction"] + ("  ▶" if arrow == "right" else ""))
                self.bar.setRange(0, view["need"]); self.bar.setValue(view["good"])
                self.bar.setVisible(True); self.progress.setText(view["progress"]); self.progress.setVisible(True)
                self.detail.setText("")
                self.paint(view)
            else:
                self.heading.setText(view["title"]); self.who.setVisible(False)
                self.instruction.setText(view["headline"])
                self.instruction.setStyleSheet("font-size: 17pt; font-weight: 700; color: " + ("#2ea043;" if view["tone"] == "ok" else "#f85149;"))
                self.bar.setVisible(False); self.progress.setVisible(False)
                self.detail.setText(view["detail"])
                self.picture.setPixmap(QPixmap()); self.picture.setText(""); self.base = None
                if view.get("close_ms"): self.closer.start(view["close_ms"])
            if not self.isVisible():
                self.show()
            self.raise_()

    class Window(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("LINxAI — your Linux assistant")
            self.resize(1100, 780)
            self.setStyleSheet(stylesheet(self.palette().window().color().lightness() < 128))
            self.pool, self.calls, self.preview = QThreadPool(self), set(), None
            self.pool.setMaxThreadCount(4)
            self.seq, self.active, self.cards, self.watching, self.pending_chat = 0, None, [], {}, None
            self.connected, self.last_error, self.last_security, self.last_status = None, "", None, None
            self.report, self.reading_report, self.report_at = {}, False, 0.0
            self.seen_incidents, self.explained, self.protection_signature = None, {}, None
            self.seen_block_cards, self.auto_rows = None, []
            self.voice_text, self.last_inspection, self.job_row = None, None, None
            self.confirm_button = QPushButton("Confirm"); self.confirm_button.setEnabled(False)   # stands in until a card exists
            central = QWidget(); outer = QVBoxLayout(central)
            outer.setContentsMargins(0, 0, 0, 0); outer.setSpacing(0)
            self.setCentralWidget(central)
            self.build_strip(outer)
            self.build_notice(outer)
            self.tabs = QTabWidget(); outer.addWidget(self.tabs, 1)
            self.build_assistant()
            self.build_protection()
            self.build_jobs()
            self.build_devices()
            self.build_health()
            self.build_activity()
            self.build_settings()
            self.build_face()
            self.tabs.currentChanged.connect(self.tab_changed)
            self.status = QLabel("Connecting to LINxAI's background service…")
            self.status.setTextFormat(Qt.TextFormat.PlainText)
            self.statusBar().addWidget(self.status)
            self.refreshing = False
            self.notice_until = 0.0
            self.timer = QTimer(self)
            self.timer.timeout.connect(self.refresh)
            self.timer.start(1500)
            self.clock = QTimer(self)
            self.clock.timeout.connect(self.tick)
            self.clock.start(1000)
            self.refresh()
            self.input.setFocus()

        # ---- layout ---------------------------------------------------------------------------
        def page(self, name, explanation):
            page = QWidget()
            layout = QVBoxLayout(page)
            layout.addWidget(text_label(explanation, "hint"))
            self.tabs.addTab(page, name)
            return page, layout

        def tab(self, name):
            self.tabs.setCurrentIndex(TABS.index(name))

        def build_strip(self, outer):
            frame = QFrame(); frame.setObjectName("strip")
            row = QHBoxLayout(frame); row.setContentsMargins(10, 5, 10, 5); row.setSpacing(6)
            self.strip = {}
            for key, label, word, tone, tip in status_strip({}):
                name, value = text_label(label + ":", "muted", wrap=False), text_label(word, "word", wrap=False, tone=tone)
                for widget in (name, value):
                    widget.setToolTip(tip); widget.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
                row.addWidget(name); row.addWidget(value); row.addSpacing(14)
                self.strip[key] = (name, value)
            row.addStretch(1)
            self.server_label, self.reconnect_button, self.servers_button = None, None, None
            if chrome is not None:
                self.server_label = text_label("", "serverlabel", wrap=False, tone="muted")
                self.server_label.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
                self.reconnect_button = push("Reconnect", self.reconnect_server, "reconnect")
                self.servers_button = push("Servers…", lambda: chrome.open_servers(self), "servers")
                self.reconnect_button.hide()
                for widget in (self.server_label, self.reconnect_button, self.servers_button): row.addWidget(widget)
                self.show_server()
            else:
                hint = text_label("Hover over a word to see what it means", "muted", wrap=False)
                hint.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
                row.addWidget(hint)
            outer.addWidget(frame)

        def build_notice(self, outer):
            self.notice_bar = QFrame(); self.notice_bar.setObjectName("notice")
            row = QHBoxLayout(self.notice_bar); row.setContentsMargins(10, 5, 10, 5)
            self.notice_text = text_label("", wrap=True)
            row.addWidget(self.notice_text, 1)
            row.addWidget(push("View", lambda: (self.tab("Protection"), self.notice_bar.hide())))
            row.addWidget(push("Dismiss", self.notice_bar.hide))
            self.notice_bar.hide()
            wrap = QVBoxLayout(); wrap.setContentsMargins(8, 4, 8, 0); wrap.addWidget(self.notice_bar)
            outer.addLayout(wrap)

        def build_assistant(self):
            _, layout = self.page("Assistant", "Ask for something in plain English. LINxAI shows what it would do first; "
                                               "nothing runs until you press Confirm on that card.")
            self.chat_area = QScrollArea(); self.chat_area.setWidgetResizable(True)
            self.chat_area.setFrameShape(QFrame.Shape.NoFrame)
            inner = QWidget(); self.chat_box = QVBoxLayout(inner)
            self.chat_box.setSpacing(8); self.chat_box.addStretch(1)
            self.chat_area.setWidget(inner)
            self.chat_area.verticalScrollBar().rangeChanged.connect(
                lambda low, high: self.chat_area.verticalScrollBar().setValue(high))
            layout.addWidget(self.chat_area, 1)
            welcome = self.post(Card("answer", "LINxAI"))
            welcome.add("Hello. What would you like to do?", "title")
            welcome.add("Type below, or start with one of these:", "muted")
            row = QHBoxLayout()
            self.suggestion_buttons = []
            for words, target in SUGGESTIONS:
                button = push(words, lambda words=words, target=target: self.suggest(words, target), "suggestion")
                row.addWidget(button); self.suggestion_buttons.append(button)
            row.addStretch(1)
            welcome.box.addLayout(row)
            entry = QHBoxLayout()
            self.input = QLineEdit()
            self.input.setPlaceholderText("Type a request, for example: show memory usage   ·   is ssh running   ·   create file report.txt")
            self.input.setMinimumHeight(34)
            self.plan_button = push("Send", self.plan, "primary")
            self.voice_button = push("Voice", self.voice_input, tip=voice_hint(voice_model))
            self.voice_button.setEnabled(voice_model is not None)
            entry.addWidget(self.input, 1); entry.addWidget(self.plan_button); entry.addWidget(self.voice_button)
            layout.addLayout(entry)
            if voice_model is None:
                self.voice_button.setText("Voice (not set up)")
                self.voice_button.setToolTip(voice_hint(None))
                # Disabled buttons show no tooltip on some desktops; Settings repeats the explanation.
            self.input.returnPressed.connect(self.plan)

        def build_protection(self):
            _, layout = self.page("Protection", "LINxAI watches this computer for suspicious activity. This page says whether "
                                                "that is working and lists what it has seen. It refreshes by itself.")
            self.banner = QFrame(); self.banner.setObjectName("banner")
            box = QVBoxLayout(self.banner); box.setContentsMargins(16, 12, 16, 12)
            self.banner_title = text_label("Checking…", "bannerTitle")
            self.banner_reason = text_label("Asking the background service for the monitoring state.", "bannerReason")
            box.addWidget(self.banner_title); box.addWidget(self.banner_reason)
            layout.addWidget(self.banner)
            self.loss_label = text_label("", tone="warn"); self.loss_label.hide()
            layout.addWidget(self.loss_label)
            self.facts_label = text_label("", "muted")
            layout.addWidget(self.facts_label)
            area = QScrollArea(); area.setWidgetResizable(True); area.setFrameShape(QFrame.Shape.NoFrame)
            inner = QWidget(); self.protection_box = QVBoxLayout(inner); self.protection_box.setSpacing(6)
            self.protection_box.addStretch(1)
            area.setWidget(inner)
            layout.addWidget(area, 1)
            self.incident_rows, self.block_rows, self.when_labels = [], [], {}

        def build_jobs(self):
            _, layout = self.page("Jobs", "Everything you confirmed, newest first. Select a job to read its result, undo it "
                                          "where that is possible, or stop it while it is still waiting.")
            self.table = QTableWidget(0, 4)
            self.table.setHorizontalHeaderLabels(["When", "What", "State", "Job id"])
            self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            self.table.verticalHeader().hide()
            self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            layout.addWidget(self.table, 2)
            self.jobs_empty = text_label("No jobs yet. Ask for something on the Assistant tab and confirm it; it will appear here.", "muted")
            layout.addWidget(self.jobs_empty)
            row = QHBoxLayout()
            row.addWidget(push("Explain in plain English", self.explain_selected))
            row.addWidget(push("Undo…", self.restore_job, tip="Shows a preview of the recorded undo for this job, if it has one. Nothing is undone until you confirm."))
            row.addWidget(push("Check what happened", self.reconcile, tip="For a job whose outcome is unclear: reads the current state (read-only) and reports it."))
            row.addWidget(push("Stop job", self.cancel, tip="Stops a job that is still waiting, or a read-only job that is running."))
            row.addStretch(1)
            self.detail_technical = QCheckBox("Show technical details")
            self.detail_technical.toggled.connect(lambda checked: self.show_job_detail())
            row.addWidget(self.detail_technical)
            layout.addLayout(row)
            self.detail = read_only_view("Select a job above to see what it did.")
            layout.addWidget(self.detail, 2)
            self.table.itemSelectionChanged.connect(self.selected)

        def build_devices(self):
            _, layout = self.page("Devices", "Other computers and devices you have set up for LINxAI (in ~/.linxai/assets.json). "
                                             "Every change here first becomes a preview on the Assistant tab.")
            columns = QHBoxLayout(); layout.addLayout(columns, 1)
            left = QVBoxLayout(); columns.addLayout(left, 1)
            self.assets_table = QTableWidget(0, 2)
            self.assets_table.setHorizontalHeaderLabels(["Name", "Type"])
            self.assets_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            self.assets_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            self.assets_table.verticalHeader().hide()
            self.assets_table.horizontalHeader().setStretchLastSection(True)
            self.assets_table.setMaximumHeight(170)
            self.assets_table.itemSelectionChanged.connect(self.asset_chosen)
            left.addWidget(self.assets_table)
            self.assets_empty = text_label("No devices are set up yet. The user manual explains how to add one to assets.json.", "muted")
            left.addWidget(self.assets_empty)
            left.addWidget(text_label("What the last “Read” returned:", "muted"))
            self.views = {"Assets": read_only_view("Choose a device and press a Read button; the answer appears here.")}
            left.addWidget(self.views["Assets"], 1)
            area = QScrollArea(); area.setWidgetResizable(True); area.setFrameShape(QFrame.Shape.NoFrame)
            inner = QWidget(); right = QVBoxLayout(inner); area.setWidget(inner)
            columns.addWidget(area, 1)

            def group(title, note=None):
                box = QGroupBox(title); grid = QVBoxLayout(box)
                if note: grid.addWidget(text_label(note, "hint"))
                right.addWidget(box)
                return grid

            def field(placeholder):
                widget = QLineEdit(); widget.setPlaceholderText(placeholder)
                return widget

            def buttons(grid, *items):
                row = QHBoxLayout()
                for label, slot in items:
                    row.addWidget(push(label, slot))
                row.addStretch(1); grid.addLayout(row)

            grid = group("1. Which device")
            self.asset_name = field("Device name, as listed on the left (click a row to fill this in)")
            grid.addWidget(self.asset_name)
            buttons(grid, ("Read its state", lambda: self.device_action("inspect")),
                    ("Read its values (smart device)", lambda: self.asset_change("iot_inspect")))
            grid = group("Network port", "Turn one port (interface) of a network device on or off.")
            self.interface_name = field("Port name on the device, for example port1")
            grid.addWidget(self.interface_name)
            buttons(grid, ("Turn on…", lambda: self.device_action("up")), ("Turn off…", lambda: self.device_action("down")))
            grid = group("Device setting", "Change one setting of a network device (NETCONF).")
            # CA-11: the old example (ntp, {"server": ...}) was itself refused by the feature table.
            self.feature_name = field("Setting name, for example system.ntp_server")
            self.feature_settings = field('Values as JSON, for example {"address": "10.0.0.1"}')
            grid.addWidget(self.feature_name); grid.addWidget(self.feature_settings)
            buttons(grid, ("Preview change…", lambda: self.asset_change("config")))
            grid = group("Smart or industrial device value", "Set one writable value of an MQTT or Modbus device.")
            self.point_name = field("Value name, for example setpoint")
            self.point_value = field('New value: true, false, a number or a word. Put a word that looks like a number in quotes: "1"')
            grid.addWidget(self.point_name); grid.addWidget(self.point_value)
            buttons(grid, ("Preview change…", lambda: self.asset_change("iot_preview")))
            grid = group("Advanced action", "For experienced users: pick any action and give its parameters. It becomes a "
                                            "preview like everything else; nothing here skips Confirm.")
            self.advanced_action = QComboBox(); self.advanced_action.setEditable(True)
            self.advanced_action.addItems(ADVANCED_ACTIONS)
            self.advanced_parameters = field("Parameters as JSON")
            self.advanced_hint = text_label("", "hint")
            self.advanced_action.currentTextChanged.connect(self.advanced_changed)
            grid.addWidget(self.advanced_action); grid.addWidget(self.advanced_parameters); grid.addWidget(self.advanced_hint)
            buttons(grid, ("Preview…", self.advanced_preview))
            self.advanced_changed(self.advanced_action.currentText())
            grid = group("Practice device", "Creates a harmless practice device (a file in your workspace) for trying the buttons above.")
            buttons(grid, ("Create practice device…", lambda: self.device_action("init")))
            right.addStretch(1)

        def build_health(self):
            _, health = self.page("Health", "Regular read-only checks of the remote computers and devices you set up: "
                                            "reachable, memory, disk, services.")
            self.health_table = QTableWidget(0, 5)
            self.health_table.setHorizontalHeaderLabels(["Device", "Type", "State", "Last check", "Summary"])
            self.health_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            self.health_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            self.health_table.horizontalHeader().setStretchLastSection(True)
            health.addWidget(self.health_table)
            self.check_button = push("Check selected device now (read-only)", self.check_health)
            row = QHBoxLayout(); row.addWidget(self.check_button); row.addStretch(1)
            health.addLayout(row)
            self.health_notes = read_only_view("Nothing has been checked yet.", fixed=False)
            health.addWidget(self.health_notes)

        def build_activity(self):
            # Requirements 60-62, 67. Read-only, and only on request: nothing here is part of the 1.5 s refresh.
            _, logs = self.page("Activity", "The record of what LINxAI did and saw. “Timeline” is the short story; "
                                            "“Audit records” is the detailed log. Paste an id to have it explained.")
            row = QHBoxLayout()
            self.timeline_button = push("Timeline", lambda: self.show_log("timeline"))
            self.logs_button = push("Audit records", lambda: self.show_log("logs"))
            self.log_module, self.log_level = QComboBox(), QComboBox()
            self.log_module.addItems(LOG_MODULES); self.log_level.addItems(LOG_LEVELS)
            self.log_module.setToolTip("Show only what one part of LINxAI recorded.")
            self.log_level.setToolTip("Show only warnings and errors, or only errors (audit records).")
            for widget in (self.timeline_button, self.logs_button, text_label("Show:", "muted", wrap=False), self.log_module, self.log_level):
                row.addWidget(widget)
            row.addStretch(1)
            logs.addLayout(row)
            explain_row = QHBoxLayout()
            self.explain_id = QLineEdit(); self.explain_id.setPlaceholderText("Id of a job or incident to explain (shown in square brackets in the timeline)")
            self.explain_button = push("Explain", lambda: self.explain(self.explain_id.text().strip()))
            explain_row.addWidget(self.explain_id, 1); explain_row.addWidget(self.explain_button)
            logs.addLayout(explain_row)
            self.logs_view = read_only_view("Press “Timeline” to see what happened recently, or “Audit records” for the detailed log.")
            logs.addWidget(self.logs_view, 1)
            self.explain_id.returnPressed.connect(lambda: self.explain(self.explain_id.text().strip()))
            self.last_log = None

        def build_settings(self):
            _, layout = self.page("Settings", "What is installed and running, and how you approve administrator actions. "
                                              "This window itself has no special rights and never sees your password.")
            box = QGroupBox("Is everything running?"); grid = QVBoxLayout(box)
            self.readiness_button = push("Check again", lambda: self.show_log("readiness"))
            row = QHBoxLayout(); row.addWidget(self.readiness_button); row.addStretch(1); grid.addLayout(row)
            self.readiness_view = read_only_view("Checking each part of LINxAI…")
            self.readiness_view.setMinimumHeight(190)
            grid.addWidget(self.readiness_view)
            layout.addWidget(box, 2)
            box = QGroupBox("Approving administrator actions"); grid = QVBoxLayout(box)
            grid.addWidget(text_label("Actions that change the system ask for your password in your computer's own window. "
                                      "You can also enrol your face; the password always remains available.", "hint"))
            self.face_challenge = text_label("Face sign-in: checking…")
            grid.addWidget(self.face_challenge)
            row = QHBoxLayout()
            self.face_buttons = {}
            if face_source is None:
                # Face stays local-only: a remote console offers no face buttons at all (the face service is at the server).
                grid.addWidget(text_label("Face sign-in is set up and removed at the server itself, with its own camera and password prompt.", "muted"))
            else:
                for key, label, action in (("setup", "Set up face sign-in…", "auth.face.enroll"), ("again", "Record again…", "auth.face.enroll"),
                                           ("delete", "Delete my face…", "auth.face.revoke")):
                    button = push(label, lambda action=action: self.typed_preview({"action": action, "parameters": {}}, label_for=action),
                                  tip="Shows what will happen first. Nothing is recorded or deleted until you press Confirm and approve with your password.")
                    self.face_buttons[key] = button; row.addWidget(button)
                self.face_buttons["again"].hide(); self.face_buttons["delete"].hide()
            row.addStretch(1); grid.addLayout(row)
            layout.addWidget(box)
            box = QGroupBox("Voice input"); grid = QVBoxLayout(box)
            self.voice_label = text_label(("Ready. Speech model: " + clean(voice_model, 200) + ". " if voice_model is not None else "")
                                          + voice_hint(voice_model))
            grid.addWidget(self.voice_label)
            layout.addWidget(box)
            box = QGroupBox("This computer"); grid = QVBoxLayout(box)
            self.views["Settings"] = read_only_view("Waiting for the background service…", fixed=False)
            self.views["Settings"].setMinimumHeight(110)
            grid.addWidget(self.views["Settings"])
            layout.addWidget(box, 1)

        # ---- face window ------------------------------------------------------------------------
        def build_face(self):
            """Poll the face service's display preview on a timer (never blocking the window) and open the
            Face-ID-style window while the camera is in use. No camera is opened here, ever."""
            self.face_window, self.face_after, self.face_busy, self.face_hold, self.face_timer = None, 0, False, 0.0, None
            self.face_shown, self.face_first, self.face_calls = 0, True, set()
            if face_source is None: return
            self.face_timer = QTimer(self)
            self.face_timer.timeout.connect(self.poll_face)
            self.face_timer.start(face_view.IDLE_MS)

        def poll_face(self):
            if self.face_busy or time.monotonic() < self.face_hold: return
            self.face_busy = True
            work = Call(lambda: face_source(self.face_after))
            self.face_calls.add(work)
            def done(value):
                self.face_calls.discard(work); self.face_busy = False
                self.show_face(value)
            def failed(reason):
                self.face_calls.discard(work); self.face_busy = False
                self.face_hold = time.monotonic() + face_view.BACKOFF_MS / 1000      # no service, or not allowed: quiet, slow retry
            work.signals.done.connect(done); work.signals.failed.connect(failed)
            self.pool.start(work)

        def show_face(self, reply):
            reply = reply if isinstance(reply, dict) else {}
            view = face_view.view_of(reply)
            if type(reply.get("seq")) is int: self.face_after = reply["seq"]
            session = reply["session"] if type(reply.get("session")) is int else 0
            self.face_timer.setInterval(view["poll_ms"])
            first, self.face_first = self.face_first, False
            if view["kind"] == "idle": return
            if view["kind"] == "result":
                if first or session <= self.face_shown:        # a result from before this window opened, or one already shown
                    self.face_shown = max(self.face_shown, session); return
                self.face_shown = session
            elif self.face_window is not None and session == self.face_window.dismissed:
                return                                          # the owner closed the window during this capture
            if self.face_window is None:
                self.face_window = FaceWindow(self)
            self.face_window.show_view(view, session)

        # ---- conversation -----------------------------------------------------------------------
        def post(self, card, align="left"):
            row = QHBoxLayout()
            if align == "right": row.addStretch(1)
            row.addWidget(card, 6)
            if align == "left": row.addStretch(1)
            self.chat_box.insertLayout(self.chat_box.count() - 1, row)
            self.cards.append(card)
            return card

        def say_user(self, text):
            card = Card("user", "You")
            card.add(clean(text, 2000))
            return self.post(card, "right")

        def say(self, headline, lines=(), kind="answer", tone=None, fixed=False):
            card = Card(kind, "LINxAI")
            card.add(headline, "title" if lines or kind != "note" else None, tone)
            if lines:
                if fixed: card.add("\n".join(lines), fixed=True)
                else:
                    for line in lines: card.add(line)
            return self.post(card)

        def transcript_text(self):
            return "\n\n".join(card.plain() for card in self.cards)

        def notify(self, text, hold=10.0):
            # SQA 7 Dec 2026: the 1.5 s refresh replaced every message with "Agent connected"
            # before it could be read. A message now stays for `hold` seconds.
            self.status.setText(text)
            self.notice_until = time.monotonic() + hold

        def call(self, function, complete, failure=None):
            if len(self.calls) >= 8:
                self.notify("LINxAI is still busy with earlier requests; wait a moment and try again.")
                return False
            work = Call(function)
            self.calls.add(work)
            def done(value):
                self.calls.discard(work)
                complete(value)
            def failed(reason):
                self.calls.discard(work)
                if failure is not None:
                    failure(reason)
                else:
                    self.notify(plain_failure(reason, "view"))
            work.signals.done.connect(done)
            work.signals.failed.connect(failed)
            self.pool.start(work)
            return True

        def retire(self, reason, withdraw=True):
            """The preview on screen stops being confirmable (CA-10: only the newest one ever is)."""
            card, row = self.active, self.preview
            self.active, self.preview = None, None
            self.confirm_button.setEnabled(False)
            if card is None: return
            for widget in (card.confirm, card.dismiss, card.valid, getattr(card, "approve", None)):
                if widget is not None: widget.hide()
            card.labels[0].setText("LINxAI")
            card.add(reason, tone="muted")
            restyle(card, old="true")
            if withdraw and isinstance(row, dict) and row.get("id"):
                self.withdraw(row)

        def withdraw(self, row):
            """Tell the agent to drop a preview nobody can confirm any more. Only ever reduces what can run."""
            if isinstance(row, dict) and row.get("id") and row.get("answer") is not True:
                key = row["id"]
                self.call(lambda: client.call("cancel", id=key), lambda value: None, lambda reason: None)

        def request_preview(self, function, context, waiting, chat=False, retry=None):
            """Every preview in the window comes through here: one "thinking" card, then the newest
            reply becomes the only confirmable card. A reply to an older request is dropped."""
            self.seq += 1
            seq = self.seq
            self.retire("Replaced by a newer request; this one can no longer be confirmed.")
            self.tab("Assistant")
            thinking = Card("note", "LINxAI")
            thinking.started = time.monotonic()
            thinking.waiting = waiting
            thinking.status = thinking.add(waiting, tone="muted")
            def stop():
                thinking.abandoned = True
                finish("Stopped waiting. Nothing will run.")
            thinking.stop = push("Cancel", stop)
            row = QHBoxLayout(); row.addWidget(thinking.stop); row.addStretch(1); thinking.box.addLayout(row)
            self.post(thinking)
            if chat:
                self.pending_chat = thinking
                self.plan_button.setEnabled(False)
            def finish(text=None):
                thinking.waiting = None
                if text:
                    thinking.stop.hide(); thinking.status.setText(text)
                elif thinking in self.cards:              # answered: the card that follows replaces it
                    self.cards.remove(thinking)
                    thinking.hide(); thinking.deleteLater()
                if self.pending_chat is thinking:
                    self.pending_chat = None
                    self.plan_button.setEnabled(True)
            def done(row):
                if thinking.abandoned or seq != self.seq:
                    self.withdraw(row)
                    if not thinking.abandoned:
                        finish("This answer arrived after you asked for something else, so it was dropped. Ask again if you still want it.")
                    return
                finish()
                self.show_preview(row)
            def failed(reason):
                if thinking.abandoned: return
                if retry is not None and retry(reason):
                    finish()
                    return
                finish()
                if seq != self.seq: return
                self.say("Nothing will run.", [plain_failure(reason, context)], kind="bad")
                self.notify("Not possible; the reason is in the conversation.")
            if not self.call(function, done, failed):
                finish("LINxAI is still busy with earlier requests. Wait a moment and ask again.")

        def show_preview(self, row):
            """Turn one agent reply into a card. Only this card can be confirmed, and only by a click."""
            self.retire("Replaced by a newer request; this one can no longer be confirmed.")
            view = preview_card(row)
            refusal = local_only(row) if chrome is not None and view["kind"] == "preview" else None
            if refusal:                                # remote console: face sign-in cannot be approved from here
                view = {**view, "blocked": refusal, "confirmable": False}
            if view["kind"] == "answer" and view.get("conversation"):
                # A chat reply: a neutral card, plain text only, no risk line, nothing to confirm, no job.
                card = Card("answer", "LINxAI")
                if view["label"]: card.add(view["label"], "muted")
                for line in view["lines"]: card.add(line)
                if view["suggestions"]:
                    buttons = QHBoxLayout()
                    for choice in view["suggestions"]:
                        buttons.addWidget(push(choice["label"], lambda text=choice["request"]: (self.input.setText(text), self.plan())))
                    buttons.addStretch(1); card.box.addLayout(buttons)
                self.post(card)
                self.notify("Answered; there is nothing to confirm.")
                return card
            if view["kind"] == "answer":
                card = Card("answer", "LINxAI")
                card.add(view["title"], "title")
                for line in view["lines"]: card.add(line)
                buttons = QHBoxLayout(); card.with_details(view["details"], buttons); buttons.addStretch(1)
                for choice in view.get("suggestions", ()):        # "did you mean": each button is a new, ordinary request
                    buttons.addWidget(push(choice["label"], lambda text=choice["request"]: (self.input.setText(text), self.plan())))
                card.box.addLayout(buttons); card.box.addWidget(card.details)
                self.post(card)
                self.notify("Answered; there is nothing to confirm.")
                return card
            card = Card("preview", "LINxAI — please check, then confirm")
            card.row, card.view = row, view
            card.add(view["title"] + ".", "title")
            card.add("Where: " + view["where"])
            card.add("Risk: " + view["risk"], tone={"none": "ok", "low": "ok", "medium": "warn", "high": "bad"}[view["risk_level"]])
            if not refusal:
                card.add("Password needed: " + (chrome.admin_note if chrome is not None and view["admin"] else view["password"]),
                         tone="warn" if chrome is not None and view["admin"] else None)
            for line in view["warnings"]:
                card.add("Recent security warning: " + line, tone="warn")
            if view["warnings"]:
                card.add("Warnings are for your information; they do not stop or approve this request.", "muted")
            if view["monitor_note"]: card.add(view["monitor_note"], "muted")
            for line in view["notes"]:
                card.add("Note: " + line, tone="warn")
            if view["blocked"]: card.add(view["blocked"], tone="bad")
            buttons = QHBoxLayout()
            card.confirm = push("Confirm", lambda: self.confirm(card), "primary")
            card.confirm.setEnabled(False)
            card.dismiss = push("Cancel", lambda: self.cancel_preview(card))
            buttons.addWidget(card.confirm); buttons.addWidget(card.dismiss)
            card.approve = None
            if chrome is not None and view["admin"] and view["confirmable"] and callable(getattr(chrome, "can_approve", None)) and chrome.can_approve():      # Windows console, remote approval enabled
                card.approve = push("Approve on the server…", lambda: self.approve_remote(card))
                card.approve.setEnabled(False)
                buttons.addWidget(card.approve)
            card.with_details(view["details"], buttons)
            card.valid = text_label("", "muted", wrap=False)
            buttons.addWidget(card.valid); buttons.addStretch(1)
            card.box.addLayout(buttons); card.box.addWidget(card.details)
            card.status = card.add("", tone="muted"); card.status.hide()
            self.post(card)
            self.confirm_button = card.confirm
            if view["confirmable"]:
                self.active, self.preview = card, row
                card.deadline = time.monotonic() + (view["valid_s"] if view["valid_s"] is not None else 60)
                QTimer.singleShot(ARM_MS, lambda: self.arm(card))
                self.tick()
                self.notify("Check the card, then press Confirm. Nothing has run yet.")
            else:
                card.confirm.hide(); card.dismiss.hide()
                self.withdraw(row)
                self.notify("This cannot be confirmed; the card says why.")
            return card

        def arm(self, card):
            try:
                if self.active is card and self.preview is card.row:
                    card.confirm.setEnabled(True)
                    if getattr(card, "approve", None) is not None: card.approve.setEnabled(True)
            except RuntimeError:
                pass                                   # the window closed first

        def tick(self):
            now = time.monotonic()
            card = self.active
            if card is not None and card.deadline is not None:
                left = int(card.deadline - now)
                if left <= 0:
                    self.retire("This preview has expired (a preview lasts one minute). Ask again to get a new one.", withdraw=False)
                else:
                    card.valid.setText(f"Valid for {left} s")
            for other in self.cards:
                if getattr(other, "waiting", None):
                    waited = int(now - other.started)
                    other.status.setText(other.waiting + (f"  ({waited} s)" if waited >= 3 else ""))

        def confirm(self, card=None):
            """Runs only from a click on the newest card's Confirm (or the same call in a test)."""
            card = self.active if card is None else card
            row = self.preview
            if card is None or card is not self.active or not row or row is not card.row or "id" not in row or "digest" not in row:
                return
            if card.deadline is not None and time.monotonic() >= card.deadline:
                self.tick()
                return
            self.active, self.preview = None, None
            for widget in (card.confirm, card.dismiss, card.valid): widget.hide()
            card.confirm.setEnabled(False)
            card.labels[0].setText("LINxAI")
            card.status.setText("Confirmed. Starting…"); card.status.show()
            def queued(result):
                card.job = result.get("id") if isinstance(result, dict) else None
                if card.job:
                    self.watching[card.job] = card
                    if card.view["risk_level"] == "none":       # read-only jobs can be stopped while they run
                        card.stop = push("Stop", lambda: self.stop_job(card))
                        line = QHBoxLayout(); line.addWidget(card.stop); line.addStretch(1); card.box.addLayout(line)
                self.notify("Started. The result will appear in the conversation.")
                QTimer.singleShot(300, self.refresh_soon)
            def refused(reason):
                card.status.setText("This was not started. " + plain_failure(reason, "request"))
                restyle(card.status, tone="bad")
            self.call(lambda: client.call("confirm", id=row["id"], digest=row["digest"]), queued, refused)

        def approve_remote(self, card):
            """Opens the approval terminal for this preview (Windows console only). This window confirms nothing and
            has no password field: the person confirms and types the password in the terminal, and the result comes back
            through the normal job watch."""
            row = self.preview
            if card is not self.active or not row or row is not card.row or "id" not in row or "digest" not in row:
                return
            if card.deadline is not None and time.monotonic() >= card.deadline:
                self.tick()
                return
            try:
                chrome.approve(row["id"], row["digest"])
            except Exception as exc:
                card.status.setText("The approval window could not be opened: " + clean(str(exc), 200)); card.status.show()
                restyle(card.status, tone="bad")
                return
            self.active, self.preview = None, None
            for widget in (card.confirm, card.dismiss, card.valid, card.approve): widget.hide()
            card.labels[0].setText("LINxAI")
            card.job, card.remote = row["id"], True
            self.watching[card.job] = card
            card.status.setText("Waiting for you in the terminal window: check the code " + row["digest"][:12]
                                + ", type yes, then your server password there.")
            card.status.show()
            self.notify("Approve in the terminal window that opened. Nothing has run yet.")

        def refresh_soon(self):
            try: self.refresh()
            except RuntimeError: pass

        def cancel_preview(self, card=None):
            if card is not None and card is not self.active: return
            self.retire("Cancelled. Nothing was run.")

        def stop_job(self, card):
            key = card.job
            if not key: return
            card.stop.setEnabled(False)
            self.call(lambda: client.call("cancel", id=key), lambda row: self.refresh(),
                      lambda reason: self.notify(plain_failure(reason, "job")))

        def job_finished(self, card, row):
            result = job_result(row)
            if not result["final"]:
                return
            self.watching.pop(card.job, None)
            if getattr(card, "remote", False) and remote_not_approved(row):
                result = {**result, "ok": False, "headline": remote_not_approved(row), "lines": []}
            if card.stop is not None: card.stop.hide()
            card.status.setText(result["headline"]); card.status.show()
            restyle(card.status, tone={True: "ok", False: "bad"}.get(result["ok"], "muted"))
            if result["lines"]:
                if result["mono"]: card.add("\n".join(result["lines"]), fixed=True)
                else:
                    for line in result["lines"]: card.add(line)
            if result.get("took"): card.add(result["took"], "muted")
            if isinstance(row.get("result"), dict) and row["result"].get("restoration"):
                key = card.job
                undo = push("Undo…", lambda: self.request_preview(lambda: client.call("restore_job", id=key), "job",
                                                                   "Preparing the undo…"))
                line = QHBoxLayout(); line.addWidget(undo); line.addStretch(1); card.box.addLayout(line)
            if self.tabs.currentIndex() != 0:
                self.notify("A job finished; its result is on the Assistant tab.")

        def suggest(self, words, target):
            self.say_user(words)
            if target == "threats":
                self.answer_locally("threats")
            else:
                self.request_preview(lambda: client.call("typed_preview", request=target), "request", "Preparing a preview…")

        def answer_locally(self, kind):
            if kind == "help":
                self.say("Here is how to use LINxAI.", HELP_LINES)
                return
            if self.last_security is None:
                self.say("LINxAI cannot say yet.", ["The background service has not answered. Look at the status words at the top of "
                                                    "the window: “Core” must say ready."], kind="bad")
                return
            title, lines = threat_summary(protection(self.last_security))
            card = self.say(title, lines)
            row = QHBoxLayout(); row.addWidget(push("Open Protection", lambda: self.tab("Protection"))); row.addStretch(1)
            card.box.addLayout(row)

        def plan(self):
            text = self.input.text()
            if not text.strip():
                self.notify("Type a request first, for example: show disk usage")
                return
            if self.pending_chat is not None:
                self.notify("LINxAI is still working on your last request. Press Cancel on it to ask something else.")
                return
            # A transcript sent unedited is labelled as voice for the audit ledger (SRS FR-10).
            extra = {"source": "voice"} if self.voice_text == text else {}
            self.voice_text = None
            self.input.clear()
            self.say_user(text)
            local = local_answer(text)
            if local:
                self.answer_locally(local)
                return
            self.request_preview(lambda: client.call("preview", text=text, **extra), "request",
                                 "Thinking… Simple requests answer at once; others ask the AI model on this computer "
                                 "and can take up to a minute.", chat=True)

        def voice_input(self):
            if voice_model is None:
                self.notify(voice_hint(None), hold=30)
                return
            self.notify("Listening for 10 seconds… speak your request now.", hold=60)
            from voice.client import listen
            def captured(text):
                # Voice only fills the request box. The owner reads the words and presses Send.
                self.input.setText(text)
                self.voice_text = text
                self.input.setFocus()
                self.notify("Heard you. Check the words in the box, then press Send.", hold=30)
            self.call(lambda: listen(voice_model), captured,
                      lambda reason: self.notify("Voice input did not work: " + plain_failure(reason, "view"), hold=20))

        def typed_preview(self, typed, label_for=None):
            self.request_preview(lambda: client.call("typed_preview", request=typed), "device", "Preparing a preview…")

        # ---- devices ----------------------------------------------------------------------------
        def asset_chosen(self):
            row = self.chosen_row(self.assets_table)
            item = self.assets_table.item(row, 0) if row >= 0 else None
            if item: self.asset_name.setText(item.text())

        def advanced_changed(self, action):
            example = ADVANCED_EXAMPLES.get(action.strip())
            self.advanced_hint.setText(("Example: " + example + "   ($uuid is replaced by a new transaction id.)") if example
                                       else "Type an action name from the user manual, and its parameters as a JSON object.")

        def advanced_preview(self):
            action = self.advanced_action.currentText().strip()
            if not action:
                self.notify("Choose or type an action name first")
                return
            try:
                parameters = fill_tokens(parse_settings(self.advanced_parameters.text()))
            except ValueError as exc:
                self.notify("The parameters must be a JSON object, for example {\"asset\": \"srl1\"}. " + clean(exc, 120))
                return
            self.typed_preview({"action": action, "parameters": parameters})

        def show_inspection(self, row):
            self.last_inspection = row
            self.views["Assets"].setPlainText(format_inspection(row)[:65536])
            self.notify("Read finished; the answer is on the Devices tab.")

        def device_action(self, mode):
            asset = self.asset_name.text().strip(); interface = self.interface_name.text().strip()
            if not asset:
                self.notify("Type the device name first, or click it in the list")
                return
            if mode == "inspect":
                self.views["Assets"].setPlainText(f"Reading {clean(asset, 64)} (read-only)…")
                self.call(lambda: client.call("device_inspect", asset=asset), self.show_inspection,
                          lambda reason: self.views["Assets"].setPlainText(plain_failure(reason, "device")))
            elif mode == "init":
                self.typed_preview({"action": "device.initialize", "parameters": {"asset": asset}})
            else:
                if not interface:
                    self.notify("Type the port name first")
                    return
                self.request_preview(lambda: client.call("device_preview", asset=asset, interface=interface, enabled=mode == "up"),
                                     "device", "Reading the device, then preparing a preview…")

        def asset_change(self, method):
            asset = self.asset_name.text().strip()
            if not asset:
                self.notify("Type the device name first, or click it in the list")
                return
            if method == "iot_inspect":
                self.views["Assets"].setPlainText(f"Reading {clean(asset, 64)} (read-only)…")
                self.call(lambda: client.call("iot_inspect", asset=asset), self.show_inspection,
                          lambda reason: self.views["Assets"].setPlainText(plain_failure(reason, "device")))
            elif method == "iot_preview":
                point, text = self.point_name.text().strip(), self.point_value.text()
                if not point or not text.strip():
                    self.notify("Type the value name and the new value")
                    return
                values = point_value_candidates(text)
                def retry(reason):
                    # CA-12: "1" may be a configured word rather than a number; ask once more as text.
                    if len(values) > 1 and "not one of the configured values" in reason:
                        word = values.pop()
                        del values[:]
                        self.request_preview(lambda: client.call("iot_preview", asset=asset, point=point, value=word), "device",
                                             "Reading the device, then preparing a preview…")
                        return True
                    return False
                first = values[0]
                self.request_preview(lambda: client.call("iot_preview", asset=asset, point=point, value=first), "device",
                                     "Reading the device, then preparing a preview…", retry=retry)
            else:
                feature = self.feature_name.text().strip()
                try:
                    settings = parse_settings(self.feature_settings.text())
                except ValueError as exc:
                    self.notify("The values must be a JSON object, for example {\"address\": \"10.0.0.1\"}. " + clean(exc, 120))
                    return
                if not feature:
                    self.notify("Type the setting name to change")
                    return
                self.request_preview(lambda: client.call("device_config_preview", asset=asset, feature=feature, settings=settings),
                                     "device", "Reading the device, then preparing a preview…")

        # ---- activity and settings --------------------------------------------------------------
        def show_log(self, kind):
            if kind == "readiness":
                self.readiness_view.setPlainText("Checking each part of LINxAI (a few seconds at most)…")
                self.read_report(force=True)
                return
            self.tab("Activity")
            self.last_log = kind
            module = self.log_module.currentText() if self.log_module.currentIndex() > 0 else None
            level = self.log_level.currentText() if self.log_level.currentIndex() > 0 else None
            self.logs_view.setPlainText("Reading your audit records…" if kind == "logs" else "Building the timeline…")
            show = lambda text: self.logs_view.setPlainText(text)
            failed = lambda reason: self.logs_view.setPlainText("Could not read it. " + plain_failure(reason, "view"))
            if kind == "logs":
                def read():
                    value = client.call("logs", limit=200)
                    records = value.get("records") if isinstance(value, dict) else None
                    if isinstance(records, list) and (module or level):
                        from operations.explain import select_records
                        value = dict(value, records=select_records([r for r in records if isinstance(r, dict)], module, level))
                    if isinstance(value, dict) and isinstance(value.get("records"), list):
                        value = dict(value, records=value["records"][-100:])
                    text = format_log_records(value)
                    chosen = " and ".join(part for part in (module and f"module {module}", level and f"level {level} or worse") if part)
                    return (f"Filter: {chosen} (among the newest 200 records).\n" if chosen else "") + text
                self.call(read, show, failed)
            else:
                def read():
                    value = client.call("timeline", limit=200 if module else 100)
                    rows = value.get("timeline") if isinstance(value, dict) else None
                    if isinstance(rows, list) and module:
                        value = dict(value, timeline=[r for r in rows if isinstance(r, dict) and r.get("module") == module][:100])
                    note = clean(value["note"], 300) + "\n" if isinstance(value, dict) and value.get("busy") and value.get("note") else ""
                    return note + (f"Filter: module {module}.\n" if module else "") + format_timeline(value)
                self.call(read, show, failed)

        def explain(self, key):
            if not key:
                self.notify("Type a job or incident id, or select a job on the Jobs tab")
                return
            self.explain_id.setText(key)
            self.tab("Activity")
            self.logs_view.setPlainText(f"Explaining {clean(key, 64)}…")
            self.call(lambda: format_explanation(client.call("explain", id=key)),
                      lambda text: self.logs_view.setPlainText(text),
                      lambda reason: self.logs_view.setPlainText("No explanation. " + plain_failure(reason, "view")))

        def explain_selected(self):
            key = self.selected_id()
            if not key:
                self.notify("Select a job in the list first")
                return
            self.explain(key)

        def read_report(self, force=False):
            if self.reading_report or (not force and time.monotonic() - self.report_at < 10):
                return
            self.reading_report = True
            def done(report):
                self.reading_report, self.report_at = False, time.monotonic()
                self.report = report if isinstance(report, dict) else {}
                self.show_strip()
                ready = sum(1 for row in self.report.values() if isinstance(row, dict) and row.get("state") == "ready")
                self.readiness_view.setPlainText("\n".join([f"{ready} of {len(self.report)} parts are ready.", ""]
                                                           + readiness_lines(self.report)))
            def failed(reason):
                self.reading_report, self.report_at = False, time.monotonic()
                self.readiness_view.setPlainText("Could not check. " + plain_failure(reason, "view"))
            if not self.call(readiness, done, failed):
                self.reading_report = False

        def show_server(self):
            """Which server this window is talking to and whether the link is up (remote clients only)."""
            if chrome is None or self.server_label is None:
                return
            state = chrome.state()
            word, tone = {"connected": ("connected", "ok"), "connecting": ("connecting…", "warn")}.get(state, ("disconnected", "bad"))
            text = f"Server: {clean(chrome.label(), 90)} — {word}"
            if self.server_label.text() != text or self.server_label.property("tone") != tone:
                self.server_label.setText(text); restyle(self.server_label, tone=tone)
            self.server_label.setToolTip("" if state == "connected" else clean(chrome.problem(), 400))
            self.reconnect_button.setVisible(state == "disconnected")

        def reconnect_server(self):
            self.reconnect_button.setEnabled(False)
            self.notify("Connecting to the server…", hold=30)
            def done(value):
                self.reconnect_button.setEnabled(True)
                self.show_server()
                self.refresh()
            self.call(chrome.reconnect, done, lambda reason: (self.reconnect_button.setEnabled(True), self.show_server()))
            self.show_server()

        def show_strip(self):
            self.show_server()
            for key, label, word, tone, tip in status_strip(self.report, self.connected, self.last_security):
                if key == "core" and chrome is not None and chrome.state() != "connected":
                    word, tone, tip = "disconnected", "bad", "This window is not connected to the server. " + clean(chrome.problem(), 200)
                name, value = self.strip[key]
                if value.text() != word or value.property("tone") != tone:
                    value.setText(word); restyle(value, tone=tone)
                name.setToolTip(tip); value.setToolTip(tip)

        # ---- tables -----------------------------------------------------------------------------
        def chosen_row(self, table):
            # SQA 7 Dec 2026: currentRow() keeps the last row after the selection is cleared, so
            # "Check now" and "Cancel" with nothing selected acted on a stale row. Use the selection.
            rows = table.selectionModel().selectedRows()
            return rows[0].row() if rows else -1

        def health_asset(self):
            row = self.chosen_row(self.health_table)
            item = self.health_table.item(row, 0) if row >= 0 else None
            return item.text() if item else self.asset_name.text().strip()

        def check_health(self):
            asset = self.health_asset()
            if not asset:
                self.notify("Select a device in the Health table, or type its name on the Devices tab")
                return
            self.notify(f"Checking {clean(asset, 64)} (read-only)…", hold=240)
            self.call(lambda: client.call("health_check", asset=asset),
                      lambda row: self.notify(f"{clean(row.get('id', asset), 64)}: {clean(row.get('state', '?'), 24)} "
                                              f"(took {clean(row.get('duration_s', '?'), 8)} s)"),
                      lambda reason: self.notify("The check did not work. " + plain_failure(reason, "device"), hold=20))

        def show_health(self, health):
            if health is None:
                self.health_notes.setPlainText("This version of the background service does not report device health. "
                                               "Update LINxAI and restart linxai-agent.")
                return
            selected = self.health_asset() if self.chosen_row(self.health_table) >= 0 else None
            rows = health_rows(health)
            self.health_table.setRowCount(len(rows))
            for index, values in enumerate(rows):
                for column, value in enumerate(values):
                    self.health_table.setItem(index, column, QTableWidgetItem(value))
                if values[0] == selected: self.health_table.selectRow(index)
            self.health_table.resizeColumnsToContents()
            self.health_notes.setPlainText(("No devices are being checked yet.\n" if not rows else "") + format_health(health))

        def cancel(self):
            """Stop the selected job (Jobs tab). The preview card has its own Cancel."""
            key = self.selected_id()
            if not key:
                self.notify("Select a job in the list first")
                return
            self.call(lambda: client.call("cancel", id=key),
                      lambda row: (self.notify("Stopped." if row.get("state") == "cancelled" else "Stopping…"), self.refresh()),
                      lambda reason: self.notify(plain_failure(reason, "job")))

        def restore_job(self):
            key = self.selected_id()
            if not key:
                self.notify("Select a job in the list first")
                return
            self.request_preview(lambda: client.call("restore_job", id=key), "job", "Preparing the undo…")

        def reconcile(self):
            key = self.selected_id()
            if not key:
                self.notify("Select a job in the list first")
                return
            def done(row):
                self.job_row = row
                self.show_job_detail()
            self.call(lambda: client.call("reconcile", id=key), done, lambda reason: self.notify(plain_failure(reason, "job")))

        def selected_id(self):
            row = self.chosen_row(self.table)
            return self.table.item(row, 3).text() if row >= 0 and self.table.item(row, 3) else None

        def show_job_detail(self):
            row = self.job_row
            if not isinstance(row, dict):
                return
            result = job_result(row)
            from ui.plain import describe_request
            lines = [describe_request(row.get("request")) + "." if isinstance(row.get("request"), dict) else "Job",
                     "", result["headline"]] + list(result["lines"])
            if isinstance(row.get("text"), str) and row["text"]:
                lines.insert(0, f"You asked: “{clean(row['text'], 300)}”")
            if result.get("took"): lines.append(result["took"])
            if self.detail_technical.isChecked():
                lines += ["", "Technical details:", format_detail(row)]
            self.detail.setPlainText("\n".join(lines)[:65536])

        def selected(self):
            key = self.selected_id()
            if key:
                def done(row):
                    if key == self.selected_id():
                        self.job_row = row
                        self.show_job_detail()
                self.call(lambda: client.call("job", id=key), done, lambda reason: None)

        # ---- protection -------------------------------------------------------------------------
        def tab_changed(self, index):
            if index == TABS.index("Protection"):
                self.tabs.setTabText(index, "Protection")
                self.notice_bar.hide()

        def explain_incident(self, key, target):
            target.setText("Looking it up…"); target.show()
            def done(value):
                lines = value.get("explanation") if isinstance(value, dict) else None
                text = "\n".join(clean(line, 600) for line in lines[:12]) if isinstance(lines, list) else "No explanation is recorded."
                self.explained[key] = text
                try: target.setText(text)
                except RuntimeError: pass              # the list was rebuilt meanwhile; the text is kept for the new row
            def failed(reason):
                try: target.setText(plain_failure(reason, "view"))
                except RuntimeError: pass
            self.call(lambda: client.call("explain", id=key), done, failed)

        def respond(self, item):
            self.say_user("Respond to this incident: " + item["sentence"])
            key = item["id"]
            self.request_preview(lambda: client.call("propose_response", incident_id=key), "job",
                                 "Working out a limited, temporary block for this incident… (this can ask the AI model "
                                 "on this computer and take up to a minute)")

        def show_protection(self, security, priority):
            view = protection(security)
            self.banner_title.setText(view["title"]); self.banner_reason.setText(view["reason"])
            if self.banner.property("level") != view["level"]: restyle(self.banner, level=view["level"])
            self.loss_label.setText(view["loss"] or ""); self.loss_label.setVisible(bool(view["loss"]))
            tone = "warn" if view["loss_recent"] else "muted"
            if self.loss_label.property("tone") != tone: restyle(self.loss_label, tone=tone)
            self.facts_label.setText(view["facts"])
            ids = [item["id"] for item in view["incidents"]]
            if self.seen_incidents is None:
                self.seen_incidents = set(ids)                    # what was there when the window opened is not "new"
            fresh = [item for item in view["incidents"] if item["id"] not in self.seen_incidents]
            if fresh:
                self.seen_incidents.update(item["id"] for item in fresh)
                self.notice_text.setText(f"New security incident ({fresh[0]['severity'].lower()}): {fresh[0]['sentence']}"
                                         + (f"  (+{len(fresh) - 1} more)" if len(fresh) > 1 else ""))
                if self.tabs.currentIndex() != TABS.index("Protection"):
                    self.notice_bar.show()
                    self.tabs.setTabText(TABS.index("Protection"), "Protection (new)")
            auto = view["autoblock"] or {"state": "unavailable", "headline": "", "detail": "", "blocks": [], "cards": []}
            made = [card for card in auto["cards"] if card["kind"] in ("blocked", "refused", "failed")]
            if self.seen_block_cards is None:
                self.seen_block_cards = {card["id"] for card in made}      # what was there when the window opened is not "new"
            new_cards = [card for card in made if card["id"] not in self.seen_block_cards]
            if new_cards:
                self.seen_block_cards.update(card["id"] for card in new_cards)
                self.notice_text.setText(new_cards[0]["sentence"])
                if self.tabs.currentIndex() != TABS.index("Protection"):
                    self.notice_bar.show()
                    self.tabs.setTabText(TABS.index("Protection"), "Protection (new)")
            pending = [row for row in (priority.get("pending_restorations") if isinstance(priority, dict) else None) or []
                       if isinstance(row, dict)]
            signature = json.dumps([[(i["id"], i["response"], i["respondable"]) for i in view["incidents"]],
                                    [b["id"] for b in view["blocks"]], [a["id"] for a in view["anomalies"]],
                                    [clean(p.get("id"), 64) for p in pending], view["policy_note"],
                                    [auto["headline"], auto["detail"], [b["id"] for b in auto["blocks"]], [c["id"] for c in auto["cards"]]]], default=str)
            if signature == self.protection_signature:
                for item in view["incidents"] + view["blocks"] + view["anomalies"] + auto["blocks"] + auto["cards"]:
                    label = self.when_labels.get(item["id"])
                    if label is not None: label.setText(item.get("when") or item.get("left") or "")
                return
            self.protection_signature = signature
            while self.protection_box.count() > 1:
                entry = self.protection_box.takeAt(0)
                if entry.widget() is not None: entry.widget().deleteLater()
            self.incident_rows, self.block_rows, self.when_labels, self.auto_rows = [], [], {}, []
            add = lambda widget: self.protection_box.insertWidget(self.protection_box.count() - 1, widget)

            def row_frame(item, chip=None, tone=None, advisory=False):
                frame = QFrame(); frame.setObjectName("row")
                if advisory: frame.setProperty("advisory", "true")
                column = QVBoxLayout(frame); column.setContentsMargins(10, 6, 10, 6); column.setSpacing(3)
                line = QHBoxLayout(); column.addLayout(line)
                if chip:
                    badge = text_label(chip, "chip", wrap=False, tone=tone)
                    badge.setAlignment(Qt.AlignmentFlag.AlignCenter); badge.setMinimumWidth(70)
                    line.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
                line.addWidget(text_label(item["sentence"]), 1)
                when = text_label(item.get("when") or item.get("left") or "", "muted", wrap=False)
                line.addWidget(when, 0, Qt.AlignmentFlag.AlignTop)
                self.when_labels[item["id"]] = when
                return frame, column, line

            add(text_label("Recent incidents" if view["incidents"] else "Recent incidents: none", "heading"))
            if not view["incidents"]:
                add(text_label("Nothing suspicious has been recorded. When LINxAI sees something, it appears here "
                               "and a notice is shown at the top of the window.", "muted"))
            for item in view["incidents"]:
                frame, column, line = row_frame(item, item["severity"], item["tone"])
                more = text_label(self.explained.get(item["id"], ""), "muted"); more.setVisible(item["id"] in self.explained)
                explain = push("Explain", lambda item=item, more=more: self.explain_incident(item["id"], more),
                               tip="Says in plain English what was seen and what it means.")
                respond = push("Respond…", lambda item=item: self.respond(item),
                               tip="Prepares a limited, temporary block of this connection. You see it as a preview first; "
                                   "nothing is blocked until you confirm and type your password.")
                if not item["respondable"]:
                    respond.setEnabled(False)
                    respond.setToolTip("LINxAI can only block network connections, and only once per incident. "
                                       "For this one, read the explanation and decide what to do yourself.")
                line.addWidget(explain, 0, Qt.AlignmentFlag.AlignTop); line.addWidget(respond, 0, Qt.AlignmentFlag.AlignTop)
                if item["response"]: column.addWidget(text_label(item["response"], "muted"))
                column.addWidget(more)
                add(frame)
                self.incident_rows.append({"id": item["id"], "item": item, "explain": explain, "respond": respond, "more": more})
            add(text_label("Active blocks" if view["blocks"] else "Active blocks: none", "heading"))
            for item in view["blocks"]:
                frame, column, line = row_frame(item, "Blocked", "ok")
                remove = push("Remove block…", lambda item=item: self.request_preview(
                    lambda: client.call("revoke_policy", policy_id=item["id"]), "job", "Preparing a preview…"),
                    tip="Shows a preview for removing this block. It stays until you confirm.")
                line.addWidget(remove, 0, Qt.AlignmentFlag.AlignTop)
                add(frame)
                self.block_rows.append({"id": item["id"], "remove": remove})
            add(text_label(view["policy_note"], "muted"))
            add(text_label("Automatic SSH blocking", "heading"))
            add(text_label((auto["headline"] + " " + auto["detail"]).strip() or "Not available.", "muted"))
            for card in auto["cards"][:5]:
                frame, column, line = row_frame({"id": card["id"], "sentence": card["sentence"], "when": card["when"]},
                                                {"blocked": "Blocked", "refused": "Not blocked", "failed": "Not blocked"}.get(card["kind"], "Note"),
                                                {"warn": "warn", "bad": "bad"}.get(card["tone"], "muted"))
                add(frame)
            for item in auto["blocks"]:
                frame, column, line = row_frame(item, "Blocked", "ok")
                unblock = push("Remove block…", lambda item=item: self.request_preview(
                    lambda: client.call("typed_preview", request={"action": "response.autopolicy.unblock", "parameters": {"address": item["address"]}}),
                    "job", "Preparing a preview…"),
                    tip="Shows a preview for letting this address connect again. It stays blocked until you confirm and type your password.")
                line.addWidget(unblock, 0, Qt.AlignmentFlag.AlignTop)
                add(frame)
                self.auto_rows.append({"id": item["id"], "remove": unblock})
            if pending:
                add(text_label("Waiting for you", "heading"))
                add(text_label("LINxAI slowed these programs down to keep the computer responsive. Giving them their "
                               "normal speed back needs your password.", "muted"))
                for entry in pending[:10]:
                    item = {"id": clean(entry.get("id", ""), 64), "when": "",
                            "sentence": f"{clean(entry.get('comm', '?'), 24)} (process {clean(entry.get('pid', '?'), 10)})"}
                    frame, column, line = row_frame(item, "Slowed", "muted")
                    line.addWidget(push("Restore speed…", lambda item=item: self.request_preview(
                        lambda: client.call("priority_restore", id=item["id"]), "job", "Preparing a preview…")), 0, Qt.AlignmentFlag.AlignTop)
                    add(frame)
            if view["anomalies"]:
                add(text_label("Unusual, but not an incident", "heading"))
                add(text_label("LINxAI learns what is normal for this computer. These are things it had not seen before. "
                               "They are for your information only and can never trigger a block.", "muted"))
                for item in view["anomalies"][:10]:
                    frame, column, line = row_frame(item, "Advisory", "muted", advisory=True)
                    add(frame)

        # ---- refresh ----------------------------------------------------------------------------
        def refresh(self):
            if self.refreshing: return
            self.refreshing = True
            def optional(method, previous):
                # CA-06(c): only an agent that does not know the method means "not reported"; a busy
                # agent or a slow call keeps what was shown before instead of a wrong explanation.
                try: return client.call(method)
                except ValueError as exc:
                    return None if "Unsupported API request" in str(exc) else previous
            def read():
                jobs = client.call("jobs")
                return (jobs, client.call("status"), client.call("security"),
                        optional("health", getattr(self, "last_health", None)), optional("priority", getattr(self, "last_priority", None)))
            def render(value):
                self.refreshing = False
                jobs, status, security, health, priority = value
                jobs = jobs if isinstance(jobs, dict) else {}
                status = status if isinstance(status, dict) else {}
                self.connected, self.last_error = True, ""
                self.last_status, self.last_security, self.last_health, self.last_priority = status, security, health, priority
                face = status.get("face") if isinstance(status.get("face"), dict) else {}
                pending = face.get("pending") if isinstance(face.get("pending"), dict) else None
                self.face_challenge.setText(
                    face_view.pending_line(pending) if pending else
                    "Face sign-in: " + clean(face.get("state") or ("recorded" if face.get("enrolled") else "not set up; your password is used"), 120))
                for key, show in face_view.buttons_of(face).items():
                    if key in self.face_buttons: self.face_buttons[key].setVisible(show)
                self.show_jobs(jobs)
                self.show_assets(status)
                self.views["Settings"].setPlainText(format_status(status) + "\n\n" + format_priority(priority))
                self.show_protection(security, priority)
                self.show_health(health)
                self.show_strip()
                self.read_report()
                if time.monotonic() >= self.notice_until:
                    self.status.setText("Connected. You can close this window at any time; jobs and monitoring keep running.")
            def failed(reason):
                self.refreshing = False
                self.connected, self.last_error = False, plain_failure(reason, "view")
                if chrome is not None and chrome.state() != "connected":
                    self.last_error = clean(chrome.problem(), 400)
                self.show_strip()
                self.read_report()
                self.banner_title.setText("Cannot check"); self.banner_reason.setText(self.last_error)
                if self.banner.property("level") != "off": restyle(self.banner, level="off")
                self.status.setText(self.last_error)
            if not self.call(read, render, failed):
                self.refreshing = False

        def show_jobs(self, jobs):
            rows = job_rows(jobs)
            raw = [row for row in jobs.get("jobs") or () if isinstance(row, dict)]
            selected = self.selected_id()
            self.table.blockSignals(True)
            self.table.setRowCount(len(rows))
            for index, values in enumerate(rows):
                for column, value in enumerate(values):
                    self.table.setItem(index, column, QTableWidgetItem(value))
                if values[3] == selected: self.table.selectRow(index)
            self.table.blockSignals(False)
            self.table.resizeColumnToContents(0); self.table.resizeColumnToContents(2); self.table.resizeColumnToContents(3)
            self.jobs_empty.setVisible(not rows)
            if selected and self.job_row is not None and self.job_row.get("state") not in FINAL_STATES:
                self.selected()                               # a job still running: keep its detail current
            for row in raw:
                card = self.watching.get(row.get("id"))
                if card is None:
                    continue
                if row.get("state") in FINAL_STATES:
                    if not getattr(card, "fetching", False):
                        card.fetching = True
                        key = row["id"]
                        def fetched(job, card=card):
                            card.fetching = False
                            self.job_finished(card, job if isinstance(job, dict) else {})
                        def failed(reason, card=card):
                            card.fetching = False
                        self.call(lambda key=key: client.call("job", id=key), fetched, failed)
                elif getattr(card, "remote", False) and row.get("state") == "preview":     # still waiting at the terminal
                    if isinstance(row.get("expires"), (int, float)) and row["expires"] < time.time():
                        self.watching.pop(row["id"], None)
                        card.status.setText("Not approved. Nothing was changed (the preview expired).")
                        restyle(card.status, tone="bad")
                else:
                    card.status.setText(job_result({"state": row.get("state"), "privilege": card.row.get("privilege")})["headline"])

        def show_assets(self, status):
            assets = status.get("assets") if isinstance(status.get("assets"), dict) else {}
            names = sorted(assets)
            current = [self.assets_table.item(r, 0).text() for r in range(self.assets_table.rowCount()) if self.assets_table.item(r, 0)]
            shown = [clean(name, 48) for name in names]
            if shown != current:
                self.assets_table.blockSignals(True)
                self.assets_table.setRowCount(len(names))
                kinds = {"linux_ssh": "Linux computer", "linux_agentless": "Linux computer", "windows_agentless": "Windows computer",
                         "netconf": "Network device", "modbus": "Industrial device (Modbus)", "mqtt": "Smart device (MQTT)",
                         "development_file": "Practice device"}
                for index, name in enumerate(names):
                    platform = assets[name].get("platform") if isinstance(assets[name], dict) else None
                    self.assets_table.setItem(index, 0, QTableWidgetItem(shown[index]))
                    self.assets_table.setItem(index, 1, QTableWidgetItem(kinds.get(platform, clean(platform or "?", 32))))
                self.assets_table.blockSignals(False)
                self.assets_table.resizeColumnToContents(0)
            self.assets_empty.setVisible(not names)

    return Window()


def describe_failure(reason):
    """Kept for callers of the old name: the failure as the owner should read it (CA-06)."""
    return plain_failure(reason, "view")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--voice-model", type=Path,
                        help="Existing local Whisper model folder; no download. Default: $LINXAI_VOICE_MODEL, "
                             "then ~/.linxai/voice-model when that folder exists")
    args = parser.parse_args(argv)
    from operations.supervised import SupervisedLinuxAdapter
    if not SupervisedLinuxAdapter().resolve_identity().ordinary():
        raise PermissionError("Desktop requires ordinary Linux identity")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print("Install the pinned desktop profile: sh install.sh --desktop", file=sys.stderr)
        return 2
    from operations.agent import AgentClient
    application = QApplication(sys.argv[:1])
    # CS-16: the installed launcher passes no --voice-model, so look in the documented default place.
    voice_model = args.voice_model or default_voice_model()
    readiness = None
    if args.socket:
        def readiness():
            from operations.status import collect
            return collect(args.socket.parent)
    window = build_window(AgentClient(args.socket), voice_model, readiness)
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
