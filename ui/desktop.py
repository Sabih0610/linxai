"""Thin Linux desktop client. All planning/dispatch runs in the ordinary-user agent."""
import argparse
import os
from pathlib import Path
import sys
import time

from ui.render import (format_detail, format_explanation, format_health, format_inspection, format_jobs,
                       format_log_records, format_preview, format_priority, format_readiness, format_security,
                       format_status, format_timeline, health_rows, parse_point_value, parse_settings)


def build_window(client, voice_model=None):
    from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Signal, Qt
    from PySide6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
                                   QLineEdit, QPushButton, QPlainTextEdit, QLabel, QTableWidget, QTableWidgetItem)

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

    class Window(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("LINxAI — Linux operations")
            self.resize(1050, 740)
            self.pool, self.calls, self.preview = QThreadPool(self), set(), None
            self.pool.setMaxThreadCount(3)
            self.revision = 0
            self.tabs = QTabWidget()
            self.setCentralWidget(self.tabs)
            assistant, layout = self.page("Assistant")
            layout.addWidget(QLabel("Describe a task. Preview is required; administrative operations use trusted OS authentication."))
            self.input = QLineEdit()
            self.input.setPlaceholderText("Show memory usage / restart linxai-lab-acceptance / create file report.txt")
            layout.addWidget(self.input)
            buttons = QHBoxLayout()
            self.plan_button, self.confirm_button, self.cancel_button = QPushButton("Preview"), QPushButton("Confirm selected preview"), QPushButton("Cancel queued job")
            for button in (self.plan_button, self.confirm_button, self.cancel_button): buttons.addWidget(button)
            layout.addLayout(buttons)
            self.preview_text = QPlainTextEdit()
            self.preview_text.setReadOnly(True)
            layout.addWidget(self.preview_text)
            reconcile = QPushButton("Inspect uncertain job")
            buttons.addWidget(reconcile)
            reconcile.clicked.connect(self.reconcile)
            self.plan_button.clicked.connect(self.plan)
            self.voice_button=QPushButton("Voice input (local model)")
            buttons.addWidget(self.voice_button)
            self.voice_button.setEnabled(voice_model is not None)
            self.voice_button.clicked.connect(self.voice_input)
            self.input.returnPressed.connect(self.plan)
            self.input.textChanged.connect(self.invalidate_preview)
            self.confirm_button.clicked.connect(self.confirm)
            self.cancel_button.clicked.connect(self.cancel)
            self.confirm_button.setEnabled(False)
            _, operations = self.page("Operations")
            self.table = QTableWidget(0, 4)
            self.table.setHorizontalHeaderLabels(["Job", "Action", "State", "Operation ID"])
            self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            operations.addWidget(self.table)
            restore=QPushButton("Preview available restoration")
            operations.addWidget(restore)
            restore.clicked.connect(self.restore_job)
            explain_job = QPushButton("Explain selected job in plain English")
            operations.addWidget(explain_job)
            explain_job.clicked.connect(self.explain_selected)
            self.detail = QPlainTextEdit()
            self.detail.setReadOnly(True)
            operations.addWidget(self.detail)
            self.table.itemSelectionChanged.connect(self.selected)
            self.views = {}
            for name in ("Assets", "Security", "Activity"):
                _, pane = self.page(name)
                view = QPlainTextEdit()
                view.setReadOnly(True)
                pane.addWidget(view)
                self.views[name] = view
            assets_layout = self.tabs.widget(2).layout()
            self.asset_name = QLineEdit(); self.asset_name.setPlaceholderText("Configured asset name (development_file or netconf)")
            self.interface_name = QLineEdit(); self.interface_name.setPlaceholderText("Configured interface, e.g. port1")
            assets_layout.addWidget(self.asset_name); assets_layout.addWidget(self.interface_name)
            for label,method in (("Preview development device initialization","init"),("Inspect device","inspect"),("Preview interface up","up"),("Preview interface down","down")):
                button=QPushButton(label);assets_layout.addWidget(button)
                button.clicked.connect(lambda checked=False,mode=method:self.device_action(mode))
            # IoT set-points and structured device features (desktop coverage, 10 Dec 2026): the
            # agent served iot_inspect/iot_preview and device_config_preview, but only the CLI could
            # reach them. Both still end in an ordinary preview that the owner confirms.
            self.point_name = QLineEdit(); self.point_name.setPlaceholderText("IoT point (configured, writable), e.g. setpoint")
            self.point_value = QLineEdit(); self.point_value.setPlaceholderText("IoT value: true, false, an integer or a configured word")
            self.feature_name = QLineEdit(); self.feature_name.setPlaceholderText("Device feature for a configured netconf asset, e.g. ntp")
            self.feature_settings = QLineEdit(); self.feature_settings.setPlaceholderText('Feature settings as a JSON object, e.g. {"server": "10.0.0.1"}')
            for field in (self.point_name, self.point_value, self.feature_name, self.feature_settings):
                assets_layout.addWidget(field)
            for label, method in (("Inspect IoT asset", "iot_inspect"), ("Preview IoT point change", "iot_preview"),
                                  ("Preview device feature change", "config")):
                button = QPushButton(label); assets_layout.addWidget(button)
                button.clicked.connect(lambda checked=False, method=method: self.asset_change(method))
            security_layout = self.tabs.widget(3).layout()
            self.incident_id = QLineEdit()
            self.incident_id.setPlaceholderText("Incident UUID for response, policy UUID to revoke, or priority record id to restore")
            security_layout.addWidget(self.incident_id)
            response = QPushButton("Preview bounded incident response")
            revoke = QPushButton("Preview policy revocation")
            security_layout.addWidget(response); security_layout.addWidget(revoke)
            response.clicked.connect(lambda: self.security_preview("propose_response", "incident_id"))
            revoke.clicked.connect(lambda: self.security_preview("revoke_policy", "policy_id"))
            priority_restore = QPushButton("Preview priority restoration (automatic policy)")
            security_layout.addWidget(priority_restore)
            priority_restore.clicked.connect(lambda: self.security_preview("priority_restore", "id"))
            for label,action in (("Preview face enrollment (password required)","auth.face.enroll"),("Preview face revocation","auth.face.revoke")):
                button=QPushButton(label);security_layout.addWidget(button)
                button.clicked.connect(lambda checked=False,action=action:self.call(lambda:client.call("typed_preview",request={"action":action,"parameters":{}}),self.show_preview))
            _, health = self.page("Health")
            self.health_table = QTableWidget(0, 5)
            self.health_table.setHorizontalHeaderLabels(["Asset", "Platform", "State", "Last check", "Summary"])
            self.health_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            health.addWidget(self.health_table)
            check_now = QPushButton("Check selected asset now (read-only)")
            health.addWidget(check_now)
            check_now.clicked.connect(self.check_health)
            self.health_notes = QPlainTextEdit()
            self.health_notes.setReadOnly(True)
            health.addWidget(self.health_notes)
            # Logs tab (requirements 60-62, 67): the CLI's --logs, --timeline, --explain and --status.
            # Read-only, and only on request: nothing here is part of the 1.5 s refresh.
            _, logs = self.page("Logs")
            log_buttons = QHBoxLayout()
            self.logs_button, self.timeline_button, self.readiness_button = (
                QPushButton("Recent audit records"), QPushButton("Timeline"), QPushButton("Module readiness"))
            for button in (self.logs_button, self.timeline_button, self.readiness_button): log_buttons.addWidget(button)
            logs.addLayout(log_buttons)
            explain_row = QHBoxLayout()
            self.explain_id = QLineEdit(); self.explain_id.setPlaceholderText("Job, incident or anomaly id to explain")
            self.explain_button = QPushButton("Explain")
            explain_row.addWidget(self.explain_id); explain_row.addWidget(self.explain_button)
            logs.addLayout(explain_row)
            self.logs_view = QPlainTextEdit(); self.logs_view.setReadOnly(True)
            logs.addWidget(self.logs_view)
            self.logs_button.clicked.connect(lambda: self.show_log("logs"))
            self.timeline_button.clicked.connect(lambda: self.show_log("timeline"))
            self.readiness_button.clicked.connect(lambda: self.show_log("readiness"))
            self.explain_button.clicked.connect(lambda: self.explain(self.explain_id.text().strip()))
            self.explain_id.returnPressed.connect(lambda: self.explain(self.explain_id.text().strip()))
            self.face_challenge=QLabel("Face primary remains disabled until protected lab qualification")
            self.face_challenge.setTextFormat(Qt.TextFormat.PlainText)
            security_layout.addWidget(self.face_challenge)
            self.status = QLabel("Connecting to the local agent; no model or privileged component is started by this window")
            self.status.setTextFormat(Qt.TextFormat.PlainText)
            self.statusBar().addWidget(self.status)
            self.refreshing = False
            self.notice_until = 0.0
            self.timer = QTimer(self)
            self.timer.timeout.connect(self.refresh)
            self.timer.start(1500)
            self.refresh()

        def page(self, name):
            page = QWidget()
            layout = QVBoxLayout(page)
            self.tabs.addTab(page, name)
            return page, layout

        def notify(self, text, hold=10.0):
            # SQA 7 Dec 2026: the 1.5 s refresh replaced every message with "Agent connected"
            # before it could be read. A message now stays for `hold` seconds.
            self.status.setText(text)
            self.notice_until = time.monotonic() + hold

        def call(self, function, complete, failure=None):
            if len(self.calls) >= 8:
                self.notify("Request queue busy; wait for the current request")
                return
            work = Call(function)
            self.calls.add(work)
            def done(value):
                self.calls.discard(work)
                complete(value)
            def failed(reason):
                self.calls.discard(work)
                self.refreshing = False
                if failure is not None:
                    failure(reason)
                else:
                    self.notify(describe_failure(reason))
            work.signals.done.connect(done)
            work.signals.failed.connect(failed)
            self.pool.start(work)

        def show_preview(self,row):
            answer=isinstance(row,dict) and row.get("answer") is True   # informational (e.g. a device profile): nothing to confirm
            text=format_preview(row)   # readable summary, then the full preview Confirm binds to (requirement 41)
            hidden=len(text)>65536          # never confirm what the owner cannot fully see (QA 13 Nov 2026)
            self.preview=None if answer or hidden else row
            self.preview_text.setPlainText(text[:65536]+("\n\n[Preview too long to show in full; confirmation disabled. "
                                                          "Make the request smaller.]" if hidden else ""))
            self.confirm_button.setEnabled(not answer and not hidden);self.tabs.setCurrentIndex(0)

        def assets_text(self):
            # The 1.5 s refresh used to overwrite a device inspection the moment it arrived;
            # the latest inspection now stays above the agent status until the next one.
            parts = []
            if getattr(self, "last_inspection", None) is not None:
                parts.append("Latest device inspection:\n" + format_inspection(self.last_inspection))
            if getattr(self, "last_status", None) is not None:
                parts.append("Agent status:\n" + format_status(self.last_status))
            return "\n\n".join(parts)[:65536]

        def device_action(self,mode):
            asset=self.asset_name.text();interface=self.interface_name.text()
            if mode=="inspect":
                def inspected(row):
                    self.last_inspection = row
                    self.views["Assets"].setPlainText(self.assets_text())
                self.call(lambda:client.call("device_inspect",asset=asset),inspected)
            elif mode=="init":
                self.call(lambda:client.call("typed_preview",request={"action":"device.initialize","parameters":{"asset":asset}}),self.show_preview)
            else:
                self.call(lambda:client.call("device_preview",asset=asset,interface=interface,enabled=mode=="up"),self.show_preview)

        def asset_change(self, method):
            asset = self.asset_name.text().strip()
            if not asset:
                self.notify("Type the configured asset name first")
                return
            if method == "iot_inspect":
                def inspected(row):
                    self.last_inspection = row
                    self.views["Assets"].setPlainText(self.assets_text())
                self.notify(f"Inspecting {asset} (read-only)...", hold=90)
                self.call(lambda: client.call("iot_inspect", asset=asset), inspected)
            elif method == "iot_preview":
                point, text = self.point_name.text().strip(), self.point_value.text()
                if not point or not text.strip():
                    self.notify("Type the IoT point and the value to set")
                    return
                value = parse_point_value(text)
                self.call(lambda: client.call("iot_preview", asset=asset, point=point, value=value), self.show_preview)
            else:
                feature = self.feature_name.text().strip()
                try:
                    settings = parse_settings(self.feature_settings.text())
                except ValueError as exc:
                    self.notify(str(exc))
                    return
                if not feature:
                    self.notify("Type the device feature to change")
                    return
                self.call(lambda: client.call("device_config_preview", asset=asset, feature=feature, settings=settings),
                          self.show_preview)

        def show_log(self, kind):
            self.tabs.setCurrentWidget(self.logs_view.parentWidget())
            self.logs_view.setPlainText({"logs": "Reading your audit ledger...", "timeline": "Building the timeline...",
                                         "readiness": "Checking each module (a few seconds at most)..."}[kind])
            show = lambda text: self.logs_view.setPlainText(text)
            failed = lambda reason: self.logs_view.setPlainText("Could not read it: " + describe_failure(reason))
            if kind == "logs":
                self.call(lambda: format_log_records(client.call("logs", limit=100)), show, failed)
            elif kind == "timeline":
                self.call(lambda: format_timeline(client.call("timeline", limit=100)), show, failed)
            else:
                from operations.status import collect
                self.call(lambda: format_readiness(collect()), show, failed)

        def explain(self, key):
            if not key:
                self.notify("Type a job, incident or anomaly id, or select a job in Operations")
                return
            self.explain_id.setText(key)
            self.tabs.setCurrentWidget(self.logs_view.parentWidget())
            self.logs_view.setPlainText(f"Explaining {key}...")
            self.call(lambda: format_explanation(client.call("explain", id=key)),
                      lambda text: self.logs_view.setPlainText(text),
                      lambda reason: self.logs_view.setPlainText("No explanation: " + describe_failure(reason)))

        def explain_selected(self):
            key = self.selected_id()
            if not key:
                self.notify("Select a job in Operations first")
                return
            self.explain(key)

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
                self.notify("Select an asset in the Health table, or type its name in the Assets tab")
                return
            self.notify(f"Checking {asset} (read-only)...", hold=240)
            self.call(lambda: client.call("health_check", asset=asset),
                      lambda row: self.notify(f"{row['id']}: {row['state']} ({row['duration_s']} s)"))

        def show_health(self, health):
            if health is None:
                self.health_notes.setPlainText("This agent does not report asset health; update and restart linxai-agent.")
                return
            selected = self.health_asset() if self.chosen_row(self.health_table) >= 0 else None
            rows = health_rows(health)
            self.health_table.setRowCount(len(rows))
            for index, values in enumerate(rows):
                for column, value in enumerate(values):
                    self.health_table.setItem(index, column, QTableWidgetItem(value))
                if values[0] == selected: self.health_table.selectRow(index)
            self.health_table.resizeColumnsToContents()
            self.health_notes.setPlainText(format_health(health))

        def security_preview(self, method, field):
            key = self.incident_id.text().strip()
            if not key:
                self.notify("Type the incident, policy or priority record id first")
                return
            def show(row):
                self.show_preview(row)
            self.call(lambda: client.call(method, **{field:key}), show)

        def invalidate_preview(self):
            self.revision += 1
            self.preview = None
            self.confirm_button.setEnabled(False)

        def voice_input(self):
            self.invalidate_preview()
            self.notify("Listening for 10 seconds; local transcription has a 45 second deadline", hold=60)
            from voice.client import listen
            revision = self.revision
            def captured(text):
                if revision != self.revision: return
                self.input.setText(text)
                self.voice_text = text
                self.plan()
            self.call(lambda:listen(voice_model),captured)

        def plan(self):
            text = self.input.text()
            # A transcript planned unedited is labelled as voice for the audit ledger (SRS FR-10).
            extra = {"source": "voice"} if text and getattr(self, "voice_text", None) == text else {}
            self.voice_text = None
            revision = self.revision
            self.confirm_button.setEnabled(False)
            self.preview = None
            # SQA 7 Dec 2026: the previous preview stayed on screen while a new request was
            # planned, and a refusal never replaced it. Clear it first; say why if none comes.
            if not text.strip():
                self.preview_text.setPlainText("Nothing to preview: type a request first.")
                self.notify("Type a request first")
                return
            self.preview_text.setPlainText("Planning this request... (requests the fast path cannot "
                                           "classify go to the local model and can take up to a minute)")
            self.notify("Planning...", hold=120)
            def preview(value):
                if revision != self.revision: return
                self.show_preview(value)                  # an informational answer leaves Confirm disabled
                if self.preview:
                    self.notify("Preview ready. Mandatory system checks run again at dispatch.")
                else:
                    self.notify("Answered from the device profile; nothing to confirm.")
            def refused(reason):
                if revision != self.revision: return
                self.preview_text.setPlainText("No preview: nothing will run.\n\nReason: " + describe_failure(reason))
                self.notify("No preview; the reason is shown in the preview box")
            self.call(lambda: client.call("preview", text=text, **extra), preview, refused)

        def confirm(self):
            if not self.preview or "id" not in self.preview or "digest" not in self.preview: return
            row = self.preview
            self.confirm_button.setEnabled(False)
            self.preview = None
            self.call(lambda: client.call("confirm", id=row["id"], digest=row["digest"]),
                      lambda result: self.notify("Queued job " + result["id"]))

        def cancel(self):
            key = self.preview["id"] if self.preview else self.selected_id()
            if not key:
                self.notify("Select a job in Operations, or preview a request, before cancelling")
                return
            self.call(lambda: client.call("cancel", id=key), lambda row: self.notify("Cancellation state: " + row["state"]))

        def restore_job(self):
            key=self.selected_id()
            if key:self.call(lambda:client.call("restore_job",id=key),self.show_preview)

        def reconcile(self):
            key = self.selected_id()
            if key:
                self.call(lambda: client.call("reconcile", id=key), lambda row: self.detail.setPlainText(format_detail(row)[:65536]))

        def selected_id(self):
            row = self.chosen_row(self.table)
            return self.table.item(row, 0).text() if row >= 0 and self.table.item(row, 0) else None

        def selected(self):
            key = self.selected_id()
            if key:
                self.call(lambda: client.call("job", id=key), lambda row: self.detail.setPlainText(format_detail(row)[:65536]))

        def refresh(self):
            if self.refreshing: return
            self.refreshing = True
            def read():
                try: health = client.call("health")
                except ValueError: health = None        # an older agent without the health method
                try: priority = client.call("priority")
                except ValueError: priority = None
                return client.call("jobs"), client.call("status"), client.call("security"), health, priority
            def render(value):
                self.refreshing = False
                jobs, status, security, health, priority = value
                pending=status.get("face",{}).get("pending")
                self.face_challenge.setText(("Requested "+pending["label"]+": turn your head "+", then ".join(pending["sequence"])) if pending else "No active camera challenge; trusted OS password fallback is available")
                selected = self.selected_id()
                self.table.blockSignals(True)
                self.table.setRowCount(len(jobs["jobs"]))
                for index, row in enumerate(jobs["jobs"]):
                    for column, field in enumerate((row["id"], row["action"], row["state"], row.get("operation_id", ""))):
                        self.table.setItem(index, column, QTableWidgetItem(str(field)))
                    if row["id"] == selected: self.table.selectRow(index)
                self.table.blockSignals(False)
                self.table.resizeColumnsToContents()
                self.last_status = status
                self.views["Assets"].setPlainText(self.assets_text())
                self.views["Security"].setPlainText(format_security(security) + "\n\n" + format_priority(priority))
                self.views["Activity"].setPlainText(format_jobs(jobs))
                self.show_health(health)
                if selected: self.selected()
                if time.monotonic() >= self.notice_until:
                    self.status.setText("Agent connected. Closing this window leaves admitted jobs and monitoring independent.")
            self.call(read, render)

    return Window()


_UNREACHABLE = ("FileNotFoundError", "ConnectionRefusedError", "ConnectionResetError", "ConnectionError",
                "BrokenPipeError", "socket.timeout")


def describe_failure(reason):
    """A failure as the owner should read it; the agent hint only when the agent is unreachable."""
    kind, _, rest = reason.partition(": ")
    while rest.startswith(kind + ": "):           # "ValueError: ValueError: ..." from the agent round trip
        rest = rest[len(kind) + 2:]
    reason = f"{kind}: {rest}" if rest else reason
    if reason.startswith(_UNREACHABLE):
        return reason + "; start linxai-agent as your ordinary account if it is unavailable"
    return reason


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--voice-model",type=Path,help="Explicit existing local Whisper model; no download")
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
    window = build_window(AgentClient(args.socket),args.voice_model)
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
