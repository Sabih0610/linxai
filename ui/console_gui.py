"""Qt parts of the Windows console: the Servers screen, the host-key dialog and start-up.

No password field exists anywhere in this file. Signing in is by SSH key only; the host key is shown
as a fingerprint for the owner to compare before it is trusted; a changed host key is refused with no
"connect anyway" button.
"""
import threading

from ui import remote, servers as store


def run(application, console, server_name=None):
    from PySide6.QtCore import QObject, QTimer, Signal
    from PySide6.QtWidgets import QMessageBox
    from ui.desktop import build_window

    class Asker(QObject):
        """Lets the connecting worker thread ask a question in the GUI thread and wait for the answer."""
        ask = Signal(object)

        def __init__(self):
            super().__init__()
            self.ask.connect(self.show)

        def show(self, job):
            server, keys, holder, done = job
            holder.append(confirm_host_key_dialog(server, keys))
            done.set()

        def __call__(self, server, keys):
            holder, done = [], threading.Event()
            self.ask.emit((server, keys, holder, done))
            done.wait(300)
            return bool(holder and holder[0])

    class Link:
        call = staticmethod(console.call)
        chrome = console.chrome

    class Titler(QObject):
        """The connecting worker thread asks for a new title; the change itself runs in the GUI thread."""
        changed = Signal(str)

        def __init__(self, target):
            super().__init__()
            self.changed.connect(target.setWindowTitle)

    asker = Asker()
    console.confirm_host_key = asker
    window = build_window(Link(), None, console.readiness)
    console.window = window
    window.setWindowTitle("LINxAI Console")
    titler = Titler(window)
    console.set_title = titler.changed.emit
    application.aboutToQuit.connect(console.close)
    for problem in console.problems:
        QMessageBox.warning(window, "Servers file", problem)
    window.show()
    chosen = console.by_name(server_name) if server_name else console.last_active()
    if not console.servers:
        QTimer.singleShot(200, lambda: console.show_servers(window))
    elif chosen is not None:
        threading.Thread(target=console.activate, args=(chosen,), daemon=True).start()
    else:
        QTimer.singleShot(200, lambda: console.show_servers(window))
    return application.exec()


def confirm_host_key_dialog(server, keys):
    from PySide6.QtWidgets import QMessageBox
    lines = "\n".join(f"{kind}\n    {fingerprint}" for kind, fingerprint, _ in keys)
    box = QMessageBox()
    box.setIcon(QMessageBox.Icon.Warning)
    box.setWindowTitle("Trust this server?")
    box.setText(f"LINxAI has not connected to {server['host']}:{server['port']} before.")
    box.setInformativeText(
        "The server says it is identified by:\n\n" + lines +
        "\n\nCompare this fingerprint with one you got another way (the server's administrator, or "
        "run  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub  on the server). Trust it only if they match. "
        "If it does not match, choose Cancel.")
    trust = box.addButton("Trust this server", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.setEscapeButton(cancel)
    box.exec()
    return box.clickedButton() is trust


class ServersDialog:
    """Add, edit, remove and test saved servers. Built lazily so importing this module needs no Qt."""

    def __new__(cls, console, parent=None):
        return _build_dialog(console, parent)


def _build_dialog(console, parent):
    from PySide6.QtCore import QObject, Qt, Signal
    from PySide6.QtWidgets import (QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                                   QMessageBox, QPushButton, QSpinBox, QVBoxLayout)

    class Done(QObject):
        finished = Signal(str, str)

    class Dialog(QDialog):
        def __init__(self):
            super().__init__(parent)
            self.setWindowTitle("Servers")
            self.resize(640, 460)
            self.outcome = Done()
            self.outcome.finished.connect(self.report)
            outer = QVBoxLayout(self)
            outer.addWidget(self.note("Servers you can manage from this PC. LINxAI signs in with an SSH key only: "
                                      "it never asks for or stores a password."))
            self.list = QListWidget()
            self.list.currentRowChanged.connect(self.pick)
            outer.addWidget(self.list, 1)
            form = QFormLayout()
            self.name, self.host, self.user = QLineEdit(), QLineEdit(), QLineEdit()
            self.port = QSpinBox(); self.port.setRange(1, 65535); self.port.setValue(22)
            self.key, self.source = QLineEdit(), QLineEdit()
            self.source.setPlaceholderText("optional, for example /opt/linxai")
            browse = QPushButton("Browse…"); browse.clicked.connect(self.browse)
            keyrow = QHBoxLayout(); keyrow.addWidget(self.key, 1); keyrow.addWidget(browse)
            for label, widget in (("Name", self.name), ("Address", self.host), ("Port", self.port), ("User", self.user)):
                form.addRow(label, widget)
            form.addRow("Private key file", keyrow)
            form.addRow("LINxAI folder on the server", self.source)
            outer.addLayout(form)
            self.message = self.note("")
            outer.addWidget(self.message)
            buttons = QHBoxLayout()
            for text, slot in (("New", self.new), ("Save", self.save), ("Remove", self.remove), ("Test connection", self.test),
                               ("Connect", self.connect_selected), ("Close", self.accept)):
                button = QPushButton(text); button.clicked.connect(lambda checked=False, slot=slot: slot()); buttons.addWidget(button)
            outer.addLayout(buttons)
            self.fill()

        def note(self, text):
            label = QLabel(text); label.setWordWrap(True); label.setTextFormat(Qt.TextFormat.PlainText)
            return label

        def fill(self, select=None):
            self.list.blockSignals(True)
            self.list.clear()
            for server in console.servers:
                self.list.addItem(f"{server['name']}  —  {server['user']}@{server['host']}")
            self.list.blockSignals(False)
            if select is not None and 0 <= select < len(console.servers):
                self.list.setCurrentRow(select)
            elif console.servers:
                self.list.setCurrentRow(0)
            else:
                self.new()

        def pick(self, row):
            if 0 <= row < len(console.servers):
                server = console.servers[row]
                self.name.setText(server["name"]); self.host.setText(server["host"]); self.port.setValue(server["port"])
                self.user.setText(server["user"]); self.key.setText(server["key"]); self.source.setText(server.get("source_dir", ""))

        def new(self):
            self.list.blockSignals(True); self.list.clearSelection(); self.list.setCurrentRow(-1); self.list.blockSignals(False)
            for widget in (self.name, self.host, self.user, self.key, self.source):
                widget.clear()
            self.port.setValue(22)
            self.say("Fill in the form and press Save.")

        def say(self, text):
            self.message.setText(text)

        def browse(self):
            path, _ = QFileDialog.getOpenFileName(self, "Choose your private SSH key", "")
            if path:
                self.key.setText(path)

        def record(self):
            return store.validate({"name": self.name.text().strip(), "host": self.host.text().strip(), "port": self.port.value(),
                                   "user": self.user.text().strip(), "key": self.key.text().strip(),
                                   "source_dir": self.source.text().strip()})

        def save(self):
            try:
                record = self.record()
                row = self.list.currentRow()
                servers = list(console.servers)
                if 0 <= row < len(servers):
                    servers[row] = record
                else:
                    servers.append(record)
                console.save(servers)
            except store.ServerError as exc:
                self.say(str(exc)); return
            self.fill(next(i for i, s in enumerate(console.servers) if s["name"] == record["name"]))
            self.say("Saved.")

        def remove(self):
            row = self.list.currentRow()
            if not 0 <= row < len(console.servers):
                self.say("Choose a server in the list first."); return
            if QMessageBox.question(self, "Remove server", f"Remove {console.servers[row]['name']} from this list? "
                                    "Nothing changes on the server.") != QMessageBox.StandardButton.Yes:
                return
            console.save([s for i, s in enumerate(console.servers) if i != row])
            self.fill()

        def test(self):
            try:
                server = self.record()
            except store.ServerError as exc:
                self.say(str(exc)); return
            self.say("Testing…")
            def work():
                client = remote.RemoteAgentClient(server, ssh=console.ssh, known_hosts=console.known_hosts, launcher=console.launcher)
                try:
                    if client.connect():
                        try:
                            client.call("status")
                            self.outcome.finished.emit("ok", "Connected, and the LINxAI agent on the server answered.")
                        except Exception as exc:
                            self.outcome.finished.emit("bad", "Connected to the server, but the LINxAI agent did not answer: "
                                                    + str(exc)[:200] + " Start linxai-agent on the server.")
                    elif client.reason == remote.HOST_KEY_UNKNOWN:
                        self.outcome.finished.emit("bad", client.problem + " Press Connect to see its fingerprint and decide.")
                    else:
                        self.outcome.finished.emit("bad", client.problem)
                finally:
                    client.close()
            threading.Thread(target=work, daemon=True).start()

        def report(self, kind, text):
            self.say(text)

        def connect_selected(self):
            row = self.list.currentRow()
            if not 0 <= row < len(console.servers):
                self.say("Save the server first, then choose it in the list."); return
            server = console.servers[row]
            self.say(f"Connecting to {server['name']}…")
            def work():
                state = console.activate(server)
                client = console.client
                if state == remote.CONNECTED:
                    self.outcome.finished.emit("ok", f"Connected to {server['name']}.")
                else:
                    self.outcome.finished.emit("bad", client.problem if client else "Not connected.")
            threading.Thread(target=work, daemon=True).start()

    return Dialog()
