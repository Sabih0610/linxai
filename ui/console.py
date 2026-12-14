"""LINxAI Windows console: the desktop window, pointed at a LINxAI agent on a Linux server over SSH.

Run:  python -m ui.console            (or the packaged LINxAI.exe)
Only this file knows about servers, the Servers screen and the host-key dialog. The window itself
(ui.desktop) is the same code the Linux desktop runs; it reaches this file only through the optional
`client.chrome` object. The window never holds a password; this file never asks for one.
"""
import argparse
import json
import subprocess
import sys

from ui import remote, servers as store


class Chrome:
    """What ui.desktop asks of a remote client: a label, the link state, Reconnect and the Servers screen."""
    def __init__(self, console):
        self.console = console

    @property
    def admin_note(self):
        return remote.APPROVE_NOTE if self.can_approve() else remote.ADMIN_NOTE

    def can_approve(self):
        """True when the server last reported that polkit would ask for authentication (remote approval
        enabled), the link is up and the saved server says where the approval program is."""
        client = self.console.client
        return bool(self.console.remote_approval and client is not None and client.state == remote.CONNECTED
                    and client.server.get("source_dir"))

    def approve(self, job, digest):
        return self.console.approve(job, digest)

    def label(self):
        client = self.console.client
        return client.label if client else "none chosen"

    def state(self):
        client = self.console.client
        return client.state if client else remote.DISCONNECTED

    def problem(self):
        client = self.console.client
        return client.problem if client else "No server is chosen. Press Servers… to add one."

    def reconnect(self):
        return self.console.connect_active()

    def open_servers(self, parent):
        self.console.show_servers(parent)


class Console:
    """The active server and its connection. `client` below is what the window is given: calls go to the
    active RemoteAgentClient, and switching servers swaps it without rebuilding the window."""

    def __init__(self, known_hosts=None, servers_file=None, state_file=None, ssh=None, launcher=None, terminal=None):
        self.known_hosts = known_hosts or store.known_hosts_path()
        self.servers_file = servers_file or store.servers_path()
        self.state_file = state_file or (store.data_dir() / "state.json")
        self.ssh, self.launcher = ssh, launcher
        self.client = None
        self.remote_approval = False               # what the server's last status said; never more than a hint
        self.terminal = terminal or remote.open_terminal
        self.chrome = Chrome(self)
        self.confirm_host_key = None               # set by the GUI: (server, keys) -> bool
        self.window = None
        self.set_title = None                      # set by the GUI: marshals to the GUI thread (a worker must not touch widgets)
        self.servers, self.problems = store.load(self.servers_file)

    # ---- the object the window is built with ----
    def call(self, method, **fields):
        client = self.client
        if client is None:
            raise ConnectionError("No server is chosen. Press Servers… and add one.")
        result = client.call(method, **fields)
        if method == "status" and isinstance(result, dict):
            self.remote_approval = result.get("remote_approval") is True
        return result

    def approve(self, job, digest):
        """Open the approval terminal for one previewed job. The terminal is the person's: this program starts
        it and does not read, write or automate it, and the window has no password field. Raises ValueError with
        a sentence when it cannot be opened."""
        client = self.client
        if client is None or client.state != remote.CONNECTED:
            raise ValueError("Not connected to the server.")
        if not self.remote_approval:
            raise ValueError("This server has not enabled approval from here.")
        ssh = self.ssh or remote.find_tool("ssh")
        if not ssh:
            raise ValueError("The Windows OpenSSH client (ssh.exe) was not found.")
        self.terminal(remote.approval_command(client.server, job, digest, ssh=ssh, known_hosts=self.known_hosts))

    def readiness(self):
        client = self.client
        if client is None:
            raise ConnectionError("No server is chosen.")
        return client.readiness()

    # ---- servers ----
    def by_name(self, name):
        return next((s for s in self.servers if s["name"].lower() == str(name).lower()), None)

    def last_active(self):
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return self.by_name(data.get("active")) if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def remember(self, name):
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps({"active": name}), encoding="utf-8")
        except OSError:
            pass

    def save(self, servers):
        self.servers = store.save(servers, self.servers_file)

    def activate(self, server):
        """Make `server` the active one and connect. Returns the final connection state."""
        old = self.client
        self.remote_approval = False
        self.client = remote.RemoteAgentClient(server, ssh=self.ssh, known_hosts=self.known_hosts, launcher=self.launcher)
        if old is not None:
            old.close()
        self.remember(server["name"])
        if self.set_title is not None:             # activate() runs in a worker thread; never call a widget from here
            self.set_title(f"LINxAI Console — {server['name']}")
        return self.connect_active()

    def connect_active(self):
        """Connect (or reconnect) the active server. An unknown host key is offered to the owner once, with its
        fingerprint; a changed one is refused. Called from a worker thread; the dialog hook marshals to the GUI."""
        client = self.client
        if client is None:
            return remote.DISCONNECTED
        if client.connect():
            return client.state
        if client.reason == remote.HOST_KEY_UNKNOWN and self.confirm_host_key is not None:
            try:
                keys = remote.scan_host_key(client.server)
            except (ConnectionError, OSError, ValueError, subprocess.SubprocessError) as exc:
                client.problem = "The server's host key could not be read: " + str(exc)[:200]
                return client.state
            if self.confirm_host_key(client.server, keys):
                for _, _, line in keys:
                    remote.trust_host_key(line, self.known_hosts)
                client.connect()
        return client.state

    def close(self):
        if self.client is not None:
            self.client.close()

    # ---- GUI ----
    def show_servers(self, parent=None):
        from ui.console_gui import ServersDialog
        ServersDialog(self, parent).exec()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", help="Name of a saved server to connect to at start")
    args = parser.parse_args(argv)
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print("The PySide6 desktop profile is not installed.", file=sys.stderr)
        return 2
    from ui import console_gui
    application = QApplication(sys.argv[:1])
    console = Console()
    return console_gui.run(application, console, args.server)


if __name__ == "__main__":
    raise SystemExit(main())
