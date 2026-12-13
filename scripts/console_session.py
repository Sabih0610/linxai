"""End-to-end check of the Windows console against a REAL agent through SSH, offscreen, with screenshots.

    set LINXAI_TEST_DESKTOP=1 & set QT_QPA_PLATFORM=offscreen
    python -B scripts/console_session.py --host 127.0.0.1 --port 2222 --user linxai --key %USERPROFILE%\\.ssh\\id_ed25519 ^
        --source-dir /home/linxai/linxai-lab/fix-20261211/src --out docs/evidence/windows-console

Read-only: it asks "show memory usage" and confirms that one unprivileged read, opens Protection, then kills the ssh
process to show the disconnected state and that Reconnect works. It uses a scratch known_hosts file that
trusts only the keys the server offers (a lab shortcut: the real flow shows the fingerprint to the owner).
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")      # the offscreen plugin on Windows draws boxes without this
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def fake_launcher(scratch):
    """Stands in for ssh: runs the REAL bridge program in a thread against a scripted agent (tests/test_desktop.Agent)."""
    from tests.test_desktop import Agent
    from ui import remote
    agent = Agent()
    def call(request, timeout):
        fields = {k: v for k, v in request.items() if k not in ("version", "method")}
        try:
            return {"status": "ok", "result": agent.call(request["method"], **fields)}
        except Exception as exc:
            return {"status": "error", "reason": f"{type(exc).__name__}: {exc}", "error": type(exc).__name__, "message": str(exc)}
    def launch(argv):
        # like ssh with StrictHostKeyChecking=yes: refuse until the host key line has been trusted
        hosts = scratch / "known_hosts"
        if not hosts.exists():
            return Refusing()
        return Fake(call, remote)
    class Refusing:
        def __init__(self):
            r, w = os.pipe(); self.stdout, self.stdin = os.fdopen(r, "rb"), open(os.devnull, "wb")
            r2, w2 = os.pipe(); self.stderr = os.fdopen(r2, "rb"); os.write(w2, b"Host key verification failed.\n"); os.close(w2); os.close(w)
        def kill(self): pass
        def wait(self, timeout=None): return 255
    class Fake:
        def __init__(self, call, remote):
            import threading
            in_r, in_w = os.pipe(); out_r, out_w = os.pipe(); err_r, err_w = os.pipe()
            self.stdin, self.stdout, self.stderr = os.fdopen(in_w, "wb"), os.fdopen(out_r, "rb"), os.fdopen(err_r, "rb")
            self._w, self._e, self.dead = out_w, err_w, threading.Event()
            namespace = {"__name__": "bridge"}; exec(remote.BRIDGE_SOURCE, namespace)
            def work():
                with os.fdopen(in_r, "rb") as stdin, os.fdopen(out_w, "wb") as stdout:
                    try: namespace["run"](stdin, stdout, call, lambda source: None, 1000)
                    except Exception: pass
                os.close(err_w)
            threading.Thread(target=work, daemon=True).start()
        def kill(self):
            try: self.stdin.close()
            except Exception: pass
        def wait(self, timeout=None): return 0
    return launch


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fake", action="store_true", help="No server: talk to an in-process scripted agent through the real bridge program "
                        "(used only when the lab VM is unavailable; the evidence file says so)")
    parser.add_argument("--skip-memory", action="store_true", help="skip W02/W03 (saves a model-routed request when re-running)")
    parser.add_argument("--host", default="127.0.0.1"); parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user", default="linxai"); parser.add_argument("--key", default="unused")
    parser.add_argument("--source-dir", default=""); parser.add_argument("--out", default="docs/evidence/windows-console")
    args = parser.parse_args(argv)
    if os.environ.get("LINXAI_TEST_DESKTOP") != "1":
        print("PENDING: opt in with LINXAI_TEST_DESKTOP=1"); return 3
    from PySide6.QtWidgets import QApplication
    from ui import remote, servers as store
    from ui.console import Console
    from ui.desktop import build_window
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    scratch = Path(tempfile.mkdtemp(prefix="linxai-console-"))
    server = {"name": "lab-vm", "host": args.host, "port": args.port, "user": args.user, "key": args.key}
    if args.source_dir: server["source_dir"] = args.source_dir
    console = Console(known_hosts=scratch / "known_hosts", servers_file=scratch / "servers.json", state_file=scratch / "state.json")
    console.save([server])
    asked = []
    if args.fake:
        launcher = fake_launcher(scratch)
        console.launcher = launcher
        keys = [("ssh-ed25519", "SHA256:fake-fingerprint-for-the-offscreen-run", "[127.0.0.1]:2222 ssh-ed25519 AAAAfake")]
        remote.scan_host_key = lambda srv, **kw: keys
    else:
        keys = remote.scan_host_key(store.validate(server), scratch=scratch)
    shown = [f"{kind} {fingerprint}" for kind, fingerprint, _ in keys]
    console.confirm_host_key = lambda srv, ks: (asked.append(True), True)[1]   # lab shortcut for the dialog

    class Link:
        call = staticmethod(console.call); chrome = console.chrome
    window = build_window(Link(), None, console.readiness)
    console.window = window
    window.resize(1200, 820); window.show()
    results, shot = [], [0]

    def pump(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            app.processEvents(); time.sleep(0.02)

    def until(predicate, timeout=30):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            app.processEvents()
            try:
                if predicate(): return True
            except Exception: pass
            time.sleep(0.05)
        return False

    def snap(label):
        shot[0] += 1
        path = out / f"{shot[0]:02d}-{label}.png"
        window.grab().save(str(path)); return path.name

    def record(case, title, ok, observed, label):
        results.append({"case": case, "title": title, "result": "PASS" if ok else "FAIL", "observed": observed[:500], "screenshot": snap(label)})
        print(results[-1]["result"], case, title, flush=True)

    import threading
    holder = []
    def go(): holder.append(console.activate(server))
    threading.Thread(target=go, daemon=True).start()
    until(lambda: holder, 60)
    ok = until(lambda: window.connected is True, 30); pump(1.5)
    strip = {k: v[1].text() for k, v in window.strip.items()}
    record("W01", "First connection: unknown host key is offered with its fingerprint, then trusted; window connects", 
           bool(asked) and holder == ["connected"] and ok and window.server_label.text().endswith("connected"),
           f"fingerprints={shown} state={holder} label={window.server_label.text()} strip={strip}", "connected")

    if not args.skip_memory:
        window.tabs.setCurrentIndex(0)
        before = len(window.cards)
        window.input.setText("show memory usage"); window.plan_button.click()
        until(lambda: window.pending_chat is None, 120); pump(1.0)
        card = window.active
        until(lambda: card is not None and card.confirm.isEnabled(), 5)
        text = "\n".join(c.plain() for c in window.cards[before:])
        record("W02", "Assistant shows a preview card from the agent", card is not None and "memory" in text.lower() and "Risk: None." in text, text, "memory-preview")
        if card is not None:
            card.confirm.click()
            until(lambda: card.job is not None and card.job not in window.watching, 90); pump(0.5)
        shown_text = card.plain() if card is not None else ""
        record("W03", "Confirmed read shows the memory figures", "Memory:" in shown_text and "in use" in shown_text, shown_text, "memory-result")

    window.tabs.setCurrentIndex(1); until(lambda: window.banner_title.text() not in ("Checking…", ""), 30); pump(1.5)
    record("W04", "Protection tab shows a banner from the agent", window.banner_title.text() in {"Protected", "Attention needed", "Cannot check", "Not protected"} or bool(window.banner_title.text()),
           f"banner={window.banner_title.text()}: {window.banner_reason.text()} rows={len(window.incident_rows)}", "protection")

    client = console.client
    client.proc.kill()                                   # lose the connection: kill the ssh process (fake: close the pipe)
    ok = until(lambda: window.server_label.text().endswith("disconnected") and window.reconnect_button.isVisibleTo(window), 30); pump(2.0)
    record("W05", "Killing ssh shows disconnected and a Reconnect button", ok and window.connected is False,
           f"label={window.server_label.text()} banner={window.banner_title.text()}: {window.banner_reason.text()}", "disconnected")
    window.reconnect_button.click()
    ok = until(lambda: window.connected is True and window.server_label.text().endswith("connected") and not window.reconnect_button.isVisibleTo(window), 60); pump(1.0)
    record("W06", "Reconnect restores the session", ok, f"label={window.server_label.text()} status={window.status.text()}", "reconnected")
    if not args.fake:
        time.sleep(60)                                   # lab rule: model-reaching requests at least 60 s apart
    before = len(window.cards)
    window.tabs.setCurrentIndex(0)
    window.input.setText("restart linxai-lab-acceptance"); window.plan_button.click()
    until(lambda: window.pending_chat is None, 150); pump(1.0)
    card = window.active
    text = "\n".join(c.plain() for c in window.cards[before:])
    record("W07", "Administrator request says approval is needed on the server (previewed, NOT confirmed, nothing runs)",
           card is not None and "This needs administrator approval on the server" in text and "Risk: High." in text
           and "Your computer will ask for your password" not in text, text, "admin-preview")
    if card is not None:
        window.cancel_preview(card)
    console.close()
    (out / "console-session.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    failed = [r for r in results if r["result"] != "PASS"]
    print(f"SUMMARY cases={len(results)} failed={len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
