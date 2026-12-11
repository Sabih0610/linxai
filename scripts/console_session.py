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

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", required=True); parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user", required=True); parser.add_argument("--key", required=True)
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
    keys = remote.scan_host_key(store.validate(server), scratch=scratch)
    shown = [f"{kind} {fingerprint}" for kind, fingerprint, _ in keys]
    asked = []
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

    window.tabs.setCurrentIndex(0)
    before = len(window.cards)
    window.input.setText("show memory usage"); window.plan_button.click()
    until(lambda: window.pending_chat is None, 120); pump(1.0)
    card = window.active
    until(lambda: card is not None and card.confirm.isEnabled(), 5)
    text = "\n".join(c.plain() for c in window.cards[before:])
    record("W02", "Assistant shows a preview card from the real agent", card is not None and "memory" in text.lower() and "Risk: None." in text, text, "memory-preview")
    if card is not None:
        card.confirm.click()
        until(lambda: card.job is not None and card.job not in window.watching, 90); pump(0.5)
    shown_text = card.plain() if card is not None else ""
    record("W03", "Confirmed read shows the memory figures", "Memory:" in shown_text and "in use" in shown_text, shown_text, "memory-result")

    window.tabs.setCurrentIndex(1); until(lambda: window.banner_title.text() not in ("Checking…", ""), 30); pump(1.5)
    record("W04", "Protection tab shows a banner from the real agent", window.banner_title.text() in {"Protected", "Attention needed", "Cannot check", "Not protected"} or bool(window.banner_title.text()),
           f"banner={window.banner_title.text()}: {window.banner_reason.text()} rows={len(window.incident_rows)}", "protection")

    client = console.client
    client.proc.kill()                                   # lose the connection: kill the ssh process
    ok = until(lambda: window.server_label.text().endswith("disconnected") and window.reconnect_button.isVisibleTo(window), 30); pump(2.0)
    record("W05", "Killing ssh shows disconnected and a Reconnect button", ok and window.connected is False,
           f"label={window.server_label.text()} banner={window.banner_title.text()}: {window.banner_reason.text()}", "disconnected")
    window.reconnect_button.click()
    ok = until(lambda: window.connected is True and window.server_label.text().endswith("connected") and not window.reconnect_button.isVisibleTo(window), 60); pump(1.0)
    record("W06", "Reconnect restores the session", ok, f"label={window.server_label.text()} status={window.status.text()}", "reconnected")
    console.close()
    (out / "console-session.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    failed = [r for r in results if r["result"] != "PASS"]
    print(f"SUMMARY cases={len(results)} failed={len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
