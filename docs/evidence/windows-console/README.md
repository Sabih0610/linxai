# Windows console evidence (11 December 2026)

`fake-bridge/`: `scripts/console_session.py --fake`, six cases, all PASS. The real `ui.remote` client and bridge program,
a scripted in-process agent instead of ssh and a real agent. NOT evidence about a real server: the lab VM stopped
answering ssh during this work (see `docs/WINDOWS_CONSOLE.md` section 7). Screenshots come from Qt's offscreen plugin on
Windows (fonts set with `QT_QPA_FONTDIR`), so they differ from a real desktop.
