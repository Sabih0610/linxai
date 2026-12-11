# Windows console evidence (11 December 2026)

`fake-bridge/`: `scripts/console_session.py --fake`, six cases, all PASS. The real `ui.remote` client and bridge program,
a scripted in-process agent instead of ssh and a real agent. NOT evidence about a real server: the lab VM stopped
answering ssh during this work (see `docs/WINDOWS_CONSOLE.md` section 7). Screenshots come from Qt's offscreen plugin on
Windows (fonts set with `QT_QPA_FONTDIR`), so they differ from a real desktop.

`real-vm-run1/`, `real-vm-run2/`: the real lab VM agent over ssh (run1 all 7 cases: W06/W07 failed; run2 without the memory request: all pass). See `docs/WINDOWS_CONSOLE.md` section 7. Missing-agent attempt not kept.
