"""Entry point of the packaged LINxAI Console (PyInstaller starts this file).

Two switches exist only for checking a build (a windowed exe has no console to print to, so both write to a
file): `--version-file FILE` writes the version, `--smoke-test FILE` starts Qt without a display, builds a
window, closes it and writes OK. Neither connects to anything. Everything else goes to ui.console.
"""
import os
import sys


def _version():
    base = getattr(sys, "_MEIPASS", None)
    try:
        with open(os.path.join(base, "version.txt"), encoding="utf-8") as handle:
            return handle.read().strip()
    except (OSError, TypeError):
        return "unknown"


def _smoke_test(path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QLabel
    import ui.console_gui  # noqa: F401  (the window code the real start imports)
    import ui.desktop  # noqa: F401
    application = QApplication(sys.argv[:1])
    label = QLabel("LINxAI Console smoke test")
    label.show()
    label.close()
    application.quit()
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("OK " + _version() + "\n")
    return 0


if __name__ == "__main__":
    argv = sys.argv[1:]
    if len(argv) == 2 and argv[0] == "--version-file":
        with open(argv[1], "w", encoding="utf-8") as handle:
            handle.write(_version() + "\n")
        raise SystemExit(0)
    if len(argv) == 2 and argv[0] == "--smoke-test":
        raise SystemExit(_smoke_test(argv[1]))
    from ui.console import main
    raise SystemExit(main(argv))
