"""Entry point of the packaged LINxAI Console (PyInstaller starts this file)."""
import sys

from ui.console import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
