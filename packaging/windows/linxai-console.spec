# PyInstaller spec for the LINxAI Windows console. Build with packaging/windows/build.ps1.
# Output: dist\LINxAI-Console\LINxAI-Console.exe (a folder build: starts faster and is easier to scan than one file).
# Only the window and the SSH transport are packaged. Nothing from operations/, security/ or ai/ is needed:
# those run on the server.
from pathlib import Path

root = Path(SPECPATH).resolve().parent.parent

a = Analysis(
    [str(root / "packaging" / "windows" / "console_entry.py")],
    pathex=[str(root)],
    binaries=[],
    datas=[],
    hiddenimports=["ui.console_gui", "ui.desktop", "ui.plain", "ui.render", "ui.remote", "ui.servers", "ui.safe_paths",
                   "operations.explain"],
    excludes=["PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.Qt3DCore",
              "PySide6.QtMultimedia", "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtPdf", "PySide6.QtSql",
              "tkinter", "unittest", "numpy", "cv2", "paramiko"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="LINxAI-Console", console=False, debug=False, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="LINxAI-Console", upx=False)
