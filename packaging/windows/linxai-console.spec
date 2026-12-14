# PyInstaller spec for the LINxAI Windows console. Build it with packaging/windows/build.ps1.
# Output: dist\LINxAI-Console\LINxAI-Console.exe (a folder build: starts faster and trips fewer antivirus
# scanners than a single-file build). The window and the SSH transport are what runs; the server modules
# that ui.desktop imports inside functions are carried because PyInstaller follows every import.
import sys
from pathlib import Path

root = Path(SPECPATH).resolve().parent.parent
sys.path.insert(0, str(root / "packaging"))
import buildinfo  # noqa: E402
import icon  # noqa: E402

VERSION = buildinfo.project_version(root)
assets = root / "build" / "console-assets"
assets.mkdir(parents=True, exist_ok=True)
(assets / "linxai.ico").write_bytes(icon.ico_bytes())
(assets / "version.txt").write_text(VERSION + "\n", encoding="utf-8")

# Package data (pyproject [tool.setuptools.package-data]) of every package the console can import.
# test_release_packaging.py fails if a file reachable from ui.console is missing here.
DATA_FILES = [
    ("ai/phrases.json", "ai"),
    ("ai/conversation.json", "ai"),
    ("ebpf/probes/*.c", "ebpf/probes"),
    ("security/*.c", "security"),
    ("security/rules/*.json", "security/rules"),
    ("voice/vocabulary.json", "voice"),
]

numbers = buildinfo.version_tuple(VERSION)
text = ", ".join(str(n) for n in numbers)
(assets / "version-info.txt").write_text(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers=({text}), prodvers=({text}), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'LINxAI project'),
      StringStruct('FileDescription', 'LINxAI Console'),
      StringStruct('FileVersion', '{VERSION}'),
      StringStruct('InternalName', 'LINxAI-Console'),
      StringStruct('OriginalFilename', 'LINxAI-Console.exe'),
      StringStruct('ProductName', 'LINxAI Console'),
      StringStruct('ProductVersion', '{VERSION}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""", encoding="utf-8")

a = Analysis(
    [str(root / "packaging" / "windows" / "console_entry.py")],
    pathex=[str(root)],
    binaries=[],
    datas=[(str(root / pattern), destination) for pattern, destination in DATA_FILES]
          + [(str(assets / "version.txt"), ".")],
    hiddenimports=["ui.console_gui", "ui.desktop", "ui.plain", "ui.render", "ui.remote", "ui.servers", "ui.safe_paths",
                   "operations.explain", "operations.status"],
    excludes=["PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.Qt3DCore",
              "PySide6.QtMultimedia", "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtPdf", "PySide6.QtSql",
              "tkinter", "unittest", "numpy", "cv2", "paramiko"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="LINxAI-Console", console=False, debug=False, upx=False,
          icon=str(assets / "linxai.ico"), version=str(assets / "version-info.txt"))
coll = COLLECT(exe, a.binaries, a.datas, name="LINxAI-Console", upx=False)
