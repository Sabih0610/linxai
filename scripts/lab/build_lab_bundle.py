"""Build one self-contained lab bundle folder for the VM: trusted tar, source tar, kit scripts.

    python scripts/lab/build_lab_bundle.py                 # from a commit (default HEAD)
    python scripts/lab/build_lab_bundle.py --commit abc123
    python scripts/lab/build_lab_bundle.py --worktree      # uncommitted development build

The bundle is built from LF bytes: `git archive` of the commit (core.autocrlf=false), or, with
--worktree, tracked and untracked-not-ignored files with CRLF turned into LF. Acceptance
evidence should cite a committed bundle; a worktree bundle is marked `dirty` in BUNDLE.json.

Output: dist/lab/<label>/ with linxai-trusted.tar, linxai-src.tar, BUNDLE.json and the VM kit
(scripts/lab/vm/*.sh). Copy the whole folder to the VM:

    scp -P 2222 -r dist/lab/<label> linxai@127.0.0.1:~/linxai-lab/

Nothing is installed or run on the VM by this script.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TEXT_SUFFIXES = {".py", ".c", ".h", ".sh", ".json", ".md", ".txt", ".toml", ".cfg", ".ini", ".service",
                 ".policy", ".yaml", ".yml", ".js", ".jsx", ".html", ".css", ".lock", ".example"}


def git(*args, binary=False):
    result = subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=ROOT, capture_output=True, check=True)
    return result.stdout if binary else result.stdout.decode().strip()


def export_commit(commit, target):
    data = git("archive", "--format=tar", commit, binary=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(target, filter="data")


def export_worktree(target):
    names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
    for name in filter(None, names):
        source = ROOT / name
        if not source.is_file() or source.is_symlink():
            continue                       # deleted in the worktree, or a link: never followed
        data = source.read_bytes()
        if source.suffix in TEXT_SUFFIXES or source.name in {"Dockerfile", "Makefile"}:
            data = data.replace(b"\r\n", b"\n")
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)


def deterministic_tar(source, output):
    with tarfile.open(output, "x") as archive:
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            data = path.read_bytes()
            info = tarfile.TarInfo(path.relative_to(source).as_posix())
            info.size, info.mode, info.mtime = len(data), 0o755 if path.suffix == ".sh" else 0o644, 0
            archive.addfile(info, io.BytesIO(data))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--commit", default=None)
    source.add_argument("--worktree", action="store_true")
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "lab")
    args = parser.parse_args(argv)
    commit = git("rev-parse", args.commit or "HEAD")
    dirty = bool(args.worktree)
    label = commit[:7] + ("-dirty-" + time.strftime("%Y%m%d%H%M%S") if dirty else "")
    folder = args.out / label
    if folder.exists():
        raise SystemExit(f"{folder} exists; remove it or build another commit")
    with tempfile.TemporaryDirectory(prefix="linxai-lab-") as temp:
        tree = Path(temp) / "src"
        tree.mkdir()
        export_worktree(tree) if dirty else export_commit(commit, tree)
        folder.mkdir(parents=True)
        subprocess.run([sys.executable, "-I", "-B", str(tree / "scripts" / "package_trusted.py"),
                        str(folder / "linxai-trusted.tar")], cwd=tree, check=True)
        deterministic_tar(tree, folder / "linxai-src.tar")
        for script in sorted((tree / "scripts" / "lab" / "vm").glob("*.sh")):
            shutil.copyfile(script, folder / script.name)
        enforce = (tree / "security" / "enforce.c").read_bytes()
        ingress = (tree / "security" / "enforce_ingress.c").read_bytes()
    manifest = {"label": label, "commit": commit, "dirty": dirty, "built": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "enforce_c_sha256": hashlib.sha256(enforce).hexdigest(),
                "enforce_ingress_c_sha256": hashlib.sha256(ingress).hexdigest(),
                "files": {path.name: sha256(path) for path in sorted(folder.iterdir())}}
    (folder / "BUNDLE.json").write_text(json.dumps(manifest, indent=2) + "\n", newline="\n")
    print(json.dumps(manifest, indent=2))
    print(f"\nCopy to the VM:\n  scp -P 2222 -r \"{folder}\" linxai@127.0.0.1:~/linxai-lab/\n"
          f"Then at the VM console:\n  sudo bash ~/linxai-lab/{label}/deploy.sh")


if __name__ == "__main__":
    main()
