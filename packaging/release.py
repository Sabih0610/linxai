"""Release helpers used by .github/workflows/release.yml (and runnable by hand).

    python packaging/release.py check-tag v0.1.0
    python packaging/release.py linux-archive --output dist/release
    python packaging/release.py checksums dist/release
    python packaging/release.py notes --tag v0.1.0 --commit <sha> dist/release > notes.md

Standard library only. Nothing here uploads or publishes anything.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import string
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import buildinfo  # noqa: E402

TEMPLATE = HERE / "RELEASE_NOTES.template.md"
CHECKSUMS = "SHA256SUMS.txt"


def check_tag(tag, root=ROOT):
    """The version for tag `vX.Y.Z`, which must equal pyproject.toml's version (so file names match the tag)."""
    version = buildinfo.project_version(root)
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag or ""):
        raise ValueError(f"Tag {tag!r} must look like v{version}")
    if tag[1:] != version:
        raise ValueError(f"Tag {tag} does not match pyproject.toml version {version}; bump the version first")
    return version


def linux_archive_name(version):
    return f"LINxAI-{version}-linux.tar.gz"


def linux_archive(output, root=ROOT, ref="HEAD"):
    """The committed source of `ref` as LINxAI-<version>-linux.tar.gz (git archive honours .gitattributes
    export-ignore, so evidence images are left out). The top folder is LINxAI-<version>/."""
    version = buildinfo.project_version(root)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    target = output / linux_archive_name(version)
    subprocess.run(["git", "archive", "--format=tar.gz", f"--prefix=LINxAI-{version}/", "-o", str(target), ref],
                   cwd=root, check=True, timeout=120)
    return target


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def release_files(directory):
    return sorted(path for path in Path(directory).iterdir() if path.is_file() and path.name != CHECKSUMS)


def write_checksums(directory):
    """SHA256SUMS.txt in `sha256sum -c` format for every file in the directory."""
    files = release_files(directory)
    if not files:
        raise ValueError("No release files to checksum")
    lines = [f"{sha256(path)}  {path.name}" for path in files]
    target = Path(directory) / CHECKSUMS
    target.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return target


def render_notes(version, tag, commit, files, repository="OWNER/REPOSITORY", template=TEMPLATE):
    """Fill the checked-in release-notes template. `files` is {name: sha256}."""
    table = "\n".join(f"| `{name}` | `{digest}` |" for name, digest in sorted(files.items()))
    text = string.Template(Path(template).read_text(encoding="utf-8")).substitute(
        version=version, tag=tag, commit=commit, repository=repository, checksums=table)
    return text if text.endswith("\n") else text + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-tag").add_argument("tag")
    archive = commands.add_parser("linux-archive")
    archive.add_argument("--output", required=True, type=Path)
    commands.add_parser("checksums").add_argument("directory", type=Path)
    notes = commands.add_parser("notes")
    notes.add_argument("--tag", required=True)
    notes.add_argument("--commit", required=True)
    notes.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", "OWNER/REPOSITORY"))
    notes.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    if args.command == "check-tag":
        print(check_tag(args.tag))
    elif args.command == "linux-archive":
        print(linux_archive(args.output))
    elif args.command == "checksums":
        print(write_checksums(args.directory))
    else:
        version = check_tag(args.tag)
        files = {path.name: sha256(path) for path in release_files(args.directory)}
        sys.stdout.write(render_notes(version, args.tag, args.commit, files, args.repository))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
