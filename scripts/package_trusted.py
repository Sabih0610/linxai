"""Build a reviewable broker deployment archive; never install or enable it."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parent.parent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    files = {"usr/lib/linxai-trusted/broker_entry.py": ROOT / "deployment/broker_entry.py",
             "usr/share/polkit-1/actions/org.linxai.service.policy": ROOT / "deployment/org.linxai.service.policy",
             "usr/lib/systemd/system/linxai-broker.service": ROOT / "deployment/linxai-broker.service",
             "usr/share/doc/linxai/broker.example.json": ROOT / "deployment/broker.example.json"}
    for path in sorted((ROOT / "operations").glob("*.py")):
        files["usr/lib/linxai-trusted/operations/" + path.name] = path
    files["usr/lib/systemd/system/linxai-sensor.service"] = ROOT / "deployment/linxai-sensor.service"
    files["usr/lib/systemd/system/linxai-policy.service"] = ROOT / "deployment/linxai-policy.service"
    files["usr/share/doc/linxai/response.example.json"] = ROOT / "deployment/response.example.json"
    files["usr/lib/systemd/system/linxai-face.service"] = ROOT / "deployment/linxai-face.service"
    files["usr/share/doc/linxai/face.example.json"] = ROOT / "deployment/face.example.json"
    for name in ("__init__.py","face_auth.py"):
        files["usr/lib/linxai-trusted/executor/"+name]=ROOT/"executor"/name
    for package in ("security", "ebpf"):
        for path in sorted((ROOT / package).rglob("*")):
            if path.is_file() and path.suffix in {".py", ".c"}:
                files["usr/lib/linxai-trusted/" + path.relative_to(ROOT).as_posix()] = path
    for name in ("sensor-os.json","face-os.json"):
        files["usr/share/doc/linxai/"+name]=ROOT/"requirements"/name
    manifest = {}
    with tarfile.open(args.output, "x") as archive:
        for name, source in files.items():
            if source.is_symlink():
                raise ValueError("Symlink source refused")
            data = source.read_bytes()
            manifest[name] = hashlib.sha256(data).hexdigest()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(data), 0o644, 0, 0, 0
            archive.addfile(info, io.BytesIO(data))
        data = json.dumps(manifest, sort_keys=True, indent=2).encode()
        info = tarfile.TarInfo("usr/share/doc/linxai/broker-manifest.json")
        info.size, info.mode = len(data), 0o644
        archive.addfile(info, io.BytesIO(data))
    # install_system.py refuses a group/world-writable archive; do not depend on the umask.
    os.chmod(args.output, 0o644)
    print(f"Built {args.output}; review root-owned extraction/configuration before isolated lab deployment")


if __name__ == "__main__":
    main()
