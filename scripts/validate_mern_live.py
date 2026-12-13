"""Prove the generated MERN project really works end to end against a live MongoDB.

    LINXAI_TEST_RECIPES=1 python3 -B scripts/validate_mern_live.py --out mern-live.json

The project is generated through the typed service (the same worker the agent uses) and
regenerated to show idempotence. Then, with Docker and official images only:
  * MongoDB : the project's own compose.yaml (mongo:7, published on 127.0.0.1 only)
  * server  : npm install, npm test (node --test) and the real API (node:22-alpine,
              host network, run as the owner's uid): health reports the database connected,
              POST stores an item, GET returns it from MongoDB, invalid input is a 400
  * client  : npm install and vite build produce dist/index.html
The compose project, its volume and the containers are removed at the end. Nothing runs
as root on the host; packages come from the public npm registry inside the containers.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
NODE = "node:22-alpine"
API = 15000                      # loopback port for the live API; 5000 is often taken


def sh(argv, timeout=900, **kw):
    done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, **kw)
    return done.returncode, (done.stderr[-2000:] + done.stdout)[-4000:]


def http(method, url, body=None):
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    request = urllib.request.Request(url, data=data, method=method, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"null")
    except OSError as error:                       # timeout or refused: a failed step, not a crash
        return None, {"error": f"{type(error).__name__}: {error}"}


def node(docker, folder, script, name=None, detach=False, env=()):
    """Run a shell script in node:22-alpine as the owner, with the project folder mounted."""
    argv = [docker, "run", "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
            "-e", "npm_config_cache=/tmp/.npm", "-e", "npm_config_update_notifier=false", "-v", f"{folder}:/app", "-w", "/app"]
    for item in env:
        argv += ["-e", item]
    argv += (["-d", "--name", name] if detach else ["--rm"]) + [NODE, "sh", "-c", script]
    return sh(argv)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="mern-live.json")
    args = parser.parse_args(argv)
    if os.environ.get("LINXAI_TEST_RECIPES") != "1":
        print("PENDING: opt in with LINXAI_TEST_RECIPES=1 (pulls official container images and npm packages)"); return 3
    docker = shutil.which("docker")
    if not docker:
        print("FAIL docker is not installed"); return 1
    from operations.audit import JsonlAudit
    from operations.registry import ActionRegistry
    from operations.service import LocalPolicy, OperationService
    from operations.workflows import WorkflowSystem
    steps, tag = {}, uuid4().hex[:8]
    project_name, api_name = f"linxai-mern-{tag}", f"linxai-mern-api-{tag}"

    def step(name, ok, **facts):
        steps[name] = {"ok": bool(ok), **facts}
        print(("PASS " if ok else "FAIL ") + name, json.dumps(facts, default=str)[:240], flush=True)
        return ok

    with tempfile.TemporaryDirectory(prefix="linxai-mern-", dir=Path.home()) as ws:
        os.chmod(ws, 0o700)
        svc = OperationService(ActionRegistry(ws, actor_uid=os.getuid()), WorkflowSystem(), LocalPolicy(os.getuid()),
                               JsonlAudit(Path(ws) / ".audit.jsonl"))
        first = svc.run({"action": "project.mern", "parameters": {"path": "shop"}})
        again = svc.run({"action": "project.mern", "parameters": {"path": "shop"}})
        shop = Path(ws) / "shop"
        step("project.mern: generated, verified and idempotent", first.status == again.status == "succeeded" and first.verified,
             files=sorted(p.name for p in shop.iterdir()))
        compose_file = (shop / "compose.yaml").read_text()
        has_compose = sh([docker, "compose", "version"])[0] == 0
        compose = [docker, "compose", "-p", project_name, "-f", str(shop / "compose.yaml")]
        mongo_name = f"{project_name}-mongo"
        if has_compose:
            mongo_exec = compose + ["exec", "-T", "mongo"]
        else:
            # WSL lab 7 Dec 2026: Docker without the compose plugin. Start the same service the
            # compose file declares (checked below), so the API still meets a real MongoDB.
            mongo_exec = [docker, "exec", mongo_name]
        try:
            if has_compose:
                rc, out = sh(compose + ["up", "-d", "--wait", "--wait-timeout", "180"], timeout=900)
                if rc != 0:                               # older compose without --wait
                    rc, out = sh(compose + ["up", "-d"], timeout=900)
            else:
                declared = all(text in compose_file for text in ("image: mongo:7", '"127.0.0.1:27017:27017"', "no-new-privileges:true"))
                rc, out = sh([docker, "run", "-d", "--name", mongo_name, "-p", "127.0.0.1:27017:27017",
                              "--security-opt", "no-new-privileges:true", "-v", f"{mongo_name}-data:/data/db", "mongo:7"], timeout=900)
                rc = rc if declared else 1
            ping, deadline = "", time.monotonic() + 120
            while time.monotonic() < deadline and "ok" not in ping:
                _, ping = sh(mongo_exec + ["mongosh", "--quiet", "--eval", "JSON.stringify(db.runCommand({ping:1}))"], timeout=60)
                time.sleep(2)
            _, ports = sh(compose + ["port", "mongo", "27017"] if has_compose else [docker, "port", mongo_name, "27017"])
            step("MongoDB from the project's compose.yaml answers, published on loopback only",
                 rc == 0 and ("ok" in ping) and ports.strip().startswith("127.0.0.1:"), port=ports.strip(), ping=ping.strip()[-60:],
                 started_with="docker compose" if has_compose else "docker run of the compose service (compose plugin absent)")

            rc, out = node(docker, shop / "server", "npm install --no-audit --no-fund >/dev/null && npm test 2>&1")
            step("server: npm install and npm test (node --test) pass", rc == 0 and "fail 0" in out, tail=out.strip()[-200:])

            sh([docker, "rm", "-f", api_name])
            rc, out = node(docker, shop / "server", "node index.js", name=api_name, detach=True,
                           env=(f"PORT={API}", "MONGODB_URI=mongodb://127.0.0.1:27017/linxai_live"))
            health, deadline = {}, time.monotonic() + 60
            while time.monotonic() < deadline and health.get("database") != "connected":
                try:
                    health = http("GET", f"http://127.0.0.1:{API}/api/health")[1] or {}
                except OSError:
                    pass
                time.sleep(1)
            step("API: health reports the database connected", health.get("database") == "connected", health=health)
            name = f"live item {tag}"
            created = http("POST", f"http://127.0.0.1:{API}/api/items", {"name": name})
            step("API: POST /api/items stores an item in MongoDB", created[0] == 201 and (created[1] or {}).get("name") == name,
                 status=created[0], id=(created[1] or {}).get("_id"))
            listed = http("GET", f"http://127.0.0.1:{API}/api/items")
            step("API: GET /api/items returns it from MongoDB", listed[0] == 200 and any(i.get("name") == name for i in listed[1] or []),
                 count=len(listed[1] or []))
            _, count = sh(mongo_exec + ["mongosh", "linxai_live", "--quiet", "--eval",
                                     f"db.items.countDocuments({{name: {json.dumps(name)}}})"], timeout=60)
            step("MongoDB holds exactly that document (independent read)", count.strip().endswith("1"), count=count.strip()[-20:])
            bad = [http("POST", f"http://127.0.0.1:{API}/api/items", body)[0]
                   for body in ({}, {"name": "  "}, {"name": "x" * 101}, b"not json")]
            step("API: invalid items are rejected with 400", bad == [400, 400, 400, 400], statuses=bad)
            _, uid = sh([docker, "exec", api_name, "id", "-u"])
            step("API process runs as the owner, not root", uid.strip() == str(os.getuid()), uid=uid.strip())

            rc, out = node(docker, shop / "client", "npm install --no-audit --no-fund >/dev/null && npx vite build 2>&1")
            step("client: npm install and vite build produce dist/index.html",
                 rc == 0 and (shop / "client" / "dist" / "index.html").is_file(), tail=out.strip()[-160:])
        finally:
            sh([docker, "rm", "-f", api_name])
            if has_compose:
                sh(compose + ["down", "-v", "--remove-orphans"], timeout=300)
            else:
                sh([docker, "rm", "-f", mongo_name]); sh([docker, "volume", "rm", "-f", f"{mongo_name}-data"])
            # node_modules and dist were written as the owner, so the temporary folder removes cleanly
    Path(args.out).write_text(json.dumps(steps, indent=2) + "\n")
    passed = all(s["ok"] for s in steps.values())
    print(("PASS" if passed else "FAIL"), f"{sum(s['ok'] for s in steps.values())}/{len(steps)} steps")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
