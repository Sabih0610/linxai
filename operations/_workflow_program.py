"""Fixed ordinary-user recipe/device worker; no caller executable or shell text."""
WORKFLOW_PROGRAM = r'''
import fcntl, hashlib, importlib.util, json, os, pathlib, stat, sys, time, uuid, venv
if sys.platform != 'linux' or os.getuid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid():
    raise PermissionError('Ordinary Linux user required')
uid=os.getuid()
os.umask(0o077)
raw=sys.stdin.buffer.read(65537)
if len(raw)>65536: raise ValueError('Workflow payload exceeds bound')
request=json.loads(raw)
mode=sys.argv[1]
action=request['action'];params=request['parameters']
def chain(path,private=False):
    path=pathlib.Path(path)
    for part in reversed((path,*path.parents)):
        info=part.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,uid) or info.st_mode&0o022:
            raise PermissionError('Unsafe directory/symlink chain')
    if private and (info.st_uid!=uid or info.st_mode&0o077): raise PermissionError('Private owned directory required')
    return [info.st_dev,info.st_ino,info.st_uid,info.st_mode]
def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_mode&0o077 or info.st_nlink!=1:
            raise PermissionError('Private singly-linked owned regular file required')
        data=stream.read(65537)
    if len(data)>65536:raise ValueError('File exceeds bound')
    return data
def atomic(path,data,exclusive=False):
    chain(path.parent,True)
    temp=path.parent/('.linxai-'+uuid.uuid4().hex)
    fd=os.open(path if exclusive else temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
        if not exclusive:os.replace(temp,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:
        if temp.exists():temp.unlink()
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def prune_transactions(transactions):
    # Restore snapshots expire after 300 s; older files only stop a transaction ID being reused,
    # and previews expire in 60 s. Once 1000 accumulate, drop files older than an hour, oldest
    # first, down to 500, so devices keep accepting changes (they stopped for good at 1000).
    names=[p for p in transactions.iterdir() if p.name.endswith('.json') and not p.is_symlink()]
    if len(names)<1000:return
    old=sorted((p.stat().st_mtime,str(p)) for p in names if time.time()-p.stat().st_mtime>3600)
    for _,name in old[:max(0,len(names)-500)]:os.unlink(name)
def revision(value):return hashlib.sha256(encoded(value)).hexdigest()
# Fixed project recipes (Node since 2 Nov; Go, C++ and Docker since 13 Nov 2026). Each writes only
# its own template files into a new or managed folder, never overwrites an owner edit, verifies
# every byte, and never downloads, builds or runs anything. The first runtime path is recorded
# in the marker; `runtime_present` reports whether any listed toolchain is installed.
RECIPES={
 'project.node':('Node.js','node-stdlib-v1','.linxai-node.json',['/usr/bin/node'],{
  'package.json':b'{\n  "name": "linxai-node-project",\n  "version": "0.1.0",\n  "private": true,\n  "type": "module",\n  "scripts": {"start": "node index.js"},\n  "engines": {"node": ">=18"}\n}\n',
  'index.js':b'import http from "node:http";\nconst port = Number(process.env.PORT || 3000);\nhttp.createServer((req, res) => {\n  res.writeHead(200, {"content-type": "application/json"});\n  res.end(JSON.stringify({status: "ok"}));\n}).listen(port, "127.0.0.1", () => console.log("listening on 127.0.0.1:" + port));\n',
  'README.md':b'# Managed Node.js project\nRun with npm start (or node index.js). Dependencies are not downloaded.\n',
  '.gitignore':b'node_modules/\n'}),
 'project.go':('Go','go-stdlib-v1','.linxai-go.json',['/usr/bin/go','/usr/local/go/bin/go','/usr/lib/go/bin/go'],{
  'go.mod':b'module linxai.local/project\n\ngo 1.22\n',
  'main.go':b'// Managed Go project: standard library only, so it builds offline.\npackage main\n\nimport (\n\t"encoding/json"\n\t"log"\n\t"net/http"\n\t"os"\n)\n\nfunc health(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Content-Type", "application/json")\n\t_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})\n}\n\nfunc main() {\n\taddr := os.Getenv("ADDR")\n\tif addr == "" {\n\t\taddr = "127.0.0.1:8080"\n\t}\n\thttp.HandleFunc("/", health)\n\tlog.Printf("listening on %s", addr)\n\tlog.Fatal(http.ListenAndServe(addr, nil))\n}\n',
  'main_test.go':b'package main\n\nimport (\n\t"net/http"\n\t"net/http/httptest"\n\t"testing"\n)\n\nfunc TestHealth(t *testing.T) {\n\trec := httptest.NewRecorder()\n\thealth(rec, httptest.NewRequest(http.MethodGet, "/", nil))\n\tif rec.Code != http.StatusOK || rec.Body.String() != "{\\"status\\":\\"ok\\"}\\n" {\n\t\tt.Fatalf("unexpected response %d %q", rec.Code, rec.Body.String())\n\t}\n}\n',
  'README.md':b'# Managed Go project\nStandard library only. Build with `go build ./...`, test with `go test ./...`, run with `go run .`\n(listens on 127.0.0.1:8080; set ADDR to change). Nothing is downloaded by LINxAI.\n',
  '.gitignore':b'/bin/\n/project\n'}),
 'project.cpp':('C++','cpp-cmake-v1','.linxai-cpp.json',['/usr/bin/cmake','/usr/bin/g++','/usr/bin/c++'],{
  'CMakeLists.txt':b'cmake_minimum_required(VERSION 3.16)\nproject(linxai_project LANGUAGES CXX)\n\nset(CMAKE_CXX_STANDARD 17)\nset(CMAKE_CXX_STANDARD_REQUIRED ON)\nset(CMAKE_CXX_EXTENSIONS OFF)\n\nadd_executable(app main.cpp)\nif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")\n  target_compile_options(app PRIVATE -Wall -Wextra -Wpedantic)\nendif()\n\nenable_testing()\nadd_test(NAME smoke COMMAND app --self-test)\n',
  'main.cpp':b'// Managed C++17 project (CMake). Standard library only.\n#include <iostream>\n#include <string>\n\nint main(int argc, char** argv) {\n    if (argc > 1 && std::string(argv[1]) == "--self-test") {\n        return std::string("ok").size() == 2 ? 0 : 1;\n    }\n    std::cout << "Hello from LINxAI" << std::endl;\n    return 0;\n}\n',
  'README.md':b'# Managed C++ project\nConfigure and build: `cmake -S . -B build && cmake --build build`; test: `ctest --test-dir build`;\nrun: `./build/app`. Without CMake: `g++ -std=c++17 -Wall -o app main.cpp`.\n',
  '.gitignore':b'/build/\n/app\n'}),
 'project.docker':('Docker','docker-python-v1','.linxai-docker.json',['/usr/bin/docker','/usr/local/bin/docker'],{
  'Dockerfile':b'# Managed container project: small Python standard-library web service.\nFROM python:3.12-slim\nENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\nWORKDIR /app\nRUN useradd --system --uid 10001 --no-create-home app\nCOPY --chown=app:app app.py .\nUSER app\nEXPOSE 8000\nHEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen(\'http://127.0.0.1:8000/\', timeout=2)"]\nCMD ["python", "app.py"]\n',
  'app.py':b'# Managed container service: standard library only.\nimport json\nimport os\nfrom http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n\n\nclass Health(BaseHTTPRequestHandler):\n    def do_GET(self):\n        body = json.dumps({"status": "ok"}).encode()\n        self.send_response(200)\n        self.send_header("Content-Type", "application/json")\n        self.send_header("Content-Length", str(len(body)))\n        self.end_headers()\n        self.wfile.write(body)\n\n\nif __name__ == "__main__":\n    port = int(os.environ.get("PORT", "8000"))\n    ThreadingHTTPServer(("0.0.0.0", port), Health).serve_forever()   # inside the container only\n',
  'compose.yaml':b'services:\n  app:\n    build: .\n    ports:\n      - "127.0.0.1:8000:8000"   # published on this machine only\n    read_only: true\n    security_opt:\n      - no-new-privileges:true\n    restart: unless-stopped\n',
  '.dockerignore':b'.git\n.linxai-*.json\n__pycache__/\n*.pyc\n',
  'README.md':b'# Managed container project\nBuild and run: `docker compose up --build` (the image download happens in Docker, not LINxAI).\nThe service runs as a non-root user and is published on 127.0.0.1:8000 only.\n'}),
 # Repository and deployment recipes (D6 stretch, week 5). The repository recipe adds only files the
 # project recipes do not write, so it can be added to any managed project. The deployment recipe
 # writes a systemd *user* unit for a Compose project; @PROJECT@ becomes the project's absolute path.
 # LINxAI never runs git, links, enables or starts the unit: those stay the owner's steps.
 'project.repository':('Repository','repo-hygiene-v1','.linxai-repository.json',['/usr/bin/git'],{
  '.gitattributes':b'# Normalise line endings in the repository; keep binaries untouched.\n* text=auto eol=lf\n*.png binary\n*.jpg binary\n*.gif binary\n*.zip binary\n*.gz binary\n',
  '.editorconfig':b'root = true\n\n[*]\ncharset = utf-8\nend_of_line = lf\ninsert_final_newline = true\ntrim_trailing_whitespace = true\nindent_style = space\nindent_size = 4\n\n[*.{js,jsx,ts,tsx,json,yml,yaml}]\nindent_size = 2\n\n[Makefile]\nindent_style = tab\n',
  'SECURITY.md':b'# Security policy\n\nReport a vulnerability privately to the maintainers; do not open a public issue.\nInclude the affected version, the steps to reproduce and the impact.\nNever commit secrets: keep them in an untracked .env file or a secret store.\n',
  'CONTRIBUTING.md':b'# Contributing\n\n1. Create a branch from main.\n2. Keep each change small and focused, with tests.\n3. Run the tests locally before you push; CI runs them again on every push and pull request.\n4. Open a pull request and ask for a review.\n',
  '.github/workflows/ci.yml':(b'# Managed CI workflow: least privilege, pinned major versions, no stored credentials.\n'
   b'name: ci\n'
   b'on:\n'
   b'  push:\n'
   b'  pull_request:\n'
   b'permissions:\n'
   b'  contents: read\n'
   b'jobs:\n'
   b'  test:\n'
   b'    runs-on: ubuntu-latest\n'
   b'    timeout-minutes: 15\n'
   b'    steps:\n'
   b'      - uses: actions/checkout@v4\n'
   b'        with:\n'
   b'          persist-credentials: false\n'
   b'      - name: Run the tests\n'
   b'        run: |\n'
   b'          if [ -f Makefile ]; then make test\n'
   b'          elif [ -f package.json ]; then npm test\n'
   b'          elif [ -f go.mod ]; then go test ./...\n'
   b'          else echo "No test command found; edit .github/workflows/ci.yml"; fi\n'),
  '.github/dependabot.yml':(b'# Weekly update pull requests for the CI actions themselves.\n'
   b'version: 2\n'
   b'updates:\n'
   b'  - package-ecosystem: github-actions\n'
   b'    directory: /\n'
   b'    schedule:\n'
   b'      interval: weekly\n')}),
 'project.deploy':('Deployment','deploy-systemd-compose-v1','.linxai-deploy.json',['/usr/bin/systemctl'],{
  'deploy/linxai-app.service':(b'# Managed systemd user unit for the Compose project in @PROJECT@.\n'
   b'# Link it yourself: systemctl --user link @PROJECT@/deploy/linxai-app.service\n'
   b'[Unit]\n'
   b'Description=LINxAI-managed Compose app (@PROJECT@)\n'
   b'After=network-online.target\n'
   b'\n'
   b'[Service]\n'
   b'Type=simple\n'
   b'WorkingDirectory=@PROJECT@\n'
   b'ExecStart=/usr/bin/docker compose up --build --remove-orphans\n'
   b'ExecStop=/usr/bin/docker compose down\n'
   b'Restart=on-failure\n'
   b'RestartSec=5\n'
   b'TimeoutStopSec=60\n'
   b'NoNewPrivileges=yes\n'
   b'\n'
   b'[Install]\n'
   b'WantedBy=default.target\n'),
  'deploy/README.md':(b'# Deployment (systemd user service)\n'
   b'\n'
   b'This folder runs the Compose project in @PROJECT@ as a systemd user service.\n'
   b'LINxAI wrote these files only; it has not linked, enabled or started anything.\n'
   b'\n'
   b'1. Check that `docker compose config` works in @PROJECT@.\n'
   b'2. `systemctl --user link @PROJECT@/deploy/linxai-app.service`\n'
   b'3. `systemctl --user daemon-reload && systemctl --user start linxai-app`\n'
   b'4. Optional, to keep it running after you log out: `loginctl enable-linger`\n'
   b'5. Status and logs: `systemctl --user status linxai-app`, `journalctl --user -u linxai-app`\n'
   b'\n'
   b'To remove: `systemctl --user disable --now linxai-app`, then delete the link it created.\n')}),
 'project.mern':('MERN','mern-v1','.linxai-mern.json',['/usr/bin/node','/usr/local/bin/node'],{
  'server/package.json':(b'{\n'
   b'  "name": "linxai-mern-server",\n'
   b'  "version": "0.1.0",\n'
   b'  "private": true,\n'
   b'  "type": "module",\n'
   b'  "scripts": {"start": "node index.js", "dev": "node --watch index.js", "test": "node --test"},\n'
   b'  "engines": {"node": ">=20"},\n'
   b'  "dependencies": {"express": "^5.1.0", "mongoose": "^8.9.0"}\n'
   b'}\n'),
  'server/app.js':(b'// Managed MERN API routes: Express 5 + Mongoose. Async errors reach the error handler.\n'
   b'import express from "express";\n'
   b'import mongoose from "mongoose";\n'
   b'\n'
   b'export const Item = mongoose.model("Item", new mongoose.Schema(\n'
   b'  {name: {type: String, required: true, trim: true, maxlength: 100}},\n'
   b'  {timestamps: true}\n'
   b'));\n'
   b'\n'
   b'export function createApp() {\n'
   b'  const app = express();\n'
   b'  app.disable("x-powered-by");\n'
   b'  app.use(express.json({limit: "10kb"}));\n'
   b'\n'
   b'  app.get("/api/health", (req, res) => {\n'
   b'    res.json({status: "ok", database: mongoose.connection.readyState === 1 ? "connected" : "disconnected"});\n'
   b'  });\n'
   b'\n'
   b'  app.get("/api/items", async (req, res) => {\n'
   b'    res.json(await Item.find().sort({createdAt: -1}).limit(100).lean());\n'
   b'  });\n'
   b'\n'
   b'  app.post("/api/items", async (req, res) => {\n'
   b'    const name = typeof req.body?.name === "string" ? req.body.name.trim() : "";\n'
   b'    if (!name || name.length > 100) {\n'
   b'      res.status(400).json({error: "name must be 1-100 characters"});\n'
   b'      return;\n'
   b'    }\n'
   b'    res.status(201).json(await Item.create({name}));\n'
   b'  });\n'
   b'\n'
   b'  app.use((error, req, res, next) => {\n'
   b'    const client = Number.isInteger(error.status) && error.status >= 400 && error.status < 500;\n'
   b'    if (!client) console.error(error.message);\n'
   b'    res.status(client ? error.status : 500).json({error: client ? "bad request" : "internal error"});\n'
   b'  });\n'
   b'  return app;\n'
   b'}\n'),
  'server/index.js':(b'// Managed MERN API entry point. Dependencies come from `npm install`, not LINxAI.\n'
   b'import mongoose from "mongoose";\n'
   b'import {createApp} from "./app.js";\n'
   b'\n'
   b'const port = Number(process.env.PORT || 5000);\n'
   b'const mongoUri = process.env.MONGODB_URI || "mongodb://127.0.0.1:27017/linxai_app";\n'
   b'\n'
   b'mongoose.connect(mongoUri, {serverSelectionTimeoutMS: 5000})\n'
   b'  .catch((error) => console.error("MongoDB not reachable:", error.message));\n'
   b'createApp().listen(port, "127.0.0.1", () => console.log("API listening on 127.0.0.1:" + port));\n'),
  'server/app.test.js':(b'// Runs without a database: `npm test` (node --test).\n'
   b'import {test} from "node:test";\n'
   b'import assert from "node:assert/strict";\n'
   b'import {createApp} from "./app.js";\n'
   b'\n'
   b'async function withServer(run) {\n'
   b'  const server = createApp().listen(0, "127.0.0.1");\n'
   b'  await new Promise((resolve) => server.once("listening", resolve));\n'
   b'  try {\n'
   b'    await run("http://127.0.0.1:" + server.address().port);\n'
   b'  } finally {\n'
   b'    await new Promise((resolve) => server.close(resolve));\n'
   b'  }\n'
   b'}\n'
   b'\n'
   b'test("health answers without a database", () => withServer(async (base) => {\n'
   b'  const response = await fetch(base + "/api/health");\n'
   b'  assert.equal(response.status, 200);\n'
   b'  assert.equal((await response.json()).status, "ok");\n'
   b'}));\n'
   b'\n'
   b'test("invalid items are rejected before the database", () => withServer(async (base) => {\n'
   b'  for (const body of ["{}", JSON.stringify({name: "  "}), JSON.stringify({name: "x".repeat(101)}), "not json"]) {\n'
   b'    const response = await fetch(base + "/api/items", {method: "POST", headers: {"content-type": "application/json"}, body});\n'
   b'    assert.equal(response.status, 400, body);\n'
   b'  }\n'
   b'}));\n'),
  'client/package.json':(b'{\n'
   b'  "name": "linxai-mern-client",\n'
   b'  "version": "0.1.0",\n'
   b'  "private": true,\n'
   b'  "type": "module",\n'
   b'  "scripts": {"dev": "vite", "build": "vite build", "preview": "vite preview"},\n'
   b'  "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1"},\n'
   b'  "devDependencies": {"@vitejs/plugin-react": "^4.3.4", "vite": "^6.0.0"}\n'
   b'}\n'),
  'client/vite.config.js':(b'import {defineConfig} from "vite";\n'
   b'import react from "@vitejs/plugin-react";\n'
   b'\n'
   b'// The dev server stays on this machine and forwards /api to the Express server.\n'
   b'export default defineConfig({\n'
   b'  plugins: [react()],\n'
   b'  server: {host: "127.0.0.1", port: 5173, proxy: {"/api": "http://127.0.0.1:5000"}},\n'
   b'  preview: {host: "127.0.0.1"},\n'
   b'});\n'),
  'client/index.html':(b'<!doctype html>\n'
   b'<html lang="en">\n'
   b'  <head>\n'
   b'    <meta charset="UTF-8" />\n'
   b'    <meta name="viewport" content="width=device-width, initial-scale=1.0" />\n'
   b'    <title>LINxAI MERN app</title>\n'
   b'  </head>\n'
   b'  <body>\n'
   b'    <div id="root"></div>\n'
   b'    <script type="module" src="/src/main.jsx"></script>\n'
   b'  </body>\n'
   b'</html>\n'),
  'client/src/main.jsx':(b'import {StrictMode} from "react";\n'
   b'import {createRoot} from "react-dom/client";\n'
   b'import App from "./App.jsx";\n'
   b'\n'
   b'createRoot(document.getElementById("root")).render(<StrictMode><App /></StrictMode>);\n'),
  'client/src/App.jsx':(b'import {useEffect, useState} from "react";\n'
   b'\n'
   b'export default function App() {\n'
   b'  const [items, setItems] = useState([]);\n'
   b'  const [name, setName] = useState("");\n'
   b'  const [error, setError] = useState("");\n'
   b'\n'
   b'  async function load() {\n'
   b'    const response = await fetch("/api/items");\n'
   b'    if (!response.ok) throw new Error("API returned " + response.status);\n'
   b'    setItems(await response.json());\n'
   b'  }\n'
   b'\n'
   b'  useEffect(() => {\n'
   b'    load().catch((reason) => setError(reason.message));\n'
   b'  }, []);\n'
   b'\n'
   b'  async function add(event) {\n'
   b'    event.preventDefault();\n'
   b'    setError("");\n'
   b'    try {\n'
   b'      const response = await fetch("/api/items", {\n'
   b'        method: "POST",\n'
   b'        headers: {"content-type": "application/json"},\n'
   b'        body: JSON.stringify({name}),\n'
   b'      });\n'
   b'      if (!response.ok) throw new Error("Could not add item (" + response.status + ")");\n'
   b'      setName("");\n'
   b'      await load();\n'
   b'    } catch (reason) {\n'
   b'      setError(reason.message);\n'
   b'    }\n'
   b'  }\n'
   b'\n'
   b'  return (\n'
   b'    <main style={{fontFamily: "system-ui, sans-serif", maxWidth: 480, margin: "2rem auto"}}>\n'
   b'      <h1>Items</h1>\n'
   b'      <form onSubmit={add}>\n'
   b'        <input value={name} onChange={(event) => setName(event.target.value)} maxLength={100} placeholder="New item" required />\n'
   b'        <button type="submit">Add</button>\n'
   b'      </form>\n'
   b'      {error && <p role="alert">{error}</p>}\n'
   b'      <ul>\n'
   b'        {items.map((item) => <li key={item._id}>{item.name}</li>)}\n'
   b'      </ul>\n'
   b'    </main>\n'
   b'  );\n'
   b'}\n'),
  'compose.yaml':(b'# MongoDB for development, published on this machine only (no authentication).\n'
   b'services:\n'
   b'  mongo:\n'
   b'    image: mongo:7\n'
   b'    ports:\n'
   b'      - "127.0.0.1:27017:27017"\n'
   b'    volumes:\n'
   b'      - mongo-data:/data/db\n'
   b'    security_opt:\n'
   b'      - no-new-privileges:true\n'
   b'    restart: unless-stopped\n'
   b'volumes:\n'
   b'  mongo-data:\n'),
  'README.md':(b'# Managed MERN project\n'
   b'MongoDB, Express, React and Node.js. LINxAI only writes these files: it does not\n'
   b'download packages, pull images or start anything.\n'
   b'\n'
   b'1. Database: `docker compose up -d` starts MongoDB on 127.0.0.1:27017 (development only,\n'
   b'   no authentication), or set MONGODB_URI to your own MongoDB.\n'
   b'2. API: `cd server && npm install && npm start` listens on 127.0.0.1:5000 (env PORT,\n'
   b'   MONGODB_URI). `npm test` checks the routes without a database.\n'
   b'3. Client: `cd client && npm install && npm run dev`, then open http://127.0.0.1:5173;\n'
   b'   requests to /api are forwarded to the API.\n'),
  '.gitignore':(b'node_modules/\n'
   b'dist/\n'
   b'.env\n')}),
}
if action in RECIPES:
    label,recipe,marker_name,runtimes,templates=RECIPES[action]
    root=pathlib.Path(request['workspace']);chain(root,True)
    relative=pathlib.PurePosixPath(params['path'])
    if relative.is_absolute() or any(part in ('','.','..') for part in relative.parts):raise ValueError('Invalid relative project')
    project=root.joinpath(*relative.parts);chain(project.parent)
    if any(b'@PROJECT@' in data for data in templates.values()):
        # A unit file holds the absolute project path: plain characters only, so nothing in it can
        # be read by systemd as a second directive, a specifier or an argument boundary.
        text=str(project)
        if len(text)>240 or not all(c.isascii() and (c.isalnum() or c in '._/-') for c in text) or '%' in text:
            raise ValueError('Project path must use only letters, digits and . _ - / for a unit file')
        templates={name:data.replace(b'@PROJECT@',text.encode()) for name,data in templates.items()}
    existing=project.exists()
    if existing:chain(project,True)
    # Recipe subfolders (MERN since 6 Dec 2026), parents first. Each existing one must be a private,
    # owned, non-symlink directory before any file beneath it is read or written.
    folders=sorted({str(parent) for name in templates for parent in pathlib.PurePosixPath(name).parents if str(parent)!='.'},
                   key=lambda name:name.count('/'))
    for folder in folders:
        if os.path.lexists(project/folder):chain(project/folder,True)
    expected={'schema':1,'recipe':recipe,'runtime':runtimes[0]}
    present=any(os.path.isfile(r) for r in runtimes)
    marker=project/marker_name
    for name,data in templates.items():
        if os.path.lexists(project/name) and read(project/name)!=data:raise ValueError('Existing recipe file differs; no overwrite')
    if os.path.lexists(marker) and json.loads(read(marker)).get('recipe')!=expected['recipe']:raise ValueError('Existing project is not this managed recipe; review')
    before={'project_exists':existing,'parent':chain(project.parent),'managed':os.path.lexists(marker),'recipe':expected,
            'runtime_present':present}
    if mode=='check':print(json.dumps(before));raise SystemExit(0)
    if mode=='apply':
        if not existing:project.mkdir(mode=0o700)
        chain(project,True)
        for folder in folders:
            if not os.path.lexists(project/folder):(project/folder).mkdir(mode=0o700)
            chain(project/folder,True)
        for name,data in templates.items():
            if not os.path.lexists(project/name):atomic(project/name,data,True)
        if not os.path.lexists(marker):atomic(marker,encoded(expected),True)
    elif not os.path.lexists(marker):raise ValueError(label+' project missing')
    for name,data in templates.items():
        if read(project/name)!=data:raise ValueError(label+' project verification failed')
    if json.loads(read(marker))!=expected:raise ValueError(label+' project marker differs')
    print(json.dumps({'verified':True,'project':str(project),'recipe':expected,'created':not existing,'runtime_present':present,
                      'files':sorted(templates)}))
elif action in ('environment.python','project.scaffold'):
    root=pathlib.Path(request['workspace']);chain(root,True)
    relative=pathlib.PurePosixPath(params['path'])
    if relative.is_absolute() or any(part in ('','.','..') for part in relative.parts):raise ValueError('Invalid relative project')
    project=root.joinpath(*relative.parts);chain(project.parent)
    existing=project.exists()
    if existing:chain(project,True)
    marker=project/'.venv'/'.linxai-environment.json'
    expected={'schema':1,'recipe':'python-stdlib-v1','base':os.path.realpath(sys.executable)}
    base_digest=hashlib.sha256(pathlib.Path(expected['base']).read_bytes()).hexdigest()
    expected['interpreter_sha256']=base_digest
    if project.exists() and (project/'.venv').exists():
        chain(project/'.venv',True)
        if json.loads(read(marker))!=expected:raise ValueError('Existing environment is not this managed recipe; review')
        binary=project/'.venv/bin/python'
        info=binary.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1 or hashlib.sha256(binary.read_bytes()).hexdigest()!=base_digest:
            raise ValueError('Existing interpreter identity differs; never execute it for verification')
    elif mode=='verify':raise ValueError('Environment missing')
    if importlib.util.find_spec('venv') is None:raise RuntimeError('OS venv module unavailable')
    templates={'README.md':b'# Managed Python project\nUse .venv/bin/python explicitly. Dependencies are not downloaded.\n',
               'app.py':b'print("Hello from LINxAI")\n',
               'pyproject.toml':b'[project]\nname="linxai-project"\nversion="0.1.0"\nrequires-python=">=3.11"\ndependencies=[]\n'}
    if action=='project.scaffold' and existing:
        for name,data in templates.items():
            path=project/name
            if os.path.lexists(path) and read(path)!=data:raise ValueError('Existing recipe file differs; no overwrite')
    before={'project_exists':existing,'parent':chain(project.parent),'managed_environment':marker.exists(),'recipe':expected}
    if mode=='check':print(json.dumps(before));raise SystemExit(0)
    if mode=='apply' and not marker.exists():
        if not existing:project.mkdir(mode=0o700)
        chain(project,True)
        target=project/'.venv';target.mkdir(mode=0o700)
        fd=os.open(project,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            anchor='/proc/self/fd/'+str(fd)+'/.venv'
            venv.EnvBuilder(with_pip=False,symlinks=False).create(anchor)
            # Restore usable activation paths after fd-anchored generation.
            for name in ('activate','activate.csh','activate.fish','Activate.ps1'):
                path=target/'bin'/name
                if path.exists():
                    info=path.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('Unsafe activation file')
                    data=path.read_bytes().replace(anchor.encode(),str(target).encode())
                    atomic(path,data)
            atomic(marker,encoded(expected),True)
        finally:os.close(fd)
    if action=='project.scaffold':
        templates={'README.md':b'# Managed Python project\nUse .venv/bin/python explicitly. Dependencies are not downloaded.\n',
                   'app.py':b'print("Hello from LINxAI")\n',
                   'pyproject.toml':b'[project]\nname="linxai-project"\nversion="0.1.0"\nrequires-python=">=3.11"\ndependencies=[]\n'}
        for name,data in templates.items():
            path=project/name
            if os.path.lexists(path):
                if read(path)!=data:raise ValueError('Existing project file differs; no overwrite')
            elif mode=='apply':atomic(path,data,True)
            else:raise ValueError('Recipe file missing')
    if json.loads(read(marker))!=expected:raise ValueError('Environment verification failed')
    print(json.dumps({'verified':True,'project':str(project),'recipe':expected,'created':not existing}))
else:
    asset=request['asset'];path=pathlib.Path(asset['path']);chain(path.parent,True)
    lock=os.open(path.parent/(path.name+'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    info=os.fstat(lock)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1 or info.st_mode&0o077:raise PermissionError('Unsafe device lock')
    fcntl.flock(lock,fcntl.LOCK_EX)
    def device():
        value=json.loads(read(path))
        if set(value)!= {'schema','platform','interfaces'} or value['schema']!=1 or value['platform']!='development_file':raise ValueError('Unsupported device schema')
        if set(value['interfaces'])!=set(asset['ports']) or any(type(up) is not bool for up in value['interfaces'].values()):raise ValueError('Invalid configured interfaces')
        return value
    if not path.exists():
        if action!='device.initialize' or mode=='verify':raise ValueError('Configured development device missing')
        if mode=='check':print(json.dumps({'device_absent':True,'parent':chain(path.parent,True)}));raise SystemExit(0)
        atomic(path,encoded({'schema':1,'platform':'development_file','interfaces':{port:False for port in asset['ports']}}),True)
    value=device();current=revision(value)
    if action in ('device.initialize','device.inspect'):
        print(json.dumps({'verified':True,'platform':'development_file','device':value,'revision':current}));raise SystemExit(0)
    transactions=path.parent/(path.name+'.transactions')
    if transactions.exists():chain(transactions,True)
    token=params['transaction_id'];uuid.UUID(token)
    transaction=transactions/(token+'.json')
    if action=='device.interface.set':
        desired=json.loads(json.dumps(value));desired['interfaces'][params['interface']]=params['enabled']
        if mode in ('check','apply') and current!=params['expected_revision']:raise ValueError('Device state changed; inspect and preview again')
        if mode=='check':
            if transaction.exists():raise ValueError('Consumed device transaction ID')
            print(json.dumps({'revision':current,'before':value['interfaces'][params['interface']],'after':params['enabled']}));raise SystemExit(0)
        if mode=='apply':
            if not transactions.exists():transactions.mkdir(mode=0o700)
            prune_transactions(transactions)
            if sum(1 for _ in transactions.iterdir())>=1000:raise ValueError('Transaction retention full; archive before mutation')
            snapshot={'schema':1,'asset':params['asset'],'uid':uid,'prior':value,'after':revision(desired),'created':time.time(),'state':'captured','operation_id':request['operation_id']}
            atomic(transaction,encoded(snapshot),True)
            atomic(path,encoded(desired));value=device();current=revision(value)
        saved=json.loads(read(transaction))
        if value['interfaces'][params['interface']]!=params['enabled'] or current!=saved['after']:raise ValueError('Device postcondition failed')
        restoration={'action':'device.interface.restore','parameters':{'asset':params['asset'],'transaction_id':token,'expected_revision':current}}
        print(json.dumps({'verified':True,'platform':'development_file','revision':current,'restoration':restoration,'diff':{'interface':params['interface'],'from':saved['prior']['interfaces'][params['interface']],'to':params['enabled']}}))
    elif action=='device.interface.restore':
        saved=json.loads(read(transaction))
        if saved['asset']!=params['asset'] or saved['uid']!=uid or time.time()-saved['created']>300:raise ValueError('Restoration scope/expiry mismatch')
        if mode in ('check','apply') and (saved['state']!='captured' or current!=params['expected_revision'] or current!=saved['after']):raise ValueError('Restoration stale, consumed or altered')
        if mode=='check':print(json.dumps({'revision':current,'prior':revision(saved['prior']),'transaction':token}));raise SystemExit(0)
        if mode=='apply':
            atomic(path,encoded(saved['prior']));saved['state']='restored';atomic(transaction,encoded(saved))
        if device()!=saved['prior']:raise ValueError('Restoration postcondition failed')
        print(json.dumps({'verified':True,'platform':'development_file','restored':True,'revision':revision(saved['prior'])}))
    else:raise ValueError('Unsupported workflow action')
'''


def _with_netconf(program):
    """Insert the NETCONF device branch ahead of the development-file device branch."""
    import textwrap
    from ._netconf_program import NETCONF_CODE
    marker = "else:\n    asset=request['asset'];path=pathlib.Path(asset['path'])"
    if program.count(marker) != 1:
        raise RuntimeError("workflow program layout changed")
    branch = "elif request['asset'].get('platform')=='netconf':\n" + textwrap.indent(NETCONF_CODE.strip("\n"), "    ") + "\n"
    return program.replace(marker, branch + marker)


WORKFLOW_PROGRAM = _with_netconf(WORKFLOW_PROGRAM)


def _with_iot(program):
    import textwrap
    from ._iot_program import IOT_CODE
    marker = "elif request['asset'].get('platform')=='netconf':"
    if program.count(marker) != 1:
        raise RuntimeError("workflow program layout changed")
    return program.replace(marker, "elif action.startswith('iot.'):\n" + textwrap.indent(IOT_CODE.strip("\n"), "    ") + "\n" + marker)


WORKFLOW_PROGRAM = _with_iot(WORKFLOW_PROGRAM)


def _with_agentless(program):
    import textwrap
    from ._agentless_program import AGENTLESS_CODE
    marker = "elif action.startswith('iot.'):"
    if program.count(marker) != 1:
        raise RuntimeError("workflow program layout changed")
    from ._windows_program import WINDOWS_CODE
    windows = ("elif action == 'remote.operation' and request['asset'].get('platform') == 'windows_agentless':\n"
               + textwrap.indent(WINDOWS_CODE.strip("\n"), "    ") + "\n")
    linux = "elif action == 'remote.operation':\n" + textwrap.indent(AGENTLESS_CODE.strip("\n"), "    ") + "\n"
    return program.replace(marker, windows + linux + marker)


WORKFLOW_PROGRAM = _with_agentless(WORKFLOW_PROGRAM)
