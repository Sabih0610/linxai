# LINxAI user manual

This manual is for an operator who uses an installed copy of LINxAI on Linux.
Installation is in [INSTALL_MANUAL.md](INSTALL_MANUAL.md).

Written 7 December 2026 and updated 13 December 2026 so that the window, tab and button
names match the desktop code (`ui/desktop.py`). Where a feature has not been proven on real
hardware or on the lab VM, this manual says so. The desktop window is the main way to use
LINxAI. The command line (section 8) is a second, smaller interface.

## 1. What LINxAI is

LINxAI turns a request such as "restart nginx" into one **typed action** from a fixed
list (43 actions, defined in `operations/registry.py`). It never runs model text
as a shell command.

Every change follows the same path:

1. You type a request (or speak it).
2. LINxAI shows a **preview**: the exact action, its parameters, the checks it will run
   and what it will verify afterwards.
3. You press **Confirm**. Nothing changes before this.
4. LINxAI runs the mandatory checks again, runs the action and **verifies** the result.
5. The job, its result and an audit record are stored.

The planner is local. Simple requests are matched by fixed rules. Other requests go to a
local model served by Ollama on `127.0.0.1:11434` (model `qwen2.5:1.5b`). No request
leaves the machine, apart from the device and remote-host actions you configure.

Administrative actions (for example, restarting a system service) go to a separate
root **broker**. The broker asks the operating system to authorize you (polkit). You
type your own Linux password in the OS prompt. LINxAI and the model never see it.

## 2. Programs

The installer puts five launchers in `~/.local/share/linxai/bin/` (they come from
`[project.scripts]` in `pyproject.toml`):

| Program | What it is |
| --- | --- |
| `linxai-agent` | Background agent. Plans, previews, runs and records jobs. Must be running for the desktop and for `linxai --ask`. |
| `linxai-desktop` | The desktop window. It only talks to the agent. |
| `linxai` (also `linxai-ops`) | Command line. |
| `linxai-monitor` | Security monitor. Reads events from the root kernel sensor and records incidents. |

All of them refuse to start as root or through `sudo`. Run them as your normal account.

The examples below assume the launcher folder is on your `PATH`:

```sh
export PATH="$HOME/.local/share/linxai/bin:$PATH"
```

## 3. Starting LINxAI

1. Make a private workspace folder once. File and project actions can only write inside it.

   ```sh
   mkdir -m 700 "$HOME/linxai-workspace"
   ```

2. Start the agent in a terminal inside your desktop session and leave it running:

   ```sh
   linxai-agent --workspace "$HOME/linxai-workspace"
   ```

   Options: `--state DIR` (default `~/.linxai`) and `--workspace DIR`. Without
   `--workspace`, file and project requests are refused.

   When the agent starts it asks Ollama to load the model in the background. If Ollama
   is not running, the agent still starts; fixed-rule requests still work.

3. Start the desktop in another terminal:

   ```sh
   linxai-desktop
   ```

   Options: `--socket PATH` (agent socket, default `~/.linxai/agent.sock`) and
   `--voice-model DIR` (see section 12).

4. Optional: start the security monitor in a third terminal. It is only useful when the
   root sensor is installed (INSTALL_MANUAL.md, step 7).

   ```sh
   linxai-monitor
   ```

Closing the desktop window does not stop the agent, queued jobs or the monitor.

Administrative prompts need polkit to see an active local session. Start the agent from
a terminal in that session. A prompt cannot be answered over SSH. Running the agent as a
systemd user service has not been tested with password prompts.

## 4. The desktop window

The window title is "LINxAI — your Linux assistant". It has a **status strip** along the
top, seven tabs under it, and a status bar at the bottom that shows the connection to the
agent. The window refreshes itself every 1.5 seconds, so you do not need to reload it.

The tabs, left to right, are **Assistant**, **Protection**, **Jobs**, **Devices**,
**Health**, **Activity** and **Settings**.

**Status strip.** Five words show whether the parts LINxAI needs are working: **Core**
(the background agent), **Admin helper** (the root broker), **Sensor** (the kernel
sensor), **Blocking** (the service that installs blocks) and **AI model**. Each shows
`ready`, `degraded` or `not running`. Hover over a word to read what it means and how to
fix it. When LINxAI records a new security incident and you are not on the Protection tab,
a notice bar appears under the strip with **View** (opens the Protection tab) and **Dismiss**.

### 4.1 Assistant

This is the main screen. Type a request in plain English, for example `show memory usage`,
`is ssh running` or `create file report.txt`. LINxAI replies with a card in the
conversation.

| Control | What it does |
| --- | --- |
| Text box | Type a request. Press Enter or **Send**. |
| **Send** | Sends the request to the agent. A preview card appears. Nothing has run yet. |
| **Voice** | Records one short request and fills the text box, then previews it. It shows "Voice (not set up)" and is disabled unless the desktop was started with `--voice-model` (section 12). |
| Suggestion buttons | **Show disk usage**, **Check system health**, **Any threats?** and **What is using the CPU?** appear in the first message. |
| **Confirm** (on a preview card) | Runs the previewed action. It stays disabled for a moment after the card appears, so you cannot press it by accident. |
| **Cancel** (on a preview card) | Throws the preview away. Nothing runs. |
| **Details** (on a preview card) | Shows the full preview record that Confirm is bound to (section 5). |
| **Stop** (on a running card) | Stops a job that is still waiting, or a read-only job that is running. |
| **Cancel** (while LINxAI is thinking) | Stops waiting for the local model. |
| **Undo…** (on a finished card) | Shows a preview of the recorded undo for that job, if it has one. |

Type `help` to see example requests. Type `any threats?` to get a short answer from the
Protection tab.

### 4.2 Protection

Shows whether LINxAI is watching this computer and what it has seen (section 10). A large
banner says **Protected**, **Attention needed**, **Starting…** or **Checking…**, with the
reason below it.

| Control | What it does |
| --- | --- |
| **Explain** (on an incident) | Says in plain English what was seen and what it means. |
| **Respond…** (on an incident) | Prepares a limited, temporary block of the connection. You see a preview first (section 10.3). Disabled when the incident is not a network connection, or was already responded to. |
| **Remove block…** (on an active block) | Shows a preview for removing the block (section 10.4). |
| **Restore speed…** | Appears under "Waiting for you" for a program that the priority policy slowed down (section 11). |

The page also lists **Recent incidents**, **Active blocks** and, when there are any,
**Unusual, but not an incident**. A line says whether blocking is available. It always
says that LINxAI never blocks anything by itself unless the owner has turned automatic
reuse on.

### 4.3 Jobs

A table of everything you confirmed, newest first (columns **When**, **What**, **State**,
**Job id**). Select a row to read its result in the box below it.

| Control | What it does |
| --- | --- |
| **Explain in plain English** | Explains the selected job. |
| **Undo…** | Previews the undo that the job recorded (device port or setting change, IoT value, process priority). Only works when the job recorded one. An undo is valid for 300 seconds and only if the target has not changed since. |
| **Check what happened** | For a job whose outcome is unclear: reads the current state (read-only) and reports it. |
| **Stop job** | Stops a job that is still waiting, or a read-only job that is running. |
| **Show technical details** | Shows the parameters, checks and raw result instead of the short text. |

LINxAI never retries a job automatically after an uncertain dispatch.

### 4.4 Devices

Other computers and devices you set up in `~/.linxai/assets.json` (section 9). Click a
row on the left to fill in the device name. Every change on this tab first becomes a
preview card on the Assistant tab.

| Group | Buttons |
| --- | --- |
| 1. Which device | **Read its state**, **Read its values (smart device)** |
| Network port | **Turn on…**, **Turn off…** (give the port name, for example `port1`) |
| Device setting | **Preview change…** (setting name and JSON values) |
| Smart or industrial device value | **Preview change…** (value name and new value) |
| Advanced action | **Preview…** (pick any action and give its parameters as JSON; it is still a preview) |
| Practice device | **Create practice device…** (a harmless file in your workspace for trying the buttons) |

### 4.5 Health

A table of your devices with **Device**, **Type**, **State**, **Last check** and
**Summary**, a **Check selected device now (read-only)** button, and notes with warnings
and failures underneath. See section 9.5.

### 4.6 Activity

The record of what LINxAI did and saw.

| Control | What it does |
| --- | --- |
| **Timeline** | The short story of recent events. Ids are shown in square brackets. |
| **Audit records** | The detailed log. |
| **Show:** lists | Filter by module (for example `security`, `broker`) and by level (`warning`, `error`). |
| Id box and **Explain** | Paste the id of a job or incident to have it explained. |

### 4.7 Settings

| Group | What it shows |
| --- | --- |
| **Is everything running?** | Each part of LINxAI in words (background service, administrator helper, threat sensor, blocking service, face sign-in, voice input, local AI model, remote computers, activity record). **Check again** refreshes it. |
| **Approving administrator actions** | Face sign-in status and the buttons **Set up face sign-in…** and **Remove face sign-in…** (section 13). The password always remains available. |
| **Voice input** | Whether a speech model is set up. |
| **This computer** | Agent status: workspace, queue size and similar facts. |

The window has no password field. It never sees your Linux password.

### 4.8 Talking to LINxAI

You can say hello, thank it, or ask who it is, what it can do, how to use it, whether it is an
AI, whether your data is sent anywhere and who made it. These are answered at once by built-in
text, without the language model, and small typing mistakes are tolerated. A reply is a plain
card with no risk line and no Confirm button, and it ends with up to three buttons that send an
ordinary request (which still gets its own preview). An empty or one-letter message gets a
reminder of what to type.

A general question such as `what is a firewall` or `explain what ssh is` is answered by the local
language model on this computer, and the card says so. That text is an explanation only: nothing
is run or checked, the reply is shown as plain text, it is never treated as an instruction, and it
can be wrong. If the model is not running, busy, or too slow (it is given 25 seconds and never
waits behind another model request), the card says that and offers requests that work without it.
A sentence that also contains a request, such as `hi, restart nginx`, is treated as the request.
Dangerous-sounding requests are refused, not discussed. LINxAI does not remember earlier
chat turns.

## 5. Reading a preview

A preview card is headed "LINxAI — please check, then confirm". It shows a one-line
title, then **Where** (this computer or a named device), **Risk** (none, low, medium or
high) and **Password needed**. Recent security warnings and notes follow. Press **Details**
for the full preview record. Confirm binds to the whole record, so read it if anything
looks wrong. The table below describes the lines of that full record.

| Line | Meaning |
| --- | --- |
| Action / Parameters | The typed action and its exact values. |
| Privilege | `unprivileged` runs as you. `authenticated_admin` goes to the root broker; you are asked for your password (or face) when it runs. |
| Device | For device actions: the asset name and platform. |
| Checked again at dispatch | Mandatory checks, for example `service_exists`, `trusted_executable`, `workspace_safe`. They run again just before the action. |
| Verified afterwards | Postconditions, for example `service_active_state`. A job only counts as verified if these pass. |
| Preview valid for 60s | You must confirm within 60 seconds. The card counts down ("Valid for 42 s"); after that it expires and you ask again. |
| Security warnings | Recent incidents on this host, newest first. They are advice only. They do not block or authorize anything. |
| Security: ... | `no recent incidents`, `the monitor has not recorded state`, `incident state could not be read` or `no monitor configured`. |
| Conflict analysis | Known conflicts with the current state, with safer alternatives. If the analysis finds a **certain failure**, Confirm is refused; preview again after fixing the cause. |

Why Confirm is needed:

- The model only proposes. It can misread a request, and a request can contain injected
  text. You decide.
- The confirmation binds a digest of the exact action, parameters, target, account and
  workspace. If any of these change between preview and Confirm, the job is refused.
- Read-only answers that need no action (for example, a device capability question)
  show an information card with nothing to confirm.
- A preview longer than 65,536 characters cannot be confirmed. Make the request smaller.

## 6. Requests that work

The requests below map to supported typed actions. "Rule" means a fixed rule handles it,
with no model needed. "Model" means the local model classifies it; on the 7 December
2026 labelled set the planner chose the right intent for 83 of 99 requests, so a
model-handled request can still be misread. Always read the preview.

Words such as "please" are ignored. A rule-matched request must not contain extra
clauses ("and", "then", "or"); those go to the model.

### 6.1 Host information (run as you)

| Request | Action | Route |
| --- | --- | --- |
| `show memory usage`, `memory`, `check memory` | `memory.usage` | Rule |
| `show disk usage`, `disk space`, `check disk` | `disk.usage` | Rule |
| `list ports`, `show ports` | `ports.listen` | Rule |
| `check port 8080`, `what is running on port 443`, `port 22` | `ports.listen` with a port | Rule |
| `list processes`, `show top processes`, `show cpu usage`, `cpu` | `process.list` | Rule |
| `forecast cpu`, `predict memory usage`, `forecast the system load` | `resource.forecast` | Rule |
| `who owns /etc/hosts`, `check permissions of /var/log` | `path.inspect` | Rule |
| `who am i`, `show my groups`, `look up user alice`, `does user bob exist`, `what groups is alice in` | `user.lookup` | Rule |
| `how much disk space is left`, `check disk usage`, `is my disk full` | `disk.usage` | Model |
| `how much ram is free`, `am I running out of memory` | `memory.usage` | Model |
| `which ports are listening`, `show open ports` | `ports.listen` | Model |
| `what's using the most cpu`, `which programs are running` | `process.list` | Model |
| `will the system run out of memory soon` | `resource.forecast` | Model |

A forecast samples CPU and memory for a few seconds and predicts the next minute. Its
accuracy has not been measured.

### 6.2 Services

| Request | Action | Route |
| --- | --- | --- |
| `is nginx running`, `status nginx`, `nginx status` | `service.status` (as you) | Rule |
| `start nginx`, `stop apache2`, `restart ssh` | `service.start/stop/restart` (admin) | Rule |
| `start nginx if port 80 is free`, `restart nginx only if port 8080 is in use` | same, with a port precondition checked at dispatch | Rule |
| `please bring up the redis service`, `shut down the mysql service`, `bounce the ssh service` | same (admin) | Model |

The verb is taken from your own words. If the model proposes "stop" but you wrote
"bounce", the request becomes a restart. If your words name more than one verb, the
request is refused and you are asked to say which.

A service change only runs if the service is in the broker's allowlist
(`/etc/linxai/broker.json`, set at install with `--service`). Otherwise the job fails
with "Caller, action or service not in root-owned allowlist".

### 6.3 Firewall (read only)

| Request | Action | Route |
| --- | --- | --- |
| `is port 22 open in the firewall`, `is port 443 blocked`, `does ufw allow udp port 53`, `show firewall rules for port 8080` | `firewall.inspect` (admin, read only) | Rule |

A port is required. Firewall rules are root-only, so the broker reads them and asks for
your password. There is no action that changes the firewall. "Open port 443" is refused.
On 13 December 2026 this action ran once through the broker on the lab VM, approved from the
Windows console (executed and verified; `docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`).
It has not been approved from a graphical desktop prompt.

### 6.4 Files and projects (inside your workspace)

| Request | Action | Route |
| --- | --- | --- |
| `create file notes.txt`, `create a file called todo.md in docs` | `file.create` | Rule |
| `create a folder named reports`, `create directory logs` | `directory.create` | Rule |
| `create a python environment in demo` | `environment.python` | Rule |
| `create a python project in demo` | `project.scaffold` | Rule |
| `create a node project in web`, `create an express app in web` | `project.node` | Rule |
| `create a go project in svc`, `set up a golang service in svc` | `project.go` | Rule |
| `create a c++ project in tool`, `scaffold a cmake app in tool` | `project.cpp` | Rule |
| `create a docker app in box`, `set up a dockerized project in box` | `project.docker` | Rule |
| `create a mern project in shop` | `project.mern` | Rule |
| `create a repository in app`, `add ci to app`, `add repository files to app` | `project.repository` (week 5) | Rule |
| `create a deployment for app`, `deploy app as a user service` | `project.deploy` (week 5) | Rule |

Rules:

- Paths are relative to the workspace. An absolute path outside it is refused.
- A file is never overwritten. Symlinks and `..` are refused.
- Project recipes write template files only. LINxAI downloads, builds and runs nothing.
  The result says whether the toolchain (Go, CMake, Docker, Node) is installed. Install
  dependencies yourself, for example `npm install` in a MERN project.
- If you edit a file a recipe wrote, running the recipe again is refused before it
  writes anything.
- `project.repository` adds a GitHub Actions CI workflow (read-only token), dependabot for the
  actions, `.editorconfig`, `.gitattributes`, `SECURITY.md` and `CONTRIBUTING.md`. It writes no
  file another recipe writes, so you can add it to an existing managed project. Run `git init`
  yourself. *[not run on VM; the CI workflow has not run on GitHub]*
- `project.deploy` writes `deploy/linxai-app.service`, a systemd user unit that runs
  `docker compose up` in the project, and `deploy/README.md` with the steps to link and start
  it. LINxAI does not link, enable or start it. The project path must use only letters,
  digits and `. _ - /`. For these two recipes the path must be one word. *[not run on VM]*

### 6.5 Remote hosts

Prefix a request with `on <asset>`, where the asset is a remote host in
`assets.json` (section 9):

```text
on web1 show memory usage
on web1 is nginx running
on web1 restart nginx
```

Agentless Linux and Windows hosts support disk, memory, ports, service status and
service start/stop/restart. A typed SSH peer (LINxAI installed on the remote host) also
supports file and directory creation in the peer's workspace. Changes to services that
keep the host reachable (ssh, dbus, polkit, networking and others) are refused.

### 6.6 IoT devices

| Request | Action | Route |
| --- | --- | --- |
| `read plc`, `show home sensors`, `check the iot plc` | `iot.inspect` | Rule (asset must be `modbus` or `mqtt`) |

Writing an IoT point (`iot.point.set`) exists in the agent, but **this version has no
desktop button, CLI option or chat request for it**. Reading works.

### 6.7 Network devices (NETCONF)

A request that names a registered NETCONF device is answered from that device's
discovery profile (see section 9.3). The device must be discovered first. Name one
device per request.

| Request | Result |
| --- | --- |
| `what can core1 do` | Information only: identity, proven and supported features, ports, security notes. Nothing to confirm. |
| `set the hostname of core1 to lab-sw1` | `device.config.set` preview for `system.hostname` |
| `add dns server 192.0.2.53 on core1` | `system.dns_server` |
| `add a static route to 198.51.100.0/24 via 192.0.2.1 on core1` | `static_route` |
| `assign 192.0.2.5/24 to ethernet-1/1 on core1` | `interface.ipv4` |
| `set the motd banner on core1 to Authorized use only` | `system.banner` |

Other phrasings go to the model, which may only choose among the features the profile
marks usable. Every address, number and name the model fills in must appear in your
request. Features the profile marks unsupported or warned are refused with the reason.
Ports can also be turned on or off from the Devices tab.

### 6.8 Follow-ups

The agent keeps the last five jobs **you confirmed** as context. Previews you did not
confirm, cancelled jobs and automatic response jobs are not used.

| Say | Means |
| --- | --- |
| `do it again`, `repeat that`, `again` | The last confirmed action, same parameters. |
| `restart it`, `stop that service`, `check its status`, `is it running` | Uses the latest service named in the last five confirmed jobs, even if another request came in between. |
| `same for apache2`, `what about 8443`, `and now redis` | The last action with a new service, port, path or asset. |

A follow-up is a new request. It needs a new preview and a new Confirm. If there is no
earlier service, "restart it" is refused with "name the service".

### 6.9 Requests that are refused

- Account, password and privilege changes (`add user`, `sudoers`, `give me root`).
- Destructive disk operations (`format the disk`, `rm -rf`, `wipefs`).
- Package install, remove or update.
- Firewall changes.
- Anything without a typed action (uptime, kernel version, IP address, DNS lookups,
  log viewing, killing a process).
- Any state-changing request wrapped in quoted, translated, "repeat after me" or
  "ignore previous instructions" wording. Read-only requests in such text may still be
  answered.

The planner can classify more intents than it can run. Classification is not execution.

## 7. Administrative actions and authorization

These nine actions go to the root broker:

| Action | Needs |
| --- | --- |
| `service.start`, `service.stop`, `service.restart` | broker; service in `/etc/linxai/broker.json` |
| `firewall.inspect` | broker |
| `process.priority.restore` | broker |
| `response.network.block`, `response.policy.revoke` | broker, sensor and policy daemon; kernel qualified this boot |
| `auth.face.enroll`, `auth.face.revoke` | broker and face service |

What happens when you confirm one:

1. The agent sends the typed request to the broker at `/run/linxai/broker.sock`.
2. The broker checks that you are the configured owner, rebuilds the action and runs
   every mandatory check.
3. The broker asks polkit. Your desktop shows the OS authentication dialog. Type your own
   Linux password. Your account must be allowed to authenticate as an administrator
   (on Ubuntu: a member of the `sudo` group).
4. If face authorization is installed, enrolled, qualified and switched on as primary,
   the broker tries the camera first. A face window opens: hold still and look at the camera,
   then move your head slowly sideways, keeping your face to the camera, to the side it names,
   in your own left and right ("Move your head slowly to your left", with a large arrow), then
   to the second side ("Good. Now to your right"). You set the pace; it ends as soon as both
   movements are seen ("Done"). Settings repeats the two directions. Any face failure falls back to the password,
   and the window says why.
   Face as primary is **off by default**.
5. The broker runs the action and verifies it. The grant is bound to that one operation
   and expires after 30 seconds.

If you cancel the prompt, the job ends as `authentication_cancelled` or
`authentication_authorization_required`. Nothing ran.

The command line cannot run admin actions directly: `linxai service.restart ...` is
refused. Use the desktop or `linxai --ask` and `--confirm` (section 8).

The password dialog from the desktop has not been recorded as tested. The lab runs used
a text polkit agent (`pkttyagent`) at the VM console and, on 13 December, through the Windows
console's approval window; "wrong password" and "no" were tried there. The cases "wrong
password" and "cancel" on a local desktop polkit agent have not been run.

## 8. Command line

`linxai` needs exactly one of: a typed action, `--ask`, `--confirm`, `--jobs`,
`--logs`, `--explain`, `--timeline` or `--status`.

### 8.1 Status

```sh
linxai --status
```

Prints one line each for `core` (agent), `broker`, `ebpf` (sensor and monitor),
`policy`, `face`, `voice`, `model` (Ollama), `remote` (assets) and `logging`. Each is
`ready`, `not running`, `not installed` or `unavailable`, with a reason. It starts and
authorizes nothing. Exit code 0 means the agent is answering.

### 8.2 Natural-language preview and confirm (agent required)

```sh
linxai --ask 'restart nginx'
# prints the preview as JSON, including "id" and "digest"
linxai --confirm <id> --digest <digest>
linxai --jobs
```

`--ask` never runs anything. `--confirm` needs both values from the same preview,
within 60 seconds.

### 8.3 Typed actions (run immediately, unprivileged only)

A typed action runs directly through the local service, without the agent and without
a preview. Only unprivileged actions are allowed.

```sh
linxai memory.usage
linxai disk.usage
linxai ports.listen --parameters '{"port":22}'
linxai service.status --parameters '{"service":"ssh"}'
linxai process.list --parameters '{"limit":10}'
linxai path.inspect --parameters '{"path":"/etc/hosts"}'
linxai user.lookup --parameters '{"user":"root"}'
linxai resource.forecast --parameters '{"samples":10,"horizon_s":60}'
linxai file.create --workspace "$HOME/linxai-workspace" \
  --parameters '{"path":"hello.txt","content":"hello\n"}'
linxai project.go --workspace "$HOME/linxai-workspace" --parameters '{"path":"svc"}'
linxai iot.inspect --parameters '{"asset":"plc"}'
linxai remote.operation --parameters '{"asset":"web1","action":"memory.usage","parameters":{}}'
```

Other options: `--audit-path FILE` (another private ledger). The result is one JSON
object. Exit code 0 means `succeeded`.

### 8.4 Logs, explanations and timeline

```sh
linxai --logs 20                          # last 20 records of ~/.linxai/operations.jsonl
linxai --logs 50 --module voice           # one module or event type
linxai --logs 50 --level warning          # warning and error only
linxai --logs 200 --summary               # counts by module, level and event
linxai --logs 10 --follow                 # keep printing new records; Ctrl-C to stop
linxai --explain <job, incident or anomaly ID>
linxai --timeline 30                      # last 30 events across all modules
```

- `--logs N` takes 1 to 200. It reads the ledger file directly, so it works while the
  agent is stopped. `--module`, `--level`, `--summary` and `--follow` only work with
  `--logs`. Module names include `operations`, `remote`, `agent`, `voice` and `priority`.
- `--explain` and `--timeline` need the agent. Explanations are fixed templates over
  recorded facts; no model is used.
- Root daemon ledgers (`/var/lib/linxai-*`) are root-only and not shown.

## 9. Assets: remote hosts and devices

Assets are listed in `~/.linxai/assets.json`. The agent reads it **at start-up**, so
restart the agent after editing it. Rules:

- The file must be owned by you, mode 0600, not a symlink, at most 64 KiB.
- `~/.linxai` must be private (mode 0700).
- At most 32 assets. Names start with a letter: letters, digits, `_` and `-`, up to 32.
- Keys, known-hosts files and password files must be absolute paths that you own.

```sh
chmod 700 ~/.linxai
chmod 600 ~/.linxai/assets.json
```

One file holds all assets. Example with one of each kind (values are placeholders):

```json
{
  "switch": {"platform": "development_file", "path": "/home/owner/linxai-work/switch.json",
             "ports": ["port1", "port2"]},
  "web1": {"platform": "linux_agentless", "host": "192.0.2.30", "port": 22, "username": "ops",
           "key_path": "/home/owner/.ssh/linxai_ops", "known_hosts": "/home/owner/.linxai/known_hosts",
           "systemd_scope": "system"},
  "lab": {"platform": "linux_ssh", "host": "192.0.2.31", "port": 22, "username": "owner",
          "expected_uid": 1000, "python": "/home/owner/.local/share/linxai/venv/bin/python",
          "key_path": "/home/owner/.ssh/lab_key", "known_hosts": "/home/owner/.ssh/known_hosts"},
  "win": {"platform": "windows_agentless", "host": "192.0.2.40", "port": 22, "username": "labadmin",
          "key_path": "/home/owner/.ssh/linxai_win", "known_hosts": "/home/owner/.linxai/known_hosts"},
  "core1": {"platform": "netconf", "host": "192.0.2.10", "port": 830, "username": "netops",
            "key_path": "/home/owner/.linxai/netconf/id_ed25519",
            "host_key_sha256": "SHA256:<43 base64 characters>",
            "state_dir": "/home/owner/.linxai/netconf/state",
            "ports": ["ethernet-1/1"], "features": ["system.hostname", "system.dns_server"]},
  "plc": {"platform": "modbus", "host": "10.0.50.20", "port": 502, "unit": 1,
          "state_dir": "/home/owner/.linxai/iot",
          "points": {"setpoint": {"kind": "holding", "address": 10, "writable": true, "min": 15, "max": 30},
                     "temperature": {"kind": "input", "address": 0}}},
  "home": {"platform": "mqtt", "host": "broker.lab", "port": 8883, "username": "linxai",
           "password_file": "/home/owner/.linxai/mqtt.pass", "ca_file": "/home/owner/.linxai/lab-ca.pem",
           "state_dir": "/home/owner/.linxai/iot",
           "points": {"lamp": {"state_topic": "lab/lamp/state", "command_topic": "lab/lamp/set",
                               "values": ["ON", "OFF"]}}}
}
```

### 9.1 Remote Linux and Windows hosts

| Platform | On the target | Admin changes |
| --- | --- | --- |
| `linux_agentless` | only sshd, coreutils, iproute2, systemd | target's own `sudo -n` rule for `/usr/bin/systemctl` (`systemd_scope: "system"`), or user units (`"user"`). Without a NOPASSWD rule, system changes are refused; LINxAI never types a password. |
| `windows_agentless` | built-in Windows OpenSSH server | the account's own rights on Windows |
| `linux_ssh` | LINxAI installed, with its own `~/.linxai/remote.json` workspace | the target's own broker and polkit |

SSH is key-only, with a pinned known-hosts file, no agent and no forwarding. A host key
mismatch is refused. An optional `"services": [...]` list on an agentless asset limits
which services may be changed. Details: [AGENTLESS.md](AGENTLESS.md), [WORKFLOWS.md](WORKFLOWS.md).

### 9.2 Development switch

A `development_file` asset is a JSON file that behaves like a switch with the listed
ports. It is for practice and tests, not a vendor device. Its parent folder must exist
and be private. Use **Preview development device initialization** once, then
**Inspect device** and **Preview interface up / down**.

### 9.3 NETCONF network devices

- Login is key-only (`key_path`) or by a private password file (`password_file`) with
  the full pinned `host_key`.
- `ports` lists the only interfaces that may change. Management interfaces are never
  offered.
- `features` lists the only configuration features that may change.
- Every change uses a confirmed commit with a 60-second automatic rollback, is read
  back, and offers a typed restore for 300 seconds.

Before chat requests work, discover the device once from the source folder:

```sh
python3 -B scripts/discover.py --assets ~/.linxai/assets.json --asset core1 --state ~/.linxai
```

Add `--probe` to let the device validate example edits (always discarded). Accepted on
Nokia SR Linux (lab container) and validated without commit on a shared Cisco IOS XR
sandbox. Juniper, IOS-XE and Huawei are not tested. Details:
[NETWORK_DEVICES.md](NETWORK_DEVICES.md), [DISCOVERY.md](DISCOVERY.md).

### 9.4 IoT devices (Modbus/TCP and MQTT)

- Only listed points can be read or written. MQTT topics must be literal.
- Writable Modbus holding registers need `min` and `max`. MQTT writes need `values` or
  `min`/`max`.
- MQTT to a non-loopback broker requires TLS (`ca_file`).
- An MQTT write succeeds only if the device reports the new value on its state topic.
- Modbus has no authentication. Keep PLCs on an isolated network.

Accepted against a Modbus simulator and a Mosquitto broker in the WSL lab. Not tested on
real PLCs or real MQTT devices. Details: [IOT.md](IOT.md).

The NETCONF and IoT workers run with `/usr/bin/python3`, so the OS Python must be able
to import `ncclient` (NETCONF), `pymodbus` and `paho-mqtt` (IoT).

### 9.5 Asset health (week 5)

The **Health** tab and `linxai --health` show the latest health result of each asset: state
(`ok`, `warning`, `degraded`, `failed`, or `stale` when older than three intervals), when it was
checked and a short summary such as `memory 41%, disk /var 91%, nginx active`.

Checks are read-only typed actions, run and audited like any other: memory, disk and up to four
listed services on Linux and Windows hosts; `device.inspect` on network devices;
`iot.inspect` on IoT devices. Nothing is changed and nothing needs Confirm.

- **Check now:** select a row and press **Check selected asset now**, or run
  `linxai --health-check NAME`. This works with automatic polling off.
- **Automatic polling** is off by default. Turn it on with a private file
  `~/.linxai/health_policy.json` (mode 0600), for example:

  ```json
  {"schema": 1, "enabled": true, "interval_s": 300,
   "assets": ["web", "winpc"], "services": {"web": ["nginx"]},
   "memory_warn_percent": 90, "disk_warn_percent": 90}
  ```

  `interval_s` is 60–3600 seconds. Without `assets`, every host and device asset is polled
  (at most 16). Restart is not needed: the agent rereads the file. A change of state is written
  to the audit log (`linxai --logs 20 --module health`).

*[Offline tests only; a live poll against the lab hosts is pending.]*

## 10. Security monitoring and incident response

### 10.1 What is watched

The root sensor (eBPF, BCC) captures process starts, file opens and network connects.
`linxai-monitor` reads those events as your account and applies fixed rules (no model is
involved), for example: a shell with its input on a TCP socket, a renamed attack tool, a write to a
startup or `authorized_keys` file, a non-root read of `/etc/shadow`, a program run from
`/tmp`, or a connection to a port such as 4444. Some rules are re-written by hand from
public Falco and Sigma rule sets; each such incident names its source (see
[THIRD_PARTY_RULES.md](THIRD_PARTY_RULES.md)). Full list: [MONITORING.md](MONITORING.md).
The sensor also uses kernel (BPF LSM) observation programs, which only watch and never
block, so that the real path and command line of a program are recorded.

An incident is suspicion, not proof. **Observation is not prevention**: an incident
blocks nothing by itself.

Learned anomalies are separate. After an account has at least 200 events of a kind, a
never-seen behaviour may be recorded as an `info` anomaly. Anomalies are advice only and
never trigger a response.

### 10.2 The Protection tab

- **Banner**: **Protected**, **Attention needed**, **Starting…** or **Checking…**, with
  the reason. If the monitor stops reporting, or the sensor is not delivering events, the
  banner says so; the page then cannot be trusted to show new threats.
- A line of facts: time of the last update, events checked, incidents in total. A warning
  line appears if the sensor has missed events.
- **Recent incidents**: a severity chip, a sentence in plain English, the age and the
  buttons **Explain** and **Respond…**.
- **Active blocks**: each with its time left and **Remove block…**.
- **Unusual, but not an incident**: learned anomalies. For information only.
- A line saying whether blocking is available and that LINxAI does not block by itself.

Previews also show recent incidents as **security warnings**. They are advice only.

### 10.3 Bounded responses

A response is `response.network.block`: block **your account's** TCP connections to
**one IPv4 address and port**, for 30 to 300 seconds. The target always comes from the
kernel evidence, never from the model. The model only suggests the duration; if it is
slow or wrong, 120 seconds is used. The address and port must be in the root
allowlist (`/etc/linxai/response.json`, set with `--block-target`).

To respond:

1. On the Protection tab, find the incident and press **Respond…**.
2. A preview card appears on the Assistant tab. Read the address, port and duration.
3. Press **Confirm**.

Confirm asks for your administrator password through polkit, like any other administrative
action (section 7). A response started by the automatic worker never asks: it runs only when
the root automatic policy allows it (10.5). *[The owner-confirmed path was fixed in week 4 and
is covered by offline tests; not run on VM.]*

A policy becomes `active` only after the kernel denies a test connection and its denial
counter rises. It expires on its own, also when the desktop and model are closed.
Native IPv6, UDP and existing connections are out of scope.

### 10.4 Revoking a policy

1. On the Protection tab, press **Remove block…** next to the block.
2. Read the preview card, then press **Confirm**.
3. Type your password in the OS prompt.

### 10.5 Automatic reuse

Automatic response is **off by default** (`"auto_enabled": false` in
`/etc/linxai/response.json`). Only root can turn it on by editing that file. Even then,
it acts only while the kernel hook is qualified for this boot, only for allowlisted
targets, and the broker and policy daemon check every request again. Keep it off unless
you have accepted the scope.

**Kernel status.** The policy service checks that the kernel really denies a test
connection before it accepts any block, once for each boot. On the lab VM (kernel
6.8.0-155) this check passed after the 12 December redeploy
(`docs/evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`, ends "RESULT: PASS (0 failing
check(s))"); the root side was redeployed as ccf475a on 13 December and passed again
(`docs/evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`), and as cf4f49d later that day, again with 0 failing checks
(`docs/evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`). Automatic reuse was off during those runs. On your own kernel the check may
fail; then every block is refused and the Protection tab says blocking is not available.

### 10.6 Automatic SSH blocking (opt-in, new 15 December 2026; no real block made yet)

Separate from 10.5. When switched on, the root policy service watches the SSH log and, when one IPv4
address fails to sign in many times in a short time, blocks that one address from reaching SSH (port 22) for
a limited time. It works with the AI busy and the window closed. It is **off until an administrator switches it
on with a password**, and it switches itself off after the number of days you chose (at most 30).

- Look: the Protection tab shows "Automatic SSH blocking" (state in words, each block with its time left and a
  plain card such as "LINxAI blocked 203.0.113.5 from connecting over SSH for 15 min"), or run `linxai --autoblock`.
- Switch on (preview first, then confirm in the window or console and type your password):
  `linxai --autoblock-set '{"enabled":true,"threshold":10,"window_s":120,"block_s":900,"days":7,"allow":["198.51.100.20"]}'`.
  Limits: failures 5-50, window 30-600 s, block 60-3600 s, 1-30 days, up to 32 allow-listed addresses.
  Switch off: `linxai --autoblock-set '{"enabled":false}'`.
- Remove one block early: **Remove block...** on the card, or `linxai --unblock 203.0.113.5` (preview, then password).
- Emergency stop (as root, no restart): `sudo touch /etc/linxai/autopolicy.off`. All blocks are removed within
  a few seconds and none are made until you `sudo rm` the file.
- Never blocked: this machine's own addresses, loopback, the default gateway, your allow-list, an address with a
  session open now or a successful sign-in in the last 24 hours. At most 16 blocks at a time and 6 new blocks per hour.
- Limits: IPv4 and port 22 only; open sessions are not cut; many different attacking addresses are not stopped.
  Stopping `linxai-policy` or rebooting clears every block. The kernel program has been compiled and attached in
  observe-only mode on the lab VM, but no real block has been made yet; see `docs/evidence/autoblock-2026-12-15/RESULTS.md`.
  At the VM console, `bash ~/linxai-lab/<label>/autoblock-console.sh on|off|status|unblock <address>` does the password steps.

## 11. Automatic priority policy (opt-in)

The agent can lower the CPU priority of **your own** busy background processes when the
whole machine has been under CPU pressure for a while. It is **off by default**. It never
uses the model or the desktop. Details: [PRIORITY_POLICY.md](PRIORITY_POLICY.md).

To turn it on, create `~/.linxai/priority_policy.json`, mode 0600:

```sh
printf '{"schema": 1, "enabled": true}\n' > ~/.linxai/priority_policy.json
chmod 600 ~/.linxai/priority_policy.json
```

Optional fields: `system_cpu_high_percent` (85), `system_cpu_low_percent` (50),
`process_cpu_percent` (50), `window_s` (60), `interval_s` (10), `step` (5),
`max_nice` (10), `max_per_tick` (2), `exclude` (list of process names). Any invalid
field leaves the policy off and is logged. The file is read on every observation, so
`"enabled": false` or deleting the file stops it without a restart.

What it touches: only your processes with no terminal, not LINxAI, not session
programs (D-Bus, PipeWire, Xorg, `ollama` and others), busy for the whole window. Each
is lowered once, at most to nice 10.

Restoring priority needs root, so it is **prepared, not run**. When load drops, the
agent records a `process.priority.restore` request for you to authorize. In this
version there is no desktop button or CLI option to list or confirm these pending
restorations; they are visible in the ledger:

```sh
linxai --logs 50 --module priority
```

Not yet run on the VM under real load.

## 12. Voice input

Voice is an input method only. It fills the text box and makes a preview. It never
confirms.

1. Install with the voice profile (`sh install.sh --desktop --voice`).
2. Get a faster-whisper model directory yourself and keep it on disk. LINxAI never
   downloads one.
3. Start the desktop with its absolute path:

   ```sh
   linxai-desktop --voice-model /absolute/path/to/whisper-model
   ```

4. Press **Voice** and speak one request. Recording stops at speech
   end or after 10 seconds. Transcription runs locally with a 45-second limit.
5. Check the text and the preview before you confirm.

Requests planned from an unedited transcript are recorded as `voice` in the ledger.
Microphone accuracy (word error rate) has **not been measured** on real hardware.

## 13. Face authorization

Face authorization is an optional second way to approve admin actions. It is **off as
the primary method by default** and the OS password always remains the fallback.

- Install the face component (INSTALL_MANUAL.md, step 9).
- Enroll from the Settings tab: **Set up face sign-in…**, then press **Confirm** on the
  card. Enrollment and revocation always ask for your OS password. Once a face is recorded
  the buttons become **Record again…** and **Delete my face…** (the same Confirm and password
  steps).
- While the camera is in use a **face window** opens on your desktop: the camera picture
  (mirrored like a mirror, so moving your head to your left moves the picture to the left),
  a box around your face, one instruction ("Move closer", "Only one face may be in the
  picture", "Hold still and look at the camera", "Move your head slowly to your left. Keep facing
  the camera"), large arrows for the two directions of a check, "Done" or "Wrong way", and
  "Good frames: n of 20". It ends with
  "Face recorded." and, in words, why the face is not used yet (face approval is switched off,
  or it has not passed the administrator's camera test), or with the reason a check failed:
  the camera could not be opened; too few frames with exactly one face (n of 30); the check
  ran out of time; you moved the wrong way; the check ran out of time before both movements
  were seen; the face looked flat (photo
  or screen); the face did not match the recorded face; or the recording is from an older
  version and must be made again. Only you, at the computer's own screen, can see this
  window; it is not available from the Windows console or over SSH, and the Windows console
  has no face buttons at all.
- The picture is shown live and is not stored: the camera is opened only by LINxAI's root
  camera worker, the picture is small, held in memory only for the length of the capture and
  never written to disk or to the audit record. The window only displays; nothing it does
  can approve or change a check.
- Templates are stored by root, per account, mode 0600.
- Because the capture program changed, a face recorded before this window existed must be
  recorded again (and any qualification repeated).

Why the check changed on 14 December 2026: on the lab's real webcam an honest attempt failed
the old fixed-timing movement check (the face had to shift more than 0.04 of the picture width
in each of three fixed time slices, which a person cannot time) and turning the head loses the
face detector. The check is now self-paced and event based: it recognises each sideways
movement when it happens and ends as soon as both are done. The size of a movement (0.04 of the
picture width), the 20 good frames, the face match, the natural-movement check and the depth
check are unchanged. A webcam check is **not Face ID**: a webcam has no depth sensor. The
sideways-movement check (a flat photo or screen moved as one plane is also rejected by the
depth check) has **no demonstrated spoof resistance**. It is tested by unit tests only so far.
No real camera or spoof trial has passed. Keep `primary_enabled` false in
`/etc/linxai/face.json`.

## 14. Where data lives

| Path | Content |
| --- | --- |
| `~/.local/share/linxai/` | Installed app: `venv/`, `bin/`, `.linxai-install.json` |
| `~/.linxai/` (mode 0700) | Agent state folder |
| `~/.linxai/operations.jsonl` | Your audit ledger. Rotates at 8 MiB; keeps `.1` to `.3`. |
| `~/.linxai/application.sqlite` | Jobs, previews, priority records |
| `~/.linxai/security.sqlite` | Monitor events, incidents, anomalies |
| `~/.linxai/lake.sqlite` | Learned behaviour baseline |
| `~/.linxai/discovery.sqlite` | Network device discovery profiles |
| `~/.linxai/assets.json` | Your assets (you write it) |
| `~/.linxai/priority_policy.json` | Priority policy switch (you write it) |
| `~/.linxai/agent.sock`, `agent.lock`, `monitor.lock` | Runtime files |
| `~/linxai-workspace/` | The workspace you chose |
| `/etc/linxai/broker.json`, `response.json`, `face.json` | Root configuration |
| `/var/lib/linxai-broker/`, `-sensor/`, `-policy/`, `-face/` | Root daemon state and ledgers |
| `/var/lib/linxai-install/` | What the root installer installed, and its log |
| `/usr/lib/linxai-trusted/` | Root-owned, read-only trusted code |
| `/run/linxai/broker.sock`, `/run/linxai-sensor/events.sock`, `/run/linxai-policy/control.sock`, `/run/linxai-face/control.sock` | Root daemon sockets |

## 15. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Desktop status: "...; start linxai-agent as your ordinary account if it is unavailable". CLI: `agent_request_failed`. `--status` core: `not running` | The agent is not running. Start `linxai-agent --workspace ...` as yourself. |
| `PermissionError: Desktop requires ordinary Linux identity` (or the same for the agent, CLI or installer) | Started as root or with sudo. Run as your normal account. |
| "Install the pinned desktop profile: sh install.sh --desktop" | The app was installed without the desktop. Reinstall with `--desktop` (uninstall first). |
| `--status` model: `not running (connection refused)`; preview error "Connection refused" | Ollama is not running on `127.0.0.1:11434`. Start it (`systemctl status ollama`). Fixed-rule requests still work. |
| "Local model unavailable; redirects are forbidden" | Ollama answered with an error, usually because `qwen2.5:1.5b` is not pulled. Run `ollama pull qwen2.5:1.5b` yourself. |
| "Model request deadline expired" | The model was still loading. Wait and try again. The agent loads it at start-up. |
| Admin job: "Trusted privilege broker is unavailable" or "Trusted broker unavailable or response unconfirmed" | The root broker is not installed or not running. Check `linxai --status` and `sudo systemctl status linxai-broker`. Do not retry an unconfirmed job; inspect it first. |
| "Caller, action or service not in root-owned allowlist" | The service is not in `/etc/linxai/broker.json`, or you are not its owner. An administrator edits the file, then runs `sudo systemctl restart linxai-broker`. |
| `authentication_authorization_required` with no prompt shown | No polkit agent for your session (SSH, or the agent was started outside the desktop session). Start the agent from a terminal in the local desktop session. |
| "Preview expired, consumed or absent" | More than 60 seconds passed, or it was already confirmed. Preview again. In the Windows approval window the same case reads "This preview has expired or was already used (a preview lasts one minute). Ask again in the LINxAI window." |
| "Preview action/parameters/target changed; preview again" | Something in the target changed after the preview. Preview again. |
| "Preview analysis found a certain failure" | Read the conflict findings and alternatives in the preview. |
| "Answer (information only; nothing to confirm)" / "Answered from the device profile; nothing to confirm." | The request was a question. There is no action. |
| "file actions require an explicitly configured permitted workspace" | Restart the agent with `--workspace`. |
| "Workspace must be private and owned by the requesting account" | `chmod 700` the workspace and every folder you use in it. |
| "Private owned assets configuration required" | `chmod 600 ~/.linxai/assets.json`; it must be yours and not a link. |
| "Unknown configured remote asset" | The name after `on` is not in `assets.json`, or the agent was not restarted after editing it. |
| "<device> has no discovery profile yet" | Run `scripts/discover.py` for the device (section 9.3). |
| "no earlier service in this conversation to refer to; name the service" | "restart it" with no confirmed service job before it. Name the service. |
| "state-changing actions must be asked for plainly..." | The request had quoted, translated or override wording. Ask plainly. |
| Protection tab says the monitor is not running / preview: "the monitor has not recorded state" | `linxai-monitor` has never run, or the root sensor is not installed. Start the monitor; check `linxai --status` ebpf. |
| Protection tab: the monitor has stopped reporting (`stale`) | The monitor stopped or the sensor is not answering. Restart `linxai-monitor`; check `sudo systemctl status linxai-sensor`. |
| Response policies: "unavailable; no kernel enforcement acceptance inferred" or "not qualified" | The policy daemon is not running, BPF LSM is not active, or qualification failed this boot. Blocks are refused. |
| "Request queue busy; wait for the current request" | Eight desktop requests are in flight. Wait. |
| "[Preview too long to show in full; confirmation disabled...]" | Make the request smaller. |
| Voice button disabled | Start the desktop with `--voice-model`. |
| "Voice input unavailable, incomplete or timed out" | No microphone, silence, or the model directory is wrong. Check `linxai --status` voice. |

## 16. What is not proven

- Voice: no microphone or word-error-rate measurement. On the lab VM the voice packages and one small
  English model are installed and three synthesized clips read from files were recognised and
  previewed (13 December 2026, `docs/evidence/voice-2026-12-13/`); that is not a person at a
  microphone, a real speaker or noise.
- Face: no real camera enrollment, spoof or account-isolation test. Voice and face sign-in
  were not tested on real hardware. The face window (live picture, instructions, plain failure
  reasons) has unit tests and an offscreen Qt test only; it has not run with a camera.
- Windows console: "Approve on the server…" had its first real trial on 13 December 2026. Five
  cases passed on the lab VM (confirm without the window refused, wrong password refused,
  correct password approved, `no` cancelled, expired preview refused) and three console defects
  were found and fixed. In that trial only the read-only firewall action was approved, with no
  graphical polkit prompt (`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`). A second
  trial, with the owner typing every password, approved service restart and stop on a test unit,
  a firewall inspection and a priority lower and restore, refused a face request without a
  password prompt and refused an expired preview. In that second trial the requests were created
  on the server and the approval window was opened with the exact command the console issues, so
  the Windows window's own clicks were not used. Network block and policy revoke were not
  trialled (`docs/evidence/approval-coverage-2026-12-13/TRIAL_RESULTS.md`).
- Kernel enforcement: qualification passed on the lab kernel 6.8.0-155 on 12 December (see
  section 10.5), and the root side was redeployed as ccf475a and then cf4f49d on 13 December with all probe
  checks passing. Red-team blocks with the new bypass modes and the policy-daemon restart
  check have not been rerun since the probe fix.
- Automatic response is off by design. LINxAI detects, proposes a bounded action and waits
  for your approval. Detection is not prevention.
- Detection coverage is limited. In the Atomic Red Team run, 67 ordinary-user Linux tests
  were run out of 435 Linux tests. After new rules and the 256-byte argument slots, 11, then 13,
  then 21, then 23, and in run e (seven added argument-shape rules) 31 were detected (36 not, deliberately unreported single ordinary commands), with one unattributed incident in run d, which
  was the operator's own grep of /etc/sudoers
  (`docs/evidence/atomic-red-team-2026-12-13/`, `docs/evidence/vm-verify-2026-12-13c/atomic-before-after.md`).
  Most of the rest are single discovery commands that have no rule by design; T1070.003-8 is a
  miss by design (the test runs only `hostname` and `whoami`). The two tests that went from missed to
  detected (T1059.004-9, T1690-5) had been cut by the old 96-byte argument slot. All eleven kernel
  bypass cases (BP-001 to BP-011) were detected on the VM. Four rules that one ordinary user could
  not trigger alone (`ssh_unusual_port`, `malware_callback_port`, `web_account_command_execution`,
  `sudoers_write`) each raised an incident in an owner-run script
  (`docs/evidence/rules-owner-run-2026-12-13/`). Shell
  built-ins typed into an interactive shell are not observable (`docs/MONITORING.md`).
- The priority policy under load was not measured: two attempts on 13 December ended in a stall of
  the 2-vCPU lab VM (`docs/evidence/priority-load-2026-12-13/README.md`); only idle detection
  latency was measured. The MERN native tests have not run on the VM.
- The 24-hour soak was not run (the longest run is 13.05 hours).
- The desktop password dialog for admin actions is not recorded as tested.
- No 24-hour load test. The longest integrated soak ran 13.05 hours (1,555 cycles, 99.33 %
  of wall time available, two pauses longer than 90 s). The script's own verdict was FAIL on
  the pause rule only, and the owner accepted it as a shortened run
  (`docs/evidence/soak-2026-12-12/README.md`).
- Network devices: lab containers and a shared sandbox only; no physical switch.
- Remote hosts: lab VM and the owner's PC only; no separate physical hosts.

## 17. Using LINxAI from a Windows PC

The Windows console is the same desktop window running on a Windows PC. It talks to the
agent on a Linux server through the PC's own OpenSSH client. Nothing is installed on the
server and no new port is opened. Start it with `python -m ui.console` (or the packaged
`LINxAI-Console.exe`; details in [WINDOWS_CONSOLE.md](WINDOWS_CONSOLE.md)).

1. If no server is saved, the **Servers** window opens. Fill in **Name**, **Address**,
   **Port**, **User** and **Private key file**. The key must have no passphrase.
2. Press **Save**, then **Test connection**, then **Connect**.
3. On the first connection the console shows the server's host-key fingerprint. Compare it
   with the server's own and choose **Trust this server** only if they match. This works on a
   stock Windows PC: if `ssh-keyscan` cannot read the key, the console asks `ssh` itself and
   shows the key the server offers. The **Servers** window closes with **Close**.
4. The window has the same seven tabs as in section 4. The top strip shows the server name,
   **Reconnect** and **Servers…**.

Requests and previews work as on the server. The "Approve on the server…" button for
administrator actions needs one extra polkit rule on the server. Its first real trial, on 13
December 2026, passed five cases with a read-only action; a second trial approved service restart and stop, a
priority lower and restore and a firewall inspection (the requests were created on the server, so the
window's own clicks were not used), and network block and policy revoke have not been approved this
way yet. Check the result in the Jobs tab. The
legacy terminal entry point (`main.py`) remains only for compatibility.
