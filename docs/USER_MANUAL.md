# LINxAI user manual

This manual is for an operator who uses an installed copy of LINxAI on Linux.
Installation is in [INSTALL_MANUAL.md](INSTALL_MANUAL.md).

Written 7 December 2026 from the code on branch `feat/mern-recipe`. Where a feature has
not been proven on real hardware or on the lab VM, this manual says so.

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

The window has six tabs. The status bar at the bottom shows the agent connection.
The window refreshes jobs, status and security every 1.5 seconds.

### 4.1 Assistant

| Control | What it does |
| --- | --- |
| Text box | Type a request. Press Enter or **Preview**. Editing the text cancels any preview on screen. |
| **Preview** | Sends the text to the agent. Shows the preview below. |
| **Confirm selected preview** | Queues the previewed job. Enabled only when there is something to confirm. |
| **Cancel queued job** | Cancels the preview on screen, or the job selected in Operations, if it has not reached a phase that cannot be cancelled safely. |
| **Inspect uncertain job** | For the job selected in Operations whose outcome is unknown: runs a read-only check to find out what happened. |
| **Voice input (local model)** | Records one short request and puts the transcript in the text box, then previews it. Enabled only with `--voice-model`. |

### 4.2 Operations

A table of jobs (Job, Action, State, Operation ID). Select a row to see its detail:
action, parameters, result, whether it was verified, output and errors.

| Control | What it does |
| --- | --- |
| **Preview available restoration** | For the selected job, previews the undo that the job captured (device interface or feature change, IoT point write, process priority). Only shown as available when the job recorded one. A restoration is valid for 300 seconds and only if the target has not changed since. |

Job states: `preview`, `queued`, `validating`, `dispatching`, `succeeded`, `failed`,
`cancelled`, `unknown` (outcome not known; use **Inspect uncertain job**),
`review_required` and `interrupted_before_dispatch`. LINxAI never retries a job
automatically after an uncertain dispatch.

### 4.3 Assets

Shows the latest device inspection and the agent status as short lines (configured assets,
workspace, queue size, face status) rather than raw JSON.

| Control | What it does |
| --- | --- |
| Asset name box | A name from `~/.linxai/assets.json`. |
| Interface box | An interface from that asset's `ports` list, for example `port1`. |
| **Preview development device initialization** | Previews `device.initialize` for a `development_file` asset (creates its state file). |
| **Inspect device** | Reads the device now (`device.inspect`) and shows the result. Works for `development_file` and `netconf` assets. |
| **Preview interface up / down** | Reads the device, then previews `device.interface.set` bound to what it read. |

### 4.4 Security

Shows the monitor state, recent incidents, learned anomalies and response policies
(section 10).

| Control | What it does |
| --- | --- |
| ID box | An incident ID (for a response) or a policy ID (for revocation). Copy it from the list above. |
| **Preview bounded incident response** | Builds a scoped block for the incident's exact address and port (section 10.3). |
| **Preview policy revocation** | Previews `response.policy.revoke` for a policy ID. |
| **Preview face enrollment (password required)** | Previews `auth.face.enroll` (section 13). |
| **Preview face revocation** | Previews `auth.face.revoke`. |

A line below the buttons shows any camera challenge in progress, or says that the OS
password is used.

### 4.5 Activity

One line per job, newest first: age, state, action, job ID and operation ID.

### 4.6 Health

A table of assets with their latest health state, the time of the last check and a short
summary, a **Check selected asset now (read-only)** button, and notes with warnings and
failures underneath. See section 9.5.

## 5. Reading a preview

The top of a preview is a short summary. Under it is the full preview record. Confirm
binds to the whole record, so read it if anything looks wrong.

| Line | Meaning |
| --- | --- |
| Action / Parameters | The typed action and its exact values. |
| Privilege | `unprivileged` runs as you. `authenticated_admin` goes to the root broker; you are asked for your password (or face) when it runs. |
| Device | For device actions: the asset name and platform. |
| Checked again at dispatch | Mandatory checks, for example `service_exists`, `trusted_executable`, `workspace_safe`. They run again just before the action. |
| Verified afterwards | Postconditions, for example `service_active_state`. A job only counts as verified if these pass. |
| Preview valid for 60s | You must confirm within 60 seconds. |
| Security warnings | Recent incidents on this host, newest first. They are advice only. They do not block or authorize anything. |
| Security: ... | `no recent incidents`, `the monitor has not recorded state`, `incident state could not be read` or `no monitor configured`. |
| Conflict analysis | Known conflicts with the current state, with safer alternatives. If the analysis finds a **certain failure**, Confirm is refused; preview again after fixing the cause. |

Why Confirm is needed:

- The model only proposes. It can misread a request, and a request can contain injected
  text. You decide.
- The confirmation binds a digest of the exact action, parameters, target, account and
  workspace. If any of these change between preview and Confirm, the job is refused.
- Read-only answers that need no action (for example, a device capability question)
  show **"Answer (information only; nothing to confirm)"** and Confirm stays disabled.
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
This action has not yet run through the broker on the lab VM.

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
Interfaces can also be turned up or down from the Assets tab.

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
   the broker tries the camera first. The Security tab shows the challenge, for example
   "turn your head left, then right". Any face failure falls back to the password.
   Face as primary is **off by default**.
5. The broker runs the action and verifies it. The grant is bound to that one operation
   and expires after 30 seconds.

If you cancel the prompt, the job ends as `authentication_cancelled` or
`authentication_authorization_required`. Nothing ran.

The command line cannot run admin actions directly: `linxai service.restart ...` is
refused. Use the desktop or `linxai --ask` and `--confirm` (section 8).

The password dialog from the desktop has not been recorded as tested. The lab runs used
a text polkit agent (`pkttyagent`) at the VM console.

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
`linxai-monitor` reads those events as your account and applies nine fixed rules, for
example: a shell with its input on a TCP socket, a renamed attack tool, a write to a
startup or `authorized_keys` file, a non-root read of `/etc/shadow`, a program run from
`/tmp`, or a connection to a port such as 4444. Full list: [MONITORING.md](MONITORING.md).

An incident is suspicion, not proof. **Observation is not prevention**: an incident
blocks nothing by itself.

Learned anomalies are separate. After an account has at least 200 events of a kind, a
never-seen behaviour may be recorded as an `info` anomaly. Anomalies are advice only and
never trigger a response.

### 10.2 The Security tab

- **Monitor**: the sensor health (`starting`, `ready`, `degraded` or `unavailable`),
  `stale` (no update for 5 seconds; is `linxai-monitor` running?) or `not_connected`
  ("Independent monitor has not recorded state"). Totals of events, incidents,
  anomalies, gaps and invalid records follow.
- **Incidents**: age, severity, rule, target, uid, process, incident ID and state.
- **Learned anomalies**.
- **Response policies**: whether the kernel hook is qualified this boot, whether
  automatic reuse is on, and each policy with its time left.

Previews also show recent incidents as **security warnings**. They are advice only.

### 10.3 Bounded responses

A response is `response.network.block`: block **your account's** TCP connections to
**one IPv4 address and port**, for 30 to 300 seconds. The target always comes from the
kernel evidence, never from the model. The model only suggests the duration; if it is
slow or wrong, 120 seconds is used. The address and port must be in the root
allowlist (`/etc/linxai/response.json`, set with `--block-target`).

To respond:

1. Copy the incident ID from the Security tab into the ID box.
2. Press **Preview bounded incident response**. Read the address, port and duration.
3. Confirm.

Confirm asks for your administrator password through polkit, like any other administrative
action (section 7). A response started by the automatic worker never asks: it runs only when
the root automatic policy allows it (10.5). *[The owner-confirmed path was fixed in week 4 and
is covered by offline tests; not run on VM.]*

A policy becomes `active` only after the kernel denies a test connection and its denial
counter rises. It expires on its own, also when the desktop and model are closed.
Native IPv6, UDP and existing connections are out of scope.

### 10.4 Revoking a policy

1. Copy the policy ID from the Response policies list.
2. Press **Preview policy revocation**, then Confirm.
3. Type your password in the OS prompt.

### 10.5 Automatic reuse

Automatic response is **off by default** (`"auto_enabled": false` in
`/etc/linxai/response.json`). Only root can turn it on by editing that file. Even then,
it acts only while the kernel hook is qualified for this boot, only for allowlisted
targets, and the broker and policy daemon check every request again. Keep it off unless
you have accepted the scope.

**Kernel status.** Qualification passed on 9 November 2026 on kernel 6.8.0-147. On
7 December 2026, on kernel 6.8.0-155, qualification stopped at the TCP Fast Open
baseline. The probe was fixed the same day; the rerun has not happened. Until it
passes on your kernel, every block is refused and the tab shows "not qualified".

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

4. Press **Voice input (local model)** and speak one request. Recording stops at speech
   end or after 10 seconds. Transcription runs locally with a 45-second limit.
5. Check the text and the preview before you confirm.

Requests planned from an unedited transcript are recorded as `voice` in the ledger.
Microphone accuracy (word error rate) has **not been measured** on real hardware.

## 13. Face authorization

Face authorization is an optional second way to approve admin actions. It is **off as
the primary method by default** and the OS password always remains the fallback.

- Install the face component (INSTALL_MANUAL.md, step 9).
- Enroll from the Security tab: **Preview face enrollment (password required)**, then
  Confirm. Enrollment and revocation always ask for your OS password.
- Templates are stored by root, per account, mode 0600.

The liveness check (head-turn challenge) has **no demonstrated spoof resistance**. No
real camera or spoof test has been completed. Keep `primary_enabled` false in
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
| "Preview expired, consumed or absent" | More than 60 seconds passed, or it was already confirmed. Preview again. |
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
| Security tab: `Monitor: not_connected` / preview: "the monitor has not recorded state" | `linxai-monitor` has never run, or the root sensor is not installed. Start the monitor; check `linxai --status` ebpf. |
| Security tab: `Monitor: stale` | The monitor stopped or the sensor is not answering. Restart `linxai-monitor`; check `sudo systemctl status linxai-sensor`. |
| Response policies: "unavailable; no kernel enforcement acceptance inferred" or "not qualified" | The policy daemon is not running, BPF LSM is not active, or qualification failed this boot. Blocks are refused. |
| "Request queue busy; wait for the current request" | Eight desktop requests are in flight. Wait. |
| "[Preview too long to show in full; confirmation disabled...]" | Make the request smaller. |
| Voice button disabled | Start the desktop with `--voice-model`. |
| "Voice input unavailable, incomplete or timed out" | No microphone, silence, or the model directory is wrong. Check `linxai --status` voice. |

## 16. What is not proven

- Voice: no microphone or word-error-rate measurement.
- Face: no real camera enrollment, spoof or account-isolation test.
- Kernel enforcement: qualification on the current lab kernel (6.8.0-155) with the fixed
  Fast Open probe has not run. Red-team blocks with the new bypass modes, policy-daemon
  restart and reboot checks have not run.
- `firewall.inspect` through the broker, the MERN native tests and the priority policy
  under real load have not run on the VM.
- The desktop password dialog for admin actions is not recorded as tested.
- No 24-hour load test; the integrated soak stopped at 8.9 hours.
- Network devices: lab containers and a shared sandbox only; no physical switch.
- Remote hosts: lab VM and the owner's PC only; no separate physical hosts.
