# LINxAI project analysis: 6 December 2026

A read-only review of the whole repository (about 30,000 lines of Python, 140 docs files)
after the Windows reinstall. Four parallel reviews covered:

- operations core and privilege path
- security, monitoring and response
- AI, interfaces, authentication and discovery
- legacy code, tests and scripts

The findings marked **[verified]** were re-checked by hand in the code; the rest come from
one careful reading and should be confirmed before fixing. Nothing was run on Linux, the VM
or a device for this analysis.

## 1. Where the project stands

The new architecture is real and well built: a typed action registry (40 actions), a preview →
digest → confirm → supervised-execution → verified-result service, a root broker bound to
polkit, an append-only audit ledger, an eBPF sensor with an independent deterministic monitor,
a BPF LSM response policy, NETCONF/IoT/agentless targets, a PySide6 desktop and local-model
planning with deterministic fast paths. Most of what the docs claim is backed by code.

The offline suite passes on Windows (286 run, 0 failures, 16 Linux-only skips). The
requirements matrix marks 58 of 72 items implemented. The clearly partial items are:

- face recognition and liveness (27, 28)
- PAM integration (29)
- native Linux testing (70)
- real LangGraph (5)
- measured resource benefit (51)
- the full 24-hour soak (72)

Three things weaken the picture:

1. **The June legacy path is still shipped and runnable.** That is `main.py`, `executor/`,
   `cie/`, the legacy `systemd/` units and the legacy PAM module. It contains the most
   serious defects in the repository (section 3).
2. **Several defects in the new code** would show up in a demo or an installed build (section 3).
3. **The docs disagree with each other and with the code** in several places (section 4).
   `RELEASE_CANDIDATE.md` is the most out of date.

Environment after the Windows reinstall:

- the Windows venv has been rebuilt
- WSL is not installed, so the WSL network/IoT lab and the Linux test group cannot run here
- the `LINxAI` VirtualBox VM is still on `F:\LinxAI` but has not been started
- Git needs `safe.directory` set for this folder
- today's MERN recipe is uncommitted on `feat/mern-recipe`

## 2. Module status

| Area | State | Notes |
| --- | --- | --- |
| `operations/` registry, service, jobs, audit, store, IPC | Implemented | 40 contracts; admin actions refused locally and sent to the broker. `reconcile` covers only service and file actions |
| `operations/broker.py` + `deployment/` | Implemented | pkcheck bound to pid/start/uid/digest, replay store, 30 s grant; face proof may replace polkit for admin actions |
| Workflows: recipes, Python env, dev device, NETCONF, IoT, agentless, remote peer | Implemented | NETCONF/IoT workers need `ncclient`, `pymodbus`, `paho` in the system Python; these are not declared anywhere except VM_LAB.md |
| `security/` sensor, events (9 rules), monitor, lake, warnings | Implemented | Lake scores are advisory only |
| `security/` response, policy, kernel, `enforce.c` | Implemented | The model only picks a 30–300 s duration; target comes from kernel evidence. The automatic path has never run on the real kernel |
| `ai/` local_planner, workflow, fast_path, plan_schema, network_planner, local_http | Implemented | Only 11 legacy intents map to typed actions, so "my ip" or "hello" ends as an unsupported action |
| `ai/` engine, chat, context, cache | Legacy, used only by `main.py` | |
| `discovery/` | Implemented | The knowledge base has no Nokia data and never affects a verdict |
| `ui/desktop.py` | Implemented, thin | Five tabs; Security and Activity show raw JSON; no UI for NETCONF features, IoT, logs, explain or timeline |
| `voice/` | Implemented, no hardware evidence | Whisper model reloads on every click; `-I` launch only works from an installed venv |
| Face (`security/face*.py`) | Partial | Per-operation authorization, not a login. Default off, needs a manual root qualification under 24 h old. Liveness is horizontal motion + optical flow, so a moved photo passes |
| `main.py`, `executor/`, `cie/`, `logger/`, `system/`, `resources/monitor.py` | Legacy | Reached only from `main.py`, except `command_builder` (used by `fast_path` for classification only), `ebpf/daemon.py` (subclassed by the sensor) and `vps/server_types.py` |
| `vps/manager.py`, `config/*.yaml/json`, `modules/*.sh` | Dead | Nothing imports or reads them |
| `systemd/` units | Legacy, still enabled on the VM per QA §3 | `linxai-core` runs `main.py --daemon`; `linxai-ebpf` runs as root with `Restart=always` and no hardening |

## 3. Defects, most serious first

**Fixed later the same day (branch `feat/mern-recipe`, uncommitted), each with a regression test:**
- 1: model-text fallbacks removed; `--version` limited to known tools
- 2: PAM module, its installer and the /tmp socket server removed
- 3: the Windows service guard now compares names without suffix and case
- 9: `discovery*` added to the package list, plus a test that installed packages import only
  installed local code

**Fixed in week 1 (same branch, uncommitted until the end of the week), each with a test:**
- 4: `enforce.c` checks IPv4-mapped IPv6, MPTCP and TCP Fast Open (`socket_sendmsg`) through
  one shared decision. Qualification proves each mode is denied, or records it as not supported
  by the kernel. Not yet compiled on the VM kernel.
- 5: the policy daemon reinstalls any owner-approved installed or active block after a restart,
  whatever the automatic setting
- 6: the policy daemon qualifies the kernel once at startup, so a reboot no longer needs a
  manual step
- 7: the sensor exits when its capture thread dies, so systemd restarts it; network evidence
  has its own retention so an exec burst cannot push it out
- 8 and 17: `ThreatResponder` deleted, `main.py` env_setup retired, and the legacy controller
  refuses any `sudo` command
- 10: Assets keeps the last inspection next to the refreshed status
- 11: progress rows, remote-peer replay IDs and development-device transactions are retired.
  Broker request rows already had retention (`broker.py:257`)
- 12: agentless and Windows workers share one budget below the outer kill
- 13: the client waits per call (150 s for previews, 90 s for device reads)
- 14: the planner drops old turns, then shortens the request, to stay under the cap
- 15: `discover.py` defaults to the agent's state folder
- 16: follow-ups use only dispatched, interactive jobs

Automatic response jobs no longer fall back to an interactive polkit prompt. The original text
below is kept as the record of what was found.

### Security

1. **[verified] Legacy path still executes model text with `shell=True` and `sudo`.** QA fix 2
   (13 Nov) only covered unknown intents. For known intents with a missing slot,
   `executor/command_builder.py` still returns the model's own `command` field, at
   :186, :199, :205, :226, :256, :546 and :625. `executor/controller.py:138` adds `sudo`
   when the plan asks, and `:264` runs it with `shell=True`. `system_info` with
   `query=version` runs `<model-chosen binary> --version` (:253). Reachable through `main.py`
   and the `linxai-core` service. *Fix: delete the fallbacks, or retire `main.py` and the
   legacy units.*
2. **[verified] Legacy PAM module can grant sudo.**
   - It talks over `/tmp/linxai_pam.sock`, which `executor/face_auth.py:399` sets to mode 0666.
   - The C module decides success by searching the reply for a substring
     (`executor/pam/pam_linxai_face.c`).
   - `install_pam.sh` adds it as `auth sufficient` to `/etc/pam.d/sudo`.

   Any local user who binds that socket first could approve sudo. It is still packaged as
   package data. *Fix: remove it from the package and the tree, and confirm it is not
   installed on the VM.*
3. **[verified] Windows critical-service guard never matches.** `normalize_service` turns
   `winrm` into `winrm.service`. The Windows names in `CRITICAL_REMOTE_SERVICES`
   (`operations/workflow_contracts.py:106-108`) have no suffix, so they never match, and
   WinRM, RDP, RPC, firewall and event-log services can be stopped remotely. QA_2026-11-13
   fix 4 claims they are refused. *Fix: compare names without the `.service` suffix, and add a
   test.*
4. **[verified] IPv4 block bypass through IPv6.** `security/enforce.c:15` returns early for any
   family other than `AF_INET`. A connection to `::ffff:a.b.c.d` from an IPv6 socket reaches
   the blocked IPv4 target. Detection maps those addresses to IPv4 (`events.py:116`), so the
   incident looks containable but is not. MPTCP sockets also pass (`enforce.c:18`).
5. **[verified] Blocks are lost after a policy-daemon restart when automatic mode is off (the
   default).** `security/policy.py:124-135` reinstalls a missing map entry only when
   `auto_enabled` is true and the state is `active`. Otherwise the policy just becomes
   `review_required`.
6. Kernel qualification is per boot and manual (`kernel.py:47`). After any reboot, both
   manual and automatic blocks are refused until someone re-runs qualification.
7. A dead sensor capture thread is never restarted (`sensor.py:171`). The socket server keeps
   the process alive, so systemd never restarts it.
8. Legacy `ThreatResponder` (`executor/auto_response.py`) matches process names by substring
   (`"nc"` matches `rsync`) and kills by PID without checking start time. It is off unless
   `/etc/linxai/config.yaml` enables it.

### Correctness and demo-visible

9. **[verified] The installed agent cannot import `discovery`.** `pyproject.toml:38`'s
   package include list has no `discovery*`, and `linxai.egg-info/SOURCES.txt` lists no
   discovery files. `ai/network_planner.py:14` imports it at module level and the agent
   imports `network_planner`, so an installed wheel should fail with `ModuleNotFoundError`.
   Source-checkout runs hide this.
10. **[verified] Desktop Assets output disappears.** `ui/desktop.py:148` writes the
    `device_inspect` result, and the 1.5 s refresh overwrites it at `:240`.
11. `progress` store records are never retired (`operations/jobs.py:164`). After about 1000
    jobs, progress writes fail silently. The same pattern of permanent caps with no retention
    exists for:
    - the remote-peer replay store (10,000, `remote_peer.py:62`)
    - development-device transactions (1000)
    - crashed broker rows
12. Agentless inner timeouts are longer than the 30 s outer kill: `ssh` 60 s plus a 15–20 s
    wait. Slow remote restarts therefore end as `unknown` or `review_required`.
13. Network chat can take up to two 30 s model calls plus a 30 s device read, but the client
    gives up at 40 s. The desktop shows an error while the agent still creates the preview.
14. Model requests are capped at 64 KiB (`ai/local_http.py:14`). The ~11 KB system prompt plus
    5 history turns can exceed that and fail hard.
15. `scripts/discover.py:3` documents `--state ~/.linxai/discovery`, but the agent reads
    `~/.linxai/discovery.sqlite`. Following the usage line leaves chat with no profile.
16. Follow-ups such as "do it again" use history that includes unconfirmed previews and failed
    jobs (`operations/agent.py:183`). The docs say they use the latest confirmed job.
17. Legacy env_setup in `main.py` always fails with "No command in execution plan" since the
    QA fix. The eBPF branch in `main.py:158` is unreachable because `main()` refuses root.

## 4. Docs that disagree with the code

- `RELEASE_CANDIDATE.md` is stale. It says:
  - "Twenty typed actions" (there are 40)
  - Node/MERN recipes are not migrated
  - resource prediction is unimplemented
  - no vendor has been selected
  - no model is warmed at startup (the agent warms it, per QA fix 9)
- Response wording: `REQUIREMENTS_TRACEABILITY.md:112` and `IMPLEMENTATION_PLAN.md:70,142` say
  the AI selects the response scope. Since QA fix 12 the model only sets the duration.
- Traceability row 45 says automatic enforcement is "disabled by design". It is implemented
  and off by default.
- Traceability rows 30–37 and 39 list old rules and gaps that conflict with the Gate D
  overlay in the same file.
- `MONITORING.md` describes only 2 of the 9 rules.
- `RESPONSE_POLICIES.md` still says "no native enforcement claim is made".
- Gate C says privileged work only uses the broker. Agentless `service.*` runs through the
  target's `sudo -n` under an unprivileged local contract. AGENTLESS.md documents this; the
  gate wording does not.
- `INSTALLATION.md` says the system `/usr/bin/python3` is needed only for file creation. Every
  workflow, NETCONF, IoT and resource worker runs on it.
- The docs call the face feature "face login". It is per-operation authorization.
- `DISCOVERY.md` lists a knowledge-base prior in the gold profile, but it never affects a
  verdict and has no data for the lab vendor.
- QA §4 says the monitor has no `__main__`; `security/monitor.py:153` has one.
- `docs/evidence/vm-lab-2026-11-08/gate-e/` has no README. Its program digest still matches
  the current `enforce.c`.

## 5. Tests

| Group | What runs | Gate |
| --- | --- | --- |
| offline | 24 root modules, about 290 contract tests; process launch and network are patched to fail if called | always |
| linux | `tests/test_linux_integration`, `test_native_runtime`, `test_native_agent`, `test_native_workflows` | Linux only |
| privileged | one BCC import check plus one test that always skips | `LINXAI_TEST_PRIVILEGED=1` |
| desktop | Qt offscreen (4) | `LINXAI_TEST_DESKTOP=1` |
| hardware, model | camera/microphone; loopback Ollama | `LINXAI_TEST_HARDWARE`, `LINXAI_TEST_MODEL` |

About 17 `accept_*` runners (lab-gated by their own environment variables) provide the
real-target evidence.

Untested or weakly tested:

- the root sensor and kernel enforcement (lab evidence only)
- `_agentless_program.py`, `_netconf_program.py`, `_iot_program.py`, `_windows_program.py`
  (not referenced by any test)
- the legacy command builder's model-text fallbacks
- the automatic response path

## 6. Main gaps against the original scope

- Repository and deployment recipes.
- Response can only block pre-listed IPv4 TCP targets, outbound, for the owner account. It
  cannot contain an unknown attacker address, an inbound port, UDP or IPv6.
- Detection misses:
  - `execveat` and relative execs
  - `open`, `openat2` and `creat`, and rename-based writes (e.g. `sed -i ~/.bashrc`)
  - bind, listen and accept
  - other accounts' processes, for the procfs-based rules
  - root reads of credential files
- Face login: there is no repeated spoof evidence. Primary is off and the legacy PAM path is
  still present.
- Voice and camera have no hardware or word-error-rate evidence.
- The desktop is mostly raw JSON outside the Assistant tab.
- No general conversational answers in the supported path.
- No 24-hour soak, reboot or restart lifecycle evidence for the protected services.

## 7. Suggested order of work

1. Safety fixes that are small and high value, each with a test:
   - the Windows service guard (3)
   - the `discovery` packaging include (9)
   - retire or neuter the legacy model-text fallbacks (1)
   - remove the legacy PAM module (2)
   - disable the legacy units on the VM
2. Kernel response robustness:
   - reject `AF_INET6` v4-mapped and MPTCP connects in `enforce.c` (4)
   - reinstall manual policies after a daemon restart (5)
   - re-qualify at daemon start (6)
   - restart the capture thread (7)

   Re-run Gate E on the VM afterwards.
3. Retention for the `progress`, replay and transaction stores (11), and timeout alignment
   (12, 13).
4. Doc refresh: rewrite `RELEASE_CANDIDATE.md`, and align the traceability rows, MONITORING
   and RESPONSE_POLICIES with the code.
5. Environment: reinstall WSL or use the VM to run the `linux` group, including the new MERN
   tests.
6. Then continue breadth: repository and deployment recipes, and desktop views.
