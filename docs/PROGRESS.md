> **Status note, 13 December 2026.** This log is dated; its early entries are history. The soak figures
> it quotes (8.9 h) were superseded by a 13.05-hour run (`evidence/soak-2026-12-12/README.md`, shortened,
> not 24 hours). Current totals and limits: the last section of [VERIFICATION.md](VERIFICATION.md).
> Later on 13 December: first real Windows approval trial (five cases passed, three console defects fixed), new detection rules, Atomic Red Team 21 of 67, root redeploy ccf475a, and two priority-load attempts that stalled the VM and measured nothing under load. Later still: root side deployed as cf4f49d, Atomic run d 23 of 67 (44 not detected; run e later the same day, seven new argument-shape rules, 31 of 67, 36 not detected, 0 unattributed), the four owner-only rules each raised an incident, an approval coverage audit and a second approval trial (requests created on the server; the Windows window's clicks were not used), and a pull request whose workflow passes on Python 3.11 and 3.12 at 8ec4568. Evidence and limits: the last section of VERIFICATION.md.
> 13-14 December: face on the real webcam (camera test passed, console and desktop enrollment succeeded, first five-case spoof run not qualified, self-paced challenge never run on hardware, face not qualified, primary off); a basic conversation reply path checked once on the VM; release v0.1.0 built by the workflow (all jobs succeeded) but not yet downloaded and run outside CI; "Linux ordinary-user checks" succeeded on 383b89b. Details: `evidence/face-2026-12-14/RESULTS.md`, `evidence/release-2026-12-14/RELEASE.md`.

# Integrated candidate progress — 3 November 2026

Branch codex/cloud-handoff-2026-11-02. Preserve all existing work. Local commits only;
no push, merge or operational deployment. No waiting for intermediate owner testing.

Completed supported paths: A ordinary-user install; B authenticated bounded broker;
C NL preview/durable jobs/agent/Qt; D independent capture/detection/incidents; E scoped
root-authorized response/policy/qualification path; F Python/strict SSH peer/development
device workflow; G protected face/password fallback and local voice-to-preview;
H clean-source packaging, exact-wheel verifier and installed candidate runner. F breadth, G biometric
assurance and H full release remain PARTIAL; implementation is not acceptance.

Current automated results: Windows 186 run/183 pass/3 skips; WSL 220 run/210 pass/
10 skips; Qt offscreen 3 pass; fresh installed candidate seven steps passed; short
10-second read/audit soak 11 verified operations/0 failures. Two fixed-code builds
were byte-identical; the exact 0cb5a90 wheel passed all five Linux artifact steps. Cloud/hosted new CI,
real root authentication/kernel/SSH/vendor/camera/microphone/model and 24-hour tests
have NOT run. See VERIFICATION.md and current source hashes in native evidence.

Integrity follow-up completed: resolved target/contract digest at confirmation and
dispatch; execution-factory scope check; restart preview expiry; readonly schema
reopen and unknown-version refusal; bounded remote nesting. Old timeout failures
are retained; harness observation derives from existing lifecycle deadlines.

Remaining implementation: typed Node/MERN/repository/deployment recipes; stable
process identity and independently authorized priority capture/restoration;
predictive resources and benchmarks; firewall/dependency alternatives; nuanced
follow-ups/LangGraph source criteria; incident-aware future warnings; full legacy
migration. All original requirements 1–72 plus expanded scope remain in the matrix.

Next concrete continuation:
1. Read RELEASE_CANDIDATE.md and current matrix; inspect operations/{workflow_contracts,
   _workflow_program,workflows,registry,service,broker,jobs}.py and resources/monitor.py.
2. Finish one additional typed DevOps recipe with idempotency/partial failure/edit
   preservation before breadth. No model command becomes executable. Then resource
   actions must use host/boot/UID/PID/start identity and captured prior state; do not
   reuse the old name-substring automatic renicer as a trust boundary.
3. Windows: .venv-windows\Scripts\python.exe -B scripts/test.py offline.
   Native: .venv/bin/python -B scripts/run_candidate.py --offline --desktop --report
   candidate-acceptance.json (exit 3 is pending target acceptance, not failure).
4. Review/commit source/tests/docs, package with scripts/package_candidate.py from a
   clean committed tree. Publish or target-deploy only when explicitly requested.
   Prepared target acceptance runners are accept_broker.py, accept_monitor.py,
   accept_policy.py, accept_face.py and accept_voice.py. Do independent coding while
   target hardware is unavailable; never convert simulations into acceptance claims.

Current tested code checkpoint: 0cb5a907a38639d3adc516dfc20b7c3149a23a28.
The final evidence-only commit preserves those application/protected bytes. See
artifact-0cb5a90.json and reproducible-0cb5a90.json. Remote branch was read at
33fc8a9; local implementation is not on GitHub until deliberately published.

Update 8 November 2026: Gate B broker target acceptance PASSED on the VirtualBox
Ubuntu 24.04.4 VM (`LINxAI`, console session, real polkit + systemd); evidence in
docs/evidence/vm-lab-2026-11-08/. WSL now runs systemd but cannot satisfy the
shipped `allow_active` polkit policy (no logind seat). Next target runs on the same
VM: accept_monitor.py (BCC + BTF present), then accept_policy.py after adding `bpf`
to the kernel `lsm=` list. Build trusted bundles with core.autocrlf=false.
Gate D target run (same day): real BCC capture attached with kernel identity, but
accept_monitor.py FAILED because the sensor degraded under idle load (per-event
fsync'd SQLite on the capture thread, unfiltered openat, AF_UNIX connect events
rejected, monitor ≤64 events/s, sticky health). See
docs/evidence/vm-lab-2026-11-08/monitor/README.md. Fix those, then rerun.
Gate D rerun PASSED after the uncommitted throughput fix (store.write_batch,
sensor publish_many/admit/recoverable health, draining monitor); evidence and
patch in docs/evidence/vm-lab-2026-11-08/monitor/. Next: Gate E accept_policy.py
(kernel has CONFIG_BPF_LSM=y; `bpf` must be added to the `lsm=` boot list).
Development (uncommitted): requirement 41 preview warnings; 46–50 process.list,
process.priority.lower/restore (broker, org.linxai.process.manage), resource.forecast.
Offline 209/0 failures on Windows and on the VM (no skips there). Pending: deploy the
new policy action and run a polkit-approved process restore on the VM.

Update 9 November 2026: the items above were committed and accepted on the VM (process
restore, Gate E BPF LSM qualification, real-kernel reverse-shell/attack-tool/backdoor-port
detection, 8.9 h integrated soak, end-to-end acceptance 13/13). New platforms: NETCONF
network devices (SR Linux accepted 11/11; Cisco IOS XR validated without commit), IoT
(MQTT, Modbus/TCP), agentless Linux and Windows targets (Windows 8/8 on the owner's PC).

Update 10 November 2026 (branch codex/cloud-handoff-2026-11-02, see NETWORK_DEVICES.md
and DISCOVERY.md):
- Typed OpenConfig and native SR Linux configuration features (hostname to EVPN-VXLAN and
  QoS) with confirmed commit, read-back, restore and whole-config identity checks; all-or-
  nothing coordinated batches across devices.
- Vendor knowledge base from public YANG data (1,306 Cisco/Juniper/Huawei platform
  releases) and read-only device discovery to a gold capability profile (bronze/silver/gold).
  Profiles for two SR Linux switches and the Cisco IOS XR 25.3.1 sandbox router.
- Chat requests naming a network device are answered or planned from its gold profile only.
  Live srl1 chat-to-change-to-restore 6/6.
- Small local model optimisation: on a 32-request two-vendor blind set, qwen2.5:1.5b went
  from 26/32 to 30/32 with 0 wrong proposals; qwen2.5:0.5b scores 29/32 with 0 wrong.
- Offline suite 280 tests, 0 failures on Windows and Linux.
Pending: account-based sandboxes (private Cisco reservation for commit/restore, Juniper
vLabs, Arista cEOS), SSH CLI discovery, LoRA fine-tune, merge of the branch into main.

Update 6 December 2026 (branch feat/mern-recipe, from codex/cloud-handoff-2026-11-02 at
edff5e1; see WORKFLOWS.md "MERN project recipe"):
- Windows was reinstalled. The Windows venv was rebuilt with scripts/setup_dev.py on
  Python 3.12.10 (its old base interpreter was gone). WSL is no longer installed.
- `project.mern`: Express 5 + Mongoose API, React 18 + Vite 6 client and a loopback-only
  MongoDB 7 compose file, in the fixed recipe table. The worker now creates recipe
  subfolders (0700, parents first) and refuses symlinked or unsafe existing subfolders
  before reading or writing beneath them. Planner: "create a mern project in X".
- Offline suite 286 tests, 0 failures, 16 skipped (Linux-only) on Windows. Generated
  server `npm test` 2/2 and client `npm run build` passed on Windows with Node 26.13.1.
Pending: run `tests/test_native_workflows.py` on Linux (two new MERN tests), a live API
against MongoDB on the VM, then repository/deployment recipes.

Same day: whole-project review in PROJECT_ANALYSIS_2026-12-06.md, then four safety fixes, each
reproduced by a failing test first:
- Windows critical-service guard: the registry normalizes `winrm` to `winrm.service`, so the
  Windows entries never matched. It now compares names without suffix and case. The
  owner-approved list also accepts names with or without `.service`.
- Packaging: `discovery*` was missing from the setuptools include list, so an installed
  agent could not import `ai/network_planner.py`. A new test checks every installed package
  only imports installed local code.
- Legacy command builder: known intents with a missing slot returned the model's `command`
  (run by the June controller with shell=True/sudo). They now return a fixed template or
  nothing. `<target> --version` is limited to a fixed tool list.
- Legacy PAM module, installer and /tmp socket server removed; `request_face_auth` fails
  closed. A VM that ran install_pam.sh must still have /etc/pam.d/sudo restored.
Offline suite 289 tests, 0 failures, 16 skipped on Windows. Not done: disabling the legacy
`linxai-core`/`linxai-ebpf` units on the VM, and the kernel-response fixes (analysis items 4–7).

Week 1 (7 December 2026, same branch, uncommitted until the week ends; plan in
COMPLETION_PLAN_2026-12-06.md, findings in PROJECT_ANALYSIS_2026-12-06.md section 3):
- Kernel response: `enforce.c` decides through one helper for IPv4, IPv4-mapped IPv6, MPTCP
  (`socket_connect`) and TCP Fast Open (`socket_sendmsg`). Qualification proves each alternate
  path is denied or records it as not supported. The policy daemon qualifies once at startup
  and reinstalls every owner-approved block after a restart, automatic mode on or off.
- Sensor: a dead capture thread stops the process so systemd restarts it; network evidence has
  its own retention (4,000) apart from exec events. Response worker scans pending incidents
  only and writes on change. Automatic response jobs are non-interactive end to end and are
  refused rather than shown a polkit prompt.
- Operations: progress rows, remote-peer replay IDs and device transactions are retired;
  agentless/Windows workers share one budget under the outer kill (`remote.operation` 100 s,
  with a reconcile read); per-call client timeouts; model request kept under 60 KB;
  follow-ups use dispatched interactive jobs only; Assets keeps the last inspection.
- Legacy: `executor/auto_response.py` deleted, `main.py` env_setup retired, the legacy
  controller refuses any sudo command.
- Lab kit `scripts/lab/` (VM_LAB.md "Lab kit"): one bundle folder per commit with hashes,
  deploy/status/qualify/console-run/uninstall, WSL sync and root-prep without hard-coded
  paths. Deploy refuses a bundle folder others can write (scp from Windows made it 0707).
- Checks: Windows offline 311 run, 0 failures, 16 skipped. WSL Ubuntu 24.04 (venv from
  setup_dev.py): offline 311 run, 0 failures, 2 skipped; linux 29 run, 0 failures. On the last
  commit the same linux group with system python3 gave 27 run, 3 failures, 1 error. The eight
  new kernel/response/sensor tests failed on the old code first.
- Corrections: WSL is installed again (disk on G:), VM on F:.
- VM (7 Dec, dirty bundle edff5e1-dirty-20261206215804): 77 updates applied, apt timers paused,
  rebooted to 6.8.0-155 with BPF LSM. deploy.sh verified the bundle and the 69-file manifest;
  broker, sensor and policy started; the new `enforce.c` compiled and attached (2 LSM, 4 kprobe
  programs). Qualification FAILED before installing anything: the TCP Fast Open baseline returned
  EINPROGRESS because the probe's timeout makes `sendto(MSG_FASTOPEN)` non-blocking. Fixed in the
  probe (wait for the handshake, take SO_ERROR) with a Linux test that failed first; WSL offline
  312/0 failures, linux 29/0; Windows offline 312/0 (17 skipped).
- The VM froze twice under host load (VirtualBox on Hyper-V; VM_LAB.md "Host load").
Not yet run: qualification with the fixed probe (bundle edff5e1-dirty-20261207002750 built, not
yet copied), red-team block with the new modes, policy-daemon restart and reboot checks.

Week 2 (7 December 2026, same branch, uncommitted until the week ends; plan in
COMPLETION_PLAN_2026-12-06.md section 9):
- Audit (59, 60, FR-10): every ledger writer adds timestamp, session_id, host, module,
  event_type and level. The agent records its start, stop and voice requests (counts only,
  never the transcript). The desktop labels an unedited transcript as voice.
- Log viewer (61): `linxai --logs N` reads the ledger directly, with `--module`, `--level`,
  `--summary` and `--follow` (rotation-safe). Status (67): `linxai --status` checks core,
  broker, sensor/monitor, policy, face flags, voice packages, model, remote assets and logging;
  one broken check shows "unavailable" without stopping the rest.
- Firewall (19): read-only `firewall.inspect` (nftables JSON and ufw for one port) through
  the broker, polkit `org.linxai.firewall.read`, offered by conflict analysis when ufw is on;
  "is port N blocked" plans to it. No firewall-change action exists.
- Kernel cost (44): `scripts/bench_ebpf_kernel.py` measures probe run time from BPF stats
  (opt-in, root, restores the sysctl). Not yet run on the VM.
- Intents (3): per-label run, 33 labels x 3 phrasings. The first run (77.8 %) showed the new
  firewall fast-path rule turning change requests ("open port 443 in ufw") into the read.
  The rule now takes questions only; rerun 83.8 % (`evidence/intents-2026-12-07/`).
- Follow-ups (8): confirmed jobs only (week 1); confirmed failed jobs stay so "try again"
  works. Desktop (41): previews show warnings as readable lines above the full preview JSON;
  Security and Activity tabs are text (`ui/render.py`).
- Docs corrected: RELEASE_CANDIDATE (41 actions), MONITORING (all 9 rules), RESPONSE_POLICIES
  (native enforcement, model sets only the duration), IMPLEMENTATION_PLAN, VERIFICATION Gate C
  (agentless `service.*` uses the target's `sudo -n`), INSTALLATION (workers run with
  `/usr/bin/python3 -I`), traceability rows, `gate-e/README.md` (that run was 9 Nov).
- Checks: Windows offline 345 run, 0 failures, 17 skipped. WSL offline 345/0 (2 skipped),
  linux 30/0, desktop 5/0. IoT lab rerun with the current code 19/19 PASS
  (`evidence/iot-lab-2026-12-07/`).
Not yet run: NETCONF regression (srl1 lost its NETCONF config while stopped; `srl-netconf.sh`
needs root in WSL), every VM step (VM frozen under host load), agentless and Windows reruns.

Week 3 (7 December 2026, same branch, uncommitted; lab tests for weeks 1-3 deferred by the
owner to one combined session):
- Installer (63-65): `scripts/install_system.py` installs broker, sensor, policy and face from a
  manifest-verified trusted archive, resolves component dependencies, writes owner config only
  when absent (automatic response false), starts units in order, enables at boot only with
  `--enable`, and uninstalls exactly what it recorded. No OS packages are installed. See
  INSTALLATION.md "Root components".
- Automatic priority (48/49, decision D3): `operations/priority_policy.py`, off unless the
  owner's private `~/.linxai/priority_policy.json` turns it on. It lowers only the owner's own
  background processes after sustained load, through the typed `process.priority.lower` action,
  and prepares restores that the owner authorizes (`priority_restore`), because an ordinary
  account cannot lower a nice value and a background loop must not prompt. PRIORITY_POLICY.md.
- Voice (12, 14): one supervised worker per model keeps Whisper loaded between requests;
  25-phrase vocabulary corpus and `accept_voice.py --corpus` WER run.
- Face (28): parallax check (`security/face_liveness.py`); a photo or screen moved as one plane
  is refused. Provisional threshold, to be calibrated in the spoof trials. The prompt now asks
  for a head turn.
- Report: chapters 5 (implementation) and 6 (testing and evaluation) drafted in `docs/report/`.
- Corrections: detection latencies in VERIFICATION and traceability 36/38/39 now match the
  saved runs (0.54-0.63 s and 0.28-0.38 s); the earlier 0.23-0.32 s figures had no evidence.
- Checks: Windows offline 390 run, 0 failures, 23 skipped. WSL offline 390/0 (2 skipped; numpy
  now in the dev venv through `--extra hardware`), linux 30/0, desktop 5/0.

Week 4 (7 December 2026, same branch, uncommitted; code freeze, fixes only):
- Delivery documents: `USER_MANUAL.md` and `INSTALL_MANUAL.md` (every command checked against the
  argparse definitions; steps not run on the VM are marked), `DEMO.md` (15-minute runbook with
  fallbacks), slides in `presentation/` (14 slides, every figure from chapter 6).
- Report: chapter 7, front matter, appendices A-C generated by `report/generate_appendices.py`,
  full build by `report/build_report.py` into `dist/report/LINxAI-report.md`. Corrections in
  chapters 1, 5 and 6 (gate section reference, week-3 work in 5.18, offline module count 32,
  priority policy and installer status, detection-latency row).
- Fixes found while writing the manuals:
  - An owner-confirmed incident response from the Security tab was previewed as non-interactive,
    so the broker always refused it with automatic response off. It is now interactive (the
    broker can ask for the password); the automatic worker stays restriction-only. Test added.
  - `install_system.py status` as an ordinary user ended in a traceback (root-only record); it now
    says to use sudo, and the docs show `sudo`. Test added.
  - `package_trusted.py` sets the archive to 0644 itself; under umask 002 the installer refused it.
  - Desktop texts: the Assets placeholder (`development_file` or `netconf`, not SSH) and the voice
    status (10 s capture, 45 s transcription deadline). VM_LAB: `security.monitor` has `__main__`.
- Recorded as limitations, not fixed in the freeze (report 7.5 item 14): no UI for pending
  priority restorations or IoT writes, undeclared OS packages for the NETCONF/IoT workers,
  fixed model endpoint, and no `--workspace` in the shipped agent user unit.
- Checks (after the fixes): Windows offline 390 run, 0 failures, 23 skipped. WSL offline 390/0
  (2 skipped), linux 30/0, desktop 5/0.

Week 5 (7 December 2026, same branch, uncommitted; buffer week, D6 stretch first by owner choice):
- Remote health view (56): `operations/remote_health.py`, opt-in via a private
  `~/.linxai/health_policy.json`; read-only typed checks per asset (memory, disk, up to four
  services; `device.inspect`/`iot.inspect` for devices) on a schedule, latest result per asset,
  state changes audited with `module=health`. Agent methods `health`/`health_check`, desktop
  Health tab with "Check now", `linxai --health` and `--health-check NAME`.
- Second host (57): `scripts/accept_multi_host.py` times 10 read-only typed commands across two
  or more hosts, sequential and concurrent (p50/p95/max). Run pending (VM + Windows PC).
- Repository and deployment recipes: `project.repository` (CI with a read-only token, dependabot,
  editorconfig, gitattributes, SECURITY, CONTRIBUTING; no overlap with other recipes) and
  `project.deploy` (systemd user unit running `docker compose up`; project path filled in and
  restricted to plain characters). Registry 41 -> 43 actions. Planner rules accept a one-word
  path only.
- Readable views: Assets tab shows status and inspections as lines, not raw JSON.
- Docs: WORKFLOWS, USER_MANUAL (4.6, 6.4, 9.5), RELEASE_CANDIDATE, traceability 56/57 and the
  DevOps row, report 5.19, slides (43 actions; capabilities).
- Checks: Windows offline 414 run, 0 failures, 24 skipped. WSL offline 414/0 (2 skipped),
  linux 31/0, desktop 6/0.

Pending lab session (weeks 1-5, run together; app Terminal tab, owner types passwords):
1. VM: recover, copy a fresh bundle, deploy, qualify with the fixed fast-open probe, red-team
   block (v4-mapped, MPTCP, fast open), policy restart and reboot checks.
2. VM: `bench_ebpf_kernel.py`; `install_system.py` install/status/reboot/uninstall;
   `firewall.inspect` (ran once on 13 Dec through the Windows approval path); `linxai --status` and `--logs`; priority policy under load (two attempts on 13 Dec stalled the VM, nothing measured).
3. VM: agentless and Windows reruns; integrated acceptance.
4. WSL: `srl-netconf.sh` as root, then the NETCONF regression; live MERN against MongoDB.
5. Hardware: voice corpus WER run (packages, the tiny.en model and file-based recognition of three synthesized
   clips are in place on the VM, `docs/evidence/voice-2026-12-13/`; the microphone needs the owner's `audio` group step); face enrollment is done once (14 Dec, not qualified, must be redone after the v4 provider change); the five-case owner/other/photo/video
   trial with the self-paced check is deferred by the owner (parallax threshold calibration; `docs/evidence/face-2026-12-14/RESULTS.md`).
6. Demo rehearsal from `DEMO.md`, recording each step as the backup video; check the week-4 fixes
   there (owner-confirmed incident block asks for the password; `install_system.py status`).
7. Week 5: live health poll and Check now against the VM and the Windows PC;
   `accept_multi_host.py --host <vm> --host <winpc>` (requirement 57); `project.repository` and
   `project.deploy` on the VM, then link and start the unit by hand.
8. Last: 24 h soak.
