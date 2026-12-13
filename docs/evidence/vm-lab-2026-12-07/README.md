# VM and WSL lab evidence, 7-8 December 2026

VM clock was about 6 h slow until time sync on 7 Dec ~16:12 UTC; timestamps before that in these files are off by that amount.

Sources: lab VM `~/linxai-lab/edff5e1-dirty-20261207064637/runs/` (top-level files and the
`.log` files now in `logs/`), lab VM `~/linxai-lab/*-session*.log` (in `logs/`), and the
WSL `Ubuntu-24.04` home directory (in `wsl/`). Files were copied unchanged. The desktop SQA
runs are in `../sqa-2026-12-07/`. Results below are read from the files themselves.

## VM results (`runs/`)

| File | What it is | Result in the file |
|---|---|---|
| `gate-e-qualify-20261207-020423.json` | Gate E kernel qualification of the LSM block program | `passed: true`, origin `actual_kernel_probe`, 11 cases (deny, deny-v4mapped, deny-mptcp, deny-fastopen, uid/port/address/v4mapped-address/udp near-match, revoke, expiry), `not_applicable: []` |
| `gate-e-qualify-20261207-020423.json.err` | stderr of the same qualification run | empty (0 bytes) |
| `ebpf-kernel.json` | In-kernel eBPF cost, before the ring-buffer change | `within_target: false` (target 2.0 %); `share_of_cpu_capacity_pct` idle 0.0751, workload 8.8769; kernel 6.8.0-155-generic, 2 CPUs |
| `ebpf-kernel-ringbuf.json` | In-kernel eBPF cost, after the ring-buffer change | `within_target: true` (target 2.0 %); `share_of_cpu_capacity_pct` idle 0.0036, workload 0.1607 |
| `detection-ringbuf.json` | Detection acceptance after the ring-buffer change | 4/4 fixtures detected (reverse shell, nc, port 31337, nmap); latency 0.53-1.64 s; `false_alarms: []` |
| `detection-ringbuf-quiet-1.json` | Detection acceptance, repeat on a quiet system | 4/4 detected; latency 0.38-0.77 s; `false_alarms: []` |
| `detection-ringbuf-quiet-2.json` | Detection acceptance, second quiet repeat | 4/4 detected; latency 0.2-0.63 s; `false_alarms: []` |
| `redteam-block-20261207-095809.json` | Red-team block run (first attempt) | failed: "monitor raised an incident for the reverse shell" `ok: false`, `rule: null`; run stopped after 2 steps |
| `redteam-block-20261207-100322.json` | Red-team block run (second attempt) | all 14 steps `ok: true`; incident rule `shell_network_connection` after 0.33 s; kernel block verified 15.2 s from attack; retries (bash, python, v4mapped, mptcp, fastopen) `EPERM (blocked)`; port 4443 still connects; block survives policy-daemon restart; expired by itself after 136.6 s |
| `redteam-block-20261208-172741.json` | Red-team block on the ring-buffer sensor (8 Dec, console) | all 14 steps `ok: true`; incident `shell_network_connection` after 0.19 s; response from evidence (model timed out); kernel block verified 26.4 s from attack (includes the owner typing the password); retries (bash, python, v4mapped, mptcp, fastopen) `EPERM (blocked)`; port 4443 still connects; block survives policy-daemon restart; expired by itself after 147.7 s |
| `restore-acceptance-20261208-172741.json` | Restore result written again by the 8 Dec red-team run | same content as `restore-acceptance-20261208-172512.json` |
| `broker-acceptance-20261208-172507.json`, `broker-acceptance-20261208-172512.json` | Broker acceptance on the upgraded install (8 Dec, console) | 3 broker operations succeeded and verified; restoration succeeded (the second file is the same result copied again by the restore runner) |
| `restore-acceptance-20261208-172512.json` | Restore acceptance (8 Dec, console) | lower to nice 10 verified; above-floor request refused (`InvalidParameters`); restore succeeded; nice_final 0 |
| `integrated-acceptance.json` | End-to-end integrated acceptance, 13 steps (8 Dec, after the SQA-15 follow-up fix) | 13/13 pass; the first run the same day failed `context_follow_up_and_admin_preview` (12/13) before the fix |
| `broker-acceptance-20261207-095729.json` | Root broker acceptance (service actions on `linxai-lab-acceptance.service`) | 3/3 operations `succeeded`, `verified: true`, `audit_complete: true`; restoration `succeeded` |
| `broker-acceptance-20261207-095737.json` | Same broker acceptance, written by the restore run | same content as above: 3/3 `succeeded`, restoration `succeeded` |
| `restore-acceptance-20261207-095737.json` | Priority lower/restore acceptance | lower `succeeded` (nice 10); above-floor request `refused: InvalidParameters`; restore `succeeded`, `nice_final: 0` |
| `restore-acceptance-20261207-095809.json` | Same restore result, written by the first red-team run | identical content to the file above |
| `install-status-before-reboot.json` | `install_system status` after installing with `--enable` | `installed: true`; broker, sensor, policy active and enabled; owner uid 1000 |
| `install-status-ringbuf.json` | `install_system status` after the in-place upgrade with the ring-buffer change | `installed: true`; broker, sensor, policy active and enabled; owner uid 1000 |
| `windows-agentless-acceptance.json` | Windows agentless acceptance (VM to Windows host over SSH) | all 9 checks `ok: true`: reads verified; Spooler restart/stop/start verified and returned to Running; unknown service, injection, raw command, file write, 7 critical services and host-key mismatch refused |
| `multi-host-acceptance.json` | Multi-host acceptance, requirement 57 (`vm` linux_agentless and `winpc` windows_agentless) | `result: PASS`; sequential 10 commands `all_verified: true`, p50 2.998 s, p95 4.684 s; concurrent 10 commands `all_verified: true`, wall 14.749 s. File note: distinct endpoints do not by themselves prove separate machines |

## Logs (`logs/`)

| File | What it is | Result in the file |
|---|---|---|
| `console-session-20261208.log` | Console session 8 Dec: broker, restore, red-team block on the ring-buffer sensor | broker rc=0, restore rc=0, redteam rc=0 (14/14) |
| `vm-offline.log` | Offline test suite on the VM (system Python) | `SUMMARY group=offline run=415 skipped=0 failures=1 errors=0` (failure: `test_tampered_extra_or_escaping_members_are_refused`) |
| `vm-offline-venv.log` | Offline test suite on the VM (app venv) | `SUMMARY group=offline run=416 skipped=6 failures=0 errors=0` |
| `vm-offline-after-sqa-fixes.log` | Offline test suite after the desktop SQA fixes | `SUMMARY group=offline run=417 skipped=6 failures=0 errors=0` |
| `vm-offline-ringbuf.log` | Offline test suite after the ring-buffer change | `SUMMARY group=offline run=422 skipped=7 failures=0 errors=0` (log also prints "ERROR: BCC not installed" from a capability check; one test skipped because BCC is not importable) |
| `vm-linux.log` | Unprivileged Linux integration suite (system Python) | `SUMMARY group=linux run=31 skipped=0 failures=2 errors=0` (failures: `test_installed_console_launcher_as_ordinary_user`, `test_actual_remote_peer_protocol_and_persistent_replay_without_ssh`) |
| `vm-linux-venv.log` | Unprivileged Linux integration suite (app venv) | `SUMMARY group=linux run=31 skipped=0 failures=0 errors=0` |
| `vm-linux-ringbuf.log` | Unprivileged Linux integration suite after the ring-buffer change | `SUMMARY group=linux run=31 skipped=0 failures=0 errors=0` |
| `root-session-1.log` | Root session 1: lab deploy, Gate E qualification, first eBPF benchmark | qualify rc=0 (PASS); bench rc=1 (bpftool does not report owning processes). Journal also shows an earlier qualification failure at 01:34 and a pass at 02:04 |
| `root-session-2.log` | Root session 2: eBPF benchmark, system install `--enable`, reboot | bench `within_target: false` (idle 0.0751, workload 8.8769), rc=1; install rc=0; status rc=0 |
| `root-session-3.log` | Root session 3: in-place upgrade with ring-buffer probes, benchmark | install rc=0; status rc=0; bench `within_target: true` (idle 0.0036, workload 0.1607), rc=0 |
| `console-session.log` | Console session: broker, restore and first red-team run | broker rc=0; restore rc=0 (PASS); redteam rc=1 (FAIL: no incident raised) |
| `redteam-session.log` | Console session: second red-team run with policy-daemon restart | `PASS 14/14 steps`; redteam rc=0 |

## WSL results (`wsl/`)

| File | What it is | Result in the file |
|---|---|---|
| `netconf-acceptance-2026-12-07.json` | NETCONF device acceptance (WSL network lab) | all 11 checks `ok: true`: set and restore verified with independent reads; reused transaction, stale revision, pending foreign edits, non-allowlisted interface and host-key mismatch refused; device auto-rollback of unconfirmed commit observed |
| `iot-acceptance-2026-12-07.json` | IoT acceptance (Modbus PLC and MQTT home devices) | all 19 checks `ok: true`: set/replay-refused/restore for PLC setpoint, PLC pump, lamp and fan; bounds, read-only, wrong type, stale revision, forged state and wrong broker credentials refused; silent device reported as `execution_failed`. Same content as `../iot-lab-2026-12-07/iot-acceptance.json` |
| `mern-live-2026-12-07.json` | Live MERN project recipe run (generate, MongoDB, server tests, API, client build) | all 10 steps `ok: true`; server `node --test` 2 pass 0 fail; API POST 201, invalid items 400; API runs as uid 1000 |
| `mern-live-2026-12-07.log` | Console output of the same MERN run | `PASS 10/10 steps` |
