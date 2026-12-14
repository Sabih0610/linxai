# LINxAI demo runbook (about 15 minutes)

Plan: COMPLETION_PLAN_2026-12-06.md section 10. Every step names what to type, what the
audience should see, and the fallback if the VM or model is slow. Record each step once in
the rehearsal and keep the clips as the backup video. Status (13 Dec 2026): written, **not yet
rehearsed** (tab and button names were corrected against the desktop code on 13 Dec); the rehearsal is part of the combined lab session (end of PROGRESS.md).

## Before the audience arrives (30 minutes earlier)

1. Windows: close heavy jobs (the VM stalls when the host CPU is at 100 %; VM_LAB.md "Host
   load"). Disable sleep. Start Ollama on the host or VM as used in the rehearsal.
2. VM console: log in as the owner. The demo VM is set up with the lab kit (`deploy.sh`, which
   also installs the harmless `linxai-lab-acceptance.service` used in step 2) or with
   `install_system.py ... --service linxai-lab-acceptance.service` plus that fixture unit.
   Check the services and the kernel hook:
   ```sh
   systemctl is-active linxai-broker linxai-sensor linxai-policy
   cat /sys/kernel/security/lsm            # must list bpf
   sudo /usr/bin/python3 -I scripts/install_system.py status
   ```
3. Owner session: start `linxai-agent`, then `linxai-desktop`. Run `linxai --status` and check
   that core, broker, ebpf and policy say ready, and the model is reachable.
4. Warm the model with one throwaway request ("show memory usage") so the first visible request
   is not a cold load.
5. WSL lab: srl1 running with NETCONF configured (`srl-start.sh`, `srl-netconf.sh`); IoT simulator
   running (`iot-user-prep.sh`). Mosquitto active.
6. Open a terminal tab for the red-team fixture, and the backup video folder.

## 1. Plain English → typed preview → confirm → verified result (2 min)

Desktop, Assistant tab:
- Type `show memory usage`, press Send. Point out: the action (`memory.usage`), parameters,
  "Checked again at dispatch", "Verified afterwards", the security line, and that the full
  preview below is exactly what Confirm binds to.
- Press Confirm. Jobs tab: the job moves to succeeded; select it to read the result and the
  output (tick "Show technical details" for the raw record).
- Type `is port 443 blocked?`: a read-only `firewall.inspect` preview that needs administrator
  authorization (step 3 shows the prompt).
Fallback: CLI `linxai --ask "show memory usage"` then `linxai --confirm ID --digest DIGEST`.

## 2. Follow-up, explain, timeline (2 min)

- Type `restart linxai-lab-acceptance`, Send, Confirm (the broker asks for the password:
  step 3). Then type `restart it` to show the follow-up re-planned and re-previewed.
- Terminal: `linxai --explain JOB_ID` (plain-English explanation) and `linxai --timeline 20`.
- `linxai --logs 20 --summary`, then `linxai --logs 10 --module broker` (standard audit fields).

## 3. Privileged action: polkit password, then face authorization (2 min)

- The restart in step 2 raises the OS polkit prompt: type the password. Show that a wrong
  password or Cancel leaves the job failed with nothing changed.
- Face (only if the camera trials passed): Settings tab shows the challenge ("move your head
  slowly to your left, then to your right"). Say plainly that face is per operation, never a login, primary is off by
  default and the password fallback always works.
Fallback: skip face and say why (no qualified camera evidence).

## 4. Voice to preview (1 min)

- Press "Voice", say "show disk usage". The transcript fills the box and a
  preview appears; nothing runs until Confirm. Mention the model stays loaded between clicks.
Fallback: play the recorded clip.

## 5. Security: detect, block, restore (3 min)

- Terminal (owner, VM): `LINXAI_TEST_REDTEAM=1 python3 -B scripts/redteam_block.py --out runs/demo-block.json`
- Protection tab: the incident appears (`shell_network_connection` or `unusual_connection_attempt`)
  with target, uid and age; a later preview shows the warning line.
- The bounded response blocks only that uid → address:port for a limited time (BPF LSM). The
  fixture's retries (bash, python, IPv4-mapped IPv6, MPTCP) fail; other ports still connect.
- Show the block expiring (or revoke it: "Remove block…" next to the block, then Confirm).
Fallback: show `docs/evidence/vm-lab-2026-11-08/gate-e/` and the rehearsal clip.

## 6. DevOps recipe (2 min)

- Type `create a mern project in shop` (or `create a go project in demo`). Show the preview
  listing every file, Confirm, and the verified result. Mention that LINxAI writes files but
  never runs downloads or project scripts; `npm install` is the owner's step.

## 7. Network and IoT (2 min)

- Type `what can srl1 do`: answered from the device profile, nothing to confirm.
- Type `set the hostname of srl1 to demo-lab`: preview of the NETCONF change, Confirm, verified;
  then restore it from the Jobs tab (select the job, press "Undo…").
- Devices tab: asset `plc`, "Read its values (smart device)": Modbus points read (setpoint, pump, temperature).

## 8. Evidence table (1 min)

Close with a slide of gates A–H, the latest suite counts and the lab results (from
docs/report/06-testing-evaluation.md and PROGRESS.md). Say what is not proven yet: the soak ran 13.05 hours, not 24; voice was tried on a live microphone once, with one speaker and three phrases (two previewed correctly, one misheard and blocked), and the face was enrolled on the real webcam but is not qualified (the first spoof run did not qualify it and the self-paced check has not run on hardware); the priority policy under load was not measured (both attempts stalled the VM); the Windows approval path was tried with state-changing actions only in a second trial in which the requests were created on the server (the window's own clicks were not used), and network block and policy revoke were not trialled; Atomic Red Team detected 23 of 67 ordinary-user tests; automatic response is off by design.
(figures: `docs/evidence/soak-2026-12-12/README.md`, `docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`, `docs/evidence/vm-verify-2026-12-13c/`, `docs/evidence/priority-load-2026-12-13/`).

## If something fails live

Say what happened, show the recorded clip, and move on. Never retry a privileged step more than
once in front of the audience.
