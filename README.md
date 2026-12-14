# LINxAI Linux desktop development candidate

LINxAI combines a Linux desktop/CLI with typed administration, local natural-language
planning, durable operations, independent monitoring and scoped incident response.
The desktop/model run as an ordinary user. A separately protected broker enforces
OS authorization; no model command or UI credential flag grants privileges.

**Trying it as a teammate?** Download a ready-made Windows app or Ubuntu install from the GitHub Releases page and follow [the one-page team guide](docs/TEAM_QUICKSTART.md).

Start with [the candidate guide](docs/RELEASE_CANDIDATE.md),
[the current plan](docs/IMPLEMENTATION_PLAN.md), [verification](docs/VERIFICATION.md)
and [all original requirements 1–72](docs/REQUIREMENTS_TRACEABILITY.md).
Current status is PARTIAL: bounded workflows are integrated; full recipe/resource
breadth and target kernel/authentication/device/hardware/release acceptance remain.

```sh
python3 scripts/setup_dev.py
.venv/bin/python -B scripts/test.py offline
.venv/bin/python -B scripts/test.py linux
sh install.sh --desktop
```

LINxAI also answers greetings and questions about itself instantly and offline, and general questions through the local model as plain text that can never start an action (user manual 4.8).

Never run the application installer or desktop with sudo. No packages, services,
PAM, models or hardware are provisioned/opened as a startup side effect. See the
candidate guide for agent/desktop startup, optional local voice, protected bundle
review, reproducible artifacts and separately opt-in acceptance runners.

The original scope remains Linux administration, provisioning/DevOps, remote Linux,
network devices, SOC, independent deterministic kernel monitoring, bounded AI
response and validated recurring policies, account-bound face/password and voice.
Unknown source requirements remain unknown. No measured detection/overhead,
biometric assurance or universal threat-prevention claim is made.

Status on 13 December 2026 (each figure is from the evidence folder named): the offline suite
ran 1,277 tests with 0 failures and 0 errors on Windows (51 skipped; commit 8ec4568; an earlier run of 1263 tests at 8a6c70b is in docs/evidence/offline-suite-2026-12-13/), and 1255
tests with 0 failures on the lab VM (21 skipped, commit 0a0b459 after two test-only fixes,
`docs/evidence/vm-verify-2026-12-13b/`); the Linux suite was not repeated at the final commit. The
GitHub workflow `offline-and-unprivileged` passes on Python 3.11 and 3.12 at 8ec4568 in pull request 1
(`feat/mern-recipe` into `main`, still open); it had failed on every push since November because an
installed copy of the application did not start (three data files were missing from the package; fixed in
9c40aad). Later evidence-only commits have no CI result. The
longest integrated soak ran 13.05 hours, not 24 (`docs/evidence/soak-2026-12-12/`; the script's
verdict was FAIL on the pause rule only, and the owner accepted it as shortened). Planner accuracy
and safety are in `docs/evidence/planner-eval-2026-12-12/`. Of 67 ordinary-user Atomic Red Team
tests (out of 435 Linux tests), 11, then 13, then 21, then 23 were detected over four runs with new rules
and the root-side code cf4f49d, which the owner deployed on the VM on 13 December (256-byte argument
slots; verifier and LSM checks passed). Run d found 23 detected and 44 not detected, with one
unattributed incident (the operator's own grep of /etc/sudoers over SSH, not a test)
(`docs/evidence/atomic-red-team-2026-12-13/`, runs c and d). Run e (13 December, user-level monitor only, seven new argument-shape rules, commit 666e429) found **31 of 67 detected, 36 not, 0 unattributed incidents** (`docs/evidence/atomic-red-team-2026-12-13/run-e-666e429/`); the 36 left are single ordinary commands (discovery, base64, gzip, reads of /etc/passwd and similar) that stay unreported by design, listed with reasons in `docs/MONITORING.md`. The two newly detected tests
(T1059.004-9, T1690-5) had been missed only because the old probe cut arguments at 96 bytes;
T1070.003-8 is a miss by design. Four rules that one ordinary user could not trigger
(`ssh_unusual_port`, `malware_callback_port`, `web_account_command_execution`, `sudoers_write`) each raised an
incident in an owner-run script (`docs/evidence/rules-owner-run-2026-12-13/`). All eleven kernel bypass cases
(BP-001 to BP-011) were detected on the VM. The first real trial of approving an action from the
Windows console (`python -m ui.console`) passed five cases on the lab VM and found three console
defects, all fixed; only a read-only firewall action was approved this way
(`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`). An audit then found 43 registry operations,
9 of which need the administrator password (5 polkit actions, all `auth_admin`); five wording or flow
defects were fixed. A second trial, with the owner typing every password, approved service restart and stop
on a test unit, a firewall inspection and a priority lower and restore, refused a face request without a
password prompt and refused an expired preview; there the requests were created on the server and the
approval window was opened with the console's exact command, so the Windows window's own clicks were not
used (`docs/evidence/approval-coverage-2026-12-13/`). Network block and policy revoke were not trialled. The priority policy under load was
not measured: both load attempts stalled the 2-vCPU VM (`docs/evidence/priority-load-2026-12-13/`).
Automatic response is off by design: LINxAI detects, proposes bounded actions and requires
approval. Face sign-in has not been tested on real hardware. Voice: the packages and the tiny English Whisper model are
installed on the lab VM and three synthesized clips read from files were recognised (`docs/evidence/voice-2026-12-13/`);
no real microphone, speaker or noise run has been made. The 24-hour soak has not been run. The manuals are
[docs/USER_MANUAL.md](docs/USER_MANUAL.md) and [docs/INSTALL_MANUAL.md](docs/INSTALL_MANUAL.md); the
thesis is in `docs/report/` and the slides are in `docs/presentation/`.

Network and system engineering extensions (November 2026):
[network devices over NETCONF](docs/NETWORK_DEVICES.md) (typed OpenConfig and native
features, confirmed commit, verified restore, coordinated multi-device batches),
[device discovery, vendor knowledge base and chat grounded in gold capability
profiles](docs/DISCOVERY.md) (Nokia SR Linux lab and Cisco IOS XR sandbox, local
`qwen2.5:1.5b`/`0.5b` with blind evaluation), [IoT](docs/IOT.md) and
[agentless Linux/Windows targets](docs/AGENTLESS.md). Progress log: [PROGRESS.md](docs/PROGRESS.md).

Test labs (the VirtualBox `LINxAI` VM and the WSL2 network/IoT lab), how they were built
and how to rebuild them: [VM_LAB.md](docs/VM_LAB.md).

Older status, sudo-installer and timing claims are retained only as
[historical documentation](docs/history/README_PRE_CANDIDATE.md).
