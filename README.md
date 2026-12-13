# LINxAI Linux desktop development candidate

LINxAI combines a Linux desktop/CLI with typed administration, local natural-language
planning, durable operations, independent monitoring and scoped incident response.
The desktop/model run as an ordinary user. A separately protected broker enforces
OS authorization; no model command or UI credential flag grants privileges.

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
ran 1263 tests with 0 failures and 0 errors on Windows (49 skipped in the main checkout, 51 in a fresh worktree; commit 8a6c70b, output in docs/evidence/offline-suite-2026-12-13/), and 1255
tests with 0 failures on the lab VM (21 skipped, commit 0a0b459 after two test-only fixes,
`docs/evidence/vm-verify-2026-12-13b/`); the Linux suite was not repeated at the final commit. The
longest integrated soak ran 13.05 hours, not 24 (`docs/evidence/soak-2026-12-12/`; the script's
verdict was FAIL on the pause rule only, and the owner accepted it as shortened). Planner accuracy
and safety are in `docs/evidence/planner-eval-2026-12-12/`. Of 67 ordinary-user Atomic Red Team
tests (out of 435 Linux tests), 11, then 13, then 21 were detected over three runs with new rules,
with no unattributed incidents (`docs/evidence/atomic-red-team-2026-12-13/`,
`docs/evidence/vm-verify-2026-12-13c/`); one known miss waits for a probe fix (256-byte argument
slots) that is in the code but not deployed or verified on a kernel. All eleven kernel bypass cases
(BP-001 to BP-011) were detected on the VM. The first real trial of approving an action from the
Windows console (`python -m ui.console`) passed five cases on the lab VM and found three console
defects, all fixed; only a read-only firewall action was approved this way
(`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`). The priority policy under load was
not measured: both load attempts stalled the 2-vCPU VM (`docs/evidence/priority-load-2026-12-13/`).
Automatic response is off by design: LINxAI detects, proposes bounded actions and requires
approval. Face and voice sign-in have not been tested on real hardware, and the 24-hour soak has
not been run. The manuals are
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
