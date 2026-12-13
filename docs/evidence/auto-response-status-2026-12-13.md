# Automatic response: status (read-only finding, 13 December 2026)

No code, configuration or service was changed for this note. It is a reading of the repository at the commit it was written on
(`docs/RESPONSE_POLICIES.md`, `docs/IMPLEMENTATION_PLAN.md`, `docs/COMPLETION_PLAN_2026-12-06.md`, `security/`, `operations/`, the evidence
folders named below). Nothing was run on a VM. It makes no recommendation to enable anything.

## What exists today

* **Typed response action.** `response.network.block` and `response.policy.revoke` in the shared registry / OperationService / broker
  (`operations/response_contracts.py`). A policy's scope is exactly owner UID + IPv4 address + TCP destination port; the target is built from
  the kernel evidence (`security/response.py block_request`); the model only chooses a duration of 30-300 s (default 120 s if it is slow or wrong).
* **Policy memory with validation and expiry.** `security/policy.py` (`Authority`) and `security/policy_daemon.py` run as the root policy daemon.
  A policy is versioned, carries provenance (source event, root configuration hash, program digest, boot, operation UUID), expires on
  CLOCK_BOOTTIME and is revocable. It is `installed` after the map entry reads back and `active` only after a postcondition probe (EPERM plus a
  kernel denial counter increase); a failed install is `review_required`. A restart restores a policy for its original expiry only if owner,
  target, configuration hash, program digest and qualification are unchanged. Raw shell commands and PIDs are not stored as policy.
* **Native enforcement** (`security/enforce.c`, BPF LSM `socket_connect` and `socket_sendmsg`), usable only after a per-boot qualification
  (`security/kernel.py`) that is bound to the boot id and program hash.
* **An automatic worker** (`security/response.py ResponseWorker`), started by `operations/agent.py:123-125`, which reads pending incidents and
  proposes a block with `interactive=False` (restriction only; no OS-authentication prompt).

## Exactly which switch keeps it off

`auto_enabled` in the **root-owned** `/etc/linxai/response.json`. The installer writes it `false` (`scripts/install_system.py:382`,
`deployment/response.example.json`; lab value in `docs/VM_LAB.md:146`). It is checked twice:

1. `security/response.py:79`: `ResponseWorker.tick` reads the policy daemon's status and, unless `auto_enabled` **and** `qualified` are both `True`,
   sets its health to `disabled_or_unqualified` and returns before reading any incident. (A scheduling hint only.)
2. `security/policy.py:68-70`: `Authority.automatic` raises `PermissionError("Root owner configuration disables automatic responses")` unless
   the root configuration says `true`. This is the authoritative refusal; the user-side UI, the model and the incident text cannot change it
   (`test_response_policy.py` `test_auto_owner_limits_are_root_config_and_user_wire_cannot_grant_them`).

`operations/status.py:158` shows the state as "automatic mode off". The `12d` VM evidence (`docs/evidence/vm-verify-2026-12-12d/README.md`) reports
`policy ... kernel qualified; 0 active block(s); automatic mode off`. The owner's manual "Preview bounded incident response" path (interactive,
with authentication) is separate and is not what this switch controls. The old process-termination responder is deleted (`executor/auto_response.py`
is no longer in the tree).

## Gates in AGENTS.md / the plan that are not yet met

AGENTS.md: "Keep existing auto-response disabled until identity, policy and verification work passes." The plan's own rule: a gate is PASS only with
acceptance evidence; code plus mocks is not PASS.

| Gate | Met? | Evidence |
|---|---|---|
| Typed, scoped, expiring, versioned policy; no raw command or PID reuse | Met in code | `security/policy.py`, `docs/RESPONSE_POLICIES.md`, `test_response_policy` (simulated providers) |
| Outcome validated before a policy is promoted (postcondition probe, not exit code) | Met in code; native evidence is older | Block 8/8 and qualify digest 5515d15b on 13 Nov (`docs/COMPLETION_PLAN_2026-12-06.md` row E); policy `kernel qualified` in the 12 Dec VM status lines. The plan row (`IMPLEMENTATION_PLAN.md:70`) still says re-qualification with the fixed fast-open probe on kernel 6.8.0-155 is "not yet run"; the two statements are not reconciled here |
| Automatic path on a real kernel (incident to proposal to root authority to native block, recurrence without the model, restart, reboot) | **Not met** | Listed as outstanding in the completion plan (row E: "automatic path on a real kernel ... restart and reboot") and `IMPLEMENTATION_PLAN.md:70`; every test that sets `auto_enabled` true uses simulated providers; no evidence folder shows it enabled on the VM |
| Identity: facial recognition with account binding, protected enrollment, spoof testing and trusted password fallback | **Not met** | Gate G: "Real OS auth, camera/spoof/microphone/WER pending; primary face defaults off" (`IMPLEMENTATION_PLAN.md`); `face.example.json` has `primary_enabled: false`; completion plan row G "nothing" on target. Password fallback exists in code, no hardware evidence |
| Measured false positives and detection-to-alert latency (gate H) | **Not met** | The plan asks for event loss, false alarms and delays "independently of model latency"; the 13 Dec ordinary-user Atomic run caught 11 of 67 tests (`docs/evidence/atomic-red-team-2026-12-13/`), a coverage figure, not a false-positive rate. The soak was accepted at 12-16 h instead of 24 h (owner decision) and must be reported as shortened |
| Detection must work with the model busy | Not shown for the response path | Model-routed requests on the 2-vCPU VM starved monitoring in two soak cycles (owner memory note); the worker's model call has a 10 s budget and a default duration, but no VM measurement of the worker under load is in the evidence |
| Benign near-match does not trigger a policy; expiry and revocation on a real kernel | Partly | Near-match (uid, port, address, UDP) and expiry/revoke passed in `gate-e` on 9 Nov; not repeated with the automatic path |

Summary: the mechanism and its root-side refusal exist and are tested in simulation; the automatic path has no real-kernel acceptance evidence and the
identity gate is open, so by the project's own rules the switch stays `false`.
