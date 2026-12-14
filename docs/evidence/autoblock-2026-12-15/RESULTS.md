# Automatic SSH blocking: results

## Observe-only kernel check on the lab VM

Owner run, 14 Dec 2026 about 20:35 UTC, output read from the owner's terminal (the output file itself is not in the repository).

- Bundle a8319dd deployed on the lab VM (RESULT PASS). Kernel 6.8.0-155.
- `scripts/lab/vm/ingress-observe-check.sh` (sudo): every line PASS, including compile and attach of `security/enforce_ingress.c` in observe-only
  mode, the match of a blocked {127.0.0.2, local port} entry, the port and expiry near-match cases, the dual-stack line (the hook matched an IPv4 SYN
  that reached the `[::]` listener, counter 1) and IPv6 (passed, not counted). Final line `RESULT: PASS (0 failing check(s))`.
- Journal facts read on the VM: `_SYSTEMD_UNIT` is `ssh.service`, `_COMM` is `sshd`; Accepted lines look like
  `Accepted publickey for linxai from A.B.C.D port N ssh2: ED25519 SHA256:...`; listeners are 0.0.0.0:22 and [::]:22.

What this shows: the kernel program compiles, passes the verifier and attaches on 6.8.0-155, and its lookup (source, port, expiry) behaves as designed on a
plain and a dual-stack listener. What it does not show: **no real block has been made yet**. In observe-only mode the hook counts and never drops.
The enforcing path (a non-zero return that drops the SYN), the daemon's decision from real failed logins, expiry, the off switch and the
policy being switched on by the typed administrator action have not run on the VM.

## Note on the C file

`security/enforce_ingress.c` still contains the comment "UNCOMPILED on a real kernel as of 15 December 2026". That statement is now out of date
(it was compiled and attached in the run above). The file's sha256 is recorded in the lab bundle manifest and was deployed as a8319dd, so the C file was left
byte-identical on purpose; this note is the correction. Change the comment only together with the next change to the program.

## Switch-on and live trial on the lab VM (owner runs, 14 Dec 2026 about 22:17 to 22:30 UTC)

Read from the VM transcripts (`~/linxai-lab/face-2026-12-14/runs/autoblock-on-*.txt`) and the owner's terminal. These lines update the
"have not run" statement above.

**First `autoblock-console.sh on` (22:17 UTC): FAIL, a defect in the script.** It called its helper as `run on`, so the helper read `on` as an
address to unblock and the agent refused the preview ("address must be a canonical IPv4 address"). Nothing was changed; the user-unit agent was
started again. Fixed (the action is passed directly, unknown actions are refused); the fixed script's sha256 begins `2a5f6da79084dc25`.

**Second `autoblock-console.sh on`: `RESULT: PASS: on succeeded and the broker verified it`.**
- Preview: `response.autopolicy.set {"block_s": 60, "days": 1, "enabled": true, "threshold": 6, "window_s": 120}`, privilege
  `authenticated_admin`, mandatory checks `linux_runtime, trusted_executable, authenticated_authorization, autopolicy_owner_scope`,
  postconditions `exit_code, autopolicy_applied`.
- The owner typed `yes` and the password at polkit's text prompt on tty1. Job states: validating, dispatching, succeeded. Result: enabled yes,
  version 1, state active. Afterwards: inbound blocker `ready` (loaded, own self-test passed), policy state `active`.

**`ingress-live-trial.sh` (netns mode, kernel 6.8.0-155-generic): `RESULT: PASS (0 failing check(s))`.** Fake attacker 10.77.0.2 in a temporary
namespace, VM side 10.77.0.1.

| Check | Result |
| --- | --- |
| Policy on by the typed action; blocker loaded and self-tested | PASS |
| Namespace and veth built; baseline connection to sshd on 10.77.0.1:22 | PASS |
| A. One failed sign-in does not block | PASS |
| B. Repeated failures block the source (after 7 failed connections; 6 failures counted, threshold 6) | PASS |
| Status shows the block with time left (59 s) | PASS |
| TCP connect from 10.77.0.2 to port 22 fails (SYN dropped) | PASS |
| The VM's own loopback and main-namespace connections to port 22 still work; open session not cut | PASS |
| C. Block removed after its time; 10.77.0.2 connects again | PASS |
| D. Off file cleared every block in 1.0 s; daemon reports `off_switch`; no new block while it exists; watching resumes on removal, no restart | PASS |
| Cleanup: namespace, veth, off file and temporary files removed | done (exit 0) |

Limits of this trial: one attacker address on a private veth inside the VM, IPv4, port 22, lab numbers (6 in 120 s, 60 s block). No attack from
another machine was run, no timing figure beyond those printed was measured, and the hourly and simultaneous caps were not exercised on the VM
(offline tests only). `off` and `unblock` through the console script have not run.

## Next

`autoblock-console.sh off` at the VM's text console to switch the lab policy off again (it also ends by itself after 1 day).
