# Automatic SSH blocking: results so far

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

## Next

`scripts/lab/vm/autoblock-console.sh on` at the VM's text console (password at polkit's prompt), then `ingress-live-trial.sh`. See `OWNER_STEPS.md`.
