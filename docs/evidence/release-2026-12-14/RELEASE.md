# Release v0.1.0 and the Linux checks: what ran on 14 December 2026

Scope: the GitHub release workflow, the first tagged release, and the Linux ordinary-user workflow. Figures are from the named runs.
Nothing here shows that a person downloaded and ran a published file outside CI.

## Pull requests and rehearsals

- PR #4 (the face window and release packaging) merged with 4 checks passed; `main` became ac14956.
- Release workflow rehearsal 1 (run 49251024595): `windows-console` succeeded; `linux-download` **failed** with "Unsafe installation directory: /tmp". The check installed under /tmp and the installer correctly refused. This was a defect in the check, not in the installer.
- Fix in PR #5: the check installs under the real home. PR #5 was merged as 383b89b **without waiting for its own checks**.
- Rehearsal 2 (run 49251417420): all jobs succeeded.

## Tag v0.1.0 (run 49251987992)

Jobs `windows-console`, `linux-download`, `bundle` and `publish` all succeeded. The release holds:

| File | Size |
| --- | --- |
| LINxAI-Console-0.1.0-windows-x64.zip | 51,439,201 bytes |
| LINxAI-0.1.0-linux.tar.gz | 2,473,322 bytes |
| SHA256SUMS.txt | not recorded |

## Linux workflow ("Linux ordinary-user checks")

It succeeded on 383b89b. Which groups of `scripts/test.py` this covers is in `docs/VERIFICATION.md`, section "Release v0.1.0, face, conversation: 13 and 14 December 2026": the workflow runs `scripts/run_candidate.py`, whose first step is `scripts/test.py all`, and that includes the `linux` group (`tests.test_linux_integration`, `tests.test_native_runtime`, `tests.test_native_agent`, `tests.test_native_workflows`) together with all other groups. The opt-in groups skip unless their environment variable is set. This ran on a GitHub ubuntu-24.04 runner, not on the lab VM. Per-version test counts and the individual Python 3.11 and 3.12 results: not recorded.

## Offline suite

Windows, on the merged code before the push: 1,459 run, 48 skipped, 0 failures, 0 errors.

## Not shown

- Nobody has downloaded and run the published Windows zip or the Linux archive outside CI. The Windows download check is being done separately; its record belongs in `docs/evidence/release-2026-12-14/WINDOWS_DOWNLOAD_CHECK.md` (not written by this change).
- The Linux archive was not run by hand on the lab VM or a real Linux desktop (none recorded).
- PR #5's own checks were not waited for before the merge; the results above are from the later runs.

## Defect in the v0.1.0 Windows download, and 0.1.1

- The published v0.1.0 Windows console starts but freezes when it connects, before its ssh starts: the window title was set from the connecting worker thread, which blocks on the real Windows Qt platform. Every earlier check ran offscreen and could not see it. Found on 14 December by running the downloaded exe (`WINDOWS_DOWNLOAD_CHECK.md`). The v0.1.0 Linux archive is not affected.
- Fixed in 0.1.1 (title set on the GUI thread, with a test that fails on the old code). A local build of 0.1.1 connected to the lab VM and stayed connected for the 35 s watched (`console-0.1.1-connected.png`); "hi", "show memory usage" and "is ssh running" returned the expected reply or preview through the same bridge code run from source, nothing confirmed. Not shown: a request typed into the exe's own window, another PC, a state-changing action from this build.
- Offline suite on Windows with the fix and the version change: 1,460 run, 48 skipped, 0 failures, 0 errors.
- The lab VM stopped answering SSH during this check after about 16 hours up; cause not established. It was powered off and started again; all six units came back active.
