# First real trial of "Approve on the server…": results (13 December 2026)

Run by the owner from the Windows console (`python -m ui.console`, Windows 11, OpenSSH_for_Windows 9.5p2) against the lab VM
(Ubuntu 24.04, polkit 124, OpenSSH 9.6p1), following `PROCEDURE.md`. The owner typed every password; nobody else saw or stored it.
Root-side code on the VM: 0f60f7f. Agent and helper on the VM: `~/linxai-lab/b1a8a39-user/src` (the sheet says `0f60f7f/src`;
the folder was changed because the agent unit had moved). Trial action: "is port 22 blocked" (`firewall.inspect`, polkit action
`org.linxai.firewall.read`). Times are VM UTC. Server-side records: `server-records-2026-12-13.txt` (polkitd journal and broker records).

## Outcome

| Case | Time | What the owner saw | Server record | Result |
|---|---|---|---|---|
| Rule installed | 01:08 | install script printed the 15-line rule, sha256 `0485defb…515a` | `approval-check.sh`: four `pkcheck` exit 2, `status.remote_approval = True` | pass |
| Confirm without the approval window | 01:35:46 | (plain Confirm pressed) | broker: `authentication_authorization_required`, "no authentication agent is available… nothing was changed", executed false | pass (refused as designed) |
| (c) `yes` + wrong password | 01:36:38, 01:37:17 | Jobs tab: "Did not work" (twice) | polkitd: agent registered for the agent process, "FAILED to authenticate"; broker: executed false | pass |
| (a) `yes` + correct password | 01:37:30, 01:53:12 | Jobs tab: "Done" (twice) | polkitd: "successfully authenticated … ONE-SHOT authorization for action org.linxai.firewall.read"; broker: succeeded, executed true, verified | pass |
| (b) `no` | about 01:52 | "Not approved. Nothing was changed."; Jobs tab: "Cancelled" (job f0f69be2) | no broker record, no polkit agent registration | pass |
| (e) helper run again for finished job 472bedbc | about 01:56 | "This preview was already confirmed, cancelled or finished. Not approved. Nothing was changed." No `yes` prompt, no password prompt | no new broker record | pass |
| (d) wait over a minute, then `yes` | 01:58:43 | "ValueError: Preview expired, consumed or absent Not approved. Nothing was changed." No password prompt | polkitd: agent registered and unregistered in the same second, no authentication; no broker record | pass (behaviour); wording defect, fixed |
| Placeholder arguments (`JOB-ID`, `DIGEST`) | twice | "This is not a job id and digest from the LINxAI window. Not approved. Nothing was changed." | none | pass (not a planned case) |
| Rule removed | about 02:00 | remove script | `approval-check.sh`: four `pkcheck` exit 1, `status.remote_approval = False` | pass |

The question the sheet left open is answered: polkit 124 accepts `pkttyagent` registered for the agent's process
(`--process <pid>,<start time>`), and the authorization it grants is one-shot and for the named action only.

## Defects the trial found (all fixed the same day, each with a test that fails without the fix)

1. **Server could not be added on a stock Windows PC** (3abcaf8). Windows OpenSSH 9.5 `ssh-keyscan` stops with
   `choose_kex: unsupported KEX method sntrup761x25519-sha512@openssh.com` and prints no key, so the console said "The server did not
   offer a host key that could be read". The console now falls back to `ssh` itself, connecting as nobody and offering no key, agent
   or password, and shows the offered key for the owner to compare; nothing is trusted by scanning.
2. **Servers dialog could not be closed** (7ff92be). An attribute named `done` hid `QDialog.done`, so Close raised
   `TypeError: 'Done' object is not callable`.
3. **Raw error text in case (d)** (0a0b459). The agent's refusal reached the person as `ValueError: Preview expired, consumed or absent`.
   The helper now says "This preview has expired or was already used (a preview lasts one minute). Ask again in the LINxAI window."

## Not covered

* The baseline "no button before the rule" and "no button after removal" were checked through `approval-check.sh`
  (`status.remote_approval`), not by looking at a card in the window.
* The "wait over a minute on a fresh card without pressing anything" part of case (d) was not reported.
* Only the read-only firewall action was tried. No state-changing action (service stop/restart) was approved this way.
* A graphical polkit prompt was not tested: the lab VM has no desktop session. Wrong password and cancel were exercised through the
  text prompt only (cases b and c).
* The digest used in case (e) was copied from the case (b) window; the helper refused on the job's state. Whether the digest of job
  472bedbc was the same value was not recorded.
* The fixes of defects 1–3 were verified by unit and window tests and, for defect 1, against the VM; the trial was not repeated end to end
  after defect 3.
