# Second approval trial: one action per family (13 December 2026, about 13:20 to 13:35 VM UTC)

Lab VM, root-side code cf4f49d, agent and helper from `~/linxai-lab/cf4f49d-user/src` with the fixed
`operations/approve_helper.py` and `ui/plain.py` of commit 7500e4f copied in. The owner typed every password
(sudo for the rule, polkit for each approval) in a terminal; nobody else saw or stored it.

**How it was driven.** Not through the Windows window. Each request was created on the server through the
running agent (`operations.cli --ask`, or the agent's `typed_preview` / `restore_job` calls), and the approval
window was opened with the exact command the console issues
(`ssh -t … "cd '<folder>' && exec python3 -B -m operations.approve_helper --job <id> --digest <digest>"`).
So the helper, `pkttyagent`, the polkit rule, the broker and the verification are exercised; the clicks in the
console window are not (the button itself was exercised in the first trial; card wording is covered by window tests).

| Step | What the terminal showed | Server record | Result |
|---|---|---|---|
| Rule installed | install script | `approval-check.sh`: four `pkcheck` exit 2, `status.remote_approval = True` | pass |
| `service.restart` linxai-lab-acceptance | card, code `67269ef0b433`, polkit prompt "Authorize LINxAI service.restart on linxai-lab-acceptance.service", "was restarted", "checked afterwards" | polkitd 13:25:42 ONE-SHOT `org.linxai.service.manage`; unit `inactive` -> `active` | pass |
| Expired preview (`service.stop`, `yes` typed after the minute) | "This preview has expired or was already used (a preview lasts one minute). Ask again in the LINxAI window. Not approved. Nothing was changed." No password prompt | polkitd 13:27:52 agent registered and unregistered in the same second, no authentication; unit still `active` | pass (new wording confirmed) |
| `service.stop` linxai-lab-acceptance | card, code `505c1226362e`, polkit prompt, "was stopped", "checked afterwards" | polkitd 13:28:24 ONE-SHOT `org.linxai.service.manage`; unit `inactive` | pass |
| `firewall.inspect` port 22 | card, code `2dc762534564`, polkit prompt, rule list (accept, ip and ip6) | polkitd 13:28:53 ONE-SHOT `org.linxai.firewall.read` | pass |
| `process.priority.lower` (throwaway `sleep`, pid 491127) | ordinary confirm, no password | job succeeded, verified, nice 0 -> 10 | pass |
| `process.priority.restore` (undo of the above) | risk line "It raises one program's processor priority back to what it was … Nothing else is changed." (no mention of a system service), code `6f6a847043b1`, polkit prompt "…process 491127 (start 3775006) to nice 0", "has its earlier priority back" | polkitd 13:29:35 ONE-SHOT `org.linxai.process.manage`; nice 10 -> 0 | pass |
| `auth.face.enroll` (helper run with no input) | "Face sign-in is set up and removed at the server itself … This window cannot do it for you. Not approved. Nothing was changed." | no polkit agent registration; job cancelled | pass (refused as designed) |
| Rule removed | remove script | four `pkcheck` exit 1, `status.remote_approval = False` | pass |

Clean-up: the `sleep` process was ended by pid; the test unit is `inactive` as at the start.
Server records: `server-records-trial-2026-12-13.txt`.

Not covered: `response.network.block` / `response.policy.revoke` (they need an incident and a model call on the
2-vCPU VM; unit tests only); the console window's own clicks for these actions; a wrong password in this trial
(covered in the first trial); a graphical polkit prompt; polkit versions other than 124; services outside the
broker allow-list (refused by design).
