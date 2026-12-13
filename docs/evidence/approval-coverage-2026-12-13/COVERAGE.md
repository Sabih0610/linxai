# Approval coverage audit: every administrative action through the Windows console (13 December 2026)

Scope: code-side audit of the whole action registry against the broker, the shipped polkit policy, the optional remote-approval
rule, the console window and the approval helper, plus read-only checks of the lab VM as the ordinary user (`linxai`, no sudo, no
password, nothing confirmed, nothing installed). Base: branch `feat/mern-recipe` (36340dc). Fixes and tests are in the commit that carries this file.

## 1. Counts

`operations/registry.py` defines **43** operations.

| Kind | Count | Needs the root broker |
|---|---|---|
| Administrator, state-changing | 8 (`service.start`, `service.stop`, `service.restart`, `response.network.block`, `response.policy.revoke`, `process.priority.restore`, `auth.face.enroll`, `auth.face.revoke`) | yes (`operations/broker.py` `ADMIN`) |
| Administrator, read-only | 1 (`firewall.inspect`: the rules are root-only) | yes |
| Ordinary user, state-changing | 21 | no (confirmed in the window, no password) |
| Ordinary user, read-only | 13 | no |

So 9 operations ask for polkit; 34 never reach the broker, polkit, the rule or the approval helper.

## 2. The nine administrator operations

Checked facts: polkit action id from `Polkit.authorize` (`operations/broker.py`); "in policy" = present in `deployment/org.linxai.service.policy`
(and, on the VM, in `pkaction`); "rule" = named in `operations/remote_approval.py` `ACTION_IDS` (installed rule `49-linxai-remote-approval.rules`).

| Operation | Read-only? | Polkit action id | In shipped policy (repo / VM) | Covered by remote-approval rule | How the console starts it | Verification after it (postcondition, then what the window says) |
|---|---|---|---|---|---|---|
| `service.start` | no | `org.linxai.service.manage` | yes / yes | yes | text: "start X" (phrase matcher or model) | `service_active_state` = active, fresh `systemctl show`; "The X service was started." + "LINxAI checked afterwards that it took effect." |
| `service.stop` | no | `org.linxai.service.manage` | yes / yes | yes | text: "stop X" (planner refuses firewall, protection and LINxAI's own units) | `service_active_state` = inactive; "The X service was stopped." + checked line |
| `service.restart` | no | `org.linxai.service.manage` | yes / yes | yes | text: "restart X" | `service_active_state` = active; "was restarted." + checked line |
| `firewall.inspect` | **yes** | `org.linxai.firewall.read` | yes / yes | yes (trialled 13 Dec) | text, deterministic fast path: "is port 22 blocked" | `firewall_report_observed` (JSON report for that port and protocol); "Firewall: <verdict>." + the report |
| `response.network.block` | no | `org.linxai.response.manage` | yes / yes | yes | Protection tab, incident row, **Respond…** (`propose_response`); not by text; the preview is built from kernel evidence | `response_policy_verified` (independent kernel containment check); "The block is in place." + checked line |
| `response.policy.revoke` | no | `org.linxai.response.manage` | yes / yes | yes | Protection tab, "Active blocks", **Remove block…** (`revoke_policy`) | `response_policy_verified` (revocation); "The block was removed." + checked line |
| `process.priority.restore` | no | `org.linxai.process.manage` | yes / yes | yes | Protection tab "Waiting for you" (**Restore speed…**, only with the automatic priority policy on) or **Undo…** on a `process.priority.lower` job (Advanced action) | `process_priority_verified`; "The program has its earlier priority back." + checked line |
| `auth.face.enroll` | no | `org.linxai.face.manage` | yes / yes | **no, deliberately** (needs the server's own camera) | Settings, "Set up face sign-in…" | `face_profile_verified`; local only |
| `auth.face.revoke` | no | `org.linxai.face.manage` | yes / yes | **no, deliberately** | Settings, "Remove face sign-in…" | `face_profile_verified`; local only |

All five polkit actions have `allow_any=no`, `allow_inactive=no`, `allow_active=auth_admin` in the repo file and on the VM (`pkaction --verbose`).
The installed file equals the repo file (sha256 of the LF-normalised text `4b090053…34e7` on both). The rule can only return `AUTH_ADMIN` or "no opinion".
`test_approval_coverage.py` pins all of this: the admin set equals the registry's, every polkit action exists, every action in the policy file is `auth_admin` only,
the rule covers every administrator action except exactly the two face ones, and the rule still contains no result but `AUTH_ADMIN` and `NOT_HANDLED`.

What the broker adds before polkit is asked (unchanged): the caller must be the configured owner; a service must be on the root allowlist
(`/etc/linxai/broker.json`; on the VM only `linxai-lab-acceptance.service`) and not one of LINxAI's own units, polkit or dbus. A request for anything else ends
`authorization_denied` without a password prompt.

### Preview and approval wording, per operation (what the window card and the helper show)

| Operation | Card title ("what will change") | Risk line | Helper messages make sense? |
|---|---|---|---|
| `service.*` | "Start / Stop / Restart the X service" (+ "only if port N is free / in use") | High: changes a system service; dependants may be interrupted | yes |
| `firewall.inspect` | "Read the firewall rules for port N (nothing is changed)" | None: only reads | yes; the password is still asked (root-only rules) |
| `response.network.block` | "Block network connections to ADDR port N for D s" | High: changes what the computer may connect to; ends by itself | yes |
| `response.policy.revoke` | **was** "Remove a network block that LINxAI installed"; now "...block (policy 5ab9e10b…) that LINxAI installed" | **was** the block text ("ends by itself"); now "lifts a network block early, connections ... allowed again" | yes after fix |
| `process.priority.restore` | "Give process P its earlier processor priority back" | **was** "changes a system service" (wrong); now "raises one program's priority back..." | yes after fix |
| `auth.face.*` | "Record your face ..." / "Delete your recorded face ..." | High: changes how administrator actions are approved | **no before the fix**: the console offered "Approve on the server…" and it could only be refused; now blocked with a reason |

Previews captured on the VM (agent `cf4f49d`, as ordinary user, then cancelled; none confirmed). Shape of every one: `state: preview`, `privilege: authenticated_admin`,
`created`/`expires` 60 s apart, a 64-hex `digest`, `request {action, parameters}`, `target {account_uid, workspace}`, `conflicts {decision, findings}`:

| Asked | Result |
|---|---|
| "restart linxai-lab-acceptance" / "stop ..." / "start ..." | `service.restart` / `.stop` / `.start`, parameters `{service: "linxai-lab-acceptance.service", port_free: null, port_occupied: null}`, decision `approve` |
| "is port 22 blocked" | `firewall.inspect {port: 22, protocol: "tcp"}`, decision `approve`, no model call |
| "restart nginx" | `service.restart nginx.service`, decision `warn`, finding `service_not_allowlisted` ("the privilege broker is expected to refuse this change") |
| "restart linxai-broker", "stop ufw" | refused at preview: `UnsupportedAction` (own units; firewall/host protection), no job |
| typed `response.network.block`, `response.policy.revoke`, `auth.face.enroll` | previews exist (admin, `approve`); `process.priority.restore` with a bad pid refused `InvalidParameters`; `priority_restore` / `propose_response` with unknown ids: "No pending priority restoration with that id" / "Unknown incident" |

VM facts (read-only): `pkaction` lists the five `org.linxai.*` actions; `/etc/polkit-1/rules.d` is not readable by the user (so whether the rule is installed was taken from the agent:
`status.remote_approval = False`, i.e. not installed); agent `cf4f49d-user` answers (`--status`: core ready, broker ready, policy "kernel qualified; 0 active block(s); automatic mode off", face not running,
model ready); load average about 0.8 throughout (previews are cheap; no model call, no load generator).

## 3. Gaps found

| # | Gap | Severity | Fixed | Needs root redeploy |
|---|---|---|---|---|
| G1 | `process.priority.restore` card said "It changes a system service on this computer ... other programs that depend on it may be interrupted" (copy of the service text); the owner is asked for a password under a false description. | medium (wrong consent text) | yes, `ui/plain.py` `_risk`, tested | no |
| G2 | `response.policy.revoke` card did not say which block and its risk said "The block ends by itself", the opposite of what removing does. | medium | yes (policy id prefix in the title, new risk sentence), tested | no |
| G3 | The console's Settings buttons "Set up face sign-in…" / "Remove face sign-in…" produced an admin card with **Approve on the server…**. `org.linxai.face.manage` is (rightly) not in the rule and enrollment needs the server's camera, so the approval could only end in a refusal after the person typed `yes`. | medium (dead end offered as a feature) | yes: in the console the card says why and has no Confirm or Approve (`ui.plain.local_only`, `ui/desktop.py`); the helper also refuses with the same sentence before asking `yes`. The local Linux window is unchanged. | no |
| G4 | Raw exceptions in the helper: a missing or refused agent socket printed `FileNotFoundError: [Errno 2] ...` / `ConnectionRefusedError ...`; an agent refusal reached the person as `ValueError: Unknown job`. | low | yes: sentences through `ui.plain.plain_failure` (class names never shown), tested | no |
| G5 | The helper did not show the conflict notes the window shows. For a service not on the root allowlist the person was told to type the password, but the broker refuses before polkit and no prompt appears. | low | yes: `Note:` lines in the helper's preview, tested | no |
| G6 | The broker allowlist covers one service, so "restart nginx" can be previewed and "approved" but ends "did not work: not in root-owned allowlist" (nothing changed; a warning note is on the card). By design. | info | no change | n/a |
| G7 | The helper and `ui.plain` run from the server's LINxAI folder (`source_dir`), so the G3-G5 fixes reach the lab only after those two files are copied to the VM user code (`~/linxai-lab/cf4f49d-user/src`). The agent does not import them (no agent restart). | process | OWNER_TRIAL step 0 | no (user-side files) |
| G8 | `response.*` and `process.priority.restore` cannot be typed in the Assistant; they need an incident, an active block, or a lowered process. Not a defect, but it decides how each can be trialled (see OWNER_TRIAL). "Respond…" asks the local model (up to a minute), which the lab VM handles badly. | info | documented | n/a |
| G9 | `status.remote_approval` (button enabled) probes only `org.linxai.service.manage`. One file carries all four ids, so they stand or fall together; a hand-edited rule with fewer ids would show the button for actions it does not cover. The result would still be a refusal, never an approval. | low | no (a probe per action would be more pkcheck calls on every status; left as is) | no |

No gap needed a change to the broker, `security/`, `ebpf/` or the polkit policy/rule source. Nothing in this commit adds a route to root, relaxes `auth_admin`, touches the shell guard or
enables auto-response.

## 4. Not verified

* No administrator action was approved or run (no password was used): the table's "verification" column is from the code and the unit tests, not from a run. Only `firewall.inspect` has been approved end to end (13 Dec).
* The rule is not installed on the VM now, so "covered by the rule" is from the source files and the unit test (including the `node` run of the rule when `node` is installed), not from `pkcheck` against the installed rule.
* The copy of `approve_helper.py` and `ui/plain.py` on the VM predates this commit (md5 `7e38ad97…`, `5841ff41…`), so the new wording is exercised only by unit and window tests until the files are copied.
* Graphical polkit prompt, polkit versions other than 124, and the response/process families end to end remain untried.
