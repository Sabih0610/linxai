# First real trial: "Approve on the server…" from the Windows console (owner procedure)

Prepared 12 December 2026 from the repository and read-only checks of the lab VM. **Nothing in this sheet has been run yet.**
The feature is described in `docs/WINDOWS_CONSOLE.md` section 9 (9.6 is the install procedure for a normal install; this sheet is the
lab-layout version, because the lab VM was deployed with `deploy.sh`, not `install_system.py`).

You (the owner) do every step that needs a password. Nobody else types, stores or sees it. The trial action is
**"is port 22 blocked"**: it reads the firewall rules (`firewall.inspect`, polkit action `org.linxai.firewall.read`), changes nothing, and is
answered without the model (the deterministic fast path), so it does not load the 2-vCPU VM.

## 0. What was checked beforehand (read-only, 12 December 2026, VM user `linxai`, no sudo)

| Item | Found |
|---|---|
| Agent | transient user unit `linxai-agent-lab` running (`python -B -m operations.agent --workspace ~/linxai-ws`, working directory `~/linxai-lab/0f60f7f/src`), socket `~/.linxai/agent.sock` (0700 folder, 0600 socket, owner linxai), lingering on |
| How the console reaches it | its own `ssh -T` session runs a bridge on the server that connects to that socket; it does not start an agent and needs no port. **No installed layout is needed** |
| Folder to save for the server | `/home/linxai/linxai-lab/0f60f7f/src` (the helper is `operations/approve_helper.py` there; imports `ui.plain` and `ui.render` from the same folder: tested OK with the system `python3` 3.12.3) |
| Polkit | 124; `/usr/bin/pkcheck`, `/usr/bin/pkttyagent`, `/usr/bin/pkaction` present (`pkexec` absent, not needed); `/etc/polkit-1/rules.d` exists (root:polkitd 0750, not readable by `linxai`); `/usr/share/polkit-1/actions/org.linxai.service.policy` has all four actions plus face, all `allow_active=auth_admin` |
| Broker | `/etc/linxai/broker.json` = `{"owner_uid":1000,"services":["linxai-lab-acceptance.service"]}`. The allowlist covers services only; `firewall.inspect` is not on an allowlist. `nft`, `ufw`, `iptables` exist |
| Now (no rule installed) | `pkcheck` without interaction for the four actions on the agent process: exit 1 (not authorized, no challenge); agent `status.remote_approval` = `False`. So no button yet, as expected |
| Trial rule text | product builder `operations.remote_approval.rule_text("linxai")`; the same text built on the PC and from `/usr/lib/linxai-trusted` on the VM, sha256 `0485defbcc68380930370b0288558e104611057bc2489f3a27abc47241a6515a` |
| Not known | whether polkit 124 accepts `pkttyagent` registered for the agent's process (docs 9.4). That is what this trial finds out. If it does not, the result is a refusal, never an approval |

VM host key (ed25519), to compare with the console's "Trust this server?" dialog:
`SHA256:26wjxIc7WpTaUqFTa4TG/Trn0tCCO5lrjvK5DQwb9Eg`

Staged on the VM in `~/linxai-lab/0f60f7f/` (mode 644, run with `bash`):

* `approval-rule-install.sh` (root): writes `/etc/polkit-1/rules.d/49-linxai-remote-approval.rules`.
* `approval-rule-remove.sh` (root): removes exactly that file.
* `approval-check.sh` (ordinary user, read-only): `pkcheck` exit codes for the four actions and `status.remote_approval`.

## 1. Start the console and add the server (PC)

```powershell
cd "F:\FYP\code 2\linxai"
.\.venv-windows\Scripts\python.exe -B -m ui.console
```

(The Windows OpenSSH client is `C:\WINDOWS\System32\OpenSSH\ssh.exe`; the console finds it.) No server is saved yet, so the **Servers** screen
opens. Fill in:

| Field | Value |
|---|---|
| Name | `LINxAI lab` |
| Address | `127.0.0.1` |
| Port | `2222` |
| User | `linxai` |
| Private key file | `C:\Users\Sabih\.ssh\id_ed25519` |
| LINxAI folder on the server | `/home/linxai/linxai-lab/0f60f7f/src` |

Save, Connect. A "Trust this server?" dialog shows fingerprints: trust only if the ed25519 line equals the fingerprint above. The window title becomes
`LINxAI Console — LINxAI lab`. Next time: `.\.venv-windows\Scripts\python.exe -B -m ui.console --server "LINxAI lab"`.
Keep the VM otherwise quiet (no model-routed requests, no other SSH jobs) during the trial.

Baseline: in Assistant type `is port 22 blocked`. The card must show "Password needed: This needs administrator approval on the server…"
(the plain message) and **no** "Approve on the server…" button. Press Cancel.
Result: ______________________________

## 2. Install the rule (VM, needs your password)

Use a Terminal tab in the app (or any terminal) and log in with a terminal so `sudo` can ask you:

```powershell
ssh -t -p 2222 linxai@127.0.0.1
```

On the VM:

```sh
sudo bash ~/linxai-lab/0f60f7f/approval-rule-install.sh
```

Expect: the file printed (15 lines, `subject.user == "linxai"`, four `action.id` lines, `return polkit.Result.AUTH_ADMIN;`), `-rw-r--r-- 1 root root`,
the sha256 line, and no error. polkitd reloads rules by itself; nothing is restarted. Then wait about 20 seconds and, still as `linxai`:

```sh
bash ~/linxai-lab/0f60f7f/approval-check.sh
```

Expect: all four `pkcheck ... -> exit 2` and `status.remote_approval = True`. If you see exit 1 / False, stop: the rule did not take effect; go to step 5.
Result: ______________________________   (leave the VM shell with `exit`)

## 3. Cases (PC console). Each case needs its own fresh preview

For every case: in Assistant type `is port 22 blocked`; the card appears with **Confirm**, **Cancel** and **Approve on the server…**. Wait for
"Valid for N s" (the buttons arm after a moment). A preview lasts **one minute**, so read the card and press **Approve on the server…** within
that time (except case d). A black terminal window opens ("LINxAI approval"). It shows the action, target, Risk, Action line (`firewall.inspect`
with port 22), the full 64-character Digest and a 12-character Code that must equal the first 12 characters shown in the LINxAI window; then
`Type  yes  to approve exactly this…`.
Never type the password anywhere except the terminal window's own prompt. Do not use Confirm in the LINxAI window during these cases.
Where to look for every case: (1) the terminal window, (2) the card in the LINxAI window, (3) the **Jobs** tab (State column), (4) **Activity**
tab, Logs, module `broker` (admission and result records).

### (a) `yes` and the correct password

Type: `yes` Enter, then your administrator password at polkit's prompt (it shows `AUTHENTICATING FOR org.linxai.firewall.read` and the line
`Authorize LINxAI firewall.inspect on read firewall rules for tcp port 22`; typed characters are not shown).
Expect: helper prints `Confirmed. The server's own prompt asks for the password; type it here.`, then after the password a result headline for the
firewall read and `You can close this window.` The card shows the same verified outcome; Jobs: succeeded; broker log shows the dispatch and result.
Before closing the window, copy the full Digest line (needed for case e). Note the Job id from the Jobs tab (last column).
Result: ______________________________

### (b) answer `no`

Type: `no` Enter (anything other than `yes` is a no).
Expect: `Not approved. Nothing was changed.` in the terminal; no password prompt was shown; the card says `Not approved. Nothing was changed.`;
Jobs: cancelled; no broker record for it.
Result: ______________________________

### (c) `yes` and a wrong password

Type: `yes` Enter, then a deliberately wrong password at the prompt. If it asks again, enter a wrong one again until it stops asking (do not give the
right one in this run).
Expect: polkit's own failure line, then `Not approved. Nothing was changed.` in the terminal and on the card; Jobs: failed (authentication refused) or
cancelled; the broker log shows an `authentication_` status and `executed` false; nothing ran.
Result: ______________________________

### (d) let the preview expire, then approve

Preview as usual, press **Approve on the server…** and wait at the `>` prompt for more than 60 seconds (look at the clock; do not type), then type `yes`.
Expect: the helper (or the agent, whichever notices first) says the preview has expired and `Not approved. Nothing was changed.`; no password
prompt that leads to a run; the card says `Not approved. Nothing was changed (the preview expired).` or the same sentence as (b).
Also, once, without pressing anything: wait over a minute on a fresh card. Expect `This preview has expired…` and the buttons gone.
Result: ______________________________

### (e) run the helper twice for one job

Use the job of case (a). In PowerShell on the PC (replace `JOB-ID` with the Jobs-tab id and `DIGEST` with the 64-character digest copied in (a)):

```powershell
ssh -t -p 2222 -i C:\Users\Sabih\.ssh\id_ed25519 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$env:APPDATA\LINxAI\known_hosts linxai@127.0.0.1 "cd '/home/linxai/linxai-lab/0f60f7f/src' && exec python3 -B -m operations.approve_helper --job JOB-ID --digest DIGEST"
```

Expect: `This preview was already confirmed, cancelled or finished. Not approved. Nothing was changed.`, exit at once, **no** `yes` prompt and no
password prompt. Jobs tab: no new job; the broker log has no second record for that job.
Optionally (second run on a still-valid preview): do the same command for a fresh preview while its first helper window is waiting at `yes`, type
`yes` in only one of the two. Expect one run to proceed and the other to be refused as already confirmed.
Result: ______________________________

## 4. Stop conditions

Stop, do not retry in a loop, and remove the rule (step 5) if: a password prompt appears that does not name `org.linxai.firewall.read` and the LINxAI
firewall read, any action other than the firewall read runs, the Code in the terminal differs from the one in the window, or the job runs without any
password prompt having been answered. Report what appeared; do not type the password to "see what happens".

## 5. Remove the rule and confirm the button is gone

```powershell
ssh -t -p 2222 linxai@127.0.0.1
```

```sh
sudo bash ~/linxai-lab/0f60f7f/approval-rule-remove.sh
bash ~/linxai-lab/0f60f7f/approval-check.sh
```

Expect: `removed.`, a directory listing without `49-linxai-remote-approval.rules`; after about 20 seconds the check shows four `exit 1` and
`status.remote_approval = False`. In the LINxAI window ask `is port 22 blocked` again: the card must show the plain message and **no**
"Approve on the server…" button. Cancel the card. (The cards already on screen from before the removal keep their button until closed.)
Result: ______________________________

## 6. Results (fill in during the run)

| Case | Date/time (VM UTC) | Terminal outcome (words) | LINxAI card | Jobs state | Broker log record | Pass/fail | Notes |
|---|---|---|---|---|---|---|---|
| Baseline, no button |  |  |  |  |  |  |  |
| Rule installed, check exit 2 / True |  |  |  |  |  |  |  |
| (a) yes + correct password |  |  |  |  |  |  |  |
| (b) no |  |  |  |  |  |  |  |
| (c) yes + wrong password |  |  |  |  |  |  |  |
| (d) expired preview |  |  |  |  |  |  |  |
| (e) helper twice, one job |  |  |  |  |  |  |  |
| Rule removed, check exit 1 / False, no button |  |  |  |  |  |  |  |

Never write a password, a key or a one-time code in this table. If `pkttyagent` could not be registered, the terminal says `The polkit text agent could
not be registered…` or `no authentication agent…`: record the exact line; that is the finding for docs/WINDOWS_CONSOLE.md 9.4.
