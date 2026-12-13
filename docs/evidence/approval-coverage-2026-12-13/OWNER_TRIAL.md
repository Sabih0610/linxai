# Owner trial: one safe action per approval family, from the Windows console (prepared 13 December 2026)

Nothing here has been run. You type every password, only into the terminal window's own prompt ("Approve on the server…"), never into the LINxAI window.
Families (from COVERAGE.md): **service** (start/stop/restart), **firewall read**, **process priority**, **response (network block)**, **face** (local only). Plus the expired preview.
Keep the VM quiet (no model-routed requests, except in step 4 if you choose it). Stop and report, without typing the password, if a prompt names an action or target
other than the one in the step, if the Code in the terminal differs from the card's, or if anything runs without a password being answered.

## 0. Prepare (about 5 minutes)

1. **Put the fixed files on the VM** (ordinary user, no sudo; the agent does not import them, so nothing is restarted). In PowerShell, from the repo folder of this commit:

   ```powershell
   scp -P 2222 operations/approve_helper.py linxai@127.0.0.1:linxai-lab/cf4f49d-user/src/operations/
   scp -P 2222 ui/plain.py linxai@127.0.0.1:linxai-lab/cf4f49d-user/src/ui/
   ```
2. In the console's **Servers** screen set *LINxAI folder on the server* to `/home/linxai/linxai-lab/cf4f49d-user/src`, save, Connect (host key as before: `SHA256:26wjxIc7WpTaUqFTa4TG/Trn0tCCO5lrjvK5DQwb9Eg`).
   Start it with `.\.venv-windows\Scripts\python.exe -B -m ui.console --server "LINxAI lab"`.
3. **Install the rule** (VM, your password; script from the earlier trial, builds the rule with the product's own builder). On the PC: `ssh -t -p 2222 linxai@127.0.0.1`, then on the VM:

   ```sh
   sudo bash ~/linxai-lab/0f60f7f/approval-rule-install.sh
   # wait about 20 seconds, then, still as linxai (no sudo):
   bash ~/linxai-lab/0f60f7f/approval-check.sh
   ```
   Expect the 15-line rule with four `action.id` lines (not `org.linxai.face.manage`), sha256 `0485defb…515a`, then four `pkcheck ... -> exit 2` and `status.remote_approval = True`. Otherwise stop and go to step 7.
4. Note the starting state: `systemctl is-active linxai-lab-acceptance.service` prints `inactive` (it is a harmless `sleep infinity` fixture owned by `linxai-lab-acceptance`).

For every card below: wait for "Valid for N s", press **Approve on the server…** within that minute. The terminal window shows the title, Where, Risk, any Note, the Action line, the full Digest and a
12-character Code that must equal the first 12 characters shown in the LINxAI window. Type `yes`, then the password at polkit's prompt (`AUTHENTICATING FOR org.linxai.…`).

## 1. Service family: `service.restart` (state-changing, `org.linxai.service.manage`)

* **Type:** `restart linxai-lab-acceptance`
* **Card shows:** "Restart the linxai-lab-acceptance service."; Risk "High. It changes a system service ...", "Password needed: ... Approve on the server…", the Approve button.
* **Terminal shows:** Action `service.restart {"port_free": null, "port_occupied": null, "service": "linxai-lab-acceptance.service"}`; polkit prompt for `org.linxai.service.manage`, "Authorize LINxAI service.restart on linxai-lab-acceptance.service".
* **After:** terminal and card say "The linxai-lab-acceptance service was restarted." and "LINxAI checked afterwards that it took effect."; Jobs tab: Done. On the VM: `systemctl is-active linxai-lab-acceptance.service` prints `active`.
* **Undo:** to return to `inactive`, ask `stop linxai-lab-acceptance` and approve it the same way (a second password; expect "was stopped"). Nothing else on the VM is affected.

## 2. Firewall read: `firewall.inspect` (read-only, `org.linxai.firewall.read`), repeat of the first trial

* **Type:** `is port 22 blocked`. **Card:** "Read the firewall rules for port 22 (nothing is changed).", Risk "None ...", still "Password needed".
* **After:** "Firewall: ..." with the report. **Undo:** nothing to undo.

## 3. Process-priority family: lower (no password) then restore (password), `org.linxai.process.manage`

1. On the VM (`ssh -p 2222 linxai@127.0.0.1`) start a throwaway process and read its identity:
   ```sh
   sleep 3000 & p=$!; echo "pid $p start_ticks $(awk '{print $22}' /proc/$p/stat)"; ps -o pid,ni -p $p
   ```
   (nice 0.) Leave that shell open.
2. In the console, **Devices** tab (or the page with "Advanced action"): action `process.priority.lower`, parameters `{"pid": <pid>, "start_ticks": <start_ticks>, "nice": 10}`, **Preview…**. The card is an ordinary one (no password): confirm it with **Confirm**.
   Expect "The program now has a lower priority." and an **Undo…** button.
3. Press **Undo…**. **Card:** "Give process <pid> its earlier processor priority back."; Risk "High. It raises one program's processor priority back ... Nothing else is changed." (it must NOT mention a system service); **Approve on the server…**.
   **After:** "The program has its earlier priority back." + checked line. On the VM: `ps -o pid,ni -p $p` shows nice 0 again.
4. **Clean up:** `kill $p` in that VM shell (by pid; no `pkill`).

## 4. Response family: `response.network.block` then `response.policy.revoke` (`org.linxai.response.manage`), only if an incident exists

These cannot be typed. Open the **Protection** tab; if an incident for a TCP connection has an enabled **Respond…**, press it. This asks the local model (up to a minute) and loads the 2-vCPU VM:
do it only when the VM is otherwise idle, or skip and record "not trialled" (the family then stays covered by unit tests only).
* **Card:** "Block network connections to <address> port <n> for <seconds> s." Risk: "... The block ends by itself and can be removed." Approve as usual; expect "The block is in place." + checked line, and a row under "Active blocks".
* **Undo:** press **Remove block…** on that row. **Card:** "Remove the network block (policy xxxxxxxx…) that LINxAI installed."; Risk "It lifts a network block early ... allowed again". Approve (second password); expect "The block was removed."
  If you do nothing the block expires by itself within its stated duration.

## 5. Face family (local only): expected refusal, no password

**Settings → Set up face sign-in…** The card must say "Face sign-in is set up and removed at the server itself ..." with no Confirm and no Approve button, and nothing is sent to the broker. Nothing changes; nothing to undo.

## 6. Expired preview (new plain wording)

Type `is port 22 blocked` (read-only), press **Approve on the server…**, and at the `>` prompt wait more than 60 seconds without typing; then type `yes`.
Expect in the terminal: **"This preview has expired or was already used (a preview lasts one minute). Ask again in the LINxAI window. Not approved. Nothing was changed."** with no `ValueError`, no password prompt that leads anywhere, and the card ending
"Not approved. Nothing was changed". (Compare 13 Dec: it printed `ValueError: Preview expired, consumed or absent`.)

## 7. Remove the rule (always, even after a failed trial)

On the VM shell (`ssh -t -p 2222 linxai@127.0.0.1`):

```sh
sudo bash ~/linxai-lab/0f60f7f/approval-rule-remove.sh
bash ~/linxai-lab/0f60f7f/approval-check.sh     # after about 20 s: four "exit 1" and status.remote_approval = False
```

(On a normal install instead: `sudo /usr/bin/python3 -I scripts/install_system.py uninstall`, or reinstall without `--allow-remote-approval`; confirm with `sudo ls /etc/polkit-1/rules.d/`.)
Ask `is port 22 blocked` once more: the card must show the plain message and no Approve button. (Do step 1's `stop linxai-lab-acceptance` undo before this step, while the rule is still installed.)

## Record

| Step | Time (VM UTC) | Terminal / card words | Jobs state | Pass/fail |
|---|---|---|---|---|
| 0 rule installed, exit 2 / True |  |  |  |  |
| 1 restart |  |  |  |  |
| 1 stop (undo) |  |  |  |  |
| 2 firewall read |  |  |  |  |
| 3 lower, restore |  |  |  |  |
| 4 block, remove (or "not trialled") |  |  |  |  |
| 5 face refused |  |  |  |  |
| 6 expired preview |  |  |  |  |
| 7 rule removed, exit 1 / False, no button |  |  |  |  |

Never write a password in this table.
