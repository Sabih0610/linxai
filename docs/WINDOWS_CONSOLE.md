# LINxAI Windows console

Built 11 December 2026 from `docs/WINDOWS_CONSOLE_BRIEF.md`. The owner was not available, so
every decision taken is in section 6. Section 8 is the honest list of what was **not** verified.

## 1. What it is

The existing PySide6 desktop window (`ui/desktop.py`), run on a Windows PC, talking to the LINxAI
agent on a Linux server through the PC's own OpenSSH client. The user adds a server (address, user,
SSH key file), and gets the same Assistant, Protection, Jobs, Devices, Health, Activity and Settings
tabs as at the server. Several servers can be saved; one is active.

Nothing new is installed or started on the server, and no new port is opened anywhere. The server
keeps today's install (agent, monitor, sensor, broker).

## 2. How it works

```
Windows PC                                              Linux server (user "linxai")
+-------------------------+   ssh -T (key only,        +-------------------------------+
| LINxAI-Console.exe      |   BatchMode, strict        | sshd -> python3 -I -B -c <bridge> |
|  ui.desktop (window)    |   host keys)  stdin/stdout |   bridge: one frame in ->        |
|  ui.remote  (transport) | <========================> |   one connection to              |
|  ui.servers (servers)   |   length-prefixed JSON     |   ~/.linxai/agent.sock -> reply  |
+-------------------------+                            |   linxai-agent (unchanged)       |
                                                       +-------------------------------+
```

* `ui/remote.py` starts `ssh` with `-T -o BatchMode=yes -o StrictHostKeyChecking=yes
  -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o IdentitiesOnly=yes
  -o ClearAllForwardings=yes -i <key> -p <port> -- user@host python3 -I -B -c '<loader>' <program>`.
  The *program* (`BRIDGE_SOURCE`, about 120 lines) travels on that one command line, compressed and
  hex-encoded, and runs from memory. Nothing is written on the server.
* The bridge reads `[4-byte length][JSON]` frames from stdin, and for each request makes **one ordinary
  connection** to `~/.linxai/agent.sock`, exactly as `AgentClient` does: it requires the private folder
  and socket to be owned by the same user and not group/other accessible, checks `SO_PEERCRED` after
  connecting, sends the request, reads one reply, and writes it back. Several requests run at once
  (up to 4, the agent's own limit), so a slow preview does not freeze the window's refresh.
* The agent still authenticates its caller by Unix peer credentials: the bridge *is* the logged-in
  user's process. `operations/ipc.py` and `operations/agent.py` are unchanged.
* The window uses the transport through the interface it already used: `client.call(method, **fields)`.
  The only addition in `ui/desktop.py` is an optional `client.chrome` object (label, link state,
  Reconnect, Servers…, administrator wording). With no `chrome` the window is the Linux window as before
  (tested). `ui/render.py` and `ui/plain.py` were not touched.
* Server readiness (the strip and Settings) comes from the installed LINxAI's own `status.collect()`,
  run read-only by the bridge as that user, **if** the server entry names the LINxAI folder
  ("LINxAI folder on the server", for example `/opt/linxai`); otherwise the console shows only what the
  connection proves (the agent answered).

States: **connecting**, **connected**, **disconnected** (the status strip says why in words and shows
**Reconnect**), and a refused connection for an unknown or **changed host key** (section 5).

## 3. Using it

First time: start the console. If no server is saved, the Servers screen opens. Fill in the name,
address, port, user, the **private** key file (for example `C:\Users\you\.ssh\id_ed25519`) and press
Save, Test connection, then Connect. On the first connection the console shows the server's host-key
fingerprint(s); compare them with the server's (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on
the server, or ask its administrator) and choose **Trust this server** only if they match. After that
it connects without asking. The key must have no passphrase (or be loaded in `ssh-agent`, which the
console does not manage): the console cannot ask for one and never will.

Prerequisites on the server: an account that runs `linxai-agent` (its socket `~/.linxai/agent.sock`
exists), `python3` 3.8 or newer (any Ubuntu/Debian), and the public key in `authorized_keys`.
Prerequisites on the PC: the Windows **OpenSSH Client** feature (`ssh.exe`, `ssh-keyscan.exe`,
`ssh-keygen.exe`), and a key file readable only by you.

Files (all per Windows user, none holds a secret): `%APPDATA%\LINxAI\servers.json` (name, address,
port, user, key file *path*, optional server folder), `%APPDATA%\LINxAI\known_hosts` (trusted host
keys, OpenSSH format; the console never touches `~\.ssh\known_hosts`), `%APPDATA%\LINxAI\state.json`
(the name of the last active server).

## 4. Build and install

Most people should download the ready-made zip from the GitHub Releases page (see
[TEAM_QUICKSTART.md](TEAM_QUICKSTART.md)); the release workflow builds it. To build it yourself, on any
Windows PC with Python 3.11 to 3.13:

```powershell
python packaging\windows\build.py            # or: powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1
```

The script makes its own build venv (`build\console-venv`, PySide6 and PyInstaller only, never your project
venv), builds, starts the built exe twice without a display and zips the folder as
`dist\LINxAI-Console-<version>-windows-x64.zip`. The version comes from `pyproject.toml`.

This produces `dist\LINxAI-Console\LINxAI-Console.exe` and a folder of about 120 MB (PySide6 is most of
it). **Install** by copying that folder anywhere and running the exe; no Python is needed on the target.
Run from source instead with `python -m ui.console`. The build is unsigned (Windows SmartScreen will
warn); signing is the owner's decision.

For the lab, or any time without a GUI: `scripts/console_session.py` drives the window offscreen
against a real server (or `--fake`) and saves screenshots (see section 7).

## 5. Security model (one page)

* **No password, anywhere.** There is no password field in the servers file, the Servers screen or the
  code (a test scans for the usual ways: `getpass`, askpass helpers, `sshpass`, echo-mode inputs). ssh
  runs with `BatchMode=yes`, password and keyboard-interactive off, no terminal (`-T`), so ssh cannot
  ask for one, and its stdin carries only protocol frames. A servers-file record that has a
  password/secret/token-like field is refused, not trimmed.
* **Key authentication only**, with `IdentitiesOnly=yes` so only the chosen key is offered.
* **Host keys are strict.** `StrictHostKeyChecking=yes` against LINxAI's own `known_hosts`. An unknown
  host key fails closed; the owner may trust it once, through a dialog that shows each fingerprint
  (`ssh-keyscan` supplies the candidate, `ssh-keygen -l` the fingerprint; the owner compares it
  out of band). On a stock Windows PC, OpenSSH 9.5's `ssh-keyscan` stops on an unsupported key-exchange
  method and prints no key; the console then falls back to `ssh` itself, connecting as nobody and offering
  no key, agent or password, and shows the key the server offered. Nothing is trusted by scanning
  (found by the 13 December trial, commit 3abcaf8). A **changed** host key is refused with an explanation and no "connect anyway" button; to
  accept a legitimate change the owner must delete that server's line from the known-hosts file on
  purpose. `StrictHostKeyChecking=no` appears nowhere (tested).
* **No new listener.** No port is opened on the server (the bridge is a child of sshd, reading stdin) or on the PC
  (no `-L`; `ClearAllForwardings=yes`). So there is no local port other Windows users could reach.
* **The agent stays authoritative.** It sees an ordinary local client of the same uid, validates every
  request, and still requires a preview and a Confirm on the exact digest. The bridge has no
  subprocess, no shell, no files except the socket (and the optional read-only readiness import); a test
  checks the program for those. It adds no authority.
* **Administrator actions.** Polkit's policy (`deployment/org.linxai.service.policy`) grants
  `allow_active` only; `allow_any` and `allow_inactive` are `no`. A remote SSH session is not an active
  local session. On the lab VM a read-only `pkcheck` from an SSH session answered "Not authorized" (exit
  1, no challenge, 11 Dec 2026). So no authentication agent, `pkttyagent` included, could approve from SSH
  without changing polkit policy, which this task may not do. Version one therefore ships the **plain message**: an
  administrator card says "This needs administrator approval on the server…" and that LINxAI on this PC
  never asks for or sees a server password. Confirm is still available, because the broker's own polkit
  check decides (at the server's console it can succeed; from here it fails closed with the broker's own
  sentence, "OS authorization … nothing was changed"). No route skips polkit.
* **Server output is untrusted.** Frames are bounded (256 KiB), JSON is strict (duplicate keys, NaN and
  non-objects refused), reply shape is checked, and all text is shown through `ui.render.clean`.
* **Not covered:** a compromised Windows account can use the saved key like the user can; the key file's
  protection is the owner's. Host-key trust is only as good as the fingerprint comparison.

Version two is section 9 (built 12 December 2026; first real trial 13 December 2026, five cases passed on the lab VM, read-only action only; a second trial the same day covered state-changing actions without the window's own clicks, see below): approval through SSH's
own login, a helper on the server and one optional polkit rule the owner installs on purpose. Without that
rule everything in this section stays exactly as described.

## 6. Decisions taken (owner unavailable)

1. **stdio bridge, not `ssh -L`.** `ssh -L local:/home/user/.linxai/agent.sock` would need a local listener
   (a TCP port reachable by every local user, or an AF_UNIX path on Windows) and gives the agent no
   per-call framing; a dropped forward is silent. A stdio bridge opens no port, one ssh process is the
   whole connection (kill it = disconnected, observable), and it multiplexes requests. Cost: a tiny server
   program, but it travels in the command and persists nothing.
2. **Bridge delivered on the command line**, not installed: "nothing new on the server". Windows `ssh.exe`
   cuts a command at about 8 000 characters (found when the first, uncompressed version failed with a
   truncated argument), so the program is zlib-compressed and hex-encoded (about 3.5 KB); a test keeps it under 6 000.
3. **Own known_hosts** under `%APPDATA%\LINxAI`, so trusting a server in LINxAI changes nothing else and
   LINxAI's `-o GlobalKnownHostsFile` is `NUL`. Existing `~\.ssh\known_hosts` entries are not reused: one
   dialog per server is the price.
4. **Host-key fingerprints from `ssh-keyscan` + `ssh-keygen -l`**, shown for every offered type (ed25519
   first). All offered keys are trusted together, so ssh can negotiate any of them.
5. **Administrator actions: plain message only** (section 5), not an approval terminal. The brief allowed
   this when it cannot work without changing server security; the `pkcheck` observation above shows it cannot.
6. **Confirm stays enabled on administrator cards.** Blocking it in the window would be a second,
   weaker authority; the broker decides, and its refusal is shown in words.
7. **Readiness from the installed `status.collect()`** only when the server entry names the LINxAI folder
   (checked: owned by the user, not world-writable); otherwise reduced to "the agent answered". Chosen over
   parsing `linxai --status` text.
8. **One optional hook in the window** (`client.chrome`) rather than subclassing, so the Linux path has no
   Windows branch and no code in `ui/render.py` or `ui/plain.py`. Voice is off on Windows (out of scope):
   the window is built with no voice model.
9. **No automatic reconnect.** The brief asks for a clear disconnected state with Reconnect; automatic
   retries could also hammer a server that is rate-limiting logins.
10. **Folder build, no installer, unsigned** (section 4). PyInstaller was installed into a scratch
    folder outside the repository (`C:\Users\Sabih\AppData\Local\Temp\claude\s\797665175283\scratchpad\pi`, `pip install --target`, run with the .venv-windows pip, which only wrote to that folder; checked afterwards: `pip list` of `.venv-windows` and of the system Python shows no PyInstaller, nothing was added to either, and nothing to the repository, version 6.22.3, from PyPI) to prove the build
    once; the build tool is not committed and the main virtual environment was not changed. It is pinned in
    `packaging/windows/requirements-build.txt`.
11. **Branch.** The brief names `feat/windows-console`, but that branch is already checked out by the main
    checkout, so the work was committed on this session's branch `claude/windows-console-8de8a7`, which
    has the same base commit (`2b91c01`). Fast-forward or cherry-pick it onto `feat/windows-console`.
12. **Per-request ssh sessions were rejected** (a key exchange per call is slow and the Windows OpenSSH client has no
    ControlMaster); one long-lived ssh session is used.

## 7. What was verified, and how

Fill-in at the end of the work; see the bottom of this section for the lab run.

* **Offline suite** (`python -B scripts/test.py offline`, Windows interpreter): see the result in
  `docs/VERIFICATION.md` note below. `test_windows_console` adds 37 offline cases that pass on Windows
  (the real bridge program, run as a local subprocess in place of ssh, with a scripted agent behind it):
  servers file validation, ssh command shape, framing, multiplexing, oversize and malformed frames, lost
  connection and Reconnect, unknown/changed host key, first-connection flow, no-password scan, admin wording.
  One more case (a real AF_UNIX relay) runs only on Linux and was **skipped** on Windows.
* **Desktop group** (`LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen python -B scripts/test.py desktop`): green; adds
  five Qt cases (local window unchanged, server label and Reconnect, disconnected explanation, administrator card wording,
  local administrator wording unchanged).
* **Real transport against the lab VM** (127.0.0.1:2222, key login, no soak running, strict known_hosts):
  connect in 0.3 s, `status` through the bridge returned the agent's real answer, the readiness report
  (all nine modules) came back, and an unsupported method returned the agent's own error through the
  bridge. This was done with a throwaway script before the window existed.
* **Packaged build**: `PyInstaller` produced `LINxAI-Console.exe` (about 120 MB folder) and it started and stayed up
  offscreen for 10 s with an empty `%APPDATA%`.

**Real VM, third and fourth attempts (11 December, after the lead enabled lingering so the lab agent survives logout):**

* `real-vm-run1/` (all 7 cases): W01 PASS (unknown host key offered with all three fingerprints, trusted, window connected; the earlier W01 fail
  was only because no agent was running), W02 PASS (preview card for "show memory usage"), W03 PASS (confirmed; "Memory: 1.9 GB of 3.8 GB in use (49%)"
  from the real agent), W04 PASS (Protection shows the real banner, 481 recorded incidents), W05 PASS (killing ssh shows *disconnected* and Reconnect),
  **W06 FAIL** ("The connection could not be made" after pressing Reconnect), W07 FAIL as a consequence (not connected).
* **W06 cause: not found.** Run by hand (connect, kill ssh, reconnect, twice) the same code reconnected in 0.5 s each time, and in `real-vm-run2/` it
  passed. So the failure was intermittent; the reply was the generic "could not be made" and ssh's own message had not been captured. A possible cause
  is sshd refusing a connection started immediately after another; unproven. The code now appends ssh's last line to that message
  (`ssh said: …`) so the next occurrence explains itself. There is still no automatic retry (decision 9).
* `real-vm-run2/` (`--skip-memory`, to stay within the model-request limit): W01 PASS, W04 PASS, W05 PASS, **W06 PASS** (Reconnect restores the
  session), **W07 PASS**: "restart linxai-lab-acceptance" previews as Risk High with "Password needed: This needs administrator approval on the server…";
  it was cancelled, never confirmed, nothing ran, no password was typed. (W02/W03 are in run1.)

Earlier attempts, kept for the record: second attempt (VM up, agent down) failed W01-W03, W06, W07 because no agent was running; the first attempt found the VM not answering ssh and used the fake bridge
(`fake-bridge/`). All of these were read-only: no unit was started, stopped or changed; model-routed requests this round: 3 (memory, then the administrator request in run1, and the administrator request in run2) at least 60 s apart.

**First attempt: NOT done against the VM; done against the fake bridge instead.** After the transport check above, the VM's sshd
stopped answering (`Connection timed out during banner exchange`, then `Connection reset`; VirtualBox still listed the VM
as running and the host CPU was about 4 % busy) from about 14:15 until the end of this session, over more than an hour of
retries. Nothing was done to the VM to recover it (no reset, no unit changes). The full window run was therefore made with
`python -B scripts/console_session.py --fake`: the **real** `ui.remote` client and the **real** bridge program, with an
in-process scripted agent (`tests/test_desktop.Agent`) in place of ssh and the real agent. All six cases pass
(first-connection host-key flow, preview card, confirmed memory figures, Protection tab, killing the connection
shows *disconnected* with Reconnect, Reconnect restores). Screenshots and `console-session.json` are in
`docs/evidence/windows-console/fake-bridge/`. This is **not** evidence about the real agent's replies. To repeat it on the real VM:

```powershell
$env:LINXAI_TEST_DESKTOP="1"; $env:QT_QPA_PLATFORM="offscreen"
python -B scripts/console_session.py --host 127.0.0.1 --port 2222 --user linxai --key $env:USERPROFILE\.ssh\id_ed25519 `
    --source-dir /home/linxai/linxai-lab/fix-20261211/src --out docs/evidence/windows-console/vm
```

(needs a running agent on the VM; one was started by this work as a user process, `~/linxai-lab/console-agent.pid`,
`python3 -B -m operations.agent --workspace ~/linxai-ws` from `~/linxai-lab/fix-20261211/src`, and was still running
when the VM stopped answering. Stop it with `kill $(cat ~/linxai-lab/console-agent.pid)` when the VM is back.)
The VM stall may be unrelated; it began about ten minutes after that agent and one readiness call, so a link is possible but unproven.

## 8. Not verified (honest list)

* Reconnect is not reliable in every run: 1 of 2 real-VM runs failed once with an unexplained intermittent ssh failure (section 7). The administrator action was previewed only, never confirmed.
* Any real **administrator** action from Windows, version one or two. Version two (section 9) is unit-tested with a fake agent and fake text agent only; no
  real `pkttyagent`, polkit rule, `cmd.exe` console window or password prompt was exercised, and `pkttyagent --help` and the actions file were the only things read from the lab VM. The polkit observation is read-only; no action was run, no password was typed.
* Face and voice (out of scope), Windows Defender/SmartScreen behaviour of the unsigned exe, high-DPI and dark theme on a real desktop.
* A key with a passphrase, `ssh-agent`, a server with `python3` older than 3.8, non-OpenSSH servers, a server whose home directory is on a slow network mount.
* Several servers in one session beyond the unit-tested activate/close path; the Servers screen was exercised only offscreen through its construction, not clicked through.
* Long sessions: the remote "Windows ssh.exe command line limit" (8 000) and ServerAliveInterval behaviour over a flaky link were not stress tested.
* The offscreen screenshots use the Windows offscreen plugin with `QT_QPA_FONTDIR`; fonts differ from a real desktop.
* `test_fix_devices.SoakSummaryTests` (3 cases) error in this worktree because their input files are git-ignored
  (`*.jsonl`) and exist only in the main checkout. They are unrelated to this work.

## 9. Administrator actions from the console (version two, optional)

**Status:** implemented and unit-tested offline (`test_windows_approval.py`). **First real trial, 13 December 2026**
(owner, Windows 11 console with OpenSSH_for_Windows 9.5p2, lab VM Ubuntu 24.04 with polkit 124): confirm without the approval
window refused as designed, wrong password refused (twice), correct password approved and executed (twice), `no` cancelled, a
finished job refused without a password prompt, and an expired preview refused without a password prompt; the rule was installed and
removed cleanly (`docs/evidence/windows-approval-trial-2026-12-12/RESULTS.md`, server records in `server-records-2026-12-13.txt`).
**Not covered by this first trial:** only the read-only firewall action (`firewall.inspect`) was approved (state-changing actions
were approved in the second trial, below); no graphical polkit prompt (the lab VM has no desktop session); the "button present before the rule,
absent after removal" check was made through `approval-check.sh`, not by looking at a card; and the trial was not repeated end to end after
the last of its three console fixes (host-key read on stock Windows OpenSSH, the Servers dialog's Close button, the expiry wording).

**Coverage audit, 13 December 2026** (`docs/evidence/approval-coverage-2026-12-13/COVERAGE.md`, owner trial sheet `OWNER_TRIAL.md`): nine of the 43 registry
operations ask polkit (service start/stop/restart, firewall read, network block and its removal, process-priority restore, face enroll/revoke). Every one has a polkit action
in the shipped file (all `auth_admin`); the rule covers all but the two face actions, which need the server's own camera, so the console now shows a reason instead of an
Approve button for them and the helper refuses them. The wrong card text for the priority restore and the block removal was corrected, the helper shows the card's notes and no
longer prints raw exception names. A second trial on 13 December, the owner typing every password, approved `service.restart` and `service.stop` on the test unit linxai-lab-acceptance, `firewall.inspect`, and `process.priority.lower` then `process.priority.restore` through the helper and polkit, refused a face request without a password prompt, and refused an expired preview with the plain sentence; the rule was installed before and removed after (`TRIAL_RESULTS.md`). **Limit:** in that trial the requests were created on the server through the agent and the approval window was opened with the exact command the console issues, so the Windows window's own clicks were not used. `response.network.block` and `response.policy.revoke` have not been approved end to end; they are unit-tested (`test_approval_coverage.py`).

### 9.1 What the person sees

On an administrator preview card, **only when the server reports remote approval as enabled** and the saved server names its LINxAI
folder, the window shows **Approve on the server…** next to Cancel. Pressing it opens an ordinary visible console window running
the PC's OpenSSH client (`ssh -t`, same key, same strict host keys, password and keyboard-interactive off, so *ssh itself* can never ask for a
password). On the server that window runs the helper, which shows the action, target, risk and the confirmation digest, and asks the person to
type `yes`. Then the **server's own polkit text prompt** asks for the administrator password in that same window. The LINxAI window waits
for the job's result through its normal connection and shows the verified outcome. A `no`, a cancelled prompt, a wrong password or an expired
preview all end as **"Not approved. Nothing was changed."**. An expired preview says first: "This preview has expired or was already used (a preview lasts one minute). Ask again in the LINxAI window.". The LINxAI window has no password field, never reads, stores, logs or forwards the
password, and never reads from or writes to that terminal (it hands over a command line and is done: `ui.remote.open_terminal`).
Without the rule the card shows today's plain message.

### 9.2 The pieces

| Piece | Where | What it can do |
|---|---|---|
| `operations/approve_helper.py` | server, user application, ordinary user, no setuid, no port | name one job the agent issued, show it, ask `yes`, start `pkttyagent`, call the agent's own `confirm` for that job and digest, wait for the result |
| `operations/remote_approval.py` | server (agent) and tests | builds the rule text; `challenge_possible()` runs `pkcheck` **without** `--allow-user-interaction` to ask polkit whether it *would* ask (exit 2). The agent reports that as `status.remote_approval`, cached 10 s |
| the optional polkit rule | `/etc/polkit-1/rules.d/49-linxai-remote-approval.rules`, installed by `install_system.py install --allow-remote-approval`, removed by `uninstall` and by any install without the option | makes polkit **ask** for an administrator password for the owner's processes, for four LINxAI action ids, whatever session they are in |
| `ui.remote.approval_command`, `ui.console.Console.approve` | PC | build and open the terminal command; only a UUID job id and 64 hex digits can reach the server's shell |

Nothing in the broker, its polkit *actions* file, `jobs.py` or the agent's confirm path was loosened. The agent change is one read-only status field.

### 9.3 The rule, and why `auth_admin`

```js
polkit.addRule(function(action, subject) {
    if (subject.user == "<owner>" &&
        (action.id == "org.linxai.service.manage" ||
         action.id == "org.linxai.response.manage" ||
         action.id == "org.linxai.process.manage" ||
         action.id == "org.linxai.firewall.read")) {
        return polkit.Result.AUTH_ADMIN;
    }
    return polkit.Result.NOT_HANDLED;
});
```

* **Same requirement as locally.** The shipped actions file says `allow_active = auth_admin`. The rule returns `AUTH_ADMIN`, so a remote
  approval needs exactly what a local one needs: an administrator's password, typed every time. `auth_self` would have been weaker, and
  `AUTH_ADMIN_KEEP` / `AUTH_SELF_KEEP` would cache an approval; none of them is used. `YES` cannot be returned: the only values in the text are
  `AUTH_ADMIN` and "no opinion" (tests scan for every other result word, and run the rule under `node` against every user and action when
  `node` is installed).
* **Names only the broker's own action ids** (the four above; `org.linxai.face.manage` is left out, because face enrollment needs the local camera) **and
  only the configured owner**, as a plain Linux user name checked against `[a-z_][a-z0-9_-]{0,31}` before it is written (no quote or code can enter the file).
  Every other action and user is `NOT_HANDLED` and keeps polkit's own policy.
* It does not turn a remote session into a local one and does not touch `allow_any`/`allow_inactive`/`allow_active` in the actions file.

### 9.4 Why this works, and the one dependency

The broker's `pkcheck` names the **agent process** (the broker's peer) as the polkit subject, not the SSH session. polkit decides which
authentication agent to ask by that subject's session. So the helper registers `pkttyagent --process <agent pid>,<start>` (the pid is
the one the kernel reports on the helper's own connection to the agent socket, `SO_PEERCRED`, never text), which is exactly the session polkit will
look up. If polkit refuses to register an agent for another process, the helper falls back to registering for its own process, which only matches
when polkit judges both processes to be in the same session (the agent, a user-manager process with no session of its own, is judged by the account's
display session). **Answered by the 13 December trial:** polkit 124 on the lab VM accepts `pkttyagent` registered for the agent's process
(`--process <pid>,<start time>`), and the authorization it grants is one-shot and for the named action only (polkitd: "ONE-SHOT authorization for
action org.linxai.firewall.read"); the polkitd log shows the agent registered for the agent process. Other polkit versions were not tried. If neither is accepted, or the prompt never reaches the terminal, the
result is a refusal ("no authentication agent … nothing was changed"), never an approval.

### 9.5 Threat notes

*What a stolen SSH key can do* (unchanged by this work): everything the console can do as that user without root: previews, reads,
non-administrator actions that the person confirms in the window. A thief holding the key is the person, to the agent.

*Without the rule:* a stolen key cannot run an administrator action at all (polkit refuses an SSH session without asking), so there is nothing to
phish for from remote. The plain message stays.

*With the rule:* a stolen key can additionally **cause a password prompt** to be raised (preview, then run the helper in its own terminal), and
the action runs **only if the administrator password is then typed into that terminal.** The key alone is not enough; the password is still required
**every time** because the rule yields `AUTH_ADMIN` (no `yes`, no `_KEEP`), polkit asks again for each request, and the broker's own grant lives 30 s
inside one request. The added exposure is therefore *key + password from a remote place*, instead of *password at the machine*: a thief who has the key
and also gets the password (a keylogger on the Windows PC, a shoulder-surfed prompt, a reused password) can now act from anywhere, which
they could not before. That is the price of the feature and why it is off by default. Mitigations the owner controls: protect the key file, keep the
owner's administrator password unique, keep the broker's service allowlist short (`/etc/linxai/broker.json`), and remove the rule when it is not needed.
The rule also applies to the owner's other processes (not only the helper), as local approval does: any owner process can already ask for a prompt
at a local desktop, and still needs the password.

*Why the password is still required:* nothing here can answer a polkit challenge except an authentication agent that collects an administrator's
credential. The helper only starts the standard text agent; it never sees the credential. A model, a flag in the window, the helper's `yes`, or the
SSH login do not authenticate anything: the `yes` only confirms the exact preview (as the Confirm button does).

*Replay and digest binding:* the helper names a job id and digest and **builds no request**. It asks the agent for that job and refuses
unless the agent returns exactly that id and digest (constant-time compare), the job is still an unconfirmed `preview`, has not expired (one minute),
is an administrator action and is not an automatic one. Confirming goes through the agent's existing `confirm(id, digest)`, which re-checks the digest and the
resolved target and consumes the preview, so a second run of the helper for the same job is refused ("already confirmed"). The broker then admits the request id once
(replay store) and asks polkit with the operation's own digest as a detail. One approval is one `pkcheck` for one operation; nothing is cached or reused.
A different job, or a modified digest, is refused before anything is confirmed (tests: unissued job id, unissued digest, a reply naming another job, malformed arguments, expired,
already-confirmed, non-administrator and automatic previews).

*What is logged:* (1) sshd's auth log: the key login of the terminal session (and the connection's own); (2) the agent's ledger
(`linxai --logs --module broker`): the dispatch record and the broker's answer, as for any administrator job; **it does not say the approval came from
the console**; (3) the root broker ledger: the admission and result; (4) polkit/journal: the authentication of the administrator and the action id and
digest detail. The helper writes no log of its own and never records anything typed. The installer's log records that the rule was installed or removed
(`remote_approval` in its record and `status`).

*Not covered:* a compromised server or root, a compromised Windows account (it can open the terminal and watch the password being typed), shoulder surfing of
the console window, and anything about the polkit versions other than the lab's (124). The rule must be reviewed by the owner before installing: it is the
only new authority on the server and is a file of 15 lines (five of them comments).

### 9.6 Owner procedure to enable and try it (needs the owner's password; the build does not run it; first run by the owner on 13 December 2026, see 9 Status)

On the **server**, as the owner's administrator account (the same steps as the existing system install; `--allow-remote-approval` is the only addition):

```sh
python3 -I scripts/package_trusted.py linxai-trusted.tar
sudo /usr/bin/python3 -I scripts/install_system.py install --trusted linxai-trusted.tar --components broker --service linxai-lab-acceptance.service --allow-remote-approval
sudo cat /etc/polkit-1/rules.d/49-linxai-remote-approval.rules          # review it: 15 lines, your account name, four action ids
```

(`--components` and the services follow whatever is already installed; on an existing install rerun with the same options plus the new one. An upgrade
without `--allow-remote-approval` removes the rule.) Then, with `linxai-agent` running as the owner and the saved server's **LINxAI folder on the server** set (for example
`/home/linxai/linxai-lab/fix-20261211/src`) in the console's Servers screen:

1. In the console, connect; ask "restart linxai-lab-acceptance". The card says "Password needed: Yes. Press Approve on the server…" and shows **Approve on the server…**. (If the
   button is missing, run `pkcheck --action-id org.linxai.service.manage --process $(pgrep -f operations.agent | head -1)` from an ssh session: exit 2 means polkit would ask.)
2. Press it. A console window opens, shows the action, target, risk, digest and the same 12-character code as the card. Type `yes`, then the administrator password at the server's prompt.
3. The window shows the verified result. Try also: type `no`; type a wrong password; let the preview expire. Each must end "Not approved. Nothing was changed."
4. To turn it off: `sudo /usr/bin/python3 -I scripts/install_system.py uninstall` (removes the rule with everything else) or reinstall without the option; confirm with `sudo ls /etc/polkit-1/rules.d/`.
