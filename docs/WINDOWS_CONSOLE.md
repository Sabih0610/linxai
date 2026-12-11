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

Build (on any Windows PC with Python 3.11 to 3.13; nothing is downloaded by the script):

```powershell
python -m pip install -r packaging/windows/requirements-build.txt
powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1 -Python python
```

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
  out of band). A **changed** host key is refused with an explanation and no "connect anyway" button; to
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

Version two (not built): either (a) a deliberately installed, narrowly scoped polkit rule that lets the
broker accept an approval from a remote session of the owner only for named LINxAI actions, protected by
a second factor, or (b) an approval carried by the existing face/voice path on the server. Both change
server security and need an owner decision.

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
* Any real **administrator** action from Windows. The polkit observation is read-only; no action was run, no password was typed.
* Face and voice (out of scope), Windows Defender/SmartScreen behaviour of the unsigned exe, high-DPI and dark theme on a real desktop.
* A key with a passphrase, `ssh-agent`, a server with `python3` older than 3.8, non-OpenSSH servers, a server whose home directory is on a slow network mount.
* Several servers in one session beyond the unit-tested activate/close path; the Servers screen was exercised only offscreen through its construction, not clicked through.
* Long sessions: the remote "Windows ssh.exe command line limit" (8 000) and ServerAliveInterval behaviour over a flaky link were not stress tested.
* The offscreen screenshots use the Windows offscreen plugin with `QT_QPA_FONTDIR`; fonts differ from a real desktop.
* `test_fix_devices.SoakSummaryTests` (3 cases) error in this worktree because their input files are git-ignored
  (`*.jsonl`) and exist only in the main checkout. They are unrelated to this work.
