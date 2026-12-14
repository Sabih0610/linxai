# Windows download check, 14 December 2026

Question: can the PUBLISHED Windows console (GitHub release v0.1.0 of Sabih0610/linxai) connect to the
lab VM and show a preview?

Short answer: **not shown, and the published exe has a defect that stops it from connecting at all.**
The lab VM also did not answer SSH during this check, so no connection to it succeeded from either
the exe or the source. The defect was found without the VM and is fixed in source (not in the
published download).

## 1. Download and hashes

Folder: `C:\Users\Sabih\AppData\Local\Temp\claude\s\765538211710\scratchpad\dl1` (new, empty before).

    gh release download v0.1.0 --repo Sabih0610/linxai
    sha256sum LINxAI-0.1.0-linux.tar.gz LINxAI-Console-0.1.0-windows-x64.zip

    934db5cdb20ea63b4994c8f93be0f3adff4d7a21afb5599c9a16f89d00b8d431  LINxAI-0.1.0-linux.tar.gz   (2473322 bytes)
    228bfaaea5cda6b6084faf6ad5fd73ae57580693dafa7b0a4b16da50ac6e891f  LINxAI-Console-0.1.0-windows-x64.zip   (51439201 bytes)

Both match the two lines of `SHA256SUMS.txt` (the file itself hashes to
`c5655275ec637dfc8cce1f3538b3f264c8717b12fed7cff86cc452d01b324ab6`).

## 2. Check switches on the downloaded exe (shipped exe)

Zip unpacked to `...\scratchpad\x1` (`LINxAI-Console\LINxAI-Console.exe`, `START-HERE.txt`, `_internal`).

| Command | Result |
|---|---|
| `LINxAI-Console.exe --version-file ver.txt` | exit 0, file contains `0.1.0` |
| `LINxAI-Console.exe --smoke-test smoke.txt` | exit 0, file contains `OK 0.1.0` |
| `LINxAI-Console.exe --help` | exit 0, printed usage with `-h` and `--server SERVER` |

## 3. Real connection attempt, shipped exe

Setup: a temporary `APPDATA` (`...\scratchpad\appdata\LINxAI`), so the real settings were not touched.
It held `servers.json` (one server `lab`, 127.0.0.1:2222, user linxai, the user's existing key file path,
server folder `/home/linxai/linxai-lab/383b89b-user/src`), `state.json` (`{"active": "lab"}`) and a
`known_hosts` with the three `[127.0.0.1]:2222` host-key lines copied from the user's own
`~/.ssh/known_hosts` (so no trust dialog would be needed). The exe was started normally (no switches)
and it picks the last active server by itself at start.

What was observed from outside, four separate runs of 30 to 50 seconds each:

* The exe process stayed alive and its window title was `LINxAI Console`. It never became
  `LINxAI Console - lab` (the title is set after the server is chosen).
* `Process.Responding` was `False` from the first check (5 s) to the last (45 s), in every run.
* No `ssh.exe` child was ever started by the exe. I scanned all `ssh.exe` processes every 0.3 to 1 s,
  by command line (`ClearAllForwardings`, which only the console's ssh has) and by parent. The only
  ssh processes seen belonged to other work on this PC (a `grep DONE ...` poll of the VM).
* Files in the temp APPDATA stayed `known_hosts`, `servers.json`, `state.json` (no new state).

So from the shipped exe, the evidence is: it starts, but it hangs before it starts ssh. It never
reached the VM. I could not look inside the exe (no click or screenshot of its window was used; one
screen capture taken early on showed only an unrelated browser window and was deleted unread).

## 4. Same code from source, and the cause

Source = this repository at 383b89b, `.venv-windows\Scripts\python.exe -m ui.console`, same temp APPDATA.

* With the normal Windows Qt platform it behaved like the exe: no console ssh child, window not
  responding. A `faulthandler` dump after 12 s (`trace_real.py`, run from the scratchpad) showed the
  connecting worker thread stuck at `ui/console.py` line 131:
  `self.window.setWindowTitle(...)` inside `Console.activate()`.
  The worker thread was changing a Qt window, which must only be done from the GUI thread. On the
  Windows platform this blocked; with the `offscreen` platform it does not, which is why the offscreen
  tests, `scripts/console_session.py` and the 13 December trial (all offscreen) never saw it.
* Defect: the Windows console's first connection at start hangs the window and never starts ssh.
  The published v0.1.0 download contains it (the exe shows exactly the signs above).

Fix (source only, minimal): `Console.activate()` calls a `set_title` hook instead of the widget;
`ui/console_gui.py` connects that hook to the window through a Qt signal, so the title is changed in
the GUI thread. Test added: `ConsoleControllerTests.test_activate_never_touches_a_widget_from_its_worker_thread`
(fails on the old code with "widget touched from activate()", passes on the new).

Checks run after the fix:

    .venv-windows\Scripts\python.exe -B -m unittest test_windows_console
      Ran 46 tests, OK (skipped=7)            (Qt cases skipped without the opt-in)
    LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen ... -m unittest test_windows_console
      Ran 46 tests, OK (skipped=1)            (the Linux-only AF_UNIX case)

Real-platform rerun of the fixed source: the console's `ssh.exe` (with `ClearAllForwardings`) started
about 1 s after launch, and the dump now shows the worker waiting for the bridge hello in
`RemoteAgentClient.connect` (`ui/remote.py`) instead of stuck at the title. That proves the hang is gone.
It does not prove a connection, see section 5.

## 5. The VM did not answer

During the whole check, `ssh -p 2222 -o BatchMode=yes linxai@127.0.0.1` failed every time (about 10
attempts between 20:31 and 20:46):

    Connection timed out during banner exchange
    Connection to 127.0.0.1 port 2222 timed out

(one earlier attempt: `kex_exchange_identification: read: Software caused connection abort`). The
VirtualBox process for the VM (`VBoxHeadless`, started 04:29) was running and had used a large amount
of CPU time, and another session on this PC was polling the VM at the same time (soak or deploy
work). The cause was not investigated and nothing on the VM or its network was changed. When
the fixed source client tried, ssh itself timed out after about 13 s ("The server did not answer in time").

## 6. Not shown

* Any successful connection from the shipped exe or from source to the VM, in this check.
* Any preview: "hi", "show memory usage", "is ssh running" were not sent (no connection).
  The one model question ("what is ssh") was not sent. Nothing was confirmed; no administrator action.
* That a fixed exe works on Windows: the published zip is unchanged and still has the defect.
  A new build, release and a rerun of this check are needed (the fix is committed on a branch only).
* Anything inside the exe window (no clicking, no screenshot of it).
* Why the exe window shows "not responding" beyond the one cause found (the title call); after the fix
  I did not measure `Responding` for source or exe.
* The older claims of 13 December (five cases passed) are not re-tested here; they were offscreen.
* The exe's host-key dialog and Servers screen on a real display.

---

# Part 2: rerun with the fixed local build (14 December 2026, after the lab VM was restarted)

Build: `F:\FYP\code 2\linxai\dist\LINxAI-Console\LINxAI-Console.exe`, version 0.1.1, built locally by the
coordinator from the merged fix. This is **not** the published release; the published v0.1.0 download is
still the defective one from part 1. The VM answered `ssh -p 2222` again (`up 2 min`, load 3.92 at that moment).

## 7. Built exe 0.1.1 (this is the exe, not source)

Same temporary APPDATA and saved server `lab` as in part 1. The exe was started normally (no switches) and
observed from outside for about 36 s:

    exe pid 18712
    t=1  console ssh pid 13748 parent 18712      (ssh.exe with ClearAllForwardings, child of the exe)
    t=7  alive=True responding=True title='LINxAI Console - lab' sshalive=1
    t=14 ... t=21 ... t=28 ... t=35   the same line each time (responding=True, same ssh child still alive)

So: Responding true, the console's own ssh started about 1 s after launch, the title changed to the
server name, and the one ssh child stayed alive for the whole 35 s. A window capture (PrintWindow of the
exe's own window only, saved as `console-0.1.1-connected.png`) shows the strip "Core ready, Admin helper
ready, Sensor degraded, Blocking ready, AI model ready", "Server: lab (linxai@1..." and the Assistant tab with
the "Hello. What would you like to do?" card. It contains no personal data beyond the lab account name.
The exe was then stopped by its PID (18712). The Sensor "degraded" label is as shown by the server; I did not look into it.

I did not click in the exe, so no request was sent from the exe itself.

## 8. Requests, from source (not the exe)

Source at this branch, `.venv-windows\Scripts\python.exe -I -B send.py` (a throwaway script in the scratchpad that
builds `ui.console.Console`, calls `activate` and then `Console.call("preview", text=...)`, the same call the
window makes), on the real Windows Qt platform (`qt platform: windows`, not offscreen). Same APPDATA.

    activate -> connected 0.35 s
    "hi"                 0.01 s  kind=conversation, source=built_in, topic=greeting,
                                 message "Hello! I am LINxAI, an assistant for looking after this Linux computer. ..."
                                 (no job, no model; suggestions: Show disk usage, Show memory usage, Is ssh running?)
    "show memory usage"  0.16 s  state=preview, action=memory.usage, privilege=unprivileged,
                                 checks linux_runtime / trusted_executable / readable_path, digest 66d5659e...
    "is ssh running"     0.16 s  state=preview, action=service.status (ssh.service), privilege=unprivileged,
                                 checks linux_runtime / trusted_executable / systemd_available / service_exists, digest 347793e6...
    state after: connected

Both previews are unconfirmed jobs that expire after one minute; nothing was confirmed or cancelled, no model
question was sent, no administrator action. These replies came through the same bridge code the exe uses, but
this run is source, not the exe.

## 9. Where the repeated SSH logins come from (read-only look)

Read from the repository and, on the VM, with a few read-only commands (`cat` of two files in `~/.linxai`, `ps`, `journalctl`
counts of the last 10 minutes). Nothing was changed.

**VM to itself (127.0.0.1) and VM to this PC.** The remote health poller, `operations/remote_health.py`
(`HealthPoller`, thread `linxai-health` inside `operations.agent`). It is opt-in, and on the lab VM it is switched on:
`~/.linxai/health_policy.json` is `{"schema": 1, "enabled": true, "interval_s": 60, ...}`, the smallest interval the code allows
(bounds 60 to 3600; default 300). `~/.linxai/assets.json` has two assets the poller uses:

* `vm`: platform `linux_agentless`, host `127.0.0.1`, port 22, user `linxai`. This is the VM logging in to itself.
* `winpc`: platform `windows_agentless`, host `10.0.2.2`, port 22, user `sabih`. This is the VM logging in to this PC's sshd.

Each tick, per asset, it runs read-only typed actions (memory, disk, listed services); the agentless program
(`operations/_agentless_program.py`, `ssh()` with `ConnectTimeout=5`, `ControlMaster=no`) opens a new
`ssh` login for every single remote command. So one asset costs several logins per tick, i.e. several per
minute. Measured on the VM in the last 10 minutes before my count: 24 accepted public-key logins from 127.0.0.1
(that is about 2.4 a minute at that time; the agent had just restarted). I did not reproduce the VM's earlier
6,684 over 16 hours; a longer-running rate of about 7 a minute would fit one poll of `vm` with a handful of logins per 60 s tick, but that is arithmetic,
not an observation.

**From this PC (10.0.2.2 as seen by the VM).** In the VM, connections made to the forwarded port 2222 from Windows appear
as 10.0.2.2. LINxAI code that does this: the Windows console (one long-lived ssh session per connection,
`ui/remote.py`; it does not poll, and reconnects only when Reconnect is pressed) and the lab scripts under `scripts/`
(`accept_*`, `scripts/lab/*`, `console_session.py`, one login per step). Observed now: 18 accepted logins from 10.0.2.2
in 10 minutes, about 1.8 a minute. At that time no LINxAI console and none of my processes were running;
the Windows process list showed only other sessions' `bash.exe` loops whose command lines contain `2222`
(polling scripts of the lab work, for example the `grep DONE` poll seen in part 1). Those are most likely
the source of the Windows-side logins; I did not read their scripts and cannot prove it.

**Could my runs or the console have left a poller?** My runs: no. Every process I started (the exe, source runs,
fault-dump runs) was stopped by PID, none stays running, and the console itself never loops: it keeps one ssh
session and never reconnects by itself (design decision 9). In part 1 and in this part I made roughly 15 login attempts in total, far
below thousands.

**Is it expected product behaviour?** The health poller yes: it is a designed feature (requirement 56), opt-in,
and the owner turned it on with a 60 s interval for the two lab assets. Its cost, a fresh ssh login per
remote command and so many sshd log lines, is a property of the agentless design (no shared connection), not a leak. The
Windows-side repeated logins are lab scripts, not product behaviour. Not changed, only reported. Possible follow-ups for
the owner, not done: a longer `interval_s` while soaking, and a note that `vm` pointing at 127.0.0.1 is a self-poll.

## 10. Not shown (part 2)

* Any request sent from the exe's own window (not driven by clicking).
* The 3,780 and 6,684 login counts themselves (the journal from before the hang was not read).
* Which exact Windows-side script produced the 1.8 logins a minute.
* A soak or longer stay-connected time than 35 s.
