# LINxAI team quick start (one page)

For teammates who want to try LINxAI. No programming needed. Where each file comes from: the project's GitHub
page, **Releases** (right-hand side), newest version at the top. Every release says what has and has not been
tested; read that box once.

## 1. Pick your computer

| You have | Download | What you get |
| --- | --- | --- |
| **Windows 10 or 11** | `LINxAI-Console-<version>-windows-x64.zip` | The LINxAI window. It **connects to** a LINxAI Linux machine; it does not run LINxAI itself. |
| **Ubuntu 24.04** (a laptop, or a VM with a desktop) | `LINxAI-<version>-linux.tar.gz` | The whole app on that machine, in your application menu. |

`SHA256SUMS.txt` on the same page lets you check a download is intact (optional).

## 2. Windows: install and start

1. Right-click the zip, **Extract All**, and put the folder somewhere permanent (for example your Documents).
   Do not run the exe from inside the zip.
2. Open the folder `LINxAI-Console` and double-click `LINxAI-Console.exe`.
3. **"Windows protected your PC" (SmartScreen).** The build is not signed, because signing costs money and the
   project has no publisher certificate yet. Windows therefore says "unknown publisher". If you downloaded it from
   the project's Releases page: click **More info**, then **Run anyway**. You only do this once per download.
4. For an icon: right-click `LINxAI-Console.exe`, **Show more options > Send to > Desktop (create shortcut)**, or
   **Pin to Start**.
5. Needs the Windows **OpenSSH Client** (already on in Windows 10 1809+ and Windows 11). If connecting says `ssh` is
   missing: Settings > Apps > Optional features > Add a feature > OpenSSH Client.

### Connecting the console to a LINxAI machine

Ask the project owner for four things (never post them in a group chat; the key file is private):

- the **address** of the LINxAI machine (host name or IP),
- the **port** (normally 22),
- the **user name** to log in with,
- a **private key file** for that user (save it in a folder only you can read, for example `C:\Users\<you>\.ssh\`).

Then in the console: **Servers...** > New > fill in name, address, port, user, key file > **Save** > **Test
connection** > **Connect**. The first time, a window shows the server's fingerprint: ask the owner to read theirs
out and choose **Trust this server** only if it matches. The machine must be switched on with its LINxAI agent
running; the owner does that.

## 3. Ubuntu: install and start

1. Download `LINxAI-<version>-linux.tar.gz` and open a Terminal in the folder it landed in.
2. Run these three commands (as yourself: **never** put `sudo` in front):

   ```sh
   tar xzf LINxAI-*-linux.tar.gz
   cd LINxAI-*/
   sh install.sh --desktop
   ```

   It needs Python 3.11 to 3.13 (Ubuntu 24.04 has 3.12) and internet for the first install (a few minutes, a few
   hundred MB). If it says Python's venv support is missing, run `sudo apt install python3-venv` and repeat. Ubuntu
   22.04 has Python 3.10, which is too old: use 24.04.
3. Open the application menu (press the Super/Windows key, type **LINxAI**) and click the icon. It starts your own
   LINxAI agent if it is not running and then opens the window. Right-click the icon to add it to favourites.
4. Keep the unpacked folder: it is used to uninstall (section 7).

## 4. What works without the optional parts

| Part | Missing means |
| --- | --- |
| **Ollama** (local AI model, installed by the owner) | Simple requests ("show disk usage", "show memory usage") still work. Free wording does not. LINxAI never downloads a model by itself. |
| **Root components** (broker, sensor, policy; a separate `sudo` step for the machine's owner, `docs/INSTALLATION.md`) | You can look and preview. Anything that needs the administrator password, and live protection, does not work. The window says so in words. |
| Face and voice | Off unless the owner set them up. Not part of this test. |

On first start the Linux launcher tells you what is missing. The Windows console shows what the server reports.

## 5. Five things to try first

1. On the **Assistant** tab press **Show disk usage** and read the preview card, then **Confirm**.
2. Type `show memory usage` and read the answer.
3. Type `any threats?` and look at the **Protection** page.
4. Open **Health** and **Activity** (press **Timeline**) to see what LINxAI recorded.
5. Type `restart nginx`: you should get a preview and, without the root components, a plain refusal. Nothing on the
   machine changes. Tell the owner if it does something else.

## 6. Something went wrong

Tell the owner: what you did, what you expected, what happened, your version (Windows: right-click the exe >
Properties > Details; Ubuntu: the folder name), and a screenshot. Attach:

- **Ubuntu:** `~/.linxai/agent.log` (why the agent would not start) and `~/.linxai/operations.jsonl` (what LINxAI did).
- **Windows:** the console writes no log file; the screenshot of the red status strip and of **Servers...** (without
  the key file contents) is what helps. The agent's files above are on the Linux machine and the owner can read them.

## 7. Uninstall

- **Windows:** delete the `LINxAI-Console` folder and your shortcut. Your saved servers (no passwords) are in
  `%APPDATA%\LINxAI`; delete that folder too if you want them gone.
- **Ubuntu:** in the unpacked folder run `sh uninstall.sh`. It removes the app, the menu entry and the icon, and
  keeps your data in `~/.linxai`. To stop the agent: `pkill -u "$USER" -f operations.agent`.

## For the owner: making a release

Push a tag equal to the version in `pyproject.toml`, with a `v` in front (`v0.1.0` for version `0.1.0`):
`git tag v0.1.0 && git push origin v0.1.0`. The **Release** workflow builds both downloads, starts each, and
publishes the Release. The root components, Ollama and the server's SSH account are still your separate steps.
