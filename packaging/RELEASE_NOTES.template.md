# LINxAI $version (team test build)

Built from commit `$commit` by the release workflow for tag `$tag`. This is a **development candidate for the
team to try**, not a finished or accredited product. Start with the one-page guide:
[docs/TEAM_QUICKSTART.md](https://github.com/$repository/blob/$tag/docs/TEAM_QUICKSTART.md).

## What to download

| You are on | Download | What it is |
| --- | --- | --- |
| Windows 10 / 11 | `LINxAI-Console-$version-windows-x64.zip` | The LINxAI window as a Windows app. It connects over SSH to a LINxAI Linux machine; it does not run LINxAI itself. |
| Ubuntu 24.04 | `LINxAI-$version-linux.tar.gz` | The LINxAI source plus the installer. One command installs the app for your account and adds it to the application menu. Needs Python 3.11 to 3.13 and internet for the first install. |
| Any | `SHA256SUMS.txt` | Checksums, to confirm a download is intact. |

## What has been tested (and what has not)

Tested by the workflow that produced these files:

- The Windows console was built with PyInstaller and the built program was started twice without a display and
  exited cleanly. It was not connected to any server by the workflow.
- The Linux download was unpacked and installed for an ordinary user on a fresh Ubuntu 24.04 runner, its menu
  entry and icon were checked, the launcher started the agent and the window offscreen for several seconds, and
  uninstall removed the files. The runner has no real desktop, no Ollama and no root components.
- The repository's offline unit tests and the Linux ordinary-user checks run on every push (see the repository's
  Actions page for this commit).

**Not** tested, so treat as unknown:

- The Windows build on a clean Windows PC other than the developer machine; on Windows 10 specifically.
- A real connection from the Windows console to a Linux server in this workflow (it was tried by hand on the lab
  machine only, and not for this build).
- Ubuntu 22.04 (its stock Python 3.10 is too old; you need a newer Python), other Linux distributions, Wayland and
  X11 desktop differences, high-DPI scaling, and screen readers.
- The root components (broker, sensor, policy, face): they are **not** in these downloads' install path and need
  an owner-run step (`scripts/install_system.py`, see docs/INSTALLATION.md). Without them the app shows and
  previews, but administrator actions and live protection are unavailable.
- Local AI: Ollama and its model are not included and never downloaded for you. Without them simple requests
  work and free wording does not.
- Biometrics, voice, kernel enforcement and long-run stability are not covered by this release.

## Windows security prompt

The Windows build is **not code-signed**, so Windows SmartScreen says "Windows protected your PC / unknown
publisher". Only if you downloaded it from this release page: choose More info, then Run anyway. Compare the
zip's SHA-256 with `SHA256SUMS.txt` first if you want to be sure.

## Checksums

| File | SHA-256 |
| --- | --- |
$checksums
