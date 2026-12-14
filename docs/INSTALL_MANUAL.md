# LINxAI installation manual (Ubuntu 24.04)

Step-by-step install for an examiner on a fresh Ubuntu 24.04 machine or VM. Using the
installed app is described in [USER_MANUAL.md](USER_MANUAL.md). Background:
[INSTALLATION.md](INSTALLATION.md), [DEVELOPMENT_ENVIRONMENT.md](DEVELOPMENT_ENVIRONMENT.md),
[VM_LAB.md](VM_LAB.md).

Written 7 December 2026; tab and button names updated 13 December 2026. Commands were checked against the scripts' argument parsers
(`install.sh`, `scripts/install_app.py`, `scripts/install_system.py`,
`scripts/package_trusted.py`, `scripts/setup_dev.py`, `scripts/test.py`).

**Run status.** Steps marked *[not run on VM]* have not been run on the lab VM in this
form. The ordinary-user install ran natively in WSL Ubuntu 24.04, not on the VM. The
lab VM used its own lab scripts (`scripts/lab/vm/`) instead of `install_system.py`.

## Overview

| Part | Who | Needs root | Required |
| --- | --- | --- | --- |
| OS packages | you, with `apt` | yes | yes |
| Ollama and the model | you | yes (Ollama installer) | for model-planned requests |
| App (agent, desktop, CLI, monitor) | your account, `sh install.sh` | **no, never use sudo** | yes |
| BPF LSM boot option | you | yes, plus a reboot | for kernel enforcement only |
| Root components (broker, sensor, policy, face) | `install_system.py` | yes | for admin actions and security |
| Face, voice | you | partly | optional |

LINxAI **never installs OS packages, pulls models, edits PAM or turns on automatic
response by itself**. Each script stops and names what is missing.

## Step 1. Check the machine

1. Ubuntu 24.04, x86_64. Use Ubuntu Desktop if you want the window and the graphical
   password prompt. Ubuntu Server works for the CLI.
2. Log in as an ordinary account that can use `sudo` (member of the `sudo` group). This
   account becomes the LINxAI owner. The admin password prompt asks for this account's
   password.
3. Check Python (3.11 to 3.13; Ubuntu 24.04 has 3.12):

   ```sh
   python3 --version
   ```

4. Internet access is needed for the first install (PyPI packages and the model).

## Step 2. Install OS packages

Install these yourself. LINxAI only checks for them.

Base (always):

```sh
sudo apt update
sudo apt install -y git python3 python3-venv iproute2 procps
```

Root broker (admin actions):

```sh
sudo apt install -y polkitd pkexec
```

Kernel sensor and response policy:

```sh
sudo apt install -y python3-bpfcc bpfcc-tools libbpfcc-dev linux-headers-$(uname -r)
```

Never install the PyPI package named `bcc`. The sensor uses the OS Python
(`/usr/bin/python3`) and the OS BCC bindings.

Optional, only if you use them:

| For | Package(s) | Status |
| --- | --- | --- |
| Face authorization | `python3-opencv python3-numpy` (needs `cv2.face`) | named by `install_system.py`; check in step 9 |
| Desktop window | `libxcb-cursor0` | not in the repository docs; Qt 6 usually needs it on X11 *[not verified]* |
| Voice input | `libportaudio2` | not in the repository docs; needed by `sounddevice` *[not verified]* |
| NETCONF devices | OS Python module `ncclient` (`python3-ncclient`) | the worker runs `/usr/bin/python3`; install method in the lab not recorded *[not verified]* |
| IoT devices | OS Python modules `pymodbus`, `paho-mqtt` (`python3-pymodbus`, `python3-paho-mqtt`) | as above *[not verified]* |

## Step 3. Get the source

Put the source on the machine's own disk (not a Windows or shared mount). Do not use
sudo.

```sh
cd ~
git clone <repository URL> linxai     # or copy and unpack the source folder you were given
cd ~/linxai
```

The folder must contain `uv.lock`, `install.sh` and `scripts/`.

## Step 4. Install Ollama and the model

1. Install Ollama for Linux from its official instructions:
   <https://ollama.com/download/linux>. It runs as a service on `127.0.0.1:11434`.
2. Pull the default model yourself:

   ```sh
   ollama pull qwen2.5:1.5b
   ```

3. Check that it answers:

   ```sh
   curl -s http://127.0.0.1:11434/api/tags
   ```

LINxAI always uses `127.0.0.1:11434` and the model name `qwen2.5:1.5b`. There is no
option to change either. Without Ollama, fixed-rule requests still work.

## Step 5. Install the app as your own account

Never use sudo here. The installer refuses root.

```sh
cd ~/linxai
sh install.sh --desktop
```

Options (from `scripts/install_app.py`):

| Option | Meaning |
| --- | --- |
| `--desktop` | Also install the Qt desktop (PySide6). Without it there is no window. |
| `--voice` | Also install the voice packages. No model weights are downloaded. |
| `--prefix DIR` | Install somewhere else. Default `~/.local/share/linxai`. Must be absolute and must not exist. |
| `--offline` | Use only cached packages (after a first online install). |
| `--uninstall` | Remove this prefix (see step 12). |

Example with voice: `sh install.sh --desktop --voice`. Use
`LINXAI_PYTHON=/path/to/python3 sh install.sh` for another supported Python.

The installer:

- creates `~/.local/share/linxai/` (mode 0700) with a private `venv/`, a `bin/` folder
  and a receipt `.linxai-install.json`;
- installs pinned packages from `uv.lock` (bootstraps `uv` 0.13.3 inside the venv);
- writes launchers `linxai`, `linxai-ops`, `linxai-agent`, `linxai-desktop`,
  `linxai-monitor`;
- changes nothing else: no OS packages, services, PAM, shell profile or model.

If it stops with "Unsafe installation directory", a parent folder is group- or
world-writable or owned by someone else. Fix that folder yourself (for example
`chmod go-w ~/.local ~/.local/share`) and run again. An existing prefix is refused;
uninstall it first.

Put the launchers on your `PATH` (your choice; the installer does not edit profiles):

```sh
echo 'export PATH="$HOME/.local/share/linxai/bin:$PATH"' >> ~/.profile
export PATH="$HOME/.local/share/linxai/bin:$PATH"
```

Quick check:

```sh
linxai --help
linxai memory.usage
```

## Step 6. Enable the BPF LSM (only for kernel enforcement)

Skip this step if you do not need blocking. Detection works without it. Without it the
policy daemon refuses every block. This changes the kernel boot line; do it on a test
machine.

1. Check that the kernel supports it and whether it is already on:

   ```sh
   grep CONFIG_BPF_LSM /boot/config-$(uname -r)     # must print CONFIG_BPF_LSM=y
   cat /sys/kernel/security/lsm                       # done already if it contains bpf
   ```

2. Add `bpf` to the end of the current list on the kernel command line. Replace
   `<current list>` with the exact output of the `cat` above:

   ```sh
   sudo install -d -m 0755 /etc/default/grub.d
   echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=<current list>,bpf"' \
     | sudo tee /etc/default/grub.d/99-linxai-bpf-lsm.cfg
   sudo update-grub
   sudo reboot
   ```

   On the lab VM the result was
   `lsm=lockdown,capability,landlock,yama,apparmor,bpf`.

3. After the reboot, check:

   ```sh
   cat /sys/kernel/security/lsm     # must contain bpf
   ```

This is the same change as the lab script
`docs/evidence/vm-lab-2026-11-08/lab-scripts/gate-e-1-enable-bpf-lsm.sh`, which ran on the
VM.

## Step 7. Install the root components

The broker runs admin actions behind polkit. The sensor captures kernel events. The
policy daemon holds response policies and qualifies the kernel hook. *[not run on VM:
`install_system.py` has offline tests under a fake root only.]*

1. Build the trusted archive as your own account, from the source folder:

   ```sh
   cd ~/linxai
   python3 -I scripts/package_trusted.py linxai-trusted.tar
   ```

   The installer refuses an archive that is group- or world-writable; since week 4 the
   packager sets the archive to mode 0644 itself, whatever the umask. The packager
   refuses to overwrite an existing file; delete an old archive before rebuilding.

2. Install as root with the OS Python in isolated mode:

   ```sh
   sudo /usr/bin/python3 -I scripts/install_system.py install --trusted linxai-trusted.tar \
     --components broker,sensor,policy \
     --block-target 127.0.0.1:4444 \
     --service nginx.service \
     --enable
   ```

   | Option | Meaning |
   | --- | --- |
   | `--trusted FILE` | Archive from step 1. Required. Every file is checked against its manifest first. |
   | `--components LIST` | Comma list from `broker`, `sensor`, `policy`, `face`. Default `broker,sensor,policy`. Needed components are added (`policy` adds `sensor` and `broker`; `face` adds `broker`). |
   | `--block-target IPv4:PORT` | An address the policy may block. Repeat for more (up to 32). **Required with `policy`** unless `/etc/linxai/response.json` already exists. |
   | `--service UNIT` | A service the broker may start, stop or restart. Repeat for more (up to 64). Without it, every service change is refused. LINxAI's own units cannot be listed. |
   | `--owner-uid UID` | The owner account. Default: the account that ran `sudo`. |
   | `--enable` | Also start the units at boot. Without it they run now but not after a reboot. |

   For admin actions only, install the broker alone:
   `--components broker` (no `--block-target` needed).

   What it does: installs code to `/usr/lib/linxai-trusted` (root-owned, read-only), the
   polkit policy, the systemd units and `/etc/linxai/*.json` (only if absent; never
   overwritten; `auto_enabled` false), then starts the units in order. A missing
   prerequisite stops it with the package name. A missing `bpf` LSM is only a warning.

3. Check the result. Use sudo: the install record is in a root-only folder.

   ```sh
   sudo /usr/bin/python3 -I scripts/install_system.py status
   linxai --status
   ```

4. To change the allowlists later, edit `/etc/linxai/broker.json` or
   `/etc/linxai/response.json` as root, then restart the unit
   (`sudo systemctl restart linxai-broker` or `linxai-policy`). Reinstalling does not
   overwrite these files.

5. After a reboot without `--enable`, start the units yourself:

   ```sh
   sudo systemctl start linxai-broker linxai-sensor linxai-policy
   ```

**Kernel qualification.** The policy daemon qualifies the hook once per boot when it
starts. On the lab kernel 6.8.0-155 it failed on 7 December 2026 and passed after the probe
was fixed and the root services were redeployed on 12 December 2026
(`docs/evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`, ends "RESULT: PASS (0
failing check(s))") and again, after a second redeploy as ccf475a, on 13 December 2026
(`docs/evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`) and a third time as cf4f49d (`docs/evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`). On any other kernel it must be checked again. Until it passes,
`linxai --status` shows policy `unavailable` and every block is refused.

## Step 8. Start LINxAI

1. Create the workspace once:

   ```sh
   mkdir -m 700 "$HOME/linxai-workspace"
   ```

2. In a terminal **inside your desktop session** (polkit prompts need the active local
   session; they do not work over SSH):

   ```sh
   linxai-agent --workspace "$HOME/linxai-workspace"
   ```

3. In a second terminal:

   ```sh
   linxai-desktop
   ```

4. If the sensor is installed, in a third terminal:

   ```sh
   linxai-monitor
   ```

On a machine without a desktop, at the local text console, the lab runners started a
polkit text agent for the requesting process. The same pattern for the agent is
*[not tested]*:

```sh
bash -c 'pkttyagent --process $$ --fallback & sleep 1; exec linxai-agent --workspace "$HOME/linxai-workspace"'
```

User unit templates exist in `deployment/linxai-agent.service` and
`deployment/linxai-monitor.service`. Nothing installs them. If you copy them to
`~/.config/systemd/user/`, add `--workspace ...` to the agent's `ExecStart`. Running the
agent this way is *[not tested]*, and admin password prompts may not reach a session.

## Step 9. Optional: face authorization

Face as the primary method stays **off**. The OS password is always the fallback.
*[not run on hardware]*

1. Check that the OS Python has OpenCV with the face module:

   ```sh
   /usr/bin/python3 -I -c 'import cv2,numpy; print(cv2.__version__); assert hasattr(cv2,"face")'
   ```

2. Add the component (installed components are kept):

   ```sh
   sudo /usr/bin/python3 -I scripts/install_system.py install --trusted linxai-trusted.tar --components face
   ```

3. Enroll from the desktop Settings tab: **Set up face sign-in…**, press Confirm on the
   card, then type your password. A **face window** opens on the desktop and shows the
   camera picture (like a mirror) with your face outlined, one instruction at a time and a
   progress bar; it ends with "Face recorded." or a plain reason. If you had a face
   recorded before the 14 December 2026 face-window or self-paced-challenge changes, record
   it again: the capture code changed (provider tag `v4`), so the old recording and its
   qualification no longer match.
   *[face window: unit tests and an offscreen Qt test only; not yet run on hardware]*
4. The check asks you to hold still, then to move your head slowly sideways to your own left or
   right, then to the other side or the same side again, keeping your face to the camera. It
   is self-paced; it ends when both movements are seen. Why: on 14 December 2026 the old
   fixed-timing check failed an honest owner on the lab webcam. The thresholds did not
   change. The camera qualification (`face-qualify.sh`) now also shows the live picture in the
   owner's face window and prints the reason for each case.
   *[self-paced challenge and live qualification picture: unit tests only; not yet run on hardware]*

Do not set `primary_enabled` to true in `/etc/linxai/face.json`. A webcam check is not Face ID;
the liveness check has no demonstrated spoof resistance until the five-case trial passes.

## Step 10. Optional: voice input

*[packages and model installed and recognition of three synthesized clips from files checked on the lab VM, 13 December 2026; microphone not run]*

1. Install the app with `--voice` (step 5). The `voice` extra pins `av==16.1.0`: faster-whisper 1.2.1
   fails on every transcription with `av` 19.
2. Place a faster-whisper model directory on disk yourself. LINxAI never downloads
   weights.
3. Start the desktop with its absolute path:

   ```sh
   linxai-desktop --voice-model /absolute/path/to/whisper-model
   ```

4. `linxai --status` shows voice `ready` when the packages are installed. It does not check the model
   directory or the microphone. On Linux the user must be able to open `/dev/snd/*` (group `audio`,
   or a console login); an SSH login cannot (`docs/evidence/voice-2026-12-13/OWNER_STEPS.md`).

## Step 11. Verify the install

1. Readiness of every part:

   ```sh
   linxai --status
   ```

   Expected on a full install: `core`, `broker`, `ebpf`, `model` and `logging` show
   `ready` (logging after the first job). `policy` shows `ready` only after kernel
   qualification. `face` and `voice` show `not running` or `not installed` unless you
   did steps 9 and 10. `remote` shows `not installed` until you create
   `~/.linxai/assets.json`.

2. A read in the desktop: type `show memory usage`, press Send, then Confirm. The job
   should end `succeeded` in the Jobs tab.

3. An admin action (needs `--service nginx.service` in step 7 and nginx installed): type
   `restart nginx`, Send, Confirm, then type your password in the OS dialog.

4. The ledger:

   ```sh
   linxai --logs 10
   ```

For developers only (separate venv in the source folder; not needed by examiners):

```sh
cd ~/linxai
python3 scripts/setup_dev.py
.venv/bin/python -B scripts/test.py offline
.venv/bin/python -B scripts/test.py linux
```

`setup_dev.py` options: `--venv DIR`, `--extra {ai,desktop,remote,hardware,voice,sensor}`
(repeatable), `--offline`, `--no-editable`. Other test groups (`privileged`, `desktop`,
`hardware`, `model`) are skipped unless you set their `LINXAI_TEST_*` variable.
`setup_dev.py` was never run on the lab VM.

## Step 12. Uninstall everything

Do the steps you need, in this order.

1. Stop the processes you started (Ctrl-C in the agent, desktop and monitor terminals).

2. Root components. This disables and stops the units and removes exactly what the
   installer recorded, including the `/etc/linxai` files it created:

   ```sh
   cd ~/linxai
   sudo /usr/bin/python3 -I scripts/install_system.py uninstall --purge
   ```

   `--purge` also deletes the daemons' state in `/var/lib/linxai-*` (root ledgers,
   policies, face templates); this cannot be undone. `--keep-config` keeps the
   `/etc/linxai` files. *[not run on VM]*

3. BPF LSM boot option (if you did step 6):

   ```sh
   sudo rm /etc/default/grub.d/99-linxai-bpf-lsm.cfg
   sudo update-grub
   sudo reboot
   ```

4. The app (as your account, no sudo):

   ```sh
   cd ~/linxai
   sh uninstall.sh                     # default prefix
   # or: sh uninstall.sh --prefix "$HOME/.local/share/linxai-candidate"
   ```

   This removes only the prefix's `venv/`, `bin/` and receipt. It keeps your data.

5. Your data, if you want it gone. This permanently deletes jobs, the audit ledger,
   incidents, assets and discovery profiles:

   ```sh
   rm -rf ~/.linxai
   rm -rf ~/linxai-workspace           # only if nothing in it is needed
   ```

6. Remove the `PATH` line you added to `~/.profile`.

7. The model and Ollama (your choice):

   ```sh
   ollama rm qwen2.5:1.5b
   ```

   Remove Ollama itself as its documentation describes.

8. OS packages from step 2 are yours to keep or remove with `apt`.

The old June 2026 system installer and PAM module are not part of this install. If an
old `/etc/pam.d/sudo` contains `pam_linxai_face.so`, restore
`/etc/pam.d/sudo.linxai_backup` or delete that line (see INSTALLATION.md).
