# Lab environments: the LINxAI VM and the WSL network/IoT lab

One place that says where the test labs are, how they were built, what runs in them and
how to rebuild them. Written 15 November 2026 **from the repository only**: the VM was
not booted to check it (no VirtualBox on the host at the time). Every fact cites its
source; anything not recorded is listed under [Unknowns](#9-unknowns-check-these-in-the-vm).
Where this file and an evidence README disagree, the evidence README is the record.

**Update 6 December 2026 (after a Windows reinstall that changed drive letters):** the VM
is at `F:\LinxAI\LINxAI\` and the WSL disk at `G:\WSL\Ubuntu-24.04\ext4.vhdx`. Both were
registered in place (`VBoxManage registervm`, `wsl --import-in-place`) with VirtualBox
7.1.12 and WSL 3.0.5. VirtualBox must be installed under `C:\Program Files`, because its
installer rejects other target folders. Files from the old install were owned by the old
account and needed `takeown`. SSH from Windows uses the key `%USERPROFILE%\.ssh\id_ed25519`.
The VM's `authorized_keys` also holds two older keys. The VM was checked read-only the same
day: kernel 6.8.0-147 with `bpf` in the LSM list, the trusted bundle of 13 Nov, and no PAM
module or `/etc/pam.d` change. The legacy units were then disabled (section 7). 122 updates
are pending and unattended-upgrades is still enabled.

**Lab kit from 7 December 2026 (use this, not the November scripts).** The scripts in
`docs/evidence/*/lab-scripts/` are the historical record of the November runs and are stale:
`deploy-sensor.sh` always extracted `linxai-trusted-lf.tar` whatever it was given,
`gate-e-2-qualify.sh` hard-coded the dev tar and `src-dev`, `run-acceptance.sh` ran the old
f3519e8 source, and the WSL scripts used `/mnt/e` and `/home/sabih`. The maintained kit is:

| Step | Where | Command |
| --- | --- | --- |
| Build one bundle folder (trusted tar, source tar, kit, `BUNDLE.json`) | Windows | `python scripts/lab/build_lab_bundle.py` (commit; add `--worktree` for an uncommitted dev build, marked dirty) |
| Copy it | Windows | `scp -P 2222 -r dist/lab/<label> linxai@127.0.0.1:~/linxai-lab/` |
| Install and start broker, sensor, policy (policy qualifies the kernel itself) | VM console | `sudo bash ~/linxai-lab/<label>/deploy.sh` |
| Status (units, sockets, BPF programs, qualification) | VM SSH | `sudo bash ~/linxai-lab/<label>/status.sh` |
| Gate E evidence file | VM console | `sudo bash ~/linxai-lab/<label>/qualify.sh` |
| Polkit runners | VM console | `bash ~/linxai-lab/<label>/console-run.sh accept_broker.py` (also `accept_restore.py`; `LINXAI_TEST_REDTEAM=1 ... redteam_block.py --duration 120 --restart-policy`) |
| Remove everything | VM console | `sudo bash ~/linxai-lab/<label>/uninstall.sh [--purge]` |
| Copy the checkout into WSL | WSL | `bash scripts/lab/wsl/sync-src.sh` (`LINXAI_DEV=~/other` for another folder) |
| NETCONF / IoT root prep | WSL | `sudo bash scripts/lab/wsl/netconf-root-prep.sh`, `sudo bash scripts/lab/wsl/iot-root-prep.sh` |

Every acceptance result lands in `~/linxai-lab/<label>/runs/`, next to the bundle it tested.

**Host load (observed 6 Dec 2026).** With WSL2 installed, Hyper-V is on and VirtualBox runs the VM
through it (`VBox.log`: "HM: HMR3Init: Attempting fall back to NEM: VT-x is not available"). With
the Windows CPU at 100% from other jobs, the guest stalled for about 20 minutes during
`apt-get full-upgrade` (console: `rcu_preempt self-detected stall`, `task systemd:1 blocked for
more than 1099 seconds`), then recovered without a reset. Keep the host quiet during VM runs,
above all the Gate E qualification, red-team timing checks and the 24 h soak. Do not reset the
VM during a dpkg run; if it was reset, run `sudo dpkg --configure -a` first.

Two labs were used, not one:

| Lab | Where it lives | What it ran |
| --- | --- | --- |
| **VirtualBox VM `LINxAI`** | `F:\LinxAI\LINxAI\` on the owner's Windows PC (was `D:` before Dec 2026) | Broker, kernel sensor, policy daemon, monitor; Gates B, D, E; red team; remote/agentless Linux; integrated acceptance and soak |
| **WSL2 `Ubuntu-24.04`** | `G:\WSL\Ubuntu-24.04\ext4.vhdx` (9.5 GB; was `E:` before Dec 2026) | Nokia SR Linux NETCONF lab (Docker), IoT lab (Mosquitto + Modbus simulator), Go/C++/Docker recipe validation, knowledge base build (probably) |

`docs/SETUP.md` describes an **older** Multipass VM (`linxai-dev`, Ubuntu 22.04). It is
historical and does not describe either lab above.

## 1. The VM itself

From `F:\LinxAI\LINxAI\LINxAI.vbox` (VirtualBox settings format 1.19) and
`docs/evidence/vm-lab-2026-11-08/README.md`, `environment.txt`, `gate-e/environment.txt`.

| Item | Value |
| --- | --- |
| VirtualBox | 7.1.12, on Hyper-V (NEM mode). Reinstall the same version: `https://download.virtualbox.org/virtualbox/7.1.12/` |
| Files | `LINxAI.vbox`; base disk `LINxAI.vdi` (15.6 GB); **differencing disk** `Snapshots/{20f85d0e-3755-459f-b6ac-8e7d1e7b0b50}.vdi` (9.6 GB). The differencing disk holds every change since 8 Nov. **Copy or move the whole folder; never the base `.vdi` alone** |
| Snapshot | `before-broker-acceptance-2026-11-08` ("Clean state before LINxAI Gate B broker deployment"), 2026-11-08 03:10 UTC. Restoring it discards all lab work since |
| Hardware now | 2 vCPU, 4096 MB RAM (the snapshot recorded 5 vCPU / 8000 MB), VMSVGA 16 MB, SATA AHCI disk, Intel 82540EM NIC |
| Network | NAT; port forward `SSH`: host `127.0.0.1:2222` → guest `10.0.2.15:22`. From the guest, the Windows host is `10.0.2.2` |
| Install media | `ubuntu-24.04.4-live-server-amd64.iso` (Ubuntu **Server**), was at `E:\downloads\` before the Dec 2026 reinstall (no longer there) |
| Guest OS | Ubuntu 24.04.4 LTS, hostname `linxai`, root on LVM (`/dev/mapper/ubuntu--vg-ubuntu--lv`, about 47 GiB) |
| Kernel | 6.8.0-124-generic on 8 Nov; unattended-upgrades installed **6.8.0-147-generic** on 9 Nov, running from the Gate E reboot through the 13 Nov red team |
| Boot | `lsm=lockdown,capability,landlock,yama,apparmor,bpf` (BPF LSM added for Gate E, section 3) |
| Base software | systemd 255.4-1ubuntu8.16, polkitd 124-2ubuntu1.24.04.3, Python 3.12.3, bpfcc 0.29.1+ds-1ubuntu7, BTF present |
| User | `linxai`, uid 1000, the only broker owner; the console session is `tty1` on `seat0` |
| Lab directory | `/home/linxai/linxai-lab/`: `src/` (archive of f3519e8), `src-dev/` (development tree the later runs used), `runs/`, bundle tars, lab scripts |

**Access.** Start the VM, then `ssh -p 2222 linxai@127.0.0.1` from Windows. The login
method (password or key, and which key) is not recorded. Anything that needs polkit
(`auth_admin`) must be run at the **VM console**: polkit only prompts an active local
seat, so SSH sessions and WSL cannot approve admin actions.

**Stability.** Under sustained load the VM loses guest time. Soft lockups appeared at a
load of about 28; an unpinned 8-process benchmark forced a VM reset; unattended-upgrades
caused lockups of up to 115 s and restarted the sensor (`docs/VERIFICATION.md` 517–519,
594–611). Pause unattended-upgrades before long soaks.

## 2. Packages on the VM

| Software | How it got there | Source |
| --- | --- | --- |
| polkit | `deploy-broker.sh` installs it if missing: `apt-get install -y polkitd pkexec` | `lab-scripts/deploy-broker.sh:14-17` |
| BCC | OS packages only, never PyPI `bcc`: `python3-bpfcc bpfcc-tools libbpfcc-dev` plus `linux-headers-$(uname -r)` | `requirements/sensor-os.json` |
| bpftool | used by `deploy-sensor.sh`; install not recorded (`linux-tools-$(uname -r)` on Ubuntu) | `deploy-sensor.sh:45` |
| LangGraph 1.2.20 | in a test venv; optional, not in the locked set; venv path not recorded | `VERIFICATION.md` 630–632 |
| Node.js | `/usr/bin/node` exists; install not recorded | `VERIFICATION.md` 534–536 |
| nc, perl, curl | used by the red-team scripts; install not recorded | `QA_2026-11-13.md` |
| nginx | leftover from June; one config listens on **port 4444**, which the red-team scripts reuse | `QA_2026-11-13.md` 98–99 |
| Ollama | the docs disagree: the 8 Nov intent evaluation used the **Windows host's** Ollama ("the VM is too slow"), but the 13 Nov red team reached a model on `127.0.0.1:11434` and calls it "the target's cold model (2 vCPUs)". Models in use: `qwen2.5:1.5b` (default), `qwen2.5:0.5b` | `VERIFICATION.md` 521–522; `QA_2026-11-13.md` 23; `DISCOVERY.md` |

`scripts/setup_dev.py` (the locked uv environment) was **never** run on the VM; tests ran
with the OS `/usr/bin/python3`, so two `linux`-group tests that need the locked setup
fail there (`VERIFICATION.md` 537–539). From 7 Dec 2026, use the bundle's own venv
(`setup_dev.py`) for runners that import the project; see section 10.

## 3. Kernel change: BPF LSM (Gate E)

`docs/evidence/vm-lab-2026-11-08/lab-scripts/gate-e-1-enable-bpf-lsm.sh`, at the console:

```sh
sudo bash ~/linxai-lab/gate-e-1-enable-bpf-lsm.sh   # needs CONFIG_BPF_LSM=y
sudo reboot
```

It appends `,bpf` to the active `/sys/kernel/security/lsm` list and writes
`/etc/default/grub.d/99-linxai-bpf-lsm.cfg`, then runs `update-grub`. Undo:
`sudo rm /etc/default/grub.d/99-linxai-bpf-lsm.cfg && sudo update-grub && sudo reboot`.

## 4. LINxAI components deployed on the VM

**Trusted bundle.** Build with `python scripts/package_trusted.py dist/<name>.tar` from a
clean commit, using LF line endings (`git -c core.autocrlf=false archive`, or build on
Linux). Every deploy script verifies the bundle against
`usr/share/doc/linxai/broker-manifest.json` before installing anything.

| Bundle | Built from | SHA-256 prefix |
| --- | --- | --- |
| `linxai-broker.tar` | f3519e8 (CRLF, built on Windows) | `b77dee64` |
| `linxai-trusted-lf.tar` | f3519e8, LF | `4691a00e` |
| `linxai-trusted-fix.tar` | f3519e8 + monitor throughput patch | `ed147f04` |
| `linxai-trusted-dev.tar` | development tree | `9d739d3d` |
| 13 Nov bundle | a14a75d, later the widened sensor (4 kprobe programs) | not recorded |

**What gets installed** (all root-owned; **nothing is enabled at boot**, so after a reboot
the services must be started again):

| Path | Contents |
| --- | --- |
| `/usr/lib/linxai-trusted/` | trusted code: `broker_entry.py`, `operations/`, `security/`, `ebpf/`, `executor/face_auth.py` (dirs 0755, files 0644) |
| `/usr/share/polkit-1/actions/org.linxai.service.policy` | actions `org.linxai.service.manage`, `response.manage`, `process.manage`, `face.manage`, all `allow_active=auth_admin` |
| `/etc/systemd/system/linxai-broker.service` | `python3 -I -B /usr/lib/linxai-trusted/broker_entry.py`; socket `/run/linxai/broker.sock` |
| `/etc/systemd/system/linxai-sensor.service` | `broker_entry.py sensor` (root BCC capture); socket `/run/linxai-sensor/events.sock` |
| `/etc/systemd/system/linxai-policy.service` | `broker_entry.py policy` (BPF LSM enforcement); socket `/run/linxai-policy/control.sock` |
| `/etc/systemd/system/linxai-lab-acceptance.service` | harmless fixture (`sleep infinity`, `DynamicUser=yes`) the broker may start/stop |
| `/etc/linxai/broker.json` | `{"owner_uid":1000,"services":["linxai-lab-acceptance.service"]}` |
| `/etc/linxai/response.json` | `{"owner_uid":1000,"targets":[{"address":"127.0.0.1","port":4444}],"max_duration":300,"max_active":16,"auto_enabled":false}` (mode 0644) |
| `/var/lib/linxai-{broker,sensor,policy}/` | daemon state (removed by the uninstall scripts with `--purge`) |

The table above describes the November deploy scripts. On 7 Dec 2026 the units were
installed with `scripts/install_system.py ... --enable`, which enables broker, sensor and
policy at boot (section 10).

**Monitor.** Runs as the ordinary owner, not as root, as a transient user unit (from
`lake/lake_demo.sh`; run from the source tree):

```sh
systemd-run --user -q --unit=linxai-monitor-lab --working-directory="$PWD" \
  /usr/bin/python3 -B -c 'import sys; sys.path.insert(0, "."); from security.monitor import main; main()'
```

The command above calls `main()` directly; `python3 -m security.monitor` works too, since the
module now has a `__main__` block. Its database is
`~/.linxai/security.sqlite`.

Start this unit from the console (`tty1`) login, not over SSH: a `systemd-run --user` unit
stops when the SSH login that started it ends (section 10).

### Rebuild order

All scripts are in `docs/evidence/vm-lab-2026-11-08/lab-scripts/`. Copy them and the
bundle tars into `~/linxai-lab/` on the VM. Steps marked **console** need the owner's
password typed at the VM console.

1. Install Ubuntu Server 24.04, user `linxai`; install BCC, headers, bpftool (section 2).
2. Disable the legacy June services (section 7).
3. **console** `sudo bash deploy-broker.sh` (broker, polkit action, fixture, `broker.json`).
4. **console** `sudo bash deploy-sensor.sh` (sensor; needs `broker.json` and kernel headers).
   For a development build, `sudo bash admin-session.sh` runs steps 3 and 4 together.
5. **console** `sudo bash gate-e-1-enable-bpf-lsm.sh`, then `sudo reboot`.
6. **console** `sudo bash gate-e-2-qualify.sh` (policy daemon, `response.json`, kernel qualification).
7. Start the monitor (above).
8. Remote/agentless peers (section 6).

Undo: `uninstall-sensor.sh` and `uninstall-broker.sh` (add `--purge` to delete state).

> **Check before reuse: `deploy-sensor.sh` ignores its argument.** It always extracts
> `linxai-trusted-lf.tar` (line 15). `admin-session.sh` passes `linxai-trusted-dev.tar`
> and deploys the broker from it first, so as committed the sensor step would replace the
> dev code in `/usr/lib/linxai-trusted` with the older LF build. Either the lab copy of
> `linxai-trusted-lf.tar` had been replaced at the time, or this went unnoticed. Make the
> script take the tar name (`"${1:-linxai-trusted-lf.tar}"`) before using it again.

## 5. Acceptance runs on the VM, in order

Opt-in variables keep these out of the normal test suites (`scripts/test.py` groups:
`offline`, `linux`, `privileged`, `desktop`, `hardware`, `model`, `all`).

| Date | Run | Command / opt-in | Result |
| --- | --- | --- | --- |
| 8 Nov | Gate B broker (console) | `run-acceptance.sh` → `LINXAI_TEST_BROKER_LAB=1 scripts/accept_broker.py` | run 1 failed closed (no polkit agent), run 2 PASS |
| 8 Nov | Gate D monitor | `LINXAI_TEST_KERNEL=1 scripts/accept_monitor.py` | FAIL, then PASS after the throughput fix |
| 8 Nov | resources, intents | `bench_resources.py` (1 vCPU pinned), `eval_intents.py` | `docs/evidence/vm-lab-2026-11-08/bench`, `intents/` |
| 9 Nov | process restore (console) | `run-restore.sh` → `LINXAI_TEST_BROKER_LAB=1 scripts/accept_restore.py` | PASS |
| 9 Nov | detection | `scripts/accept_detection.py` | 4/4 fixtures |
| 9 Nov | remote SSH peer | `LINXAI_TEST_REMOTE_LAB=1 scripts/accept_remote.py` | PASS |
| 9 Nov | agentless Linux | `LINXAI_TEST_AGENTLESS_LAB=1 scripts/accept_agentless.py --system vmloop --user vmloop-user --second vmnat` | PASS |
| 9 Nov | agentless Windows | `LINXAI_TEST_WINDOWS_LAB=1 scripts/accept_windows_agentless.py --asset win` | 8/8 |
| 9 Nov | integrated soak | `scripts/soak_integrated.py --hours 24` | stopped at 8.9 h |
| 9 Nov | Gate E (console) | `gate-e-1`, reboot, `gate-e-2` (`LINXAI_TEST_KERNEL=1 accept_policy.py`) | PASS |
| 9 Nov | end to end | `LINXAI_TEST_INTEGRATED=1 scripts/accept_integrated.py` | 13/13 |
| 13 Nov | red team | `LINXAI_TEST_REDTEAM=1 scripts/redteam_detect.py`; `redteam_block.py` at the console | 7/14, then 14/14 after widening; block 8/8 |
| 7 Dec | Gate E (console) | kernel qualification, then again at boot after `install_system.py ... --enable` and a reboot | 11 cases pass |
| 7 Dec | broker, restore (console) | `console-run.sh accept_broker.py`, `accept_restore.py` | PASS, PASS |
| 7 Dec | red-team block (console) | `LINXAI_TEST_REDTEAM=1 ... redteam_block.py` | 14/14 |
| 7 Dec | agentless Windows, multi-host, NETCONF, live MERN | see `docs/VERIFICATION.md` (7–8 Dec section) | 9/9, 10/10, 11/11, 10/10 |
| 7–8 Dec | eBPF in-kernel cost (44) | `sudo LINXAI_TEST_KERNEL=1 python3 -I -B scripts/bench_ebpf_kernel.py` | failed target before the ring-buffer change, within target after |
| 8 Dec | detection | `LINXAI_TEST_KERNEL=1 .venv/bin/python -B scripts/accept_detection.py` | 4/4 fixtures, three runs |

Results: `docs/evidence/vm-lab-2026-11-08/`, `docs/evidence/qa-2026-11-13/`, `docs/QA_2026-11-13.md`;
for 7–8 Dec, `~/linxai-lab/<label>/runs/` and `docs/VERIFICATION.md`.

## 6. Remote and agentless targets (on the VM)

* **Typed SSH peer** (`lab-scripts/remote-setup.sh`, no sudo): key `~/.ssh/linxai_peer`
  (`restrict` line in `authorized_keys`), pinned `~/.linxai-peer/known_hosts`, peer venv
  `~/.local/share/linxai/peer-venv` pointing at `~/linxai-lab/src-dev`, assets
  `~/.linxai-peer/assets.json`.
* **Agentless Linux** (`lab-scripts/agentless-setup.sh`): user unit
  `linxai-agentless-demo.service`; assets `vmloop` (127.0.0.1), `vmloop-user`, `vmnat`
  (the VM's NAT address) in `~/.linxai-peer/agentless.json`. No NOPASSWD sudo rule, on
  purpose: system-scope changes are refused.
* **Windows target** = the owner's Windows PC, reached from the VM at `10.0.2.2`.
  `docs/evidence/windows-lab-2026-11-09/windows-openssh-setup.ps1` (elevated) installs
  OpenSSH Server (manual start) and adds the lab key (`linxai-windows-lab`) to
  `C:\ProgramData\ssh\administrators_authorized_keys`. The test uses the Spooler service.
  **After a Windows reinstall this must be redone**, and the private key/asset file on
  the VM side is not recorded.

## 7. Legacy June components on the VM

**Done 6 December 2026:** both units are disabled and stopped (verified with
`systemctl is-enabled`/`is-active`; no `/opt/linxai` process running). `/opt/linxai` itself
is still on disk. Before that, `linxai-core` and `linxai-ebpf` were still installed and
`linxai-core` was **enabled at boot**. It runs model text with `shell=True` and the eBPF
daemon auto-kills processes. Every deploy script only stops them for the run. Disable
them once:

```sh
sudo systemctl disable --now linxai-core linxai-ebpf
```

The repository templates (`systemd/linxai-core.service` with `User=ubuntu`) do not match
the VM user, so the installed unit files differ from the repo.

## 8. The WSL2 lab (network devices, IoT)

Distro `Ubuntu-24.04`, user `sabih`, source copied (in November) from `/mnt/e/FYP/code 2/linxai` (now `/mnt/f/...`, use `scripts/lab/wsl/sync-src.sh`) to
`~/linxai-dev` (the drive letter was E: then). Since the Dec 2026 reinstall the disk is at
`G:\WSL\Ubuntu-24.04\ext4.vhdx`; after installing WSL, re-register it without copying:

```powershell
wsl --import-in-place Ubuntu-24.04 G:\WSL\Ubuntu-24.04\ext4.vhdx
```

**Nokia SR Linux** (`docs/evidence/netconf-lab-2026-11-09/lab-scripts/`, `netconf-lab-2026-11-10/`):

```sh
docker run -t -d --privileged --name srl1 -p 127.0.0.1:2830:830 -p 127.0.0.1:2022:22 \
  ghcr.io/nokia/srlinux sudo bash /opt/srlinux/bin/sr_linux     # srl-up.sh
```

Then `srl-netconf.sh` (NETCONF on 830, lab key `/root/linxai-netlab/id_ed25519`, LLDP,
OpenConfig), `lab-root-prep.sh` (disables `ethernet-1/1`, copies the key to
`~/.linxai-netlab/`), `lab-user-prep.sh` (pins the host key trust-on-first-use, writes
`~/.linxai-netlab/assets.json`, mode 0600). srl2 listens on `127.0.0.1:2831` with state
in `~/.linxai-netlab/state2`; **its `docker run` line is not recorded**. Image observed:
SR Linux 26.7.2-519, 7220 IXR-D3L. Batch/EVPN/LAG prep: `batch-prep.sh`,
`srl-lag-prep.sh`, `run-batch-evpn.sh`. Run: `run-accept.sh`
(`LINXAI_TEST_NETCONF_LAB=1`). A freshly reset switch gives 10/11 on the first run
(documented first-use DNS residue), 11/11 after.

**Cisco IOS XR**: DevNet "IOS XR Always On" sandbox (`sandbox-iosxr-1.cisco.com`, XRd
25.3.1, hostname `xrd-1`), validate-only, never committed. Password login only with a
pinned host key; the password sits in an owner-written private file named by the asset's
`password_file`. Run: `LINXAI_TEST_NETCONF_SHARED=1 python3 -B scripts/validate_netconf_shared.py --assets a.json --asset xr`.

**IoT** (`docs/evidence/iot-lab-2026-11-09/lab-scripts/`): Mosquitto 2.0.18 on
`127.0.0.1:1883` (no anonymous access; `iot-root-prep.sh` writes random passwords to
`~/.linxai-iot/{mqtt,device}.pass` and the broker ACL), pymodbus 3.6.9 simulator
`scripts/iot_lab_sim.py` on `127.0.0.1:5020` unit 1 (`iot-user-prep.sh`). Run:
`run-iot.sh` (`LINXAI_TEST_IOT_LAB=1`). Python packages `pymodbus`, `paho-mqtt`,
`ncclient` (install not recorded).

**Knowledge base**: `python3 -m discovery.kb --root ~/kb-data --out ~/kb-data/linxai-kb.sqlite`
from clones of YangModels/yang, Juniper/yang, Huawei/yang (layout in `discovery/kb.py`);
1,306 platform releases. ntc-templates are at `F:\FYP\kb-data\ntc-templates` on Windows (checked 6 Dec 2026).
Clone commands, revisions and which machine holds `~/kb-data` are not recorded.

**Recipes**: Go (`golang:1.22-alpine`), C++ (Alpine CMake, host g++) and Docker recipes
were validated in WSL with `LINXAI_TEST_RECIPES=1` (`docs/WORKFLOWS.md`).

## 9. Unknowns: check these in the VM

Not recorded anywhere in the repository. Boot the VM and fill these in:

* SSH login method from Windows (password or key, which key). **Resolved 6 Dec 2026:** key
  login with `%USERPROFILE%\.ssh\id_ed25519` (see the update note at the top).
* apt commands for BCC, headers, bpftool, Node, nc, perl; whether Ollama and which models
  are installed on the VM. **Partly resolved 8 Dec 2026:** checked on the VM: `ollama.service`
  is active (`/usr/local/bin/ollama serve`, listening on `127.0.0.1:11434`) with
  `qwen2.5:1.5b` installed; the lab agent's model route uses it (section 10). The apt commands
  are still not recorded.
* Path of the LangGraph test venv.
* Which bundle is currently in `/usr/lib/linxai-trusted` (compare
  `usr/share/doc/linxai/broker-manifest.json` with a fresh `package_trusted.py` build),
  and whether `/etc/linxai/*.json` still match section 4. **Resolved 8 Dec 2026:** the
  trusted tree is the one from the in-place upgrade with `install_system.py`, which kept
  `/etc/linxai/broker.json` and `response.json` (section 10, last lesson).
* Which LINxAI and legacy units are enabled (`systemctl list-unit-files 'linxai*'`), the
  installed legacy unit files, and the nginx config on 4444. **Partly resolved:** the
  legacy units were disabled on 6 Dec (section 7); on 7 Dec `install_system.py ... --enable`
  enabled the LINxAI units at boot, and Gate E passed again after a reboot (section 10).
  The legacy unit files and the nginx config are still not recorded.
* Files in `~/linxai-lab/` that exist only in the VM (scripts edited there, `runs/` output).
* Where the Windows-lab private key and asset file live; where the Cisco password file is.
* srl2's `docker run` line; the knowledge-base clone commands and revisions.

Read-only commands that answer most of these, run as `linxai`:

```sh
uname -a; cat /proc/cmdline; cat /sys/kernel/security/lsm
apt list --installed 2>/dev/null | grep -Ei 'bpfcc|linux-(headers|tools)|polkit|nodejs|nginx|netcat|perl'
systemctl list-unit-files 'linxai*' --no-pager; systemctl --user list-unit-files 'linxai*' --no-pager
ls -la /etc/linxai /usr/lib/linxai-trusted ~/linxai-lab ~/.linxai ~/.linxai-peer
command -v ollama && ollama list
ls /etc/nginx/sites-enabled; grep -rn 4444 /etc/nginx 2>/dev/null
```

## 10. Lessons from the 7–8 December 2026 lab session

Each lesson says what happened, why, and what to do. Results of the session are in
`docs/VERIFICATION.md` (section "Lab session — VM and WSL, 7–8 December 2026").

**User services and SSH.** The monitor and agent, started with `systemd-run --user` over
SSH, stopped when that SSH login ended. The lab account has no lingering, so the user
manager and its units end with the last session of that login. Start the monitor and agent
from the console (`tty1`) login, or keep the `tty1` session logged in. The red-team runner
now refuses to start unless the monitor status is `ready` and less than 15 s old.

**WSL idles out.** The SR Linux container stopped (exit 143). WSL shuts down when no
session is open, and that stops its containers. Keep a session open during network-lab
work, for example a background `wsl.exe -d Ubuntu-24.04 -- sleep infinity`. Save the device
configuration (`commit save`) so that a restart keeps it.

**Docker compose plugin missing in WSL.** `docker compose` is not installed in the WSL
distro. `scripts/validate_mern_live.py` now falls back to `docker run` with the settings
declared in the generated compose file. No action is needed; install the plugin if you
want the compose path.

**`bpftool` does not show owning pids.** `bpftool prog show` may not list the owning pids
on this kernel, so the benchmark could not find the daemons' programs that way.
`scripts/bench_ebpf_kernel.py` now falls back to `/proc/<pid>/fdinfo` (the `prog_id:`
lines) to find them.

**VM clock.** The VM clock was about 6 h slow until time sync corrected it around
16:12 UTC on 7 Dec. Evidence timestamps from before that time are off by about 6 h. Check
`timedatectl` before a timed run.

**Umask 002.** The VM's umask 002 made test archives group-writable. The trusted-archive
check refuses group-writable members, which is correct. The tests now set mode 0644
explicitly.

**System Python.** The console launcher and `operations.remote_peer` failed under the
system Python, because the project and its locked dependencies are not installed there.
Use the bundle's own venv (`setup_dev.py`) for runners that import the project.

**Git Bash and `wsl.exe`.** Git Bash expands `$` in the command line and rewrites
paths before `wsl.exe` sees them. Put the commands in a script file and run
`MSYS_NO_PATHCONV=1 wsl.exe -d Ubuntu-24.04 -- bash /mnt/c/.../script.sh`.

**VirtualBox NAT addresses.** From the VM, `10.0.2.2` is the Windows host's loopback; the
Windows agentless asset uses it. WSL in NAT mode cannot reach Windows `127.0.0.1:2222`, so
it cannot reach the VM through that port forward.

**The local model on the 2-vCPU VM.** The model route (30 s timeout, 18 KB system prompt)
timed out. Ollama keeps processing abandoned requests, which loads the CPU. During that
load the vm Health check's `workflow_prerequisites` step exceeded its 25 s deadline twice.
The failure message now includes the cause ("Command deadline exceeded"). Expect model
timeouts on this VM, and do not read Health deadline failures during model load as product
faults without checking the cause.

**Agent assets and Health policy.** The agent reads `~/.linxai/assets.json` only at start.
Restart the agent after editing assets. A Health policy needs `"schema": 1` and
`"enabled": true`.

**Upgrading in place.** On 8 Dec, `scripts/install_system.py install --trusted <new tar>
--block-target 127.0.0.1:4444 --service linxai-lab-acceptance.service --enable` over an
existing install exited with rc 0. It stopped the daemons, swapped the trusted tree, kept
`/etc/linxai/broker.json` and `response.json`, and restarted broker, sensor and policy. Use
this to upgrade; an uninstall first is not needed.

## 11. State after 13 December 2026

Everything below is from the named evidence; the VM was not touched for this note.

* **Root side.** Redeployed as ccf475a on 13 December (`evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`): all probe compile checks
  and the lsm-observe check passed; that probe copied 96 bytes per argument. The owner then deployed cf4f49d (256-byte slots) with
  `root-final.sh` at 12:01 UTC the same day: the pre-check compiled every probe and the two execve programs and the verifier accepted them
  before anything was replaced, the LSM observe check ended PASS with 0 failing checks, ring drops 0, and the three root services are active and
  enabled at boot (`evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`). Full Atomic run d on this build: 23 of 67 detected (run e, 666e429-user, user units only: 31 of 67, `evidence/atomic-red-team-2026-12-13/run-e-666e429/`; its `.venv` is a symlink to cf4f49d-user's)
  (`evidence/atomic-red-team-2026-12-13/run-d-cf4f49d/`). The four rules an ordinary user could not trigger alone were run by the owner with
  `scripts/lab/vm/rules-owner-run.sh` and each raised an incident (`evidence/rules-owner-run-2026-12-13/`).
* **Boot.** The owner enabled the broker, sensor and policy services at boot in that session (`root-final-ccf475a.txt`, step 6). The two user units
  `linxai-monitor-lab.service` and `linxai-agent-lab.service` are enabled in the owner's user manager. A clean VM restart on 13 December brought
  all five up without intervention, as recorded in `vm-verify-2026-12-13c/README.md` (no separate log file). The "nothing is enabled at boot" line in
  section 4 describes the November scripts.
* **User code.** `~/linxai-lab/cf4f49d-user/src`, with a copy of the cleaned `.venv`; both user units point at it.
* **Load.** The VM stalled in both priority-load attempts, the second with a single `nice -n 19` loop capped at 60 % CPU
  (`evidence/priority-load-2026-12-13/README.md`). Do not run CPU load on this 2-vCPU VM without the console at hand. The cause is not established.
* **Windows console.** The "Approve on the server…" trial ran against this VM on 13 December (`evidence/windows-approval-trial-2026-12-12/RESULTS.md`); the
  polkit rule was removed again at its end. A second trial the same day (`evidence/approval-coverage-2026-12-13/TRIAL_RESULTS.md`) approved service
  restart and stop on linxai-lab-acceptance, a firewall inspection and a priority lower and restore, with the requests created on the server (the
  Windows window's own clicks were not used); the rule was installed before and removed after.
