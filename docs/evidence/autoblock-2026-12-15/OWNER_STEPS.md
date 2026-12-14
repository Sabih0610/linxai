# Automatic SSH blocking: owner steps (15 December 2026)

Status: the code and its offline tests exist. Step 1 has been run by the owner on the lab VM (14 Dec 2026, RESULT PASS, see `RESULTS.md`): the
kernel program compiles and attaches in observe-only mode. **No real block has been made yet.** Steps 3 to 5 have not run. Run the steps in order and stop at the first failure; send back the full output.
The ordinary lab rules apply: sudo steps are typed by you in an app Terminal tab (`ssh -t`); no load generators on the VM;
no model requests during the trial (the 2-vCPU VM starves monitoring).

## Which live variant to use

**Recommended: the network-namespace variant (default of `ingress-live-trial.sh`).** The script creates a throw-away
namespace `lxa-atk` and a veth pair (10.77.0.1/30 on the VM, 10.77.0.2/30 inside) and removes both on exit. sshd sees a real
non-loopback, non-gateway, non-local source (10.77.0.2) so every never-block rule is genuinely exercised, and the kernel hook
sees a real inbound SYN. No VirtualBox change, no netplan change, no reboot, fully reversible, and it works from your SSH or
console session. What it does **not** prove: that a block works against a machine outside the VM, and the NAT case
(see below). Use the host-only variant later, only if you want that second proof.

Why a block cannot be proven through the existing NAT: every connection from your PC reaches the VM as 10.0.2.2, the default
gateway, which is on the never-block list by design. Blocking it would cut your own access and the remote-health logins.
So through NAT the correct result is "never blocked". (`ingress-live-trial.sh` does not test that; the offline tests do.)

## Step 0. Deploy

Build and deploy the bundle as for earlier lab runs (`scripts/lab/build_lab_bundle.py`, then the deploy script in
`docs/VM_LAB.md`). The bundle now carries `security/enforce_ingress.c` and `enforce_ingress_c_sha256` in its manifest; compare
that hash with the file on the VM. The new polkit action `org.linxai.autopolicy.manage` is installed by the deploy.
Automatic blocking is OFF after deploy; nothing changes until Step 3.

## Step 1. Kernel side, observe-only (nothing is blocked)

    sudo bash ~/linxai-lab/<label>/ingress-observe-check.sh

Expected: every line `PASS`, last line `RESULT: PASS (0 failing check(s))`. It uses only loopback sockets and detaches when it ends.
If a line fails, send the output; likely places (see the doubts list in the report): the hook symbol, the compile (skb/req
field access), the verifier, and the dual-stack case ("the hook matched an IPv4 SYN that reached the dual-stack listener").
A FAIL on the dual-stack line means ssh.socket's `[::]:22` listener would not be covered and the design must change; do not continue.

## Step 2. Check the journal wording

    journalctl -u ssh.service -o json -n 5 | head -c 1500

Confirm `_SYSTEMD_UNIT` is `ssh.service` and `_COMM` is `sshd` or `sshd-session` (Ubuntu 24.04 uses `sshd-session` for the
per-connection process; the reader accepts both). If the unit has another name, tell me; the reader will not count lines it cannot trust.

## Step 3. Switch it on, with small numbers (in the VirtualBox window, not over ssh and not from Windows)

On this lab polkit approves only for the active local session, so nothing can be approved over ssh and the Windows approval rule is not installed.
Log in as linxai on tty1 in the VirtualBox window and run (no sudo):

    bash ~/linxai-lab/<label>/autoblock-console.sh on

It works like `face-console-enroll.sh`: it stops the user agent unit, runs the agent in this console session, starts `pkttyagent`, makes the typed preview
(fixed lab numbers: 6 failures within 120 s, block 60 s, 1 day, no allow list), prints it in full, asks you to type `yes`, confirms by digest, and you type
your password at polkit's own prompt (the script never sees it). It then prints the status and whether the inbound blocker reports ready (it loads once, in
a few seconds). Last line `RESULT: PASS` only if the policy is active and the blocker is ready. If it says "unavailable", send the reason: the daemon and the
outbound blocker keep working. The user agent unit is restarted on every exit. `autoblock-console.sh status` reads the state at any time (also over ssh).

## Step 4. Live trial (netns variant)

    sudo bash ~/linxai-lab/<label>/ingress-live-trial.sh

It checks: one failure does not block; repeated failures block 10.77.0.2 and a connect from the namespace times out while the
VM's own loopback and your sessions keep working; the block ends after 60 s; the off file clears blocks within about 6 s and stops new
ones, and removing it resumes. Expected last line `RESULT: PASS (0 failing check(s))`. `INCONCLUSIVE` means port 22 was not reachable
over the veth even before the trial (usually a firewall on the VM), and nothing was changed. The script removes the
namespace, the veth pair and any off file **it** created on exit, including Ctrl-C.

## Step 5. Switch it off again

    bash ~/linxai-lab/<label>/autoblock-console.sh off        # in the VirtualBox window, password at polkit's prompt

(or `sudo touch /etc/linxai/autopolicy.off` as the emergency stop; remove it again afterwards). To remove one block early:
`bash ~/linxai-lab/<label>/autoblock-console.sh unblock 10.77.0.2`. Stopping `linxai-policy` also clears all blocks.

## Optional: host-only adapter variant (proof from a machine outside the VM)

Only if you want a real external attacker. This changes VirtualBox and the VM's network configuration, so it is your decision.

1. Power the VM **off** (the lab notes say snapshots only when powered off). In VirtualBox: Settings, Network, Adapter 2:
   enable, "Host-only Adapter", the existing VirtualBox host-only network (for example 192.168.56.0/24, with the host at 192.168.56.1).
2. Boot the VM. At the console add a netplan file `/etc/netplan/60-lxa-hostonly.yaml` for the new interface (name from `ip -br link`, e.g. enp0s8):
   `network: {version: 2, ethernets: {enp0s8: {addresses: [192.168.56.10/24]}}}` with no gateway, then `sudo netplan apply`.
   Do not add a default route: the gateway must stay 10.0.2.2.
3. From the PC (the attacker is 192.168.56.1, which is not the VM's default gateway): run `ingress-live-trial.sh --external` on the VM, then from the
   PC make wrong-password SSH attempts to 192.168.56.10 (`ssh -o PreferredAuthentications=password nosuchuser@192.168.56.10`, give a wrong password, repeat;
   or a loop of six or more). The script waits for the block, then you check from the PC that a TCP connect to 192.168.56.10:22 times out
   (`Test-NetConnection 192.168.56.10 -Port 22` in PowerShell), and that it works again after the block time.
4. Keep an SSH session to the VM via 10.0.2.2 (NAT) open the whole time: it must not drop.
5. Restore: delete `/etc/netplan/60-lxa-hostonly.yaml`, `sudo netplan apply`, power off, disable Adapter 2.

## What the scripts never do

They do not touch PAM, the firewall, sshd configuration, units, VM or VirtualBox settings, the outbound blocker, or the policy file
(the live trial only reads the daemon's status). `uninstall.sh` now also removes `/etc/linxai/autopolicy.json` and `autopolicy.off`.
