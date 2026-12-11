# Gate E kernel response qualification — VirtualBox Ubuntu VM, 9 November 2026

The folder name says 8 November because it holds the whole VM lab that started that
day. The Gate E run itself was on **9 November 2026**: the journal line in
`environment.txt` is dated Nov 09, the kernel is 6.8.0-147 (installed by an unattended
upgrade on 9 Nov, see `docs/VM_LAB.md`), and `docs/VERIFICATION.md` records it under
"Gate E kernel response qualification (45) — VM, 9 November 2026".

**These results predate the current qualification.** The Gate E rerun on kernel
6.8.0-155 with the fixed qualification probe (TCP Fast Open baseline, fixed
7 December 2026) has not run yet. On 7 December the new qualification failed at that
baseline before installing anything (`docs/PROGRESS.md`).

## How the run was made

Owner steps at the VM console (scripts in `../lab-scripts/`):

1. `gate-e-1-enable-bpf-lsm.sh` adds `bpf` to the kernel `lsm=` list, then a reboot.
2. `gate-e-2-qualify.sh` writes `/etc/linxai/response.json` for the owner UID with
   target 127.0.0.1:4444 and `auto_enabled: false`, starts `linxai-broker`,
   `linxai-sensor` and `linxai-policy` (none enabled at boot) and runs
   `LINXAI_TEST_KERNEL=1 /usr/bin/python3 -I -B scripts/accept_policy.py`.
   `accept_policy.py` checks that `/usr/lib/linxai-trusted/broker_entry.py` and its
   directories are root-owned and not group/world-writable, then runs
   `broker_entry.py qualify`. The script saves standard output as `gate-e-qualify.json`.

## Files

| File | What it is |
| --- | --- |
| `environment.txt` | Target state, recorded after the run. Line 1: active LSMs, `lockdown,capability,landlock,yama,apparmor,bpf`. Line 2: the kernel command line, booting `vmlinuz-6.8.0-147-generic` with `lsm=…,bpf`. Line 3: `6.8.0-147-generic`. Lines 4–6: three `active` lines. The file does not name the units; the script starts the broker, sensor and policy daemon, so these are most likely those three. Line 7: journal line `Nov 09 10:28:09 … Started linxai-policy.service`. The commands that produced the file are not recorded. |
| `gate-e-qualify.json` | The qualification result. `passed: true`, `origin: actual_kernel_probe`, a `boot` ID, `program` = `5515d15b…85b1` and seven `cases`: `deny`, `uid-near-match`, `port-near-match`, `address-near-match`, `udp-near-match`, `revoke`, `expiry`. |

`program` is the SHA-256 of the `security/enforce.c` source that the root bundle loaded
(`security/kernel.py`). It matches `security/enforce.c` at the last commit (`HEAD`,
file last changed in 6bc8c14, 2 November 2026). It does **not** match the working
copy of 7 December 2026 (`dd1a1a9f…`), which adds the alternate-path checks.

## What it proves

On that VM boot, with the BPF LSM active and the then-committed `enforce.c`:

- A scoped, expiring block for the owner UID to one loopback TCP port was installed,
  and a new connection was denied with EPERM while the denial counter rose (`deny`).
- Near-matches stayed allowed: root UID, another port, address 127.0.0.2 and UDP to
  the same port.
- Revoking the block restored the connection (`revoke`).
- A block with a short expiry stopped blocking after it expired (`expiry`).
- The real kernel probe ran (`origin: actual_kernel_probe`), not a mock.

## What it does not prove

- Alternate connection paths. IPv4-mapped IPv6, MPTCP and TCP Fast Open were not
  tested; the current code adds `deny-<mode>` cases for them.
- The current code or kernel. The `enforce.c` in the working copy differs, and the
  VM now boots 6.8.0-155.
- Recurrence or automatic reuse. `auto_enabled` was `false`, and recurrence is not a
  `qualify` case.
- Keeping blocks across a policy-daemon restart or a reboot.
- Real traffic. All sockets were loopback fixtures created by the qualification.
- Performance, latency or overhead. No timing was recorded.
- Repeatability. This is one run on one boot.
