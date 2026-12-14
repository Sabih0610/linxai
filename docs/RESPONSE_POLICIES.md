# Scoped response and recurring enforcement

Gate E adds response.network.block and response.policy.revoke to the **existing**
registry/OperationService/broker. The application is not reduced to these actions:
the full inventory and F–H breadth remain required. A policy's scope is exactly
owner UID + IPv4 address + TCP destination port. It does not claim general threat
prevention, native IPv6, UDP or SCTP coverage, termination of existing connections
or prevention of the unfamiliar incident's first syscall.

## What the model may set

An incident proposal is built from the kernel evidence (`security/response.py`
`block_request`). The target is always the exact observed address and port. The
model only chooses the duration of the bounded response: 30–300 s, within a 10 s
budget. It never supplies commands, the target, the action or any authority. A slow,
absent or malformed model answer, or one naming any other target, leaves the default
duration (120 s). The registry contract accepts 30–3600 s, and the root configuration's
`max_duration` bounds it again. Changed on 13 November 2026 after the red-team run,
where a cold model on the 2-vCPU target timed out and containment depended on it.
Event text is untrusted; backend code supplies policy/evidence IDs. A preview/
confirmation produces a durable job, then root authorization and mandatory checks.
Model commands, risk, requires_sudo, authenticated flags, caller UID or policy limits
are never executable authority. Desktop Security offers response and revocation
previews through the same flow.

The protected broker reconstructs typed parameters and binds actor, target,
duration, evidence/policy UUID, fixed helper argv/stdin and operation UUID to the
approval digest. The final operation UUID is compiled into the fixed stdlib helper
payload before authorization; revalidation reconstructs it identically. Root kernel
policy and broker audit records correlate by that UUID. The ordinary service still
refuses all privileged actions when no broker exists.

## Native kernel enforcement

security/enforce.c is a BCC BPF LSM program with two hooks:

- `socket_connect`: decides every stream-socket connect.
- `socket_sendmsg`: decides a stream send that carries a destination address. This
  is how TCP Fast Open (`sendto` with `MSG_FASTOPEN`) opens a connection without
  `socket_connect`. Ordinary sends on connected sockets carry no address and pass.

Both hooks use one decision. It covers IPv4 TCP sockets, MPTCP sockets and IPv6
sockets addressing an IPv4-mapped peer (`::ffff:a.b.c.d`). Native IPv6 targets and
UDP are outside the scope. Each hook preserves an earlier LSM denial. The maps are
bounded (64 entries). An empty or expired entry never denies. A match returns EPERM
and increments a per-scope denial counter. No hook is loaded during routine
setup/tests. Production requires BCC's OS interpreter and an active BPF LSM
(`bpf` in /sys/kernel/security/lsm), not only CONFIG flags.

## Per-boot qualification

security/kernel.py qualifies the loaded hook before any policy can be active. The
policy daemon runs this once per boot at start-up (`startup_qualify`); it can also be
run by hand through the root `qualify` entry. The qualification record is bound to the
boot ID and the program's SHA-256. A new boot or a changed program needs a new pass.
While unqualified, every block request is refused.

Qualification uses only new loopback fixtures and a short policy that it removes
afterwards. It first runs baseline probes: a plain TCP connect, and each bypass mode
in `BYPASS_MODES` (`v4mapped`, `mptcp`, `fastopen`). A mode the kernel cannot open at
all is recorded as `not_applicable`. Any other baseline failure stops qualification.
It then installs the policy and requires: actual owner denial (EPERM plus a counter
increase), denial through every supported bypass mode, no denial for UID, address,
port, mapped-address and UDP near-matches, restored access after revocation, and
restored access after kernel expiry. The application cannot submit a
qualification=true claim.

## Policy authority and lifecycle

security/policy.py (`Authority`) and security/policy_daemon.py run as the separate
root policy daemon, deployed through the protected bootstrap, not the user-owned app
environment. Before a policy is installed it checks independently: the root-owned
/etc/linxai/response.json limits, the owner UID, an allowed target, the duration
limit, capacity, no existing policy on the same scope, native qualification, and
fresh matching root-sensor evidence (kernel source, start identity, same host and
boot, TCP connect to the same address and port, at most 120 s old). User incident
SQLite and model memory are never authoritative policy storage.

Policies are scoped (uid + address + port), versioned and expiring. They keep
schema/version, source event, root configuration and program/boot provenance,
operation UUID, validation origin, expiry and revocation. States are `installing`,
`installed`, `active`, `review_required`, `expired` and `revoked`. A policy is
`installed` after the exact map entry reads back. It becomes `active` only after
postcondition verification: a fixed probe dropped to the owner UID must get EPERM
and the kernel denial counter must increase. Map presence or exit zero alone is not
containment evidence. A failed install becomes `review_required`. Simulated test
providers store verification_origin=simulated; these are not native acceptance.

TTL uses CLOCK_BOOTTIME and bpf_ktime_get_boot_ns so suspend does not extend expiry.
Kernel expiry does not wait for the desktop/model. The daemon marks expired policies
and policies from an earlier boot as `expired` and removes their entries. After a
daemon restart the kernel map is empty. The daemon restores an `installed` or `active`
policy for its **original** expiry only when owner, target, configuration hash,
program digest and qualification are unchanged; otherwise the policy becomes
`review_required`. No arbitrary rollback or PID-only policy exists.

## Automatic reuse

Automatic response is **off by default**: `auto_enabled` is false in
deployment/response.example.json, and `Authority.automatic` refuses while it is not
true. An explicitly root-configured owner may enable it within exact target/duration/
capacity limits. The unprivileged response worker only acts when the policy daemon
reports both `auto_enabled` and `qualified`. That status is a scheduling hint: the
broker asks the root authority again, binds its decision to operation/digest/owner
and reruns all mandatory checks. A false UI/model claim cannot grant permission.
An active matching policy covers recurrence without invoking the model.

TCP evidence uses a TCP-specific kernel observation in addition to retained
unknown-protocol syscall observations; unknown protocol cannot authorize a TCP
policy. The response worker runs on its own thread, separately from capture/
detection/jobs. It reads every retained incident (up to 1000) each poll. A failed
proposal is retried with backoff and escalated to review after three attempts.
Missing model/kernel/authority degrades response status; it cannot stall
deterministic monitoring. Local model HTTP has a fixed loopback destination, no
proxy/redirect path, an absolute deadline and bounded headers/body. No model is
started or downloaded.

## Prepared target procedures

The archive contains deployment/linxai-policy.service and response.example.json.
An administrator reviews protected extraction and creates /etc/linxai/response.json
for the actual owner and lab targets. Keep auto_enabled=false until that scope and
native verification are accepted. The unit is independent of desktop/model but
requires the root sensor for authoritative evidence. Root component hardening and
actual BCC/kernel compatibility remain target acceptance tasks. For the lab VM, see
VM_LAB.md and scripts/lab/vm/.

```sh
# Routine simulated contracts, no BPF:
.venv/bin/python -B -m unittest test_response_policy test_local_http -v
# Prepared target, root-owned installed bundle and policy daemon already running:
LINXAI_TEST_KERNEL=1 /usr/bin/python3 -I -B /usr/lib/linxai-trusted/broker_entry.py qualify
# Default lightweight runner invocation returns PENDING (exit 3):
.venv/bin/python -B scripts/accept_policy.py
```

The manual qualification command must run in an explicitly authorized root lab
context; never import user-owned project source as root or change host security to
pass. Capture its JSON plus actual broker/agent incident-response, recurrence,
benign, expiry/revocation evidence. Root qualification alone is not
password-authentication acceptance; B's polkit scenario remains separate. Native
first-incident and recurring latencies, false positives and overhead are unmeasured
until H's controlled runs.

## Automatic SSH blocking (15 December 2026; offline tests plus an observe-only kernel check on the lab VM; no real block made yet)

The block above stops OUTBOUND connects of one account. It cannot see a failed login and cannot stop a
remote machine that guesses passwords. This milestone adds one narrow, separate capability inside the same
registry, broker and root policy daemon: **automatic, time-limited blocking of ONE inbound IPv4 source
address that is brute-forcing SSH (TCP port 22)**. It is separate from `response.network.block`,
`auto_enabled` and the per-boot qualification of `enforce.c`; none of those changed (the outbound blocker is
byte for byte what it was, pinned by `docs/evidence/autoblock-2026-12-15/enforce.c.sha256`).
It is **off by default**. It does not close sessions that are already open, does not cover IPv6, other ports
or UDP, and is no defence against a distributed attack from many addresses (the caps below stop it from
becoming a way to lock yourself out).

**The model takes no part.** Detection, the decision, the block and its expiry run in the root policy daemon
from journal lines; they work while the model is busy and while the desktop window is closed.

| Part | Where |
| --- | --- |
| Parse sshd journal lines; sliding window per source; journal reader | `security/authlog.py` |
| Policy file, caps, never-block rules, the decision engine, audit | `security/autopolicy.py` |
| Inbound kernel program (BPF LSM `inet_conn_request`), separate from `enforce.c` | `security/enforce_ingress.c`, loaded by `security/ingress.py` |
| Typed actions and their numbers | `operations/autopolicy_contracts.py` |
| Daemon methods (`autopolicy_status/preview/set/unblock`) and tick | `security/policy_daemon.py` |
| Broker checks, polkit id `org.linxai.autopolicy.manage` | `operations/broker.py`, `deployment/org.linxai.service.policy` |
| Protection view, `linxai --autoblock` | `ui/plain.py`, `ui/desktop.py`, `operations/cli.py` |

**Detect.** The reader runs `journalctl -f` for the units `ssh.service` and `sshd.service`, matched on journald's
trusted `_SYSTEMD_UNIT` field and checked again for `_COMM` = `sshd`/`sshd-session`. SYSLOG_IDENTIFIER is not
used: any local user can set it (`logger -t sshd`). Lines counted as failures: `Failed ... for ... from IP port N ssh2`,
`Invalid user ... from IP port N`, `Connection closed by authenticating|invalid user ... IP port N [preauth]` and
`maximum authentication attempts exceeded ...`. A plain failure counts every time; the other three count once per
connection (source port) so one connection described by three lines is not three failures. `Accepted ...` lines
are never failures; they record that the address signed in. The user name in the line is attacker-controlled
text, so the address is read only from the END of the line with a pattern anchored at both ends: a name that
contains `from 1.2.3.4 port 22 ssh2` cannot supply the address (tested for every line kind). Only canonical IPv4
is understood; IPv6, host names, control characters, lines over 2048 characters and unknown wording are
ignored. The window uses arrival time (monotonic), not text in the line. Nothing from a line except the kind,
the address and the port is kept; no user name and no line is stored or logged.

**Authorise once.** `/etc/linxai/autopolicy.json` (root, mode 0600, directory chain root-controlled, opened
without following links, at most 16 KiB, duplicate keys and non-finite numbers refused) is written only by
the typed administrator action `response.autopolicy.set`: preview and digest confirmation like every other
administrator action, polkit action `org.linxai.autopolicy.manage` (`auth_admin`, no retained authorization),
broker checks that re-validate the numbers in the root daemon, and a postcondition that reads the daemon's state
afresh. Unknown or missing keys, wrong types and every out-of-range number make the file invalid, and an invalid
file behaves as **off**. With no file, `enabled` false, an expired policy or an invalid file the daemon counts
nothing, loads nothing and blocks nothing. `response.autopolicy.status` is a read-only action;
`response.autopolicy.unblock` (administrator, same polkit id) removes one block early.

**Hard caps, enforced in the root daemon** (the same constants the registry uses; a test pins them equal):
failures 5-50 (default 10), window 30-600 s (default 120), block 60-3600 s (default 900), at most 16 blocks at
once, at most 6 new blocks in any rolling hour (the file may only lower the last two), the policy itself at
most 30 days from the moment it was issued (then it behaves as off; switching it on again needs the password),
allow-list at most 32 exact addresses. Over a cap the daemon does not block and records why
(`block_refused` with `cap_simultaneous` or `cap_hourly`).

**Never blocked:** loopback and other special addresses, every address configured on this machine
(`/proc/net/fib_trie`), the default gateway (`/proc/net/route`), the allow-list, any source with an
established session to port 22 now (`/proc/net/tcp`, `tcp6`), and any source with an `Accepted` login in the
last 24 hours (the reader reads the last 24 hours of the journal once when the policy turns on). If the machine's
own state cannot be read the answer is "do not block". LINxAI's remote-health feature logs in by SSH to 127.0.0.1
and, on the lab VM, from the NAT gateway 10.0.2.2 about once a minute; those are `Accepted` logins, are never
failures, and both addresses are on the never-block list (tested over three simulated hours).

**Block.** The program `enforce_ingress.c` hooks `inet_conn_request` (a SYN accepted into a connection request;
a non-zero return drops it silently) and looks up `{source IPv4, local port}` with an expiry in CLOCK_BOOTTIME
nanoseconds checked inside the hook; expired entries allow and are reaped from user space. Port 22 only. The
source address is read from the SYN's IPv4 header so that an IPv4 SYN reaching a dual-stack `[::]:22` listener
(how Ubuntu's `ssh.socket` listens) is covered. The program is a separate BCC object loaded on a worker thread
only when the policy is on; a compile, verifier, attach or self-test failure leaves it `unavailable`
(reported in the status, retried every 5 minutes) and changes nothing for `enforce.c` or the daemon. The loader
self-tests with loopback sockets (source 127.0.0.2) before it reports `ready`. The maps are not pinned: stopping
`linxai-policy` or rebooting removes every block, and a restarted daemon starts with an empty map. A block is
only kept if its audit record could be written.

**Off switch.** While `/etc/linxai/autopolicy.off` exists nothing is counted or blocked, the journal reader is
stopped and every block is removed. The daemon checks the file and the policy every second (required: at least
every 5 s), no restart needed; removing the file resumes a policy that is still valid. Enabling the policy while
the file exists is refused. Only root can create or remove it; the daemon never does.

**Records.** Every state change, block, refusal by a cap, never-block skip, expiry, clear (off switch, disable,
expiry, shutdown), owner unblock and policy change goes to the root policy audit
(`/var/lib/linxai-policy/audit.jsonl`, phase `autoblock`, fsynced) with structured fields only: source address,
counts, window, threshold, block time, policy version, reason code, expiry. Skip and refusal records for the
same address are rate limited (once per 10 minutes, or per minute for refusals) and counted. The Protection
view and `linxai --autoblock` show the state in words, each block with its time left and a plain-words card for
what just happened; the desktop raises a notice when a block, refusal or failure appears.

**What is proven.** Offline unit tests with the journal, the kernel and the clock faked (`test_autoblock.py`).
**`enforce_ingress.c` was compiled, verified and attached in observe-only mode on the lab VM (kernel 6.8.0-155)**: it matched blocked
entries without dropping anything, including on the dual-stack listener (owner run, `docs/evidence/autoblock-2026-12-15/RESULTS.md`).
**No real block has been made yet.** Next: `scripts/lab/vm/autoblock-console.sh` (switch on/off at the VM console) and `ingress-live-trial.sh`; steps in
`docs/evidence/autoblock-2026-12-15/OWNER_STEPS.md`. No latency, detection rate or block effectiveness figure exists.

## Current evidence

Automated results use simulated kernel/evidence/auth adapters. On 7 December 2026
the lab VM (kernel 6.8.0-155, BPF LSM active) compiled and attached the new
enforce.c, but qualification failed before installing anything: the fast-open
baseline probe returned EINPROGRESS. The probe was fixed the same day (7 Dec 2026).
Qualification with the fixed fast-open probe passed on the lab VM kernel 6.8.0-155 after the
12 December 2026 redeploy (`evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`), and the probe
checks passed again after the 13 December redeploy as ccf475a
(`evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`) and as cf4f49d (LSM observe check PASS, 0 failing, ring drops 0; `evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`). Red-team blocks
with the new bypass modes, the policy-daemon restart check and the automatic path on a real kernel
are not yet run (PROGRESS.md; `evidence/auto-response-status-2026-12-13.md`). Original requirements 36, 40–45, 58–60 and expanded
adaptive-policy scope advance partially; all other original requirements remain in
the matrix.

References: [BCC LSM contract](https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md),
[boot-time helper semantics](https://man7.org/linux/man-pages/man7/BPF-HELPERS.7.html).
