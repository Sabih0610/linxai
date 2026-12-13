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
