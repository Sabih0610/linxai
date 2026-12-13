# Automatic priority policy (requirements 48 and 49, decision D3)

`operations/priority_policy.py` is an opt-in background worker in the ordinary-user agent
(`linxai-agent`). It is **off by default**. When the owner turns it on, it lowers the CPU
priority of the owner's own busy background processes while the machine is under sustained CPU
pressure, and prepares a restoration when the pressure has gone. It is not a root daemon, it
does not use the model and it does not need the desktop window.

Status: implemented and covered by offline unit tests (`test_priority_policy.py`). **Not measured
under load.** Two attempts on the 2-vCPU lab VM on 13 December 2026 ended in a guest stall (one with a
single `nice -n 19` loop capped at 60 % CPU; the journal shows an RCU and timer stall) and measured only
idle detection latency (two runs of 20 probes, medians 0.29 s and 0.316 s;
`docs/evidence/priority-load-2026-12-13/README.md`). The cause of the stall is not established, and
nothing can be said about the policy's effect. A run under real load, on a VM with more than two vCPUs
or on other hardware, is still needed before requirements 48/49 are claimed.

## Turning it on

Write `~/.linxai/priority_policy.json` (the agent state directory), mode 0600, owned by the
account:

```json
{"schema": 1, "enabled": true}
```

Optional integer fields (default, allowed range):

| Field | Default | Range | Meaning |
|---|---|---|---|
| `system_cpu_high_percent` | 85 | 50–100 | whole-system CPU that counts as pressure |
| `system_cpu_low_percent` | 50 | 5–90, at least 10 below high | whole-system CPU that counts as relieved |
| `process_cpu_percent` | 50 | 10–800 | per-process CPU (100 = one full CPU) that counts as busy |
| `window_s` | 60 | 20–3600, at least two intervals | how long a condition must hold without a break |
| `interval_s` | 10 | 5–300 | seconds between observations |
| `step` | 5 | 1–10 | nice increase applied once per process |
| `max_nice` | 10 | 1–19 | nice value the policy never goes beyond |
| `max_per_tick` | 2 | 1–5 | processes lowered per observation |
| `exclude` | `[]` | ≤ 32 names, 1–15 chars | extra process names (`comm`) never touched |

The file is re-read on every observation, so setting `"enabled": false` or deleting the file
stops the policy without restarting the agent. It is validated strictly: unknown fields,
duplicate keys, non-integer numbers, booleans used as numbers, NaN, an `enabled` that is not a
literal JSON boolean, a symlink, a group/other-accessible file or directory, a foreign owner,
more than one hard link or more than 4096 bytes all leave the policy off and are audited
(`priority.config`, status `config_invalid` / `config_unsafe`).

Why the model or UI text cannot switch it on: nothing in the agent API, planner or desktop
writes this file, and a config path inside the owner's permitted workspace (the only place a
confirmed `file.create` can write) is refused (`config_in_workspace`).

## What counts as an eligible process

A process is lowered only if **all** of these hold. The choice is deliberately conservative:
it is better to leave a busy process alone than to slow down something the owner is using.

1. **Owner's own**: same real uid as the agent. Root, system and other accounts' processes are
   never touched (`not_owner`).
2. **Background**: the structural class from `process.list` (requirement 47) is `background`:
   uid ≥ 1000, not a kernel thread, **no controlling terminal** and not a known desktop/session
   program. So anything started in a terminal, foreground or `&` job alike, is treated as
   interactive and left alone (`not_background`). This is stricter than "not the terminal's
   foreground group", but `process.list` has no session/foreground data and a terminal job is
   usually something the owner is watching.
3. **Not LINxAI**: not the agent or any of its descendants (the builds and workers the agent runs
   could otherwise miss their own timeouts); unknown ancestry counts as protected; no process
   whose name starts with `linxai` (desktop, monitor, CLI) (`protected_linxai`, `excluded_builtin`).
4. **Not session plumbing**: a built-in list (systemd user manager, D-Bus, PipeWire/PulseAudio,
   ssh/gpg agents, keyring, portals, input method, X/Wayland servers and shells, `ollama`) plus
   the owner's `exclude` list (`excluded_builtin`, `excluded_by_owner`).
5. **Running** (state R, S or D; not zombie/stopped) and **nice ≥ 0** (a negative nice was set by
   an administrator on purpose: `priority_raised_by_administrator`), with room below `max_nice`
   (`at_nice_cap`).
6. **Busy for the whole window**: its CPU was at or above `process_cpu_percent` in every
   observation for `window_s`, **and** the whole system was at or above
   `system_cpu_high_percent` for `window_s`. A single busy process on an otherwise idle machine
   is not lowered: lowering only helps when there is contention.

A missed observation (a gap of more than three intervals) or a failed `process.list` restarts
both windows.

## Lowering

At most `max_per_tick` processes per observation, busiest first, and at most 16 held (lowered,
restore pending or under review) at once (`per_tick_limit`, `record_limit`). Each process is
lowered **once**, to `min(nice + step, max_nice)`; it is never stepped again.

The change goes through the same typed `process.priority.lower` action as an owner request:
`ActionRegistry.prepare`, the `LocalPolicy` allowlist, the `process_identity` (pid,
start_ticks, uid) and `nice_direction` checks, the fixed `/proc` worker (no shell), and the
`process_priority_verified` postcondition. A reused PID is refused because the start time no
longer matches. No new privilege is involved: raising one's own nice value is unprivileged.

Order of records: the decision is written to the ledger (`priority.lower` / `decided`) and a
durable `lowering` record is stored **before** dispatch. If the ledger write fails nothing is
changed. Outcomes:

- verified: record `lowered` with the original nice reported by the worker;
- refused before dispatch (identity changed, checks failed): `priority.lower` / `refused`, and
  that identity is not retried;
- uncertain (timed out, executed but unverified, or the agent stopped mid-change):
  `review_required`, never retried automatically.

## Restoration: why it is prepared, not dispatched

When the whole system has stayed at or below `system_cpu_low_percent` for `window_s`
(hysteresis: between the low and high thresholds nothing changes), each lowered process gets a
validated `process.priority.restore` request back to its recorded original nice value, and the
record becomes `restore_pending` (`priority.restore` / `authorization_required`). The same
happens when the owner disables the policy.

The policy does **not** dispatch that request itself:

- On Linux an unprivileged account cannot decrease a nice value without `CAP_SYS_NICE` or a raised
  `RLIMIT_NICE` (default 0). That is why `process.priority.restore` is an authenticated-admin
  action through the root broker and polkit (`org.linxai.process.manage`).
- The broker's only automatic (non-interactive) path is the root-owned response policy for
  `response.network.block`. There is no root-side owner policy for `process.priority.restore`,
  so a non-interactive request would always be refused; and a background loop must never raise
  a password or face prompt nobody asked for.

So restoration is automatic up to the point where root authority is needed: the policy detects
that load has dropped, builds and validates the exact typed request, records it durably and
surfaces it. The owner then authorizes it like any other administrative action:

- agent API `priority` (no fields) returns the policy state, held records and
  `pending_restorations` (each with its typed request);
- agent API `priority_restore` with `id` (`"<pid>:<start_ticks>"`) creates an ordinary
  interactive preview of that request; confirming it goes through the broker and the OS
  authorization prompt in the owner's session. `typed_preview` with the same request also works.

If CPU pressure returns before the owner acts, the pending restoration is withdrawn
(`priority.restore` / `withdrawn`). If the process exits or its PID is reused, nothing is
needed (`not_needed`, `process_exited`). If the process's nice is back at or above its original
priority (for example after the owner's confirmed restore), the record closes as `restored`.
The restore request can never raise priority above the original: it must equal the recorded
original nice, and the contract floors it at nice 0.

A future root-side owner policy for automatic restore could dispatch the same pending request
with `interactive: false`; that would need its own root-owned configuration and acceptance and
is not part of this change.

## Audit

Every record goes to the agent ledger `~/.linxai/operations.jsonl` with `module: "priority"` and
phase `priority.<event>`: `config` (each state change), `observe` (failure and recovery, once
each), `skip` (each refused reason once per process identity), `lower` (`decided`, `lowered`,
`refused`, `review_required`), `restore` (`authorization_required`, `withdrawn`, `not_needed`,
`restored`, `review_required`) and `worker` (errors). The typed actions also write their usual
`operations` records. Records live in the application store (`kind = "priority"`).

## Tests and what they do not show

`test_priority_policy.py` (offline; injected clock, process table, identity reader, action
runner, store and ledger; no process is reniced): strict config, off by default, sustained
window and gaps, eligibility reasons, per-tick and held bounds, cap, typed request shape, PID
reuse refusal without retry, uncertain dispatch, audit failure blocking the change,
hysteresis, pending restoration without dispatch, withdrawal, exit, owner restore, disable,
restart recovery and worker shutdown. The POSIX config-permission test runs only on Linux.

Not yet shown: a run on the VM under real CPU load (lowering a real background process,
restore through the broker after owner authorization), behaviour with the desktop closed for a
long period, and any measured benefit to interactive latency (requirement 51).
