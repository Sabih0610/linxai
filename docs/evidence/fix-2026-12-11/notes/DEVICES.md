# DEVICES fix notes, 11 December 2026

All work is on the Windows working tree. Nothing was run on the VM or WSL. No C code, no root.
New tests: `test_fix_devices.py` (43 tests; the lead registers it in `scripts/test.py`).
Edited existing tests: `test_firewall.py` only (two tests that asserted the old verdict strings).

## Defects

| ID | Status | Files and functions | Proof | Still open |
|---|---|---|---|---|
| RA-7 firewall verdict | FIXED, tested with fixtures; UNVERIFIED on a real ruleset | `operations/_firewall_program.py` (program rewritten: `holds`, `classify`, `Walk.chain`, `to_test`, `ufw_profiles`, `ufw_layer`, `decide`) | `FirewallVerdictTests` (11). Reproduced first: old program said "1 rule(s) drop or reject tcp port 22" for a drop in the forward chain, "drop" for accept-then-drop, and "blocked" under a source-based allow | Fixtures are written from knowledge of `nft -j` and `ufw status verbose`, not captured from the VM. Legacy xtables rules (iptables-legacy) are invisible to `nft` and so to this report |
| CA-07 NETCONF batch | FIXED, tested with fake devices; UNVERIFIED on real devices | `operations/_netconf_config_program.py` (`batch_main` rewritten, `BatchStopped`, `BATCH_KILL_S/MARGIN_S/CONFIRM_S`, `_provisional(until)`); `operations/_netconf_program.py` (`_busy(until)`, `connect(timeout)`) | `NetconfBatchDeadlineTests` (7). Reproduced first: old engine ran past 30 s of simulated time and exited 0 | A hard kill (an RPC that blocks in the kernel past its timeout) still cannot report; the per-item transaction files now carry `progress` (captured / provisional / confirmed / cancelled) but nothing reads it yet (see "Needed") |
| CA-13 IoT points | FIXED, tested | `operations/iot_contracts.py` (`validate_asset`, `check_value`); `operations/_iot_program.py` (`bounded`) | `IotPointValidationTests` (4) | None. Also closed a related hole found on the way: a Modbus holding register with a `values` key bypassed min/max |
| CA-15 NETCONF key file | FIXED, tested with doubles; UNVERIFIED on Linux | `operations/_netconf_program.py` (`connect`: `chain(parent)` + `read(key)` before `manager.connect`) | `NetconfKeyFileTests` (1) | The real `read`/`chain` only run on Linux. A lab key that is group-readable or in a group-writable directory will now be refused (intended) |
| CA-18 interface names | FIXED, tested | `discovery/device.py` (`_port_name`, `_silver`) | `DiscoveryNameTests` (1) | Names that fail the asset port rule (`nf.IFACE`, no `..`) are dropped from interfaces, ports, management list and LLDP; only a count goes to quarantine. Real names longer than 32 characters are dropped too (same limit the asset allowlist already has) |
| RC-1 / T-2 soak runner | FIXED, tested (summary and cycle logic); live checks UNVERIFIED | `scripts/soak_integrated.py` (rewritten: `component_up`, `observe`, `check_agent`, `check_broker`, `check_policy`, `load`, `summarize`, `--summarize`, `--summary-out`, exit codes) | `SoakSummaryTests` (7), `SoakCycleTests` (4). November file: 93.03 % by wall time (98.42 % by cycles), fails. 9 Dec file: gap 6,810.8 s, 2.09 h observed, fails | `check_agent/broker/policy` and the main loop need Linux. See decisions below |
| `accept_remote.py:87` | FIXED, tested | `scripts/accept_remote.py` (`host_key_refused`, `passed`) | `AcceptanceRunnerTests.test_remote_host_key_case_needs_the_specific_refusal` | UNVERIFIED live. Now needs OpenSSH's "Host key verification failed" / "REMOTE HOST IDENTIFICATION HAS CHANGED" in stderr or reason; an empty asset list is no longer a pass |
| `accept_integrated.py` | FIXED (option and stated limit), partly tested | `scripts/accept_integrated.py` (`--running-agent`, `wait_job`, `scope_line`, timeline step updated for RC-8) | `AcceptanceRunnerTests.test_integrated_runner_...` | UNVERIFIED live. With `--running-agent` the Node recipe step is skipped (it would write into the owner's workspace). The output file gains a `scope` entry, so the step count is one higher |

## Design decisions the lead should know

**Firewall.** The decision is for a new inbound connection from another machine, per IP version
(`ipv4`, `ipv6`, `decision` = accept / block / mixed / undecided, `basis`, `scope`; `verdict`,
`rules`, `chains`, `ufw`, `backends` keep their old shape, output stays under 8 KiB).
Prerouting and input base chains are walked in order with jumps; a rule either always applies,
never applies, or "cannot tell" (source, interface, limit, any `xt` extension, anything unknown).
Unknown never becomes a decision. When ufw is active its own list (first match, then the
default incoming policy, application profiles read from `/etc/ufw/applications.d`) stands in for
jumps to `ufw*` chains, because ufw's nft rules use opaque `xt` matches. udp 68/5353/1900 under
ufw are reported undecided (ufw's built-in rules). The program reads one more thing than before:
the ufw profile files (read-only).

**Batch.** The worker stops itself 8 s before the supervisor's kill (apply 30 s, check/verify
25 s: constants `BATCH_KILL_S`). It checks the clock before each connect, snapshot, staging
and read-back, bounds every RPC and connect by the time left, and does not start confirming
unless 2 s per device remain. On any failure it prints one JSON report on stdout
(`report: {device: untouched | rolled_back | rollback_pending | compensated | changed | uncertain}`,
plus restore requests for devices left changed) and one plain sentence on stderr, exit 1.
Success adds `report: {device: "changed_verified"}`. The batch now also applies
`prune_transactions` and the 1000-file cap like the single change. Snapshots of cancelled
devices are marked `state: cancelled` so they cannot be "restored".

**Soak.** `availability_pct` is now over wall time (each available cycle counts one interval,
wall = first to last cycle plus one interval); the old figure is kept as
`availability_cycles_pct`. Pass rule: planned hours covered (tolerance two intervals),
>= 99 %, no gap over three intervals, at least one probe and all detected, one run per file.
Exit 0 pass, 1 fail, 3 not opted in. `--summarize FILE` writes nothing; `--summarize-only` keeps
its old behaviour. Old rows are read unchanged; the summary lists `not_checked: [agent, broker,
policy]` and prints a NOTE, but does not fail a file for lacking them. New runs require all six
components by default; an ops-only run can no longer pass (no probe). Decisions to confirm:

1. Sensor/monitor "degraded" counts as up only when the capture loop is running and no loss
   counter grew since the previous cycle (so SENSOR's lasting degraded state costs the cycle of
   the loss, not the rest of the run). On the two real files this gives exactly the recorded
   `available` values (tested).
2. Policy daemon "up" means it answers `status`; `qualified` is recorded but not required.
3. The broker check connects to the socket, checks the peer is root and closes without sending.
4. `MemoryAudit` from a test module is replaced by a no-op audit; the ledger is not exercised and
   the summary's `scope` says so, with the model and admin dispatch.

## Verify on the VM after the soak

```
# soak result of today's run (read-only; expect a JSON line, a NOTE about agent/broker/policy, PASS or FAIL, exit code)
.venv/bin/python -B scripts/soak_integrated.py --summarize runs/soak-<today>.jsonl; echo $?
# new runner, 3 cycles: rows must contain agent, broker, policy with state "ready" and "up" all true
LINXAI_TEST_SOAK=1 .venv/bin/python -B scripts/soak_integrated.py --hours 0.03 --interval 30 --out /tmp/soak-smoke.jsonl; tail -1 /tmp/soak-smoke.jsonl
#   (exit 1 is expected: 0.03 h is short of nothing here, but check "failed" is empty or names a real cause)
# stop linxai-policy for a minute during such a run: the rows must show policy unreachable, available false
.venv/bin/python -B -m unittest test_fix_devices test_firewall test_iot test_discovery test_netconf_features -v
# firewall, after redeploying the trusted bundle (the broker runs its own copy of the program):
linxai --ask "is port 22 open in the firewall"      # confirm; expect decision accept, basis naming the ufw rule
sudo nft -j list ruleset > /tmp/ruleset.json; sudo ufw status verbose   # compare by eye; keep the JSON as a real fixture
# also ask for a port with no rule (expect block, "ufw default: deny (incoming)") and for 5353/udp (expect undecided)
# CA-15: chmod 0644 the NETCONF key, run device.inspect: expect PermissionError "Private singly-linked owned regular file required"; chmod 0600 again
# CA-07 (WSL SR Linux lab, not during a soak): accept_netconf_features batch case must still pass and print report changed_verified;
#   then tc/netem 5 s delay towards one device: expect exit 1 inside 30 s, a one-line reason, no device changed
LINXAI_TEST_REMOTE_LAB=1 .venv/bin/python -B scripts/accept_remote.py --assets assets.json   # host_key_mismatch.specific_refusal true
LINXAI_TEST_INTEGRATED=1 .venv/bin/python -B scripts/accept_integrated.py --running-agent --out /tmp/int.json
```

## Needed from other owners

- **AUTH, `operations/broker.py` `main.handle` (CP-9):** the soak's broker check connects as the
  owner and closes without sending, every 30 s. If CP-9 now audits malformed peers, do not write
  a record for an empty connection from the owner uid (or add a read-only ping), otherwise a 24 h
  soak adds 2,880 root audit lines.
- **OPSCORE, `operations/registry.py:128` and `workflow_contracts._batch` (timeouts 30/25/25):**
  the batch worker assumes these kill times (`BATCH_KILL_S`). If they change, change the
  constants with them; raising the apply limit to 60 s would make four-device batches practical
  (the worker would use it only if `BATCH_KILL_S['apply']` is raised too).
- **OPSCORE, `operations/service.py` / `workflows.py` (H-3):** a failed batch now writes one plain
  sentence on stderr and a JSON report on stdout with exit 1; show the stderr sentence as it is.
- **CLI-AUDIT, `operations/jobs.py` reconcile:** device jobs still have no reconcile. The batch
  transaction files (`<state_dir>/transactions/<token>.json`) now carry `progress` and `batch`;
  a read-only reconcile could report them.
- **UI:** the firewall report has new keys `decision`, `ipv4`, `ipv6`, `basis`, `scope`; batch
  results have `report`.
- **Lead:** register `test_fix_devices` in `scripts/test.py`; redeploy the trusted bundle
  (`package_trusted`) before testing `firewall.inspect` on the VM.

## Documentation to update

- `docs/USER_MANUAL.md` (firewall rows near 242): the answer is "accepted", "blocked" or "cannot
  decide", separately for IPv4 and IPv6, for a new connection from another machine; it does not
  say whether a service is listening; source, interface and rate-limit rules give "cannot decide".
- `docs/NETWORK_DEVICES.md:167-168`: replace "confirmed well inside 60 s timers" with: the batch
  stops itself at 22 s of its 30 s limit, never starts confirming without time for every device,
  and reports each device as changed, rolled back, left to the device's 60 s rollback, uncertain
  or untouched. NETCONF key files must be owner-only (0600), like password files.
- `docs/IOT.md`: an MQTT point takes either `values` or `min`/`max`, never both; Modbus points
  take `min`/`max` only.
- `docs/VERIFICATION.md:600` and `REQUIREMENTS_TRACEABILITY.md` row 72: availability is over wall
  time; November run 93.03 % (98.42 % of recorded cycles), 8.92 h, 3 pauses: fail. 9 Dec file:
  251 cycles, one 6,810.8 s gap, 2.09 h observed: fail. Use `--summarize FILE`; exit code 0/1.
- `docs/evidence/vm-lab-2026-12-07/soak-interrupted-20261209/README.md`: "251 cycles covering
  3.97 h" should mention the 1 h 53.5 min gap between cycles 249 and 250.
- Runner descriptions: `accept_integrated.py` uses an in-process agent unless `--running-agent`;
  `accept_remote.py` requires OpenSSH's host-key refusal.

## Last test commands

- `python.exe -B -m unittest test_fix_devices test_iot test_discovery test_netconf_features test_firewall` : Ran 62 tests, OK.
- `python.exe -B scripts/test.py offline` : `SUMMARY group=offline run=431 skipped=25 failures=0 errors=0`
  (run once; `test_fix_devices` is not in that group yet).

## Addendum: test failure on the VM (fixed)

`FirewallVerdictTests.test_application_profiles_are_resolved_from_ufw_or_left_undecided` failed on
Ubuntu with ufw installed. Cause: the test, not the product. The first assertion ("an unknown
profile is undecided") ran the program without replacing `glob.glob`, so the program read the
host's real `/etc/ufw/applications.d/openssh-server` and correctly resolved "OpenSSH" to 22/tcp.
Windows has no such directory, so it passed here. Fix: `FirewallVerdictTests.setUp` now patches
`glob.glob` to return no profile files for every case; the profile test supplies its own file.
Product behaviour is unchanged and intended: the root program collects the profile files itself,
read-only and bounded (64 files, 64 KiB each), exactly as it collects `nft` and `ufw status`; no
caller input chooses a path. One limit to document: ufw resolves a profile when the rule is
added, so a profile file edited afterwards without `ufw app update` can differ from the live rule.
Other firewall tests (here and in `test_firewall.py`) use port rules only, so host profiles
cannot affect them. Rerun on the VM:
`.venv/bin/python -B -m unittest test_fix_devices.FirewallVerdictTests test_firewall -v`
