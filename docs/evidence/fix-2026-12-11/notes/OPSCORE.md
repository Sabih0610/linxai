# OPSCORE fix notes, 11 December 2026

All work is on the Windows tree. Nothing was run on the VM or WSL. No state-changing git.
Files changed: `operations/registry.py`, `operations/service.py`, `operations/workflows.py`,
`operations/workflow_contracts.py`, `operations/conflicts.py`, `operations/supervised.py`,
`test_conflicts.py`, `test_operations_service.py`; new `test_fix_opscore.py` (39 tests, 1 Linux-only).
`operations/_workflow_program.py`, `test_action_registry.py`, `test_workflows.py`,
`tests/test_native_workflows.py` were not changed.

## Defects

| ID | Status | Files and functions | Proving test (`test_fix_opscore`) | Still open |
|---|---|---|---|---|
| RA-2 (registry half) | FIXED, tested | `registry.normalize_service`: one trailing full stop is dropped (`nginx.` -> `nginx.service`, `x.service.` -> `x.service`); any `..` in the input is refused, not repaired (`nginx..`, `x..service`, `x.service..service`); `x.socket.` is now refused (it used to become `x.socket..service`) | `ServiceNameTests` (3 tests) | Planner half belongs to PLANNER. Case is not changed here (`PostgreSQL` stays as typed; unit names are case-sensitive). |
| RB-07 | FIXED, tested | `service.OperationResult` gains `returncode` and `duration_s` (appended, defaults `None`); `OperationService._finish`, `execute`; class attribute `OperationService.timer` (separate from the deadline `clock`). Audit records `execution/completed` and `result` gain `returncode`, `duration_s`. | `ResultTests.test_result_carries_return_code_and_duration_of_the_command`, `..._nothing_dispatched_...`, `..._adapter_failure_...`, `..._old_result_keys_...` | `duration_s` is the dispatched command only (None when nothing was dispatched), not the time spent in checks. The broker result gets both keys too because `BrokerService` inherits. See "Needed from other owners" (broker client). |
| H-3 / RC-10 | FIXED, tested | `service.error_block`, `service.plain_cause` (traceback -> final error, one printable line, 200 chars); `Observation.detail` (new optional field, raw text for the audit record only); `OperationService._observations` (reason is now `"<cause> (failed check: <id>)"`, cause first; audit record keeps full `reason` and adds `detail`); `execute` (`"Command exited N: <last error line>"`); `workflows._REMOTE_CAUSES`, `_target`, `_failure`, `WorkflowSystem.check` / `verify` | `ResultTests.test_a_traceback_never_reaches_the_owner_reason`, `test_cause_comes_first...`, `test_observation_detail_goes_to_the_audit_record_only`, `test_failed_command_reason...`, `test_plain_cause_is_one_bounded_printable_line`; `WorkflowFailureTests` (9 tests) | The old wording "Required X did not pass completely: ..." is gone (see Documentation). For a remote asset the sentences are fixed text: `<asset> cannot be reached over the network (...)`, `did not answer in time (...)`, `refused the connection (...)`, `refused the sign-in (authentication failed)`, `presented an SSH host key that does not match the pinned one; ...`. A worker `ValueError` (its own worded refusal) is shown as written. Typed `linux_ssh` peer failures at dispatch read `Command exited 255: ssh: connect to host ...` (plain, but not the fixed sentences). |
| H-10 (service half) | FIXED, tested | `OperationService._authorize`: message now "This direct typed request does not use the privilege broker, so administrative actions cannot run here; use linxai --ask and confirm the preview". Status string unchanged. | `ResultTests.test_direct_admin_request_says_why_it_cannot_run_here` | This path never asks the broker; the "OS denied" wording comes from `broker.py` (`Polkit.authorize`: "OS authorization denied, unavailable, cancelled or timed out") and is accurate. `jobs.py:132` is CLI-AUDIT's. |
| CA-08 | FIXED, tested | `workflows.OBSERVE_LIMIT_S = 25`, used by `check` and `verify` (was default 15) | `WorkflowFailureTests.test_supervisor_limit_is_above_every_worker_budget` (parses the 23 s budgets out of `_agentless_program` / `_windows_program`; fails loudly if that line changes shape), `test_an_explicit_requirement_limit_is_still_capped` | A failing slow host now holds a check for up to 23-25 s instead of 15 s (health poller holds its lock that long per check). Not measured on a real slow host. |
| CA-09 | FIXED, tested | `workflow_contracts._refuse_critical` (new, shared), called for agentless and for `linux_ssh` peers; `CRITICAL_REMOTE_SERVICES` gains Windows `dhcp`, `nlasvc`, `bfe`, `windefend` | `CriticalRemoteServiceTests` (3 tests) | Status reads and ordinary services still work for peers. No `services` allowlist for typed peers (the peer's broker allowlist decides). |
| CA-14 | FIXED, UNVERIFIED on Linux for `_run` | `supervised.SPOOL_BYTES`, `LOADER`, `spooled()`; `SupervisedLinuxAdapter._run` starts `spooled(argv, stdin)`. A `python -I -c <program>` above 32 KiB is sent on stdin in front of the request and started by a fixed loader; `PreparedAction.argv`, fingerprint and audit are unchanged; only `WORKFLOW_PROGRAM` is above the threshold today (all broker-side programs are under 19 KB and start exactly as before). The loader refuses a shortened program. | `WorkerTransportTests` (6 run here with real subprocesses, including the real 106 kB worker compiled and started through the spool; `test_supervised_run_passes_an_oversized_program` is Linux-only and skipped here) | Tracebacks now show `File "<linxai-worker>"` under one loader frame instead of `File "<string>"`. Must be confirmed on the VM (below) before release: every project, device, IoT and agentless action goes through this path. |
| H-9 | FIXED, tested | `conflicts.broker_services` (new advisory reader of `/etc/linxai/broker.json`; None when missing, unreadable, malformed, oversized or not root-owned), `conflicts.analyze(..., allowlist=)`: finding `service_not_allowlisted` (warn) for start/stop/restart; `firewall_enabled` only when the request names a port | `ConflictTests` (6 tests) | Deliberately "warn", not "block": the broker loads the file at start and is the only authority. The ufw note no longer appears for a port-less start (e.g. "start nginx"); say if the lead wants it kept for start. |

Also changed in owned tests: `test_conflicts.run()` passes `allowlist=lambda: None` (so an installed
`/etc/linxai/broker.json` on the VM cannot change those results); `test_operations_service`
`test_failed_requirement_reason_names_the_cause` asserts the new wording; its `os.fstat` double now
returns the real `st_size` (CLI-AUDIT's new torn-line check in `audit.py` reads it; without it that
test errored).

## Verify on the VM after the soak

1. `.venv/bin/python -B -m unittest test_fix_opscore -v` : 39 run, 0 skipped, OK (the Linux-only
   `test_supervised_run_passes_an_oversized_program` must pass: a 200 kB program through `_run`).
2. `.venv/bin/python -B scripts/test.py linux` : `tests/test_native_workflows` (real project recipes,
   development device, remote peer protocol) all pass; they now run through the stdin spool.
3. `linxai --ask "create a python project in spoolcheck"`, confirm: succeeds, and `--jobs` /
   the job row carries `returncode: 0` and a `duration_s`.
4. `linxai --health` with `winpc` unreachable: one sentence such as
   `winpc cannot be reached over the network (no route to host) (failed check: workflow_prerequisites)`;
   no "Traceback". `linxai --logs` record for the failed validation has the traceback in `details.detail`.
5. `linxai --ask "restart cron"` (cron not in `/etc/linxai/broker.json`): finding
   "cron.service is not in the administrator's allowlist ..."; no ufw line.
6. `linxai --ask "on <linux_ssh asset> stop ssh"`: refused, "could cut off access".
7. `linxai --ask "restart nginx."` (after PLANNER's half): unit shown is `nginx.service`.
8. Broker and app must be deployed from the same tree (see next section), then one admin job:
   result has `returncode` and `duration_s`.

## Needed from other owners

- AUTH, `operations/broker.py` `BrokerClient.run` (line ~316): `OperationResult(**value)` raises
  TypeError if a newer broker sends keys an older client does not know (now `returncode`,
  `duration_s`), which is then reported as "Trusted broker unavailable or response unconfirmed"
  after the action ran. Change to filter by known fields, e.g.
  `OperationResult(**{k: v for k, v in value.items() if k in {f.name for f in dataclasses.fields(OperationResult)}})`.
  Same-version deployments are unaffected; new client with old broker is fine.
- CLI-AUDIT / UI (optional): results and job rows now carry `returncode` and `duration_s`; failed
  validation audit records may carry `details.detail` (raw text, up to 4096 chars: escape it, show
  only in a Details view). Conflict findings may carry code `service_not_allowlisted`.
- DEVICES: keep the check/verify budget line in `_agentless_program.py` / `_windows_program.py`
  below 25 s (guard test reads `BUDGET_END = time.monotonic() + (95 if mode == 'apply' else 23)`).
- Lead: register `test_fix_opscore` in `scripts/test.py` (offline group).

## Documentation to update

- `docs/USER_MANUAL.md:762`: the row for "Trusted privilege broker is unavailable" should read: the
  message is now "This direct typed request does not use the privilege broker ..." and means the
  request was made as a direct typed call; use `linxai --ask` and confirm. "Trusted broker
  unavailable or response unconfirmed" keeps its meaning.
- `docs/USER_MANUAL.md:234-236`: add that the preview now warns when the service is not in
  `/etc/linxai/broker.json`.
- `docs/USER_MANUAL.md:295-296`: the statement is now true for typed SSH peers as well as agentless hosts.
- Failure wording: "Required X did not pass completely: cause" is now "cause (failed check: X)"
  (`docs/SQA_TEST_REPORT_2026-12-07.md:150` is historical; leave it).
- `docs/REQUIREMENTS_TRACEABILITY.md` row 25: result now has `returncode` and `duration_s`
  (command only); row 19: ufw warning only when the request names a port; allowlist warning added.
- Worker transport: programs above 32 KiB go to the worker on stdin (CA-14); supervisor limit for
  check/verify is 25 s (CA-08).

## Test runs

- Last command: `python.exe -B -m unittest test_action_registry test_operations_service test_workflows test_conflicts test_fix_opscore`
  -> `Ran 126 tests in 1.785s, OK (skipped=2)`.
- Whole offline group (second and last run, mid-round): `SUMMARY group=offline run=430 skipped=27 failures=4 errors=6`
  (run before `test_fix_opscore` is registered). None of the failing tests is in an OPSCORE file:
  `test_firewall` x2 (DEVICES verdict wording), `test_local_http` x2 and
  `test_stability...test_model_request_drops_oldest_history...` (PLANNER), `test_safety_regressions` x2 (LEGACY),
  `test_root_components` (PACKAGING, installer needs `--service`).
