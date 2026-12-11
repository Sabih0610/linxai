# CLI-AUDIT fix notes (11 December 2026)

## 0. Agent reply shapes for the UI agent (read this first)

Every existing key is kept. All items below are **new keys or new optional request fields**.
Source: `operations/agent.py` (`Agent.handle`, `Agent.explain`, `error_reply`, `AgentError`).
All text values are already made safe by the agent (one line each, control characters escaped,
bounded); the UI can show them as they are.

| Request (`method`, fields) | Reply: new keys | Type | Meaning |
|---|---|---|---|
| `job` `{id}` | `result_text` | `list[str]` (0 to 40 lines, each at most 240 chars) | The job's readable result: memory figures, disk table, service state, listening ports, busiest processes, or `Name: value` lines for JSON results. `[]` unless the job succeeded and recorded output. Never raw JSON. Lines that start with two spaces belong under the previous heading line. Remote results start with `On <asset>: `. |
| `job` `{id}` | `outcome` | `str` | One plain sentence about where the job stands (waiting for confirmation, expired, running, done and checked, refused with the reason, not known). No class names. |
| `jobs` / `activity` `{}` | per entry: `text` | `str` (at most 200) | The owner's request text ("" for typed previews). |
| | per entry: `summary` | `str` (at most 240) | First line of the result if there is one, otherwise the `outcome` sentence. |
| | per entry: `expires` | `float` or `null` | Preview expiry (epoch seconds). A row in state `preview` with `expires <= now` is expired: grey it out (CA-10). |
| `explain` `{id}` (job) | `result_text`, `outcome` | as above | Also, `explanation` (existing `list[str]`) now contains `"Result:"` followed by the result lines indented by two spaces. |
| `timeline` `{limit}` | per row: `source` | `str`: `job`, `audit`, `security`, `learning`, `response` | Where the row was read from. |
| | per row: `count` | `int` (1 or more) | Identical neighbouring rows (same module, kind, summary; never jobs or operations) are folded into the newest one; `count` says how many. |
| | per row: `module` (changed value) | `str` | For ledger rows this is now the writer's module (`operations`, `health`, `priority`, `broker`, `remote`), no longer always `"audit"`. Use `source == "audit"` to recognise ledger rows. |
| | per row: `kind` (new value) | `str` | A ledger operation is now ONE row with `kind == "operation"`, `id` = operation id, summary `"<action> — <final status>"`. Ledger records without an operation id keep their phase as `kind`. A job's own operation is not listed a second time. |
| | `busy` | `bool` | True when the monitor's database was locked: security rows are missing, the rest is shown. |
| | `note` | `str`, only when `busy` | Sentence to show. |
| `logs` `{limit}` plus optional `module` (`str` 1-64), `level` (`info`/`warning`/`error`), `id` (`str`, 8-64 of `[0-9A-Za-z-]`, a job or operation id or prefix) | `busy` | `bool` | With a filter, `records` is the last `limit` records **that match**, over the whole retained ledger. `incidents` is `[]` when `busy`. |
| `security` `{}` | (none) | | While locked: `{"status": "busy", "reason": str, "incidents": []}` as before, now for a lock at any read, not only at open. |
| any, on failure (wire reply) | `error` | `str` | Exception class name. |
| | `message` | `str` (at most 512) | The text without the class name: show this. `reason` keeps its old `"Class: text"` form. |

`AgentClient.call` now raises `AgentError` (a `ValueError` subclass, so existing `except ValueError`
keeps working); `str(exc)` is unchanged, `exc.message` is the plain text and `exc.kind` the class name.
A locked monitor database on `explain` (incident or anomaly) and `propose_response` gives
`kind == "Busy"` with a "try again in a few seconds" message.
`confirm` reply: unchanged. Its refusals now have distinct texts: "The preview's digest is required...",
"The digest does not match this preview...", "Preview action/parameters/target changed; preview again".

## 1. Defects

| ID | Status | Files and functions | Test (all in `test_fix_cli.py` unless named) | Still open |
|---|---|---|---|---|
| H-2 | FIXED, tested | `operations/explain.py`: `result_text`, `outcome`, `explain_job` (adds "Result:" lines); `operations/agent.py`: `job`, `jobs`, `explain` replies, `job_summary`; `operations/cli.py`: `--confirm` now waits (`--wait`, default 120 s) and prints outcome and result, new `--job ID`, `result_lines`, `wait_for_job` | `ResultTextTests` (7), `AgentReplyTests`, `CliMainTests.test_confirm_waits_and_prints_the_result`, `..._refused_job_with_exit_1`, `..._stops_waiting...`, `test_job_flag...` | `--ask`, `--confirm` first line and `--jobs` still print JSON (kept for compatibility; `--jobs` entries now carry `summary`). `--confirm` exit code: 0 succeeded or still running, 1 job ended otherwise, 2 request refused. Real output formats were checked against test fixtures, not a live VM. |
| H-4 / RC-5 | FIXED, tested | `explain.py`: `iter_ledger_lines` (reads backwards over the current file and the 3 rotated generations), `tail_jsonl` (rewritten on it), `find_records`, `recent_activity`; `cli.py:show_logs` (`--logs N` = last N matching, new `--id`); `agent.py:Agent.explain` (trail by operation id over the whole ledger; `logs` filters) | `LedgerSearchTests` (5), `AgentReplyTests.test_explain_reply_has_the_result_and_the_whole_trail`, `test_logs_filters_reach_the_whole_ledger` | N stays capped at 200. Worst case (an id that is not in the ledger) scans all 32 MiB with a byte pre-filter; not timed on the VM. |
| CA-03 | FIXED, tested | `operations/remote_health.py`: `HealthPoller(quiet_runner=, summary_s=)`, `check`, `tick`, `_evidence`; `operations/audit.py:MemoryTrail`; `agent.py:background_runner` and wiring | `HealthAuditVolumeTests` (5); `test_remote_health` still passes | Scheduled polls write: state changes (now with `reasons`), the failed checks' phase records at a state change (at most 128), config changes, one `health.summary` an hour. Owner "Check now" keeps the full trail. The same `background_runner` also takes the priority policy's read-only `process.list` out of the ledger (the agent side of RB-05); its `process.priority.lower` still gets the full trail. Agent wiring itself is Linux-only: UNVERIFIED on a real agent. |
| H-5 | FIXED, tested | `operations/jobs.py`: `Jobs(audit=)`, `_record`, `process` (dispatch record before the broker call; result record after), `_target`, `_broker_level`; `agent.py` passes its ledger | `JobsAuditTests.test_a_refused_admin_job_is_recorded...`, `test_no_owner_record_means_no_dispatch`, `test_an_ordinary_job_links_its_job_id...` | Records have module `broker`, phases `dispatch` / `result`, `details.recorded_by = "agent"`, level `error` for anything but success. If the dispatch record cannot be written the job fails and the broker is not called. Every non-admin job also gets one `job` link record (job id to operation id). The broker's own root ledger is still not readable by the owner (by design). |
| H-10 (jobs half) | FIXED, tested | `jobs.py:Jobs.confirm`; `cli.py` refuses `--confirm` without `--digest` before calling the agent | `JobsAuditTests.test_missing_digest_is_not_reported_as_a_changed_preview`, `CliMainTests.test_confirm_without_digest...` | none |
| H-7 | FIXED, tested (unit) | `cli.py:main` wraps `_main`, catches `BrokenPipeError`, points stdout at the null device, returns 0 | `CliMainTests.test_a_closed_pipe_ends_quietly` | Real pipe behaviour UNVERIFIED (needs Linux). |
| CA-01 | FIXED, tested | `cli.py:confirmation`, `run_request(digest=)`, `main` passes `--digest` | `TypedCliConfirmationTests` (5) | Read-only actions (`jobs.is_read`) run at once. Anything else prints a preview (`status: confirmation_required`, exit 3, nothing run, nothing audited) with a digest (same function as agent previews) and runs only when repeated with `--digest`. Wrong digest: `confirmation_mismatch`, exit 2. Admin actions go to the service, which refuses them as before. The digest is stateless (no expiry): it binds the request, not a moment. `device.config.probe` is treated as a change (not in `READS`). No script in `scripts/` calls the typed CLI; `main.py --operation` does (see section 3). |
| CA-02 / RB-10 | FIXED, tested with doubles | `agent.py`: `Agent.security_read` (every read of `security.sqlite`), `Busy`, `_locked`, `security`, `timeline`, `logs`, `explain`, `recent_incidents`, `propose_response` | `BusyDatabaseTests` (5) | The cause (rollback journal, 5 s wait) is unchanged; this fixes what the owner sees. `propose_response` no longer creates an empty `security.sqlite` when none exists. Real lock on Linux UNVERIFIED. `operations/store.py` not changed. |
| RC-8 | FIXED, tested | `explain.py:timeline` | `TimelineTests` (4), `test_explain.ExplainTests.test_timeline_merges...` (moved out of the Linux-only class, expectation corrected) | The three root ledgers are still not merged: the unprivileged agent cannot read them, and must not. Broker attempts now appear through the H-5 records. |
| CA-16 | FIXED, tested | `jobs.py`: second queue `Jobs.automatic` and worker for rows with `interactive is False`; `_loop(lane)`, `start`, `close`, `confirm` | `JobsAuditTests.test_automatic_containment_does_not_queue_behind_an_owner_prompt` | Judged small and safe: same checks, same broker policy, no new autonomy; the broker already serves 4 connections at once. Two automatic jobs still run one after another. |
| CA-17 | FIXED, writer helper tested; real append UNVERIFIED | `audit.py`: `JsonlAudit._torn`, `_write`; `append` opens `O_RDWR` | `TornLedgerTests` (2 run here, 1 Linux-only) | See section 2. |
| RA-9 | DONE | tests only | `CliMainTests` (11 tests drive `cli.main`: `--ask`, refusal, `--confirm`, `--job`, `--jobs`, pipe, `--attack-sim`) | With a scripted agent client, not a socket. |
| `--attack-sim` | DONE, tested | `cli.py:_main` | `CliMainTests.test_attack_sim_*` (2) | Lazy import, `run(out=print)`, exit code passed through; a missing module gives a sentence and exit 2. Not run against the real `security/attack_sim.py`. |

Also changed, small: the explanation counts each mandatory check once (was "6 checks" for a preview
listing 3); incident and anomaly text in the timeline is escaped to one line (CS-09 theme).

Not mine but seen in the last offline run (other agents mid-edit, not touched):
`test_stability.BoundedInputTests.test_model_request_drops_oldest_history_to_stay_under_the_cap` (error, `ai/local_planner.py`),
`test_candidate.CandidateTests.test_installed_packages_only_import_installed_local_code` (fail, `executor/controller.py:35 system.destructive_guard`).

## 2. Verify on the VM after the soak

1. `.venv/bin/python -B -m unittest test_fix_cli test_explain test_application test_audit_records test_remote_health tests.test_native_agent -v`
   Expected: all pass, including `TornLedgerTests.test_real_append_after_a_crash_keeps_the_next_record`
   and `NativeAgentExplainTests` (its timeline and explain assertions were edited here without being run).
   Also `tests.test_native_runtime` (real `JsonlAudit.append`, now opened `O_RDWR`).
2. Restart the agent, then `linxai --ask "show memory usage"`; `linxai --confirm ID --digest DIGEST`.
   Expected: the JSON line, then "Done, and the result was checked." and a `Memory: ... in use of ...` line.
   `linxai --job ID`, `linxai --explain ID` and `linxai --jobs` (key `summary`) show the same figures.
3. `linxai --ask "restart linxai-lab-acceptance"`, confirm, cancel the password prompt. Then
   `linxai --logs 10 --module broker` and `linxai --logs 20 --id <job id>`.
   Expected: a `dispatch sent` and a `result authentication_authorization_required` record (level error).
4. Wait 15 minutes with health polling on, then `linxai --logs 50 --id <job id of step 2>` and `linxai --explain ID`.
   Expected: the full trail and "3 mandatory pre-execution check(s) passed".
5. `wc -l ~/.linxai/operations.jsonl` twice, 10 minutes apart, with health and priority policies enabled.
   Expected: a handful of new records (state changes, at most one `health.summary` an hour), not about 54 a minute.
6. `linxai --logs 200 | head -1; echo $?` Expected: one line, no traceback.
7. `linxai directory.create --parameters '{"path":"x"}' --workspace W` Expected: `confirmation_required`, exit 3,
   no directory; repeat with the printed `--digest`: created. `linxai memory.usage`: runs at once.
8. `linxai --timeline 50`: module column shows `operations` / `health` / `broker`, incidents visible.
9. `linxai --attack-sim; echo $?`.
10. CA-02: while the monitor is catching up after a restart, `linxai --timeline 20` and the desktop:
    expected "try again in a few seconds", never "database is locked".

## 3. Needed from other owners

- **LEGACY**, `main.py` about line 3196 (`--operation`): it calls `run_request(action, params, workspace, audit)`.
  State-changing typed actions now print a preview and return 3. Add an `--operation-digest` option and pass
  `digest=args.operation_digest`. Its existing test mocks `run_request` with four positional arguments; that still holds.
- **DEVICES**, `scripts/accept_integrated.py:110`: `{"operations", "audit", "security"} <= modules` can no longer
  be true (no row has module `"audit"`). Change to `{"operations", "security"} <= modules` and, if wanted,
  `any(row["source"] == "audit" for row in timeline)`.
- **UI**, `scripts/sqa_desktop_session.py:212` and `ui/render.py:format_timeline`: do not look for the word "audit"
  as a module; show `count` when above 1 and `note` when `busy`. Use `result_text`, `outcome`, `summary`, `message`.
- **RESOURCES**: nothing needed for RB-05 from `agent.py`; the policy's `runner` now keeps reads out of the ledger.
  `PriorityPolicy` still calls `runner(request)` with one argument.
- **Lead**: register `test_fix_cli` in `scripts/test.py`.

## 4. Documentation to update

- `docs/USER_MANUAL.md` section 8.2: `--confirm` waits up to `--wait` seconds (default 120, 0 returns at once) and
  prints the outcome and the result; exit code 1 if the job did not succeed. New `--job ID`. `--jobs` entries have `summary`.
- `docs/USER_MANUAL.md` section 8.3 (lines 419-422, "run immediately ... without a preview"): only read-only typed
  actions run at once. Any other typed action prints a preview with a digest and exit code 3, and runs when the same
  command is repeated with `--digest`.
- `docs/USER_MANUAL.md` section 8.4: `--logs N` is the last N records that match the filters over the whole retained
  ledger (four files, 32 MiB); new `--id`; modules are `operations`, `broker`, `health`, `priority`, `remote`.
  `--module broker` shows the agent's record of each administrative request and of the broker's answer; the broker's
  own ledger stays root-only.
- `docs/MONITORING.md` / health section: a scheduled poll writes to the ledger only on a state change (with the
  failed checks' records), a config change, and one summary an hour.
- `docs/DEMO.md:46`: `linxai --logs 10 --module broker` now works after an administrative request.
- Requirement 60 wording: the timeline merges the owner's ledger, jobs, incidents, anomalies and policies; root
  ledgers are not included.
- New flag `--attack-sim` (requirement 43).

## 5. Last test commands

`python.exe -B -m unittest test_explain test_application test_audit_records test_remote_health test_operations_service test_fix_cli`
-> `Ran 146 tests ... OK (skipped=5)`

`python.exe -B scripts/test.py offline` (run once; `test_fix_cli` is not registered there yet)
-> `SUMMARY group=offline run=431 skipped=26 failures=1 errors=1` (both in modules I do not own, named above).
