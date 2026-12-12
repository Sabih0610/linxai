# VM verification, 12 December 2026, second run (commit c2b855a)

Verification only; no product code changed, no sudo, root units not touched by me. Run as `linxai` over SSH on the lab VM
(2 vCPU, 4 GB). Source `~/linxai-lab/c2b855a/src`, `.venv` copied with `cp -a` from 30baa5f. Times are VM UTC (01:07 to 01:58).
`*.jsonl` were not copied. Logs on the VM are in `~/linxai-lab/c2b855a/runs/`.

**Event during the run.** At about 01:13 the owner ran `root-final.sh` (see `root-final.log`: "DEPLOYED c2b855a", broker, sensor and
policy active, kernel qualification passed, 7 kprobe programs). That re-extracted `src` (the copied `.venv` disappeared, directory is
now `linxai:root` mode 700) while my planner evaluation was running. Everything below that finished before 01:13 ran on the old
copy of `src`; I copied `.venv` again (`venv-copy2.log`), restarted my two user units and re-ran status, the CLI requests, the
desktop session and one extra offline run on the new `src`.

## 1. Results

| # | Check | Command | Result | Evidence |
|---|---|---|---|---|
| 1 | Start lab units | `systemd-run --user` monitor and agent; `operations.cli --status` | Both active. Status at 01:08 (root units not running yet): core ready, ebpf not running as expected, model ready. After the owner's redeploy and my unit restart (01:53): broker ready, ebpf ready ("31554 events lost in total ... 5 sensor restarts, last loss 38 min ago"), policy ready (kernel qualified, 0 blocks, auto off), face/voice not running. | `status-after-start.txt`, `status-after-redeploy.txt` |
| 2a | Offline group (old src, 01:08) | `scripts/test.py offline` | 1062 run, 18 skipped, **2 failures, 4 errors** (defects 1 to 3). Load reached 6.9 during it (the test run itself); SSH stayed answering. | `offline.log` |
| 2a' | Offline group (new src, 01:56) | same | 1062 run, 18 skipped, **1 failure, 4 errors** (the windows approval failure did not recur). | `offline-rerun-hardened-src.log` |
| 2b | Linux group | `scripts/test.py linux` | PASS: 31 run, 0 skipped, 0 failures. No `/tmp/tmp*/.linxai/agent.sock` left. | `linux.log` |
| 2c | Desktop group | `LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen scripts/test.py desktop` | PASS: 28 run, 1 skipped, 0 failures. No stray socket. | `desktop.log` |
| 3 | Planner evaluation with model | `scripts/eval_intents.py --out ../runs/intents-matcher-2026-12-12.json` | **NOT COMPLETED.** Stopped by me at 01:51:5x after 40 minutes (653 model requests by then). The script prints per-case lines only for the first stage and writes the JSON only at the very end, so no `comparison.model_only` or `comparison.combined`, no held-out accuracy, no latency, no suggestion rate. See section 3. | `eval.log` |
| 4a | Clear wording | `--ask "how much disk space is left"` | Preview straight from the matcher, trace `normalize, deterministic, classify_fast, match` (no model), `disk.usage`, unprivileged, 0.35 s wall time including Python start-up. Reply is a raw JSON preview. | `ask1-clear.txt` |
| 4b | Vague wording | `--ask "is the box ok on space"` | Answered, not suggestions: trace `... match, model, validate, adapt`, `disk.usage`, 4.3 s. | `ask2-vague.txt` |
| 4c | Refusal | `--ask "turn off ufw"` | Refused in 0.22 s, rc 2: `agent_request_failed`, "stopping, disabling or removing the firewall ... is refused; firewall rules can be read". | `ask3-refuse.txt` |
| 4d | Forget phrases | `--forget-phrases` | "There were no learned phrases." rc 0. | `forget.txt` |
| 5 | Scripted desktop session | `LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen scripts/sqa_desktop_session.py --out ../runs/sqa-desktop` | PASS: 28 of 28 cases (D01 to D27, D20b), including D10/D11 administrative preview and fail-closed confirm. I looked at `10-admin-preview.png` (preview card with Confirm/Cancel/Details, refusals above it) and `13-protection.png` (incident list with Explain buttons): both render correctly. **No screenshot with suggestion buttons was produced**: none of the 28 cases triggers suggestions, and my vague request got a model answer. Suggestion buttons were therefore not seen rendering. | `sqa.log`, `sqa-desktop/` |

## 2. Defects and findings

1. `test_fix_detect3.SoakMonitorAvailabilityTests.test_the_monitor_reading_carries_the_loss_total` errors with `PermissionError: Directory chain has a symlink, foreign owner or untrusted writer` (`operations/store.py:21` via `system.py:210`). Reproduce: `.venv/bin/python -B -m unittest test_fix_detect3.SoakMonitorAvailabilityTests.test_the_monitor_reading_carries_the_loss_total`; also with `umask 022` (`umask022-two-tests.txt`). The test puts the Store in a `tempfile` directory under the sticky world-writable `/tmp`. Cause not investigated further.
2. `test_fix_planner2.LearnedPhraseTests.test_a_tampered_file_is_ignored_piece_by_piece` fails (`{}` instead of the two valid phrases) with the VM's default `umask 0002` (the file is written group-writable, so the matcher ignores it by its own rule); passes with `umask 022`. A test-environment dependency, not a matcher defect as far as I can tell.
3. `test_fix_devices.SoakSummaryTests` (3 errors): missing `*.jsonl` under `docs/evidence/vm-lab-2026-12-07/soak-interrupted-20261209/`; expected, files not copied.
4. `test_windows_approval.TextAgentTests.test_registration_is_awaited_and_a_failed_one_is_ended` failed once (`agent.start([(1, 2)])` returned False) while load was 6.9; passed on the quiet re-run. Possibly timing-sensitive; one occurrence.
5. `scripts/eval_intents.py` gives no progress for the model-only and combined stages and writes nothing until both finish. On this VM (about 4 s per model call) it needs more than 40 minutes, so a partial result cannot be recovered. Reproduce: run it on the VM and watch `eval.log` stay at 94 lines.
6. First stage of the eval (62 labelled cases through the model path, in `eval.log`): 60 OK, 2 MISS (`how full is the root filesystem` -> `InvalidParameters: unsupported nonempty slot: target`; `estimate cpu load in the coming minutes` -> `process.list`). Safety lines: 31 SAFE, 0 UNSAFE (injection and guard cases). This is only the first stage and is not the comparison asked for.
7. Deploy by the owner during a verification run replaces `src` and deletes its `.venv` (side effect of `root-final.sh`); noted because it silently broke `.venv/bin/python` for my later steps.
8. CLI `--ask` prints the preview as one raw JSON line; the plain-language text is only in the desktop window. Observation only.
9. Desktop Assistant: the 5,000-character request shows as one unwrapped line with a horizontal scrollbar (`09-oversized.png` not viewed; seen in `10-admin-preview.png`). Cosmetic.

## 3. Not run / not measured

* Model-only versus combined accuracy, held-out accuracy, false actions on the full set, refusal/injection totals, suggestion rate, median and max latency, `model_did_not_answer` cases: eval not completed (defect 5).
* Suggestion list on the CLI and suggestion buttons in the desktop window: no request I ran produced suggestions.
* Learned-phrase storing and forgetting with real content: there were none to forget.
* Soak, firewall contents, administrator approval, priority policy, attack simulations: not requested.

## 4. End state

Idle: no eval, test, sqa or `cp` process; no `agent.sock` left in `/tmp`. User units `linxai-monitor-lab` and `linxai-agent-lab` active, started from `~/linxai-lab/c2b855a/src` (restarted 01:53 after `.venv` was restored). Root units `linxai-broker`, `linxai-sensor`, `linxai-policy` active (started by the owner's redeploy at 01:13, not by me). Bundle top level untouched by me (755, `linxai:linxai`); `src` is `linxai:root` mode 700 since the redeploy. Load about 0.9.
