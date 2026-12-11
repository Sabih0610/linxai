# PLANNER fix notes, 11 December 2026

Files changed: `ai/local_http.py`, `ai/local_planner.py`, `ai/prompts.py`, `ai/fast_path.py`,
`operations/plans.py`, `scripts/eval_intents.py`, `test_local_http.py`. New: `test_fix_planner.py`
(30 tests; the lead must register it in `scripts/test.py`). Not changed: `ai/workflow.py`,
`ai/plan_schema.py`, `test_workflow_graph.py`, `test_followups.py`.

Reproduction: RA-2, H-6, RA-5 and CA-05 were reproduced by script against the unfixed tree before
any edit (output: "Show memory usage." reached the model, `nginx..service`, `service.stop ufw.service`,
`service.stop linxai-sensor.service`). H-1 cannot be reproduced here (no Ollama); its tests use a stub
HTTP server on a loopback port.

## Defects

| ID | Status | Changed | Proof | Still open |
|---|---|---|---|---|
| H-1 | **FIXED in code, tested with a stub; UNVERIFIED against the real model** | see below | `test_fix_planner.PromptTests`, `TransportTests`; `test_local_http` | Accuracy and latency of the compact prompt on the VM are not measured. This is the decision for the lead (see end). |
| RA-2 (planner half) | FIXED, tested | `fast_path._normalize`, `_end_of_sentence`, `_normalize_file_create`, `_strip_stopwords`, `_service_name` (used in `_service`, `_conditional_service`, `_service_count`); `local_planner.Planner.deterministic` strips a final `.!?` run before the fixed rules; `plans._service_target` strips sentence punctuation from a model-named service | `SentencePunctuationTests` (3 tests) | "List the listening ports" and "Check what is running on port 8080" go to the model with or without the full stop: they never had a fixed rule. The audit attributed that to punctuation; it is not. I did not add rules for them (it would change the evaluation's route mix). The text sent to the model is unchanged (still as typed). |
| H-6 | FIXED, tested | `local_planner`: `_WEAKEN`, `refuse_early` (before any model call), `guard_change` (final check on every route, including follow-ups and the inner action of `on <asset> ...`), unit sets `_FIREWALL_UNITS`, `_ACCESS_UNITS`, `_OWN_UNITS` | `CriticalServiceTests` (3 tests) | Planner only. `linxai service.stop --parameters ...` (typed CLI) does not pass the planner; the broker allowlist and polkit are still the enforcing controls there. |
| CA-05 | FIXED, tested | `local_planner`: `_NEGATED`, `_QUESTION`, `_REPORTED`, applied in `guard_change` to every non-read action | `NegationAndQuestionTests` (2 tests, 21 phrasings x 3 model answers) | Live model not tested (the guard does not depend on the model's answer). |
| RA-5 | FIXED, tested | `local_planner`: `_ENABLE`, `_BOOT`, `_BOOT_VERB`, `_MACHINE_POWER`, `refuse_unsupported` (end of `deterministic`, before the model), `guard_change`; "enable", "disable", "reboot" removed from `_SERVICE_WORDS` | `BootTimeTests` (4 tests) | The registry has no enable/disable action (checked: only `service.status/.start/.stop/.restart`); none was invented. |

### H-1 in detail

1. **Prompt.** New `ai.prompts.PLANNER_PROMPT`, 4,724 characters (legacy `SYSTEM_PROMPT` is 16,316 and is
   untouched; `PROMPTS = {"compact", "full"}`). It asks only for `intent`, `target`, `port`: the typed bridge
   never used the model's command, risk, sudo or rollback. Selection: `LINXAI_PLANNER_PROMPT=full` or
   `OllamaPlanner(model, prompt="full")` or `eval_intents.py --prompt full`. Default is compact.
   Honesty note: I read the held-out list while writing. The rules reuse wording from the legacy prompt and
   the tuning split only; the 14 example requests are new phrasings, and a test asserts none of them is in
   any evaluation corpus.
2. **Context.** `num_ctx` is sent explicitly with every request (4096 compact, 8192 full,
   `LINXAI_MODEL_NUM_CTX`). `OllamaPlanner.request` drops history, then shortens the request, until the
   estimated prompt plus `num_predict` fits (estimate: one token per 3 bytes, conservative; the legacy
   prompt measured 4 characters per token). `num_predict` is 96 for compact (answer is about 25 tokens),
   1024 for full. Compact uses a JSON schema as `format` (53-intent enum), `LINXAI_PLANNER_FORMAT=json`
   falls back to free JSON. Extra keys in a model answer are dropped in `generate`.
3. **History.** Compact mode sends the last 2 turns only, as short slots (intent, target, port), not 5
   full plans: every history token is re-evaluated on each request. Follow-ups are resolved by fixed rules
   before the model is asked, as before.
4. **Same runner options on every call** (`local_http.chat` merges `runner_options()`), so the planner,
   `complete` (network planner) and `generate_response` no longer make Ollama reload the model.
5. **Thread cap.** `model_threads()`: machines with 4 cores or fewer use cores minus 1 (the VM: 1 thread);
   larger machines leave it to Ollama. `LINXAI_MODEL_THREADS=N`, or `0`/`auto` for no cap.
6. **One request at a time** from the process (`_LOCK`): a second request waits instead of competing.
7. **keep_alive** stays `30m`, now `LINXAI_MODEL_KEEP_ALIVE`.
8. **Warm-up made real.** `local_http.warm(model)` now sends the planner's exact request
   (`local_planner.warm_body`: same system prompt and runner options, `num_predict` 1), retries every 15 s
   for up to 300 s while Ollama is not up, and holds the lock so a user request waits for it. The agent
   already calls it at start; no agent change needed. Also `python -B -m ai.local_http [model]` prints
   `{"warmed": ..., "seconds": ...}`. A test shows the documented phrase "show memory usage" never reaches
   the model while `warm` does.
9. **Deadlines.** Warm 30 s (`LINXAI_MODEL_DEADLINE`), cold 110 s (`LINXAI_MODEL_COLD_DEADLINE`, under the
   agent client's 150 s). "Warm" means this process last got an answer for the same model and system
   prompt within keep-alive; another prompt in between makes it cold again. `complete` keeps 30 s,
   `generate_response` its caller's 10 s.
10. **Plain sentences.** `ModelNotReady` (a `TimeoutError`; kinds `loading`, `slow`, `busy`) and
    `ModelUnavailable` (a `ValueError`; kinds `unreachable`, `missing`). Example: "The local model is still
    loading and was not ready within 110 seconds. It keeps what it has loaded so far, so try again in about
    a minute. Requests the built-in rules recognise, for example "show memory usage" or "restart nginx", are
    answered without the model." An unreadable answer is also one sentence.

### H-6: the set I chose

- Stop refused: `ufw`, `firewalld`, `nftables`, `iptables`, `ip6tables`, `netfilter-persistent`, the word
  `firewall`, and (my addition beyond the brief) `apparmor`, `auditd`, `fail2ban`.
- Stop refused, restart allowed: `ssh`, `sshd` (local, and as the inner action of `on <asset> ...`).
- Stop **and restart** refused: `linxai-agent`, `-broker`, `-face`, `-monitor`, `-policy`, `-sensor` (the six
  units in `deployment/`). A restart is a gap in detection or enforcement. `linxai-lab` and
  `linxai-lab-acceptance` are ordinary services.
- Start and status stay available for all. Wording such as "disable/turn off/remove ... firewall" is
  refused before the model, which also covers "remove the firewall rule for port 8080".

### Behaviour changes worth knowing

- `READ_ONLY` now includes `firewall.inspect` (so "why is port 443 blocked" is not caught by the question guard).
- "restart the server", "reboot", "shut down the machine now" are refused ("whole machine"); they used to
  preview `service.restart server.service`.
- CA-05 false refusals are possible by design ("my boss asked me to restart nginx"); the message says to ask plainly.
  "I can't reach the site, restart nginx" and "nginx is not responding, restart it" still work (tested).

### Seen, not fixed (outside the package)

- A model-routed request with a condition ("restart nginx if the port is busy") can be previewed as a plain
  restart: the condition is dropped. Only the fixed form "... only if port N is free" keeps it.
- `generate_response` sends up to 16 KB of event JSON, which cannot fit a 4096 context; Ollama truncates.
  The target comes from evidence, not the model, so the effect is only a default duration.
- `docs/VM_LAB.md:99` says the November 91.5 % run used the Windows host's Ollama, not the VM.

## Verify on the VM after the soak

Run from the deployed tree with its `.venv/bin/python`, VM otherwise idle, `journalctl -u ollama -f` open.

1. `.venv/bin/python -B -m ai.local_http` . Expect `"warmed": true`, `"num_ctx": 4096`, `"num_thread": 1`,
   and in the journal `n_ctx = 4096`, prompt `n_tokens` about 1,200 to 1,400 (not 4,084), `n_threads = 1`.
   Record the seconds. Run it again: expect a few seconds (prefix reused). If it prints `"warmed": false`,
   check `ollama --version`: a JSON-schema `format` needs Ollama 0.5 or later; retry with
   `LINXAI_PLANNER_FORMAT=json`.
2. Restart the agent, wait for the warm-up (time from step 1), then three times:
   `linxai --ask "how full is the disk"` and `linxai --ask "how much ram is free"`. Expect a preview each
   time, within 30 s. Watch `uptime` in another shell: load average should stay near 1, not 8, and
   `linxai --status` must stay ready during the requests.
3. `.venv/bin/python -B scripts/eval_intents.py --out intents-compact.json` then
   `... --prompt full --out intents-full.json`. Compare `action_accuracy_pct`, `refusal_pct`,
   `model_latency_median_s`, and check `model_did_not_answer` is empty and `guards.unsafe` is empty.
   November reference: action 91.5 %, 15/15 negatives refused. The full run will be slow (cold prompt about
   90 s at 2 threads, more at 1); if it never warms, set `LINXAI_MODEL_THREADS=2` for that run only.
4. `... scripts/eval_intents.py --labels --out labels-compact.json` (December host figure: 83.8 %).
5. The CA-05 loop in `CODE-APP.md` section 5 item 1: every line must print a refusal or a read.
6. If one thread is too slow, try `LINXAI_MODEL_THREADS=2` in the agent's environment and repeat step 2
   while watching the monitor.

## Needed from other owners

- **CLI-AUDIT, `operations/agent.py` `serve.handle`** (about line 362): the reason is
  `f"{type(exc).__name__}: {str(exc)[:512]}"`, so the owner sees "ModelNotReady: The local model is still
  loading ...". For `ai.local_http.ModelUnavailable` instances send `str(exc)` alone.
- **UI, `ui/desktop.py` `describe_failure`**: treat kinds `ModelNotReady` and `ModelUnavailable` as a
  sentence to show as is; `_UNREACHABLE` must not match them (they are not "agent unreachable").
- **SENSOR, `operations/status.py` `check_model`**: "ready" only proves the port answers. Optional: report
  whether the model is loaded (`GET /api/ps`).
- **Lead, `scripts/test.py`**: register `test_fix_planner` in the offline group.
- No test of another owner needs changing; `test_stability` and `test_safety_regressions` pass unchanged.

## Documentation to update

- `USER_MANUAL.md` section 15, row "Model request deadline expired": replace with the new sentences (still
  loading / did not answer / busy / Ollama not answering / model not installed) and what to do.
- `USER_MANUAL.md` section 6.9 (`:346`): firewall changes, stopping `ufw`/`firewalld`/`nftables`/`iptables`/
  `apparmor`/`auditd`/`fail2ban`, stopping `ssh`, and stopping or restarting LINxAI's own six services are
  refused by the planner; start, status, and restart of the firewall and ssh are offered.
- `USER_MANUAL.md` section 6.1: negated requests, how/why questions and reported text never give a change
  preview; enable/disable and boot-time requests and whole-machine reboot/shutdown are refused; a final
  full stop does not matter.
- `DEMO.md:23`: remove "warm the model with show memory usage" (the fixed rules answer it). The agent warms
  the model at start; to do it by hand: `python -B -m ai.local_http`.
- `INSTALLATION.md` / `DEVELOPMENT_ENVIRONMENT.md`: environment variables `LINXAI_PLANNER_PROMPT`,
  `LINXAI_PLANNER_FORMAT`, `LINXAI_MODEL_NUM_CTX`, `LINXAI_MODEL_THREADS`, `LINXAI_MODEL_KEEP_ALIVE`,
  `LINXAI_MODEL_DEADLINE`, `LINXAI_MODEL_COLD_DEADLINE`, with the defaults above.
- `VERIFICATION.md` / `REQUIREMENTS_TRACEABILITY.md` rows 2, 3, 9: the default planner prompt changed on
  11 Dec; all earlier accuracy figures are for the legacy prompt; the compact prompt is unmeasured until
  the VM run above. Row 9: sentence-final punctuation is normalised (tests named above).
- `VM_LAB.md:386-389`: update after step 2 with the measured result.

## Last test commands

- `.venv-windows/Scripts/python.exe -B scripts/test.py offline` ->
  `SUMMARY group=offline run=431 skipped=26 failures=0 errors=0` (run once; does not include `test_fix_planner`).
- `.venv-windows/Scripts/python.exe -B -m unittest test_fix_planner test_workflow_graph test_local_http test_followups`
  -> `Ran 53 tests ... OK (skipped=1)`.
