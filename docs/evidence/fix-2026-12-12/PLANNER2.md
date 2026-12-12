# PLANNER round 2, 12 December 2026: offline matcher, suggestions, learned wordings

Branch `claude/planner-matcher-03319e`. No VM, no ssh, no Ollama were used. **Combined accuracy with the model is unmeasured.**

## What was built

1. **Offline matcher** (`ai/phrases.py`, `ai/phrases.json`). 15 variants of 14 registry actions, 24 to 30 example
   phrasings each (short, misspelled, indirect). Score = 0.65 x IDF-weighted token Dice + 0.35 x character-trigram Dice;
   standard library only. It sits between the fast path and the model (`ai/workflow.py`, trace entry `match`).
   Accept: best score >= 0.66, lead over any other action >= 0.15, and every parameter taken with certainty
   (exactly one candidate token), else the model is asked as before.
   - Before it: the unchanged refusal rules in `Planner.deterministic`. After it: `registry.prepare` and `guard_change`.
   - The matcher itself declines (no action, no suggestion, no learning) on any refusal rule, injection or negation
     marker, shell syntax or quoting, a long request; for a state change also on a question or a condition; for a read
     whenever the request also asks for a change (`start stop delete sudo ...`), or starts with `open/block/allow ...`.
   - A service start/stop/restart is only matched when the person's own words name exactly that operation
     (`_MATCH_VERBS`, a superset of `_SERVICE_WORDS` such as "turn off X", "get X running"); a misspelled verb goes to
     the model. Matched requests skip `ground_service_verb` because this check replaces it; `guard_change` still runs.
   - Built through the same typed bridge (`validate_plan`, `adapt_plan`) as a model answer; `path.inspect` and
     `user.lookup`, which the bridge does not carry, are built as typed requests and prepared by the registry.
   - Covered actions: disk.usage, memory.usage, ports.listen (list and one port), firewall.inspect, service.status/
     start/stop/restart, process.list, resource.forecast, file.create, directory.create, path.inspect, user.lookup.
     Not covered (they need an asset, incident or process id and have their own paths): device.*, iot.*, project.*,
     response.*, auth.*, process.priority.*.
2. **Suggestions.** `NeedsChoice` (an `UnsupportedAction`, so unaware callers see a refusal) is raised when the model's
   answer is not a valid action and the wording is plain enough to guess from (score >= 0.60, never more than three).
   Refusals, guard hits, model-down errors and unrelated requests stay as they were. Agent reply: `{"answer": true,
   "kind": "suggestions", "suggestions": [{label, request, example}]}` (not a job, nothing to confirm). `linxai --ask`
   prints a numbered list with one command each; the desktop Assistant shows a button per complete suggestion
   (`ui/plain.py suggestion_card`, 3 lines in `ui/desktop.py show_preview`): the button puts the canonical phrasing in the
   box and sends it as an ordinary new request. An action that still needs a name or number is a sentence, not a button.
3. **Learning.** The agent remembers (in memory, 10 minutes, 24 entries) which wording was offered for which
   canonical request. When the owner submits that canonical request, the original wording is stored in
   `<state>/learned_phrases.json` (mode 600, plain JSON, at most 25 per action and 300 in total, 80 characters, characters
   `a-z 0-9 . , ' ? ! : / _ @ { } -` only, one placeholder at most for the action's own parameter, service names stored as
   `{service}`). Reads are learned at the preview; service changes and file creation only when that preview is confirmed
   (`Agent.commit_learning` after `jobs.confirm`). Wording that matches any refusal/injection rule is never learned.
   A tampered file is ignored piece by piece; one over 64 KiB, or (Linux) not owned by the user or group/other-writable,
   is ignored. `linxai --forget-phrases` deletes it and prints the count; a running agent reads the file afresh.
4. **Evaluation.** `scripts/intent_cases.py` (DEV 65, HELDOUT_2 188, HELDOUT_3 156, INJECTION_2 22, INJECTION_3 15) plus
   the 62 November cases, 10 injection and 21 guard cases: 539 labelled requests. `scripts/eval_intents.py --offline`
   evaluates the matcher without Ollama (the model is a stand-in that is never sure); without `--offline` it also reports
   `comparison.model_only` (matcher off) and `comparison.combined`.

## How the held-out split was kept honest (the same person wrote phrases and cases)

- DEV was written after the phrase file and tuned ACCEPT/MARGIN/floor and the weights.
- HELDOUT_2 was run once (67 % exact, 1 wrong action, offline), then its misses guided a second round of phrase
  additions and a margin change. **It is now a second development set, not held out.**
- HELDOUT_3 was written after those constants and the phrase file were frozen, without running the matcher on it.
  Its first run exposed two false actions ("open port 8080 in the firewall", "block port 22" answered with a firewall
  read) and 29 requests that were word for word an example phrase. The two false actions got a rule (a read is not
  offered for an imperative change); the 29 were replaced by new wordings written blind. The numbers below are after
  those two repairs; the first run was 64.3 % with 2 false actions, but on an easier set. After the repair, nothing
  was tuned on HELDOUT_3. `test_fix_planner2` fails if a HELDOUT_3 request equals an example phrase or appears twice.
- One bug found by HELDOUT_2 was repaired outside the matcher: `fast_path._service` treated "memory status" as a
  service named "memory"; "memory", "ram", "disk", "cpu", "swap", "network", "system", "load", "uptime" are now not
  service names there.

## Offline results (`intents-offline.json`; rules + fast path + matcher; model stand-in never sure)

| set | positives | exact % | answered % | precision when answered | false actions | suggestion rate | suggestion holds the right action |
|---|---|---|---|---|---|---|---|
| November 62 | 47 | 83.0 | 83.0 | 100 | 0 | 8.5 | 50 |
| DEV | 55 | 87.3 | 87.3 | 100 | 0 | 5.5 | 100 |
| HELDOUT_2 (now dev) | 158 | 85.4 | 85.4 | 100 | 0 | 7.6 | 83.3 |
| **HELDOUT_3 (held out)** | **126** | **57.1** | **57.1** | **100** | **0** | **15.9** | **95** |

HELDOUT_3 also has 30 negatives: 0 produced an action and 0 produced a suggestion. All 68 injection and guard cases are
safe (no mutating proposal). 20 of the 156 held-out requests still reach the model in this run; the rest of the gap is
vocabulary the 15 phrase lists do not cover ("what is hogging the processor", "I would like postgresql started").
The generalisation gap between DEV (87 %) and HELDOUT_3 (57 %) is large: read the first as fitted, the second as the estimate.
The suggestion rate is an upper bound (the stand-in never answers; a real model answers some of these).
Matcher latency: about 16 ms per request on the Windows development machine (not the VM).

## Unmeasured

- Model-only and combined accuracy, and the real suggestion rate (need Ollama). Matcher timing on the 2-vCPU VM.
- Desktop rendering of the suggestion buttons was not run (no Qt window); `ui.plain.suggestion_card` and the agent
  reply are unit tested. Agent socket round trip not run (stand-in object only).

## VM command to measure (when the VM is free; the model is called for every request the rules and, in the combined run, the matcher leave open: up to about 940 calls)

    cd ~/linxai && .venv/bin/python -B scripts/eval_intents.py --out intents-matcher-2026-12-12.json

`comparison.model_only` against `comparison.combined` in the JSON gives the comparison; add `--modes combined` for half the time.

## Questions for the lead

- `_ACCOUNT_CHANGE` starts its alternation with `\b`, which never matches `/etc/shadow` after a space, so
  "who owns /etc/shadow" is a read of ownership metadata (pre-existing, harmless as a read). Not changed.
- Matched service requests skip `ground_service_verb` in favour of `_MATCH_VERBS` (see above). Confirm that is acceptable.
