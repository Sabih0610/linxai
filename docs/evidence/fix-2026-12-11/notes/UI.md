# UI package notes (fix round 11 Dec 2026)

Files changed: `ui/desktop.py` (rewritten around the same agent calls), `ui/render.py` (hardened),
`ui/plain.py` (new, pure), `tests/test_desktop.py` (rewritten for the new window),
`scripts/sqa_desktop_session.py` (cases updated), `test_fix_ui.py` (new, 31 tests).
`test_desktop_render.py` unchanged and still passing.

## What the window is now

Seven tabs: Assistant, Protection, Jobs, Devices, Health, Activity, Settings. Above them, on every
tab, a status strip (Core, Admin helper, Sensor, Blocking, AI model as coloured words with tooltips)
and a notice bar that appears when a new incident arrives.

- **Assistant**: conversation. Welcome card with the four suggestion buttons; request box, Send,
  Voice. A reply is a card: one sentence, Where, Risk, Password needed, recent security warnings,
  notes, then Confirm / Cancel / Details and "Valid for N s". The job's result is written into the
  same card as text. A "Thinking…" card with elapsed seconds and Cancel while the agent works.
- **Protection**: banner (Protected / Attention needed / Monitoring is not running / Checking… /
  Cannot check) with the reason; capture-loss line; incident rows with severity chip, sentence,
  age, Explain (in place) and Respond… (preview card only); active blocks with time left and
  Remove block…; slowed programs waiting for restore; advisory anomalies in a separate dashed section.
- **Jobs / Devices / Health / Activity / Settings**: one-line explanation each, empty states,
  module and level filters in Activity, grouped device controls, "Advanced action" (action name
  plus JSON parameters, `$uuid` replaced by a fresh id) on Devices, readiness and sign-in in Settings.

## Defects

| ID | Status | Files and functions | Test | Still open |
|---|---|---|---|---|
| Owner item 1 (chat Assistant) | FIXED, tested offscreen | `desktop.py`: `Card`, `request_preview`, `show_preview`, `confirm`, `retire`, `withdraw`, `job_finished`, `suggest`, `answer_locally`; `plain.py`: `preview_card`, `describe_request`, `job_result`, `local_answer` | `tests/test_desktop.py`: `test_conversation_preview_card_confirm_and_readable_result`, `test_suggestions_and_questions...`; `test_fix_ui.PreviewCardTests`, `JobResultTests` | Never run on a real desktop or against the real agent (UNVERIFIED there). Read-only requests still need a Confirm click (boundary kept). |
| Owner item 2 (Protection) | FIXED, tested offscreen | `plain.py`: `protection`, `incident_sentence`, `_loss`, `threat_summary`; `desktop.py`: `build_protection`, `show_protection`, `explain_incident`, `respond` | `test_protection_banner_incident_rows_and_new_incident_notice`; `test_fix_ui.ProtectionTests` (7) | "Attention needed" rule is mine: any incident in the last hour, a critical/high one in the last 24 h, state degraded, or `loss.recent`. Incidents cannot be acknowledged, so the banner clears only with time. |
| Owner item 3 (status strip) | FIXED, tested offscreen | `plain.py:status_strip`; `desktop.py`: `build_strip`, `show_strip`, `read_report` (every 10 s, worker thread) | `test_status_strip_and_a_failed_refresh...`; `test_fix_ui.StatusStripTests` | Uses `operations.status.collect()` in the window process (read-only socket probes). |
| Owner item 4 (other tabs, filters, advanced action) | FIXED, tested offscreen | `desktop.py`: `build_jobs/devices/health/activity/settings`, `show_log`, `advanced_preview` | `test_activity_filters_explain_settings_and_device_controls` | Log filters are applied in the window over the newest 200 records, so an older agent still answers; the agent's new `module`/`level` request fields are not used. |
| Owner item 5 (wording) / CA-06 | FIXED, tested | `plain.py:plain_failure`, `readiness_lines`, `job_result`; `desktop.py:refresh.optional` (CA-06c) | `test_fix_ui.FailureSentenceTests` (16 cases), `test_refusal_is_one_plain_sentence...`, `test_local_model_down...`, health part of `test_health_tab...` | Explain text comes from the agent as written there (it still names rules such as `shell_network_connection`). |
| CA-10 | FIXED, tested | `desktop.py`: one sequence number for every preview request; a late reply is dropped and the agent told to cancel it; older and expired cards greyed; Confirm armed 0.5 s after a card appears | `test_a_late_reply_to_an_older_request...`, `test_only_the_newest_preview...`, `test_an_expired_preview...`, `test_cancel_while_thinking...` | none |
| CS-09 (UI half) | FIXED, tested | `render.py`: `clean`, `clean_lines`, `_clip = clean`, every formatter | `test_fix_ui.UntrustedTextTests` (3) | All labels are `Qt.PlainText`. |
| CS-06 (display) | FIXED, tested | `plain.py:_loss` (uses `loss.total`, `loss.recent`, status `reason`; never adds `buffer_evicted` to `gaps`) | `ProtectionTests.test_old_loss_is_a_note_and_recent_loss_asks_for_attention` | none |
| CA-11 | FIXED, tested | `desktop.py:build_devices` placeholders (`system.ntp_server`, `{"address": ...}`) | `test_the_device_setting_example_on_screen_is_accepted` | Checked against the name in `netconf_features.py`, not by calling `resolve`. |
| CA-12 | FIXED, tested | `render.py:parse_point_value` (quoted text stays text); `plain.py:point_value_candidates`; `desktop.py:asset_change` retries once as text only on "not one of the configured values" | `test_enumerated_values_that_look_like_numbers...`, `test_iot_value_keeps_its_type...` | The retry is a second preview request, never a confirm. |
| CS-16 | FIXED, tested (function); UNVERIFIED on a desktop | `plain.py`: `default_voice_model`, `voice_hint`; `desktop.py:main` | `test_voice_model_is_found_in_the_default_place...`, `test_voice_without_a_model_explains_itself` | Default place chosen by me: `$LINXAI_VOICE_MODEL`, then `~/.linxai/voice-model`. Microphone capture from the launcher (worker gets no `XDG_RUNTIME_DIR`) not addressed: `voice/` is AUTH's. |
| T-5 | FIXED, smoke-run only | `scripts/sqa_desktop_session.py` D01 needs `window.connected is True`, strip Core ready, no error, status "Connected" | `test_status_strip_and_a_failed_refresh...` covers the window side | Script was run here only against a fake agent (24/28; the 4 failures are the fake's canned answers). |

Behaviour changes the lead should know:

1. **Voice now only fills the request box**; the owner presses Send (the brief's boundary). Before, it previewed at once. Sent unedited it is still labelled `source: voice`.
2. Three suggestion buttons send a typed read-only action (`disk.usage`, `resource.forecast`, `process.list`) through `typed_preview`, because the same words as free text go to the model. "Any threats?", "am I safe?" and "help" are answered by the window from data it already shows; no request is made.
3. A superseded, cancelled or abandoned preview is cancelled at the agent (`cancel` on a row in state `preview`). This only removes something that could run.
4. Window attributes removed: `preview_text`, `cancel_button`, `views["Security"]`, `views["Activity"]`, `incident_id`. Jobs table columns are now When, What, State, Job id (id in column 3).

## Agent reply keys relied on (all read with `.get`)

- `preview` / `typed_preview` / `*_preview` / `propose_response` / `revoke_policy` / `priority_restore` / `restore_job`: `id`, `digest`, `request.action`, `request.parameters`, `privilege`, `target.asset|platform|host|workspace`, `created`, `expires`, `security_warnings[].rule|target|uid|age_s|related_to_action`, `security_context`, `conflicts.decision|findings[].detail|code|alternatives[].request|reason`, `answer`, and for answers `device`, `identity`, `proven`, `supported`, `ports`, `not_offered`, `unsupported`, `security_notes`.
- `confirm`: `id`. `cancel`: `state`.
- `jobs`: `jobs[].id|state|action|updated|text`.
- `job`: `state`, `request`, `privilege`, `text`, `error`, `outcome`, `result_text`, `result.reason|stdout|verified|executed|restoration`, and optionally `result.duration_s` (also tries `duration`, `elapsed_s`; I did not check OPSCORE's final key name).
- `status`: `assets{name: {platform}}`, `face.state`, `face.pending.label|sequence`, plus what `format_status` already read.
- `security`: `status` (str or dict: `state`, `reason`, `updated`, `events`, `incidents`, `gaps`, `health.kernel_lost|queue_dropped|recent_loss`, `loss.total|recent|sensor_restarts`, `suppressed.total`), `incidents[].id|rule|severity|created|response|evidence.uid|process|target`, `anomalies[].id|uid|key|created`, `policies.qualified|auto_enabled|policies[].id|state|uid|address|port|expires_wall`.
- `priority`: `pending_restorations[].id|comm|pid`. `health`, `health_check`, `logs.records|incidents`, `timeline.timeline[].module|time|kind|summary|id`, `timeline.busy|note`, `explain.kind|id|explanation`.
- Failures: the `"Class: text"` reason string only.

No key needs adding.

## Verify on the VM after the soak

1. `QT_QPA_PLATFORM=offscreen LINXAI_TEST_DESKTOP=1 .venv/bin/python -B -m unittest tests.test_desktop -v` : 18 tests pass.
2. With `linxai-agent` running: `LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen .venv/bin/python -B scripts/sqa_desktop_session.py --out sqa-desktop` : expect 28/28; look at the PNGs. D12, D15, D16 need the `vm` and `winpc` assets; D13 needs at least one recorded incident; D26 expects `vm` not to be an IoT asset.
3. On the real desktop (not offscreen), from the launcher: fonts and colours in the system light and dark themes; a card's Confirm, the polkit password window, the result in the card; tooltips on the strip; Voice says "not set up" with its tooltip, then works after a model folder is put at `~/.linxai/voice-model`.
4. Trigger an incident with another tab open (`linxai --attack-sim`): the amber notice bar appears and the tab reads "Protection (new)".
5. Model-routed free text ("how is my computer doing"): the Thinking card counts seconds; Cancel returns control; a timeout reads as a sentence. Do this only when no soak is running.

## Needed from other owners

- None blocking.
- CLI-AUDIT / lead, optional: `Agent.explain` text for incidents names the internal rule id and "syscall outcome"; the Protection "Explain" shows it as written.
- PACKAGING, optional: nothing creates `~/.linxai/voice-model`; the installer could mention it.

## Documentation to update

- `docs/USER_MANUAL.md` (sections on the desktop, about lines 79, 108, 702-707, 781) and `docs/INSTALL_MANUAL.md:335-340`: the tabs are Assistant, Protection, Jobs, Devices, Health, Activity, Settings; requests are sent with Send and confirmed on the card; Voice fills the box and is enabled when a faster-whisper folder exists at `~/.linxai/voice-model`, `$LINXAI_VOICE_MODEL` or `--voice-model`.
- `docs/AUTHENTICATION_VOICE.md:56`: same default location.
- Device setting example: `system.ntp_server` with `{"address": "10.0.0.1"}`. IoT words that look like numbers are typed in quotes (`"1"`), or are retried as text automatically.
- `docs/VERIFICATION.md`: `sqa_desktop_session.py` has 28 cases; D01 now requires a successful refresh. The 10 Dec desktop run (26/26) is for the old window and does not carry over.
- State plainly: the new window has only been run offscreen on Windows with a scripted agent.

## Screenshots

In `C:\Users\Sabih\AppData\Local\Temp\claude\s\765538211710\scratchpad\fix\ui-shots\`, 23 scenes, each as `light-NN-name.png` and `dark-NN-name.png` (Fusion style, scripted agent, offscreen):

| File | Shows |
|---|---|
| 01-assistant-empty | Welcome card, four suggestions, request box, status strip |
| 02-assistant-preview-card | Read-only preview card with Confirm / Cancel / Details |
| 03-assistant-result-memory | Memory figures written into the confirmed card |
| 04-assistant-result-disk | Disk table and "nearly full" note |
| 05-assistant-admin-preview | Restart nginx: high risk, password needed, recent security warning |
| 06-assistant-admin-refused | Admin job refused by the OS: "This did not work" and why |
| 07-assistant-refusals | Destructive request and unsupported request as plain sentences |
| 08-assistant-any-threats | "Any threats?" answered in the conversation |
| 09-assistant-cpu | Busiest programs table |
| 10-assistant-superseded | Older preview cards greyed out |
| 11-assistant-thinking | Thinking card with seconds and Cancel, Send disabled |
| 12-protection-attention | Amber banner, three incidents, advisory section |
| 13-protection-explained | Explanation shown under an incident |
| 14-protection-respond-card | Respond produced a block preview card on the Assistant tab |
| 15-jobs-with-notice | Jobs table and readable detail, with the new-incident notice bar |
| 16-devices | Device list, last read, grouped controls |
| 17-health | Health table |
| 18-activity-timeline | Timeline with filters |
| 19-settings | Readiness list, sign-in, voice explanation |
| 20-protection-protected | Green banner |
| 21-protection-monitor-off | Red banner, strip showing not running / degraded |
| 22-protection-loss | Protected with the cumulative loss shown as a note |
| 23-agent-down | Agent unreachable: Core not running, plain sentence |

I looked at 01, 04/05, 06 (dark), 09, 11, 12/13, 15, 16, 19, 21 (dark) and 22; not every file.

## Last test command

`.venv-windows/Scripts/python.exe -B scripts/test.py offline` :
`SUMMARY group=offline run=839 skipped=31 failures=0 errors=0` (run before the final line-ending normalisation of `tests/test_desktop.py`).

After it: `QT_QPA_PLATFORM=offscreen LINXAI_TEST_DESKTOP=1 python.exe -B -m unittest tests.test_desktop test_fix_ui test_desktop_render` : `Ran 64 tests ... OK`.
