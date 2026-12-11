# AUTH package notes (fix round 11 Dec 2026)

Files changed: `operations/broker.py`, `security/face.py`, `security/face_capture.py`,
`security/face_liveness.py`, `voice/pipeline.py`, `scripts/accept_voice.py` (one report key),
`test_auth_voice.py` (one test, old behaviour). New: `test_fix_auth.py` (47 tests; 44 run here, 3 need numpy).
Not touched: `test_broker.py`, `voice/client.py`, `voice/worker.py`, `face_contracts.py`,
`face_qualification.py`, `face_liveness` thresholds, `accept_face.py`.

Every defect was reproduced first: the first run of `test_fix_auth` before any fix gave
13 failures and 18 errors (for example WER 25 errors / 23.36 %, face label `'service.restart'`).

## 1. Defects

| ID | Status | Files and functions | Test (in `test_fix_auth.py`) | Still open |
|---|---|---|---|---|
| RA-1 | FIXED, tested | `voice/pipeline.py`: new `score_words`, used by `wer`. NFKC + casefold; apostrophes join; a decimal point between digits stays; digit-group commas go; every other symbol separates, in reference and transcript alike. `scripts/accept_voice.py:score_corpus` adds a `scoring` key to the report. | `WerNormalisationTests` (4): corpus against itself with capital + full stop gives 0 errors, passes; wrong, missing and extra words still count; bounds | Number words are not converted ("eighty eighty" is not "8080"); "apache 2" is not "apache2". Whether Whisper really adds the full stop is still unmeasured (no model here). Scored reference words are now 110, not 107 (`notes.txt` = 2, `ethernet-1/1` = 3). |
| RA-10 | FIXED, tested (test only) | no product change; `capture()` ran correctly | `CaptureTests` (6) with `sounddevice` / `webrtcvad` doubles: utterance bounds, stream options, silence, device overflow, queue overflow, deadline, bad durations | Real microphone run (hardware) |
| CP-4 / CS-17 | FIXED, tested with doubles; logind part UNVERIFIED | `operations/broker.py`: new `approval_target` (the target text, moved out of `Polkit.authorize` unchanged); `Polkit.authorize` tries face only when `local_active_session` is True. `security/face.py`: `FaceClient.authorize` sends label "<action> on <target>"; `FaceAuthority.authenticate` refuses a non-printable or empty label; new `local_active_session(peer, runner, operation_id)` | `FaceSessionTests` (5), `FaceApprovalTests` (4) | Real `loginctl` output and `/proc/<pid>/cgroup` form not seen on this PC. A process started with `systemd-run --user` from SSH is judged by the account's display session, exactly as polkit judges it. CS-17 leftovers not done: capture still starts without a user gesture; a stale `<uid>.pending.yml` still blocks enrolment until root removes it (root camera worker, cannot be exercised here). Face stays off by default. |
| CS-10 / RB-01 | FIXED, UNVERIFIED | `security/face_liveness.py`: new `face_region`, `in_region`; `track(frames, cv2, boxes)` seeds points only inside the ellipse inscribed in the detected face box and drops points that leave the next frame's ellipse; no box, no evidence (fail closed). `security/face_capture.py`: `locate` returns the box, boxes passed to `track`; provider id is now `...face-parallax-v3` | Run here: `FaceRegionArithmeticTests` (3). Need numpy (skipped here): `FaceRegionLivenessTests` (3): photo in front of a still room is planar, turning head is not, points leaving the face are dropped | The numpy tests and the fix have never executed. My own pure-Python model (scratchpad `fix/auth_tmp/est2.py`, 8 seeds) gave: whole frame, photo 0.51-0.62 (passes: the defect); ellipse, photo 0.0, head 0.18-0.27 against threshold 0.12. A plain inset of the box pushed the genuine head below the threshold, so the ellipse was chosen. Thresholds stay PROVISIONAL; the sliding-photo challenge weakness (CS-10 b) and no lockout (d) are unchanged. Any earlier enrolment is invalid (provider hash changed). |
| CP-9 | FIXED, tested | `operations/broker.py`: new `Refusals` (8 lines per 60 s, then one count line) and module-level `serve(conn, broker, refusals)` taken out of `main`; `main` also records a busy drop. `security/face.py`: new `serve`, same recording | `RefusedPeerAuditTests` (7) | Policy and sensor sockets belong to SENSOR. The count line is written when the next refusal arrives in a new window, so it is lost if the daemon stops first. |
| CP-10 | FIXED, tested | `operations/broker.py`: `PROTECTED_UNITS` (broker, sensor, policy, face, agent, monitor, polkit, dbus) used by `Broker.__init__` and again in `BrokerService._authorize` | `ProtectedUnitTests` (2) | `systemd-logind` not added: lead to decide, the installer must match |
| RA-6 | FIXED, tested (test only) | no product change; handler behaved correctly | `PortPreconditionTests` (4) | A real conditional start on the VM |
| CP-3 | Statement written, tested | no behaviour change | `PolkitMessageTests` (2): every action in `ADMIN` gives "Authorize LINxAI <action> on <target>" with the exact target; a new broker action fails the test until it has a row | Socket stays 0666 by design, as instructed |
| H-5 (broker half) | FIXED, tested | `operations/broker.py`: `Polkit.authorize` gives a different fixed sentence for pkcheck exit 1, 2, 3 and for an error; `Broker.handle` names the stage (`REFUSED`) in the reason and the audit details; `BrokerClient.run` says "nothing was sent" or "response unconfirmed ... may have run" | `RefusalReasonTests` (6), including that no request text is echoed and that the root ledger gets the result record with the same reason | Statuses, keys and `executed=None` unchanged. The owner's ledger record is CLI-AUDIT's half. |

Two things in `broker.py` beyond the listed defects, both small, for the lead to accept or reject:

1. `BrokerClient.run` now ignores reply fields it does not know. OPSCORE added `returncode` and
   `duration_s` to `OperationResult` this round (RB-07); the old `OperationResult(**value)` would
   make any client older than its broker report every reply as lost.
   Lead's extra item (version mismatch): done in `BrokerClient.run` (`operations/broker.py`, mine). Unknown keys are
   ignored; keys an older broker does not send take the dataclass defaults (`returncode`, `duration_s` = None). The
   existing checks are unchanged: root-owned socket, root peer, matching `operation_id`, and a reply without
   `operation_id`, `status` or `reason` is still "unconfirmed". Test:
   `RefusalReasonTests.test_client_accepts_an_older_broker_reply_and_still_requires_the_checked_fields`
   (plus `test_client_passes_a_broker_refusal_through_with_its_status_and_reason`). An already installed older
   client cannot be fixed this way, hence "upgrade together".
2. `serve` treats an owner connection closed without a byte as a liveness probe (no audit line),
   so a future `--status` probe does not write to the root ledger.

No check was loosened. Face gained a gate, the protected set grew, the reasons are fixed text.

## 2. Verify on the VM after the soak

1. `/usr/bin/python3 -B -m unittest test_face_liveness test_fix_auth -v` (system Python has numpy).
   Expected: `FaceRegionLivenessTests` 3 ok, not skipped; everything else ok.
2. `.venv/bin/python -B -m unittest test_fix_auth test_broker test_auth_voice test_voice_session -v`. Expected: OK.
3. At the console: `cat /proc/$$/cgroup` (expected `0::/user.slice/user-<uid>.slice/session-<N>.scope`), then
   `loginctl show-session "$XDG_SESSION_ID" --property=Active --property=Remote --property=State --property=User --property=Class`.
   Expected exactly `Active=yes`, `Remote=no`, `State=active`, `User=<uid>`, `Class=user`. Over SSH: `Remote=yes`.
   `loginctl show-user $(id -u) --property=Display` should print `Display=<N>` when a local session exists.
   If any line differs, face is simply never offered (password path); tell me the output.
4. Root bundle redeployed, then as a second local user send one broker request (audit CODE-PRIV step 7).
   Expected now: one new line in `/var/lib/linxai-broker/audit.jsonl`, status `connection_refused`, `details.stage` `owner`.
   This reverses that step's old expectation of "no new line".
5. Deny a restart at the polkit prompt, then `sudo grep <job id> /var/lib/linxai-broker/audit.jsonl`.
   Expected: a `result` record whose reason is "OS authorization prompt was dismissed; nothing was changed".
6. Voice trial: `LINXAI_TEST_HARDWARE=1 python scripts/accept_voice.py --model DIR --corpus voice/vocabulary.json`; report shows `reference_words: 110`.
7. Face trial (owner, hardware): `LINXAI_TEST_HARDWARE=1 /usr/bin/python3 -I -B scripts/accept_face.py` after a new enrolment,
   each case in front of a plain wall and a bookshelf; record `parallax`. Keep `primary_enabled` false.

## 3. Needed from other owners

- **Lead**: register `test_fix_auth` in the offline group of `scripts/test.py`.
- **CLI-AUDIT**, `operations/jobs.py:process`: after `self.broker.run(...)` write the owner-ledger record from
  `result.status` and `result.reason` (module `broker`, operation id = job key). Statuses to expect on refusal:
  `broker_denied`, `authorization_denied`, `authentication_cancelled`, `authentication_authorization_required`
  (reason says which cause), `broker_record_failed`. Do not parse the reason; show it.
- **PACKAGING**, `scripts/install_system.py:parse_service` / `OWN_UNITS`: also refuse `polkit.service` and
  `dbus.service`, to equal `operations.broker.PROTECTED_UNITS` (CP-11). The root bundle and the user app must be
  upgraded together this round (new result keys).
- **SENSOR**, `security/policy_daemon.py` and `security/sensor.py` accept loops: record refused peers with
  `operations.broker.Refusals(audit).record(stage, type(exc).__name__, credentials)`. If `check_broker` gets a real
  probe, connect and close without sending: the broker does not audit that.
- **UI**: nothing required. `pending["label"]` at `ui/desktop.py:437` now reads "service.stop on nginx.service".

## 4. Documentation to update

- `docs/BROKER.md`, new paragraph (CP-3): "Consent for a root action is the operating system's authorization
  prompt, not the agent's preview. The broker socket (`/run/linxai/broker.sock`, mode 0666) takes a typed request
  from any process of the configured owner account; the broker never sees the agent's preview, confirmation or
  digest, so those are agent-side controls that a process of the same account can skip. What it cannot skip: the
  broker accepts only the registry's bounded administrative actions on the root-owned allowlist (never LINxAI's own
  services, polkit or D-Bus), admits each request ID once, and asks polkit (`pkcheck`, bound to the caller's pid,
  start time and uid, active local sessions only) with the message "Authorize LINxAI <action> on <target>", where
  the target is the exact service, address, port and duration, policy ID, process or port. The owner approves a
  named action on a named target with their password, or it does not run. Two paths have no password prompt and rest
  on root-owned configuration: an automatic network block authorised by the root policy daemon, and face
  authorization once root has enabled and qualified it. Both are off by default; face is offered only in an active
  local session and shows the same action and target."
- `docs/BROKER.md`: the protected unit list; refused connections are audited (`connection_refused`, at most 8 a
  minute plus a count); the four authorization reasons.
- `docs/USER_MANUAL.md:762`: the message is now "Trusted broker unavailable (not installed, not running or its
  socket is not trusted): nothing was sent" or "Trusted broker response unconfirmed: the request was sent and the
  action may have run".
- `docs/AUTHENTICATION_VOICE.md` and `docs/REQUIREMENTS_TRACEABILITY.md` row 14 (and the audit's "107 reference
  words"): scoring ignores case, punctuation and symbols; 110 scored words; number words not converted.
- `docs/AUTHENTICATION_VOICE.md`, face: challenge shows action and target; face only from an active local
  session; parallax measured on the face ellipse; provider id v3, so enrol and qualify again; liveness fix not yet
  executed with numpy.

## 5. Last test commands

- `python.exe -B -m unittest test_fix_auth test_broker test_auth_voice test_voice_session test_face_liveness`
  -> `Ran 76 tests in 7.428s`, `OK (skipped=9)` (8 need numpy, 1 needs Linux).
- `python.exe -B scripts/test.py offline` (run once) -> `SUMMARY group=offline run=430 skipped=27 failures=2 errors=3`.
  All five are in modules of other packages, mid-edit: `test_safety_regressions` (2, LEGACY), `test_local_http`
  (2, PLANNER), `test_stability` (1, model request). None is in an AUTH file.
