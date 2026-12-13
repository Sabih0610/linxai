# Desktop SQA run with the added controls, 10 December 2026

Copied unchanged from the lab VM folder `runs/sqa-desktop-20261210/`: 26 screenshots and
`sqa-desktop.json` (`passed: 26`, `total: 26`). Driven by `scripts/sqa_desktop_session.py`
against the real agent, broker, sensor, policy daemon and monitor on the VM, offscreen,
right after the VM was booted fresh (its saved state could not be restored; see O-9 in
`docs/SQA_TEST_REPORT_2026-12-07.md`).

D01–D18 are the cases of the 7–8 December runs, with D01 now expecting seven tabs. D19–D26
cover the controls added on 10 December (report section 3.4):

| Case | Title | Observed |
|---|---|---|
| D19 | Logs tab shows recent audit records | "Last 100 records of your audit ledger" |
| D20 | Timeline merges operations, audit and security events | operations, audit, security and learning rows, newest first |
| D21 | Explain selected job gives a plain-English account | `You asked: "show memory usage"` and how it ran |
| D22 | Explain with an unknown id is handled | "No job, incident or anomaly with that id" |
| D23 | Module readiness shows every module | 7 of 9 ready; face service absent, voice packages not installed |
| D24 | Security shows the automatic priority policy | off (`disabled_no_config`) |
| D25 | Device feature change with malformed settings is refused in the window | "Settings must be a JSON object" |
| D26 | IoT change on a host that is not an IoT asset is refused with a reason | "IoT inspection failed: Unsupported IoT platform" |

Observation: D01's status bar showed "ValueError: OperationalError: database is locked"
on the first refresh. The case passed (the window connected), but this was recorded and
fixed as SQA-16. The fix was deployed after this run; it was tested by
`test_explain.test_security_view_says_busy_while_the_monitor_holds_the_lock` on the VM,
not by a second live run.
