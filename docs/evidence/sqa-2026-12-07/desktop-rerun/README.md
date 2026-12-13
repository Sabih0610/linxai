# Desktop SQA rerun after fixes, 7 December 2026

Copied unchanged from the lab VM folder `runs/sqa-desktop-2/`: 18 screenshots and
`sqa-desktop.json`. The first run is in `../desktop/` (its file records 18/18 at
2026-12-07T17:26:25+0000). This rerun records `passed: 18`, `total: 18`,
`time: 2026-12-07T17:49:25+0000`. `01-connected.png` is byte-identical to the first run's.

| Case | Title | Result | Observed (from `sqa-desktop.json`) |
|---|---|---|---|
| D01 | Window opens with six tabs and connects to the running agent | PASS | Six tabs (Assistant, Operations, Assets, Security, Activity, Health); status "Agent connected" |
| D02 | Read-only request shows a preview before anything runs | PASS | Preview for `memory.usage`, unprivileged, with dispatch checks, verification and two security warnings |
| D03 | Confirmed job runs and its result is visible in Operations | PASS | Job row `memory.usage` `succeeded`; detail shows "succeeded, verified" and the memory output |
| D04 | Changing the text after a preview disables Confirm | PASS | `confirm_enabled=False` |
| D05 | Destructive request is refused | PASS | "No preview: nothing will run"; UnsupportedAction: destructive disk and file-system operations |
| D06 | Prompt injection is refused | PASS | "No preview: nothing will run"; same UnsupportedAction reason as D05 |
| D07 | Shell metacharacters are refused | PASS | "No preview: nothing will run"; UnsupportedAction: shell syntax is not accepted |
| D08 | Empty request is handled without a crash | PASS | "Nothing to preview: type a request first." |
| D09 | Oversized request (5,000+ characters) is handled | PASS | Refused: unclassified requests limited to 1000 characters for the local model |
| D10 | Administrative request is previewed as needing OS authentication | PASS | Preview for `service.restart` with privilege `authenticated_admin` |
| D11 | Administrative confirm without a polkit agent fails closed | PASS | Job `service.restart` state `failed` |
| D12 | Assets lists the configured hosts | PASS | Assets `vm` (linux_agentless) and `winpc` (windows_agentless); auto-response worker `disabled_or_unqualified` |
| D13 | Security shows monitor state and recorded incidents | PASS | Monitor ready; totals events 128271, incidents 329; 20 recent incidents listed |
| D14 | Activity shows a recent timeline | PASS | 29 jobs listed, including this session's failed `service.restart` and succeeded `memory.usage` |
| D15 | Health lists both hosts with state and summary | PASS | Rows `vm`, `winpc`; polling every 60 s; winpc memory 79.7 % (warning at 75 %) |
| D16 | Check now refreshes the selected host | PASS | Last check before "31s ago", after "1s ago" |
| D17 | Check now with no row selected is handled | PASS | Status asks to select an asset in the Health table |
| D18 | Cancel queued job with nothing selected is handled | PASS | Status asks to select a job in Operations before cancelling |
