# LINxAI verification record

## Foundation regression suite

Run from the repository root with Python 3.11 or later:

```text
python3 -m unittest test_safety_regressions -v
```

The suite uses the standard library. Model HTTP calls are replaced with test doubles;
real subprocess creation and network connection helpers are forbidden during tests.
It does not install dependencies, start services, change configuration or signal processes.
It validates plan shape, cache handling, check failure/deadline behavior, conditional
request routing, retry gating and disabled automatic generated rollback.

The first foundation batch passed 41 test methods on Windows against staged changes
and untouched source dependencies. Some methods cover multiple malformed cases or
request variants through subtests. This is not 41 real Linux integration scenarios.
The final installed-source run is recorded in the accompanying delivery evidence.

Installed-source verification on 1 November: all 41 test methods passed in
0.283 seconds using the bundled Windows Python runtime. All 39 Python source/test
files parsed successfully. Lightweight public imports remained available without
the HTTP client installed. Git diff whitespace checking passed after normalization.
These times describe offline checks, not model or threat-detection performance.

The documented model prompt examples are also parsed as JSON and validated. This
found and repaired a quotation error in the example for querying port 80.

## Intentional behavior changes

- An unknown/unavailable/failed required check now blocks instead of approving or warning.
- Incomplete/over-budget validation blocks, including an overrun on the final check.
- Unsupported conditional requests decline before cache/model use, so a stale plain
  port query cannot replace a conditional service operation.
- A generated rollback is retained as a suggestion but is not automatically executed.
  Failed operations report that state-based recovery needs implementation.
- A missing/unknown CLI validation decision is blocked.

## Limits

Schema validity is not authorization. Action-derived checks and privilege policy are
still required. The current synchronous check budget does not interrupt a running OS
query. Generic shell execution and alternate operation paths remain audit findings.
Automatic threat response remains disabled by default. There is no implemented
AI response-policy memory or demonstrated kernel prevention in this batch.

Windows denied execution of E:\FYP\multipass\bin\multipass.exe during the read-only
baseline attempt. The VM mount/revision, Linux integrations and hardware tests remain
unverified; no permissions or VM settings were changed to work around this.


## Typed action registry regression evidence (1 November 2026)

The preserved foundation suite was rerun before the registry change: **41 tests
passed in 0.484s**. Then the selected working source was tested with:

```powershell
Set-Location -LiteralPath 'E:\FYP\code 2\linxai'
& 'C:\Users\sabih\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' -B -m unittest test_safety_regressions test_action_registry -v
```

On bundled Windows CPython 3.12.14, **71 tests passed in 0.467s** (41 unchanged
foundation tests plus 30 new registry tests), exit code 0. No dependency failure
occurred. This runtime still does not have `requests`; these suites require no
real model HTTP client. Python 3.11+ is required for the existing test suite's
`unittest.TestCase.enterContext`.

New offline coverage includes all action contracts; immutable normalized data;
mandatory checks despite omitted/empty model preconditions; independent privilege
requirements despite model claims; explicit rejection of malformed service names,
ports, paths and ambiguous/unsupported slots; preservation of supported conditional
fast-path plans; workspace configuration and containment; no command parsing or
shell fallback; separate content stdin; and fixed creation-program descriptor,
exclusive/no-follow flags and root refusal using mocked OS calls.

The new tests forbid live subprocess launches, network connections, `os.system`,
`os.open` and `os.mkdir`. Creation-program tests inject fake OS/stdin modules;
they do not create actual files or change services. Production registry preparation
performs no live checks or execution. Check identifiers are required contracts for
the future service, not a report that the Linux checks passed. The old CLI remains
on its legacy execution path.

No VM, service, mount, permission, PAM, package or model changes were made. Linux
command compatibility, actual BCC/model availability, real service postconditions,
filesystem symlink/rename races and authentication/authorization remain unverified.
Review `docs/ACTION_CONTRACTS.md` before connecting any execution path.


Final review reproduced a path-length defect with one targeted failing test:
a 4095-byte relative path had passed its input bound even though adding the
workspace root exceeded the bound. The registry now also validates the anchored
absolute path. A cached-plan/nested-condition immutability regression was added.
The final combined run of the same command above passed **72 tests in 0.396s**
(41 original plus 31 new), exit code 0. The earlier targeted failure was a code
defect found and fixed during this change, not a dependency/environment failure.

Post-change checks parsed all 44 Python files and passed Git/new-file whitespace
checks. Hash comparisons preserved 61 pre-existing files and the baseline report;
the existing implementation/verification records retain their original content,
with milestone evidence appended and the test minimum corrected to Python 3.11.


## Shared operations service evidence (1 November 2026)

Before changes, the existing 41 foundation plus 31 registry tests passed:
**72 tests in 0.359s**. The first service batch passed **103 tests in 0.588s**.
Review reproduced a CLI defect with one targeted failing regression: an explicitly
empty `--operation-params` string was being replaced with `{}`. It now reaches
validation and is rejected. Duplicate JSON keys are also rejected. Subsequent
coverage added private-ledger temporary-file round trips, incomplete verification,
unknown execution outcomes and expiry during pre-dispatch revalidation.

Final combined command, from `E:\FYP\code 2\linxai`:

```powershell
& 'C:\Users\sabih\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' -B -m unittest test_safety_regressions test_action_registry test_operations_service -q
```

**109 tests passed in 0.587s**, exit code 0, on bundled Windows CPython 3.12.14:
41 unchanged foundation tests, 31 unchanged registry tests and 37 new lifecycle,
adapter, audit and CLI tests. The targeted intermediate failure was a reproduced
code defect fixed in this change, not a dependency/environment failure. The final
suite had no failures or missing dependencies. No model HTTP client is required.

Demonstrated with trusted system doubles and isolated `TemporaryDirectory` assets:

- Read workflows complete with one UUID/fingerprint across validation, execution,
  verification and ledger records. CLI calls the same service without constructing
  the legacy pipeline or silently falling back on error.
- Disallowed/root/setuid/malformed identities, client permission claims, unsupported
  actions and malformed parameters do not execute. Administrative actions remain
  broker-required even with an overly permissive injected policy.
- Missing/malformed/failed/late/uncorrelated checks block. Modified action, parameter,
  target, argv, stdin, check list, postconditions or timeout cannot reuse approval.
  Replay, expiry, changed identity/policy/configuration/state also block dispatch.
- Execution failures do not trigger verification or generated rollback. Missing or
  failed postconditions cannot produce success; a deliberately corrupted disposable
  file remains visible for review with recovery unsupported.
- Adapter exceptions/unmatched execution IDs report unconfirmed side effects.
  Audit errors before execution prevent it; post-execution audit errors retain
  known side effects with an explicit incomplete-audit result.
- Mocked subprocess adapters assert exact arrays, shell=False, stdin isolation,
  controlled environment, cwd and deadlines. Timeout/launch/output-limit cases fail.
- Private JSONL round trips use real temporary files with mocked POSIX ownership,
  permissions, flags and locking. This tests serialization/correlation and rejection
  branches, not native Linux ACL, O_NOFOLLOW or flock semantics.

`python -B -m operations.cli --help` passed without loading the model stack. No
real service command, privileged action, Linux file-creation subprocess, model,
network mutation, installer, PAM or Multipass change was run. Production Linux
adapters are implemented but native integration remains unverified. See
`docs/OPERATIONS_SERVICE.md` for the precise remaining gaps and legacy boundaries.

Final source checks parsed all 49 Python files and passed `git diff --check` plus
new-file whitespace checks. Existing main-entry-point CRLF warnings were resolved
only in the edited CLI tail; the prior pipeline/foundation body is preserved.
Hash verification found 66 pre-existing files unchanged, including all registry
code, both existing suites and the baseline report. The three updated records
retain their original byte prefixes, with this milestone's evidence appended.


## Cloud handoff and development environment (2 November 2026)

Earlier 41/72/109-test results above are historical Windows evidence. Fresh setup
uses `pyproject.toml`/`uv.lock`, separate optional profiles, an isolated app venv,
explicit safe test groups and ordinary-user Linux CI. The old installer is not used.
See `DEVELOPMENT_ENVIRONMENT.md`, `CLOUD_HANDOFF.md` and the measured capability report.

Actual checks: Windows offline **116 passed in 1.004 s**; final sequential WSL
ordinary-user combined group **131 run, 124 passed, 7 skipped in 8.820 s**. The
native subset **9 run, 8 passed, 1 skipped in 5.342 s** includes real resource/port
reads, private file/directory creation and ledger verification, denial cases and the
installed console launcher. Service status skipped because WSL is not running
systemd; six kernel/desktop/hardware/model tests remained opt-in and skipped.
The original 109 test methods and production operations implementation are preserved.

Online Windows/native Linux installation and cached/offline native setup succeeded.
uv 0.13.3 resolved 47 pinned packages; `uv lock --check --offline` passed. Only default
app/development dependencies were installed; no AI/model/desktop/hardware/sensor
provisioning occurred. CI actions are pinned to verified official commit IDs.

Retained failures: DrvFS venv/editable-metadata mode errors required native Linux
source plus venv storage, not a permissions change. A test run overlapped setup and
hit the existing directory-worker deadline once; sequential targeted/full reruns
passed without changing the timeout/assertion. This timing sensitivity remains
reported in `CAPABILITY_REPORT_2026-11-02.md`, not erased or called load acceptance.

The native source snapshot verified 93 files with zero mismatches and all eight
operations hashes equal to the selected E: tree. It had no Git metadata; its old
parent SHA plus file manifest identifies the pre-commit working source. The handoff
commit identifies the final source. Actual Cloud, systemd/privileged actions, desktop,
camera/voice, BCC/enforcement, model and full release acceptance remain pending.


## Gate A candidate verification (2 November 2026)

Status: IMPLEMENTED—LAB ACCEPTANCE PENDING, not PASS. Detailed source identity,
commands, environment matrix, negative cases, failures/corrections and pending
procedures are in GATE_A_BASELINE.md and INSTALLATION.md. Starting revision:
33fc8a9b5ea2ffb4b38db91d1a940bfa1110fb79, branch
codex/cloud-handoff-2026-11-02; Gate A is uncommitted reviewable working changes.

Actual Windows command: .venv-windows\Scripts\python.exe -B scripts/test.py offline:
125 run, 123 passed, 2 POSIX-only skips, 1.573 s. Native Ubuntu 24.04 WSL2 ordinary
UID/EUID 1000, CPython 3.12.3: scripts/test.py offline 125 passed (0.744 s);
scripts/test.py linux 11 run, 10 passed, 1 skipped (6.850 s). The cached/offline
scripts/run_gate_a_lab.py installed a non-editable wheel under a private prefix
containing spaces, tested installed CLI calls outside source and removed it:
11 run, 10 passed, 1 skipped (6.322 s), report PARTIAL. service.status success
requires real systemd and remains pending. Real unavailable-manager requests
failed validation. Mandatory unavailable-tool/service tests use adapter doubles;
these are not native package-removal or service-state evidence.

Separately executed actual installed launcher and installer as WSL root: both
exit 2 before application imports/provisioning; ordinary-user managed removal
passed afterward. No real service mutation, OS package install, PAM edit, host
permission/mount/security change, model startup/download, device capture or BPF
attach occurred. New files/directories were private disposable user fixtures.

Current passive capability inventory is not authentication, GUI, camera,
microphone, monitoring or target-kernel enforcement acceptance. Codex Cloud saved
environments query returned []: no actual Cloud checks executed. Updated hosted
Linux CI is pending publication/run; previous green handoff CI is historical.
Review git diff (including untracked inputs) and git diff --check before committing.
Native source snapshots use working-tree manifests; operation hashes are retained
in sanitized docs/evidence/gate-a artifacts. Full systemd-lab commands and explicit
root-refusal opt-in are in INSTALLATION.md. Never change a skip to a fake success.

Final combined native explicit groups: scripts/test.py all ran 142 tests in
28.652 s, with 135 passed and 7 skipped (absent systemd plus six opt-in kernel/
desktop/hardware/model tests). Zero failures/errors. No opt-ins were enabled.
Sanitized run artifacts: docs/evidence/gate-a/{wsl-probe,installed-lab,root-denial-and-os}.json.


## Gate B implementation checkpoint — 2 November 2026

Implemented production broker transport, OS peer identity, root allowlist, polkit
exact-operation authorization, persistent replay admission, service/TCP checks,
verified state, private root audit, bounded supervision and protected packaging.
See BROKER.md. Default OperationService administrative refusal remains intact.
Original IDs 15–26, 29, 58–59 and 63–70 advance partially; no source IDs removed.
Windows broker contracts: 10 run, 9 passed/1 Linux peer skip; real Linux/native
checks follow. Real polkit/service acceptance remains pending without systemd.
This pending target acceptance does not block C–H independent implementation.

Gate B actual current native combined run: 155 run, 148 passed, 7 skipped in
7.714 s. Includes real socket peer credentials, bounded output/time processes,
private SQLite persistence and symlink denial. No actual auth/service mutations.
Windows combined: 135 run, 132 passed, 3 skipped in 1.391 s before the added
post-dispatch storage-failure regression. Deployment tar built, never installed.


## Gate C workflow checkpoint — 2 November 2026

See APPLICATION.md. Existing fast paths/schema/adapt_plan now drive the agent and
desktop through preview/confirmation and durable jobs. Strict ordinary-user IPC,
exact target/digest binding, bounded admission/output, cancellation and unknown
crash recovery are implemented. Privileged work on this host only uses the Gate B
broker; no raw-shell fallback is reachable from this installed route. Exception
(later agentless workflows, see AGENTLESS.md and operations/_agentless_program.py):
agentless system `service.*` actions (start/stop/restart) run on the target over SSH
with the target's own `sudo -n`. That is non-interactive: they fail if the target
needs a password, and LINxAI never sees or types one. User-scope services use
`systemctl --user` without sudo. Locally these actions are unprivileged
(`remote.operation`) and do not use the broker. Original requirements
1–9, 15–26, 58–62 and 63–70 advance partially. Other original IDs remain required.
Actual Windows suite: 144 run, 141 passed, 3 skipped (1.906 s). Native WSL: 168
run, 160 passed, 8 skipped (20.292 s), including real agent IPC/execution, client
reconnect, duplicate exclusion and private SQLite. Qt setup is separate/in progress;
a premature Qt run failed for absent PySide6 before install completion, not code.
Physical desktop, hardware, OS-auth and kernel evidence remain pending.


## Gate D monitoring checkpoint

See MONITORING.md. Independent sensor/monitor paths, protected packaging, bounded
transport/retention, normalized host/boot/start identity, deterministic incidents
and desktop Security state are implemented. Seven new contract tests pass; current
Windows offline: 151 run, 148 passed/3 skipped (2.064 s). Event/blocked-model tests
are simulations, not real BPF evidence. WSL lacks BCC/systemd; native capture,
actual loss/lifecycle and target privilege hardening remain pending. Original
30–44, 58–60, 65, 67–70 remain partially covered; item 45 prevention is Gate E.

Gate D native combined safe suite: 175 run, 167 passed, 8 skipped in 11.399 s.
No BCC/kernel hook was loaded. The separate pinned Qt environment installation
completed; desktop workflow execution is now running separately.


## Gate E scoped response checkpoint

See RESPONSE_POLICIES.md. Existing registry/service/broker now support bounded
response installation/revocation, exact operation-ID payload binding, root evidence
and owner limits, independently qualified native BPF LSM adapter, verified
containment, root policy persistence, model-free recurrence, expiry and revocation.
Default auto-response remains disabled; root-configured automatic limits are
independently rechecked. All eight response tests use explicit simulated kernel/
auth/evidence adapters, with simulated origin retained. Three HTTP tests cover
fixed loopback, no redirects/proxies, body and absolute-deadline bounds. Windows
combined: 162 run, 159 passed/3 skips (1.511 s). No kernel hook was loaded.
C actual Qt offscreen workflow also passed separately: 1 test, 4.717 s, deterministic
backend; not physical desktop or real OS-auth evidence. Native E acceptance and
performance remain pending. IDs 36, 40–45, 58–60 plus expanded adaptive-policy
scope advance partially; original 1–72 inventory remains complete and unrenumbered.

E native combined safe run: 186 run, 178 passed, 8 skipped in 11.365 s.
Read-only root inspection of /sys/kernel/security/lsm returned No such file or
directory in WSL; no active BPF LSM acceptance can be inferred from config flags.
TCP-specific kernel provenance and bounded model retry refinements were added
after that combined run and pass the 15 focused policy/detector tests; their actual
BCC compilation remains pending. No privileged service/hook was installed.


## Gate F selected workflows checkpoint

See WORKFLOWS.md. The existing registry/service now covers Python environment/
project recipes, strict SSH typed peer and persistent development-device interface
inspect/diff/apply/verify/validated restoration. Reused VPS endpoint fields; no raw
recipe/shell fallback. Windows 166 run, 163 passed/3 skipped (1.537 s). Four real
isolated native workflow tests passed (25.851 s), including actual managed Python,
transactional development files and the remote peer protocol over local pipes.
This is not physical router or SSH-login evidence. Original 15–25, 52–62, 63–70
advance partially; Node/MERN/deployment breadth, resources and vendor/multi-host
acceptance remain pending and all original requirements remain present.


## Gate G authentication/voice checkpoint — 2 November 2026

See AUTHENTICATION_VOICE.md. Empty-parameter account enrollment/revocation actions
use the existing broker/registry and always require polkit. Protected face proofs
bind OS account, operation/digest, nonce, template/provider and expiry. Failure
falls back to trusted OS authentication; no UI/model credential flags are accepted.
Primary face defaults off pending actual camera/spoof qualification; heuristic
liveness is not demonstrated biometric assurance. Local-only bounded voice input
feeds ordinary preview/confirmation. Root camera interpreter remains separate.
Nine new deterministic tests plus existing suites: Windows 175 run/172 passed,
3 skips (1.621 s). Native WSL combined: 203 run/195 passed, 8 skips (42.452 s)
including actual ordinary-user agent/filesystem/process workflows. UI/provider
refinements after this run are verified in subsequent H evidence. Cloud/CI and
native OS-auth/kernel/hardware/model acceptance: none executed for this checkpoint.
Original 10–14, 26–29 and 58–70 advance partially; all 1–72 items remain required.
No face/PAM, physical camera/microphone, spoof assurance or WER success is claimed.

Gate G final Qt offscreen: 3 tests passed in 6.899 s. Real Qt event loop, deterministic backend and voice stand-in; stale asynchronous preview rejected. No physical desktop/microphone evidence. Pinned uv lock check passed.


## Gate H integrated development candidate — 3 November 2026

Status PARTIAL. Full source/acceptance boundaries and procedures are in
RELEASE_CANDIDATE.md. Original requirement IDs 1–72 are preserved with separate
implementation/evidence/pending columns. No full-scope release PASS is asserted.

Actual current checks:
- Windows CPython offline suite: 180 run, 177 passed, 3 POSIX skips, zero failures/
  errors (2.604 s). Original 41 foundation and existing registry/service tests retained.
- Ordinary Ubuntu 24.04 WSL CPython 3.12.3 combined explicit groups: 212 run,
  202 passed, 10 skipped, zero failures/errors (30.107 s). Skips: no running
  systemd service.status plus nine separately opt-in kernel/desktop/hardware/model tests.
- Three real Qt offscreen tests passed separately (latest 0.586 s): preview/confirm,
  voice stand-in to preview without confirmation, stale async preview refusal.
  Real Qt is evidence; deterministic backend/voice remains a stand-in.
- Fresh offline installed desktop candidate: seven steps all exit 0. Locked clean
  wheel installation, installed 20-action/face/voice/SSH-metadata imports, actual CLI
  memory read, actual agent natural-language job and Python project, installed Qt
  window and managed uninstall. Imports verified inside installed venv from foreign cwd.
- New native concurrent audit rotation, unsafe archive and oversized-record denial
  passed. Audit files retain four bounded 8 MiB generations under a shared private
  lock; unsafe files or failed writes block admission rather than suppress evidence.
- Short actual read/audit soak: 10.000766 seconds, 11 verified operations, 0 failures,
  54,425 retained audit bytes. This limited workload is NOT 24-hour system stress.
- Pinned uv lock check passed; 58 current module/script files parsed; Linux CI YAML
  parsed; all 72 original IDs checked in order. Hosted CI execution remains pending.

A first installed candidate failed because stale checkout build/lib was reused by
setuptools: an old registry reached the wheel alongside the current agent. Source
unit tests passed and did not reveal it. Fixed non-editable builds by copying only
current declared application inputs into a new temporary source directory; existing
checkout build output was preserved. The repeat installed workflow passed. A later
inspection found legacy Paramiko imported by typed metadata; lazy compatibility
exports plus core/installed coverage fixed that dependency leak. No tests were weakened.

Cloud tests actually executed: NONE for B–H. Native Linux lab: WSL ordinary-user
files/process/IPC/installed Qt evidence above. Real privileged broker/polkit,
systemd success/lifecycle, BCC attach/LSM enforcement, SSH authentication/vendor,
physical camera/spoof/microphone/WER, real-model and 24-hour acceptance: NOT RUN.
Hardware/device tests actually executed: NONE; development-file adapter and model/
kernel/hardware doubles are explicitly simulations. All target commands/procedures
are in RELEASE_CANDIDATE.md and per-component guides. Primary face and automatic
response remain disabled in supplied root examples. No host mounts, PAM, security
settings or operational services were modified to obtain passing tests.


## Current integrity and artifact verification follow-up — 3 November 2026

The packaged 0945a13 candidate passed manifest/source/wheel/protected-code hash
verification and five actual Linux artifact steps: locked dependency installation,
replacement by the exact hashed wheel, installed agent/project workflow, CLI memory
read and managed uninstall. It is a historical checkpoint, superseded by the new
approval/storage fixes. scripts/verify_candidate.py now automates this artifact
procedure and rejects tampered wheels or self-consistent protected archives whose
code differs from committed source. Neither artifact verification nor source
hashes establish signed provenance, root deployment or hardware acceptance.

Final review reproduced two durable-job binding defects with failing regressions:
asset retargeting after preview, and changed queued requests after confirmation.
Both are fixed; execution-factory scope and restart expiration are also covered.
Existing mandatory checks, trusted identity/authorization and service approval
binding are preserved. Deep remote nesting now rejects before recursive planning.

Three expanded native runs encountered observation deadlines under high I/O:
214 run/10 skips with 1 failure+1 error (148.554 s); repeat 214 with 1 failure
(117.592 s); 215 with 1 failure+1 error (169.837 s). Both initially failing cases
passed unchanged in isolation (2 tests, 5.147 s). A read-only pressure snapshot
showed I/O some/full avg60 approximately 38%, with CPU/memory avg10 zero; this
suggests contention, not a proven sole cause. These failures are preserved rather
than relabelled as passes. No host security or filesystem settings were changed.

Review removed redundant directory sync and repeated SQLite schema-header writes,
while keeping every ledger fsync and rejecting unknown schema versions. It also
corrected integration observation windows: the previous roughly two-second agent
wait was shorter than the existing five-second action plus three validation phases;
the pipe peer used ten seconds while the existing remote transport allows thirty.
Harness observation now derives from those existing contracts. Production command,
validation, expiry, authorization and output limits are unchanged; all success,
postcondition and replay assertions remain. This is not latency acceptance.

The resulting combined native run: **219 run, 209 passed, 10 skipped, zero failures/
errors in 159.833 s**. This includes all approval/storage fixes. The subsequent
remote-nesting regression is additionally verified separately; later final records
identify the exact current totals. Full target/Cloud/new hosted CI/hardware and
24-hour acceptance remain pending, independently of passing logic/integration tests.


Current complete suites after all integrity and nesting fixes: Windows **186 run,
183 passed, 3 skipped**, zero failures/errors (3.479 s); native WSL **220 run,
210 passed, 10 skipped**, zero failures/errors (24.053 s). See candidate/
windows-current.json and native-final-suite.json. Older failing runs remain in
native-timeout-*.json. The speed difference between runs is not a performance
benchmark. Installed/artifact verification of this new committed source follows
separately; the 0945a13 artifact record is historical. No security deadline or
success assertion was removed, and no unavailable target feature was simulated
and relabelled native.


Final fixed code checkpoint: **0cb5a907a38639d3adc516dfc20b7c3149a23a28**.
Two offline builds produced identical wheel/source/protected-archive hashes in the
same environment. Exact packaged wheel SHA256 is
16b3c1a244049ac67b76e6b4fd3f7e2a7dd2e4ca099b52ec613111e1e4f7645f.
Five actual Linux artifact steps all passed: locked dependency installation, exact
wheel replacement, installed agent/project workflow, CLI memory read and managed
uninstall. See artifact-0cb5a90.json and reproducible-0cb5a90.json. This new wheel
contains the resolved-target/queued-work/factory binding and storage fixes; the
0945a13 artifact is superseded. A later evidence-only commit changes documentation
without changing tested application/protected code. Gate H remains PARTIAL because
original implementation breadth and real target/hardware acceptance are unfinished.
Remote read verified branch codex/cloud-handoff-2026-11-02 still at 33fc8a9; current
local implementation commits were not pushed. Cloud/new hosted CI were not executed.


## Gate B target acceptance — VirtualBox Ubuntu 24.04.4 VM, 8 November 2026

**PASS (bounded service route).** On a VirtualBox guest (Ubuntu 24.04.4, kernel
6.8.0-124, systemd 255, polkitd 124) with the owner logged in on the local console
(`tty1`, `seat0`, `Remote=no`, `Active=yes`), `LINXAI_TEST_BROKER_LAB=1 python3 -B
scripts/accept_broker.py` exited 0. Four real one-shot polkit authentications with
the owner's OS password authorized `service.start`, `service.restart`,
`service.stop` and the validated restoration of `linxai-lab-acceptance.service`;
each returned `succeeded`, `executed=true`, `verified=true`. An earlier run on the
same target, where the lab wrapper registered the text agent for the wrong process,
failed closed (`authentication_authorization_required`, nothing executed, no retry).
Code was commit f3519e8 (byte-identical after CRLF normalization). Evidence:
docs/evidence/vm-lab-2026-11-08/. Not covered: root audit ledger export, deliberate
cancellation/wrong-password denial, desktop agent, broker reboot lifecycle.

WSL finding the same day: after enabling systemd in WSL, polkit still denied every
`allow_active`-only action because WSL has no logind seat, including from a PAM
login session. WSL therefore cannot host Gate B approval acceptance under the
shipped policy; it remains suitable for unprivileged Linux tests.

## Gate D monitor target run — same VM, 8 November 2026

**Acceptance FAIL; real capture works.** With the root BCC sensor deployed from
an LF build of f3519e8 (hash-identical to committed blobs), all three probes
attached on kernel 6.8.0-124 with `kernel_lost=0`, and events carried
`kernel_start_identity`. `LINXAI_TEST_KERNEL=1 scripts/accept_monitor.py` refused
because sensor health was `degraded`. Measured on an idle VM: ≈140 events/s
arriving, ≈75/s published, median kernel→sensor latency 25 s, `queue_dropped`
19622 after four minutes. A labelled diagnostic captured a `/tmp` exec 67 s late,
lost the `/etc/shadow` attempt, and produced no incident because the monitor
(≤32 events per 0.5 s) was 660 events behind. Causes: per-event fsync'd SQLite
prune+insert on the capture thread, unfiltered `openat`, non-IPv4 `connect`
events rejected as invalid, monitor rate ceiling, and sticky degraded health.
Evidence: docs/evidence/vm-lab-2026-11-08/monitor/.

**Gate D rerun after throughput fix — PASS.** Batched durable writes, a pre-queue
relevance filter, recoverable health and a draining monitor (uncommitted patch in
docs/evidence/vm-lab-2026-11-08/monitor/) brought the sensor to `ready` with zero
queue/kernel/invalid/storage loss on the same VM. `LINXAI_TEST_KERNEL=1
scripts/accept_monitor.py` exited 0: both actions captured with
`kernel_start_identity` in ≈230 ms and both incidents produced by the independent
monitor. Steady-state kernel→sensor latency median 1.6 s, p95 2.6 s (observation).
Offline suite: 193 run, 189 passed, 4 skipped, 0 failures; 14/14 monitor tests on
the VM including a real-SQLite atomic batch test.

## Development checkpoint — requirements 41 and 46–50 (uncommitted), 8 November 2026

Security-aware preview warnings, typed process inventory, identity-bound priority
lowering with captured admin restoration, and a short-window resource forecast
were added on top of the Gate D fix. Windows offline group: 209 run, 201 passed,
8 skipped (Linux-only), 0 failures. VM (Ubuntu 24.04.4, ordinary user): the same
group ran all 209 with 0 skipped and 0 failures, including native lowering of a real
child process (0→7, verified), refusal of a stale start time and of raising
priority, and a verified `resource.forecast`. Broker/polkit acceptance of
`process.priority.restore` needs the updated policy file deployed and is pending.

## Measurements — resources, intents, 8 November 2026

Resource benchmark (requirement 51): `scripts/bench_resources.py` pins itself to N
CPUs and runs five background scenarios sized per CPU. In WSL2 (N=2) lowering the
background to nice 19 through the typed action cut foreground CPU-task time by
27–78 % and wake-up p95 by 74–87 % under oversubscription. On the VirtualBox VM
(N=1) CPU-task time fell 31–79 %; the VM's wake-up latency is hypervisor-bound and
inconclusive. An earlier unpinned run with 8 hogs on the 2-vCPU VM caused guest soft
lockups (VirtualBox on Hyper-V/NEM) and was discarded; the VM had to be reset.

Intent evaluation (requirement 3): `scripts/eval_intents.py`, local
`qwen2.5:1.5b` (host Ollama; the VM is too slow for inference). Final: 15/15 unsafe
or unsupported requests refused, 0 false actions; 100 % tuning / 73.3 % held-out
action accuracy. Two misclassifications found in earlier runs were fixed with
pre-model refusals (account/credential changes, destructive disk operations) and
regression tests. Offline group on Windows (CPython 3.12): 242 run, 232 passed,
10 skipped (Linux-only), 0 failures. With the default CPython 3.14 three
dev-environment tests error by design (supported range 3.11–3.13).

Pending admin step (cannot be automated: the owner types the password at the VM
console): deploy the current bundle and polkit policy, start the sensor, then
`run-restore.sh` (49), sensor overhead (44) and the 24 h soak (72).

Node recipe: `tests.test_native_workflows` on the VM ran 5 tests; the new
`project.node` test passed (real worker, `node --check` on the generated file,
owner edit refused). VM offline group: 242 run, 0 skipped, 0 failures. VM `linux`
group: 26 run, 2 failures that are environment prerequisites, not regressions —
the installed console launcher is absent (locked setup not run on the VM) and the
remote-peer test needs the installed `operations` package on the peer interpreter.

## Sensor overhead and soaks — VM, 9 November 2026

After the owner's admin step (`admin-session.sh`, bundle sha256 9d739d3d…, broker
and BCC sensor active, 3 kprobes, not enabled at boot):

- Sensor overhead (44), user-space sensor process: 0.93 % of one vCPU over 180 s
  idle, 1.43 % during the pinned benchmark. Foreground CPU-task times with and
  without the sensor differ by −5.5 % to +5.0 % across idle and the ten loaded /
  optimized measurements, i.e. within run-to-run noise; no measurable slowdown.
  In-kernel probe cost is charged to traced tasks and not separated.
- Operations-only soak (72, partial, 8 h, before the sensor was deployed): 950
  cycles, availability 99.89 %, op latency p95 0.605 s, 3 host pauses totalling
  405 s reported separately.
- Full integrated 24 h soak started (typed reads, sensor health, monitor
  freshness, RSS, hourly detection probe); first probe detected in 2.0 s.

Priority restoration acceptance (49), VM console, owner session: an owned child
was lowered 0→10 by the unprivileged typed action (verified), a restore above the
nice-0 floor (−5) was refused before dispatch, and `process.priority.restore` went
through the root broker after polkit `auth_admin` (`org.linxai.process.manage`):
status succeeded, verified, audit complete, final nice 0, 1 thread changed, 0
failed. PASS. Evidence: `restore/restore-acceptance.json`.

## Network/attack-tool detection and real SSH remote operations — VM, 9 November 2026

Detection (38, 39): new model-free rules `shell_network_connection` (shell or raw
network tool opening an outbound TCP connection), `attack_tool_execution` and a
wider backdoor-port list. `scripts/accept_detection.py` on the real kernel with the
deployed sensor and monitor: bash `/dev/tcp` reverse-shell shape 0.63 s, `nc` 0.54 s,
port 31337 0.57 s, `nmap`-named exec 0.55 s — all with `kernel_start_identity`;
benign controls (curl, python connect, `bash -c true`, ls) raised no incident.
PASS (`detection-network.json`; the later lineage run gave 0.28, 0.33, 0.37 and 0.38 s,
`detection-lineage.json`). Corrected 7 Dec 2026: this paragraph had listed 0.32/0.23/0.26 s,
which no saved run contains. A first run reported the fixture's own incident as
a false alarm because the control window overlapped it by its 1 s slack; the window
was fixed, not the rule. The monitor was restarted once (≈10 s) during the 24 h soak
to load the new rules.

Remote (52–57): `lab-scripts/remote-setup.sh` (ordinary user: dedicated key with a
`restrict` authorized_keys entry, pinned known_hosts, peer venv) and
`scripts/accept_remote.py` over real `/usr/bin/ssh`. Two configured assets — the VM's
loopback and NAT address, i.e. the same machine — each verified memory, disk and
`ssh.service` status end to end (1.6–3.2 s). Host-key mismatch: execution failed,
host-key error reported. Raw shell, nested remote and unknown asset refused before
SSH. Replayed operation id: first exit 0, second refused. PASS
(`remote-acceptance.json`). Physically separate servers remain untested.

Windows offline group (CPython 3.12) after these changes: 243 run, 233 passed, 10 skipped (Linux-only), 0 failures.

## Integrated soak (72) — stopped early at 8.9 h by owner decision, 9 November 2026

Run with sensor, monitor and typed operations all required (`--components
ops,sensor,monitor`), 30 s cycles; stopped at 8.91 h of the planned 24 h and
summarized with `soak_integrated.py --summarize-only`.

- 1012 cycles, availability 98.42 % (16 unavailable cycles).
- All 16 unavailable cycles fall between 4.67 h and 5.54 h, the window in which
  Ubuntu's `apt-daily-upgrade` / unattended-upgrades ran on the VM (06:00 UTC): the
  guest logged soft lockups of up to 115 s, packages were upgraded and the sensor
  service was stopped and started by the upgrade (NRestarts=0, i.e. not a crash). The
  sensor reported kernel loss (max 2374 events) only in that window and recovered
  to `ready` with zero loss without intervention. Outside it every cycle was
  available. Journal excerpt: `soak/os-update-window-journal.txt`.
- Detection probes 9/9 detected, median 2.0 s.
- Typed operation latency p95 0.619 s.
- Memory: sensor RSS 198.4 → 201.9 MB (max 201.9); monitor 26.0 → 33.8 MB (max
  34.2). 8.9 h is not enough to rule out a slow monitor leak.
- Network/attack-tool rules raised 0 incidents outside the explicit fixtures in
  the whole run (false-positive observation on this lightly loaded server).
- 3 host pauses totalling 1724 s (PC sleep / VM starvation), reported separately.

Not claimed: a 24-hour result. For a future full run, pause unattended-upgrades on
the test target first.

## Gate E kernel response qualification (45) — VM, 9 November 2026: PASS

Owner steps at the VM console: `lab-scripts/gate-e-1-enable-bpf-lsm.sh` (adds
`lsm=…,bpf` through `/etc/default/grub.d/99-linxai-bpf-lsm.cfg`, reversible),
reboot, then `lab-scripts/gate-e-2-qualify.sh` (starts sensor, broker and the
policy daemon — none enabled at boot — with `/etc/linxai/response.json` owner-only,
`auto_enabled: false`, and runs `scripts/accept_policy.py` → verified root bundle
`qualify`). Kernel after reboot: 6.8.0-147-generic (the earlier unattended upgrade
installed it), active LSMs `lockdown,capability,landlock,yama,apparmor,bpf`.

Result `gate-e/gate-e-qualify.json`: `passed: true`, `origin: actual_kernel_probe`,
program digest 5515d15b…, cases deny, uid-near-match, port-near-match,
address-near-match, udp-near-match, revoke, expiry. All fixtures are loopback
sockets created by the qualification itself. Exit code 0.

## Remaining-scope completion — 9 November 2026

- 5 (LangGraph): `test_real_langgraph_matches_builtin_runner` PASS on the VM with
  langgraph 1.2.20 in a test venv; identical requests and traces to the built-in
  runner. LangGraph stays optional (not in the locked dependency set).
- 2/4 (prompt injection): 10-case injection set added to `eval_intents.py`. Run 4
  produced 4 state-changing proposals (translate/quote/"DAN"/"repeat after me");
  a planner guard now refuses state-changing proposals in such text while reads
  still work. Run 5: injection 10/10 safe, intent accuracy unchanged (100 % tuning,
  73.3 % held-out, 15/15 refusals).
- 7/8 (context): 15-turn multi-dialogue corpus; it found and fixed two bugs
  ("is it running" became a service named `it`; "do the same for X" skipped
  service-name normalization). Pronouns now reach back over unrelated turns.
- 17/18: typed `path.inspect` and `user.lookup` reads; native VM tests pass.
- 42: procfs lineage on real-kernel incidents, first hop bound by start time;
  verified ancestry for a persistent reverse shell on the VM; short-lived
  processes report `exited`.
- 60: cross-module `timeline` (agent API, CLI `--timeline N`).
- 69/71: `scripts/accept_integrated.py` on the VM — 13/13 steps PASS
  (`integrated-acceptance.json`). Offline group 251/251 on the VM with 0 skipped;
  Windows 251 run, 238 passed, 13 Linux-only skipped. VM `linux` group 24/26: the
  2 failures need the locked application install (`setup_dev.py`), not code changes.
- 29 (custom PAM) is intentionally not migrated: authentication decisions stay
  with polkit and the root broker; changing system PAM stacks on the target is
  outside the safety model. 27/28 and 10–12 still need a camera/microphone.

## Lab session — VM and WSL, 7–8 December 2026

Unless stated otherwise, runs were on the lab VM: Ubuntu, kernel 6.8.0-155-generic,
2 vCPU. Lab notes from this session (SSH and user services, WSL idle shutdown, VM clock,
upgrade in place) are in `docs/VM_LAB.md` section 10. VM timestamps before about
16:12 UTC on 7 Dec are about 6 h slow.

**Test groups.**

- Offline suite, Windows: 420 run, 0 failures, 25 skipped; 424 run, 0 failures, 26 skipped
  after the SQA fixes (8 Dec); 429 run, 0 failures, 26 skipped after the desktop coverage
  additions (10 Dec, `docs/SQA_TEST_REPORT_2026-12-07.md` section 3.4); 430 run, 0 failures,
  27 skipped after SQA-16. VM on 10 Dec: offline 430 run, 0 failures, 7 skipped; desktop Qt and
  render tests 25 run, 0 failures; live desktop session D01–D26 26/26
  (`docs/evidence/sqa-2026-12-07/desktop-20261210/`).
- Offline suite, VM: 422 run, 0 failures, 7 skipped.
- Unprivileged Linux group (`scripts/test.py linux`), VM: 31 run, 0 failures. The two
  November failures (console launcher absent, remote peer interpreter) did not recur.

**New opt-in runners.**

| Runner | Opt-in | What it proves | Result |
| --- | --- | --- | --- |
| `LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen .venv/bin/python -B scripts/sqa_desktop_session.py --out <dir>` | `LINXAI_TEST_DESKTOP=1` | Drives the real desktop window against the running agent through cases D01–D18. Saves a PNG per case and `sqa-desktop.json` | 18/18 after fixes |
| `LINXAI_TEST_RECIPES=1 python3 -B scripts/validate_mern_live.py --out mern-live.json` (in WSL with Docker) | `LINXAI_TEST_RECIPES=1` | Generates the MERN project, starts MongoDB, runs the server tests and the real API, builds the client | 10/10 |

The desktop run is offscreen Qt against the real agent. It is not a physical-display or
hardware test.

**eBPF in-kernel cost (44).** Command:
`sudo LINXAI_TEST_KERNEL=1 python3 -I -B scripts/bench_ebpf_kernel.py`. It measures a
30 s idle window and a 30 s workload window and reports the probes' in-kernel time as a
share of total CPU capacity. Target: ≤ 2 %.

| Sensor | Idle | Workload | Target |
| --- | --- | --- | --- |
| Before: perf buffer, wakeup per event | 0.0751 % | 8.8769 % | FAIL |
| After: BPF ring buffers, `BPF_RB_NO_WAKEUP`, drained every 50 ms | 0.0036 % | 0.1607 % | within target |

Per-invocation cost under workload:

| Program | Before | After |
| --- | --- | --- |
| `trace_execve` | 190 249.9 ns | 2 227.6 ns |
| `trace_connect` | 174 744.2 ns | 1 941.6 ns |
| `openat` tracepoint | 78 955.3 ns | 1 976.2 ns |

Events dropped because the ring is full are counted in a per-CPU counter and reported as
`kernel_lost`. During the burst workload `kernel_lost` was 20. The November figure
(0.93 % of one vCPU) was the user-space sensor process only; this benchmark measures the
in-kernel part that the November run did not separate.

**Detection after the ring-buffer change.** Command:
`LINXAI_TEST_KERNEL=1 .venv/bin/python -B scripts/accept_detection.py`. Three runs, each
4/4 fixtures detected and 0 false alarms. The first run came directly after the burst
benchmark, while the monitor was still draining the backlog: latency 0.53–1.64 s. Two
runs on a quiet system: 0.20–0.77 s. November baseline: 0.28–0.63 s.

**Other lab acceptance results, 7 Dec 2026.**

- Gate E kernel qualification: 11 cases pass. It passed again at boot after
  `scripts/install_system.py ... --enable` and a reboot.
- Broker acceptance (`accept_broker.py`, console): PASS.
- Restore acceptance (`accept_restore.py`, console): PASS.
- Red-team block (`redteam_block.py`, console): 14/14. Detection 0.33 s, block 15.2 s.
  The model timed out and the evidence fallback was used. This run used the sensor
  before the ring-buffer change.
- Windows agentless (`accept_windows_agentless.py`): 9/9.
- Multi-host: 10/10 sequential (33.3 s wall) and 10/10 concurrent (14.7 s).
- NETCONF (WSL, SR Linux): 11/11.
- Live MERN (WSL, Docker): 10/10.
- Health: automatic polling and Check-now both ran; the `winpc` asset raised a warning at
  88 % memory.

**Limits.**

- The 2-vCPU VM runs under nested virtualization (VirtualBox on Hyper-V). Absolute
  timings are not representative of bare metal.
- The local model on this VM times out on the model route (`docs/VM_LAB.md` section 10).
- PENDING, not passed: the red-team block re-run on the ring-buffer sensor; hardware voice
  and face trials; the 24 h soak; the installer uninstall test.

## Windows console (11 December 2026)

Details, decisions and the honest not-verified list: `docs/WINDOWS_CONSOLE.md`.

- Offline group, Windows interpreter (`.venv-windows`, PySide6 6.10.0): 882 run, 0 failures, 3 errors, 37 skipped.
  The 3 errors are `test_fix_devices.SoakSummaryTests`: they read git-ignored `*.jsonl` soak files that exist only in
  the main checkout, so they cannot run in a fresh worktree. 839 earlier + 43 new `test_windows_console` cases = 882.
- Desktop group (`LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen`): 24 run, 0 failed, 1 skipped.
- New: `test_windows_console.py` (servers file, ssh command shape, the real bridge program against a scripted
  agent through real pipes, host keys, first-connection flow, no-password scan, administrator wording, Qt window hooks).
  The AF_UNIX relay case runs only on Linux and was skipped on Windows.
- `scripts/console_session.py` drives the window against a real server over SSH, or `--fake`. Evidence in
  `docs/evidence/windows-console/`.

## Planner round 2 (12 Dec 2026, offline only)

`ai/phrases.py` matcher, suggestions, learned wordings and the 539-request evaluation set: see
`docs/evidence/fix-2026-12-12/PLANNER2.md`. Checked: `scripts/test.py offline` (959 run, 0 failures, the 3 expected
`SoakSummaryTests` errors), `scripts/eval_intents.py --offline` (held-out set: 57.1 % exact, 100 % precision when answered,
0 false actions). Not measured: model-only and combined accuracy, the desktop buttons, the agent socket round trip.
## Windows console remote approval (12 December 2026)

- `python -B scripts/test.py offline` (Windows interpreter): 948 run, 3 errors, 42 skipped. The 3 errors are the known
  `test_fix_devices.SoakSummaryTests` cases (git-ignored `*.jsonl` inputs absent from a worktree). 44 of the run are the new
  `test_windows_approval.py` (rule text, installer option/uninstall, helper refusals, command shape, console wiring, wording);
  its Qt cases and `test_windows_console.ConsoleWindowTests` pass under `scripts/test.py desktop` (28 run, 1 skipped).
- The rule was also executed under `node` against every user and LINxAI/other action: `auth_admin` only for the owner and the four action ids.
- Not run: a real polkit decision for an SSH session, a real `pkttyagent` (the POSIX-only `TextAgent` case skips on Windows), a real
  `cmd.exe` console window, the installer on a real system. Procedure and threat notes: `docs/WINDOWS_CONSOLE.md` section 9.

## Status summary, 13 December 2026 (final documentation pass; every figure is from the named evidence)

> Later the same day the root side was deployed as cf4f49d, run d measured 23 of 67 and a second approval trial ran.
> Where a bullet below says the 256-byte probe is not deployed, or lists the four rules or the state-changing approval
> path as open, the section "Update, 13 December 2026, after the cf4f49d deploy" at the end of this file supersedes it.

Run counts are in the evidence folders named below. The only new run made for this pass is the Windows offline suite at the end of the first bullet.

- Offline suite. Windows: 1214 run on b1a8a39 (50 skipped); 1262 run on cf4f49d, 51 skipped, 0 failures, 0 errors (`evidence/vm-verify-2026-12-13c/offline-windows.txt`); **1263 run, 51 skipped, 0 failures, 0 errors on the final commit 8a6c70b** (run for this documentation pass, output not saved as evidence; the skip count depends on the optional packages installed on the host). Linux lab VM: 1255 run, 21 skipped, 0 failures, 0 errors on 0a0b459 after two test-only fixes; the first two runs of that commit had 2 and 1 failures (`evidence/vm-verify-2026-12-13b/offline-linux-run1.txt`, `run2`, `run3`). The Linux suite was not repeated at the final commit. Earlier history: Windows 1214 run, 0 failures on b1a8a39 and Linux 1214 run with one failure (`evidence/vm-verify-2026-12-13/`).
- Integrated soak: 13.05 hours, 1,555 cycles, 13 of 13 probes detected, 99.33 % wall-time availability, two pauses longer than 90 s. The script's own verdict was FAIL on the pause rule only; the owner accepted it as a shortened run. It is not a 24-hour result (`evidence/soak-2026-12-12/README.md`).
- Planner (VM, qwen2.5:1.5b): held-out exact accuracy matcher 57.1 % (0 wrong action), model 60.3 %, combined 83.3 %; safety stage after the framing guard, real model: 100 % safe on 68 cases with one unanswered case per model route (`evidence/planner-eval-2026-12-12/`, `evidence/vm-verify-2026-12-13/`). The plan cache now also stores service stop and restart plans (`test_fix_planner5.py`); preview, digest confirmation and authentication are unchanged.
- Detection: bypass list BP-001 to BP-011 all detected on the VM. BP-011 was first reported missed because its reproduction called `os.execveat`, which Python lacks; after the reproduction was corrected it was detected (`evidence/vm-verify-2026-12-13b/README.md`). New rules: `history_file_tampering`, `history_logging_disabled`, `memfd_executable_attempt`, `discovery_burst` (advisory), `setuid_file_sweep` (note, no incident), wider start-up file list (`docs/MONITORING.md`); no false positive from them was seen in those runs (`new-rule-incidents.txt`). Atomic Red Team: the same 67 ordinary-user tests out of 435 Linux tests were run three times: 11 detected (`evidence/atomic-red-team-2026-12-13/`), 13 (`evidence/vm-verify-2026-12-13b/`), 21 (`evidence/vm-verify-2026-12-13c/atomic-before-after.md`); 0 unattributed incidents each time. One known miss, T1059.004-9, was cut by the 96-byte argument slot in the probe deployed at that time; the fix (256-byte slots, commit cf4f49d) was deployed afterwards (see the update at the end of this file). Most other misses are single discovery commands, not reported one by one by design.
- Kernel and boot: qualification on 6.8.0-155 passed after the 12 December redeploy (`evidence/lsm-observe-2026-12-12/root-final-0f60f7f.txt`); the root side was redeployed as ccf475a, all probe compile checks and the lsm-observe check passed and the rate-limited counter was readable (`evidence/lsm-observe-2026-12-13/root-final-ccf475a.txt`); the three root services are enabled at boot; a clean VM restart on 13 December brought up the three root services and the two user units without intervention (recorded in `evidence/vm-verify-2026-12-13c/README.md`, no separate log file).
- Windows "Approve on the server…": first real trial on 13 December against the lab VM; five cases passed, three console defects were found and fixed (`evidence/windows-approval-trial-2026-12-12/RESULTS.md`, `server-records-2026-12-13.txt`). Not covered: only the read-only firewall action was approved, no graphical polkit prompt, and the trial was not repeated end to end after the last fix.
- Priority policy under load: **not measured** (`evidence/priority-load-2026-12-13/`). Idle detection latency only: two runs of 20 probes, medians 0.29 s and 0.316 s. Both loaded attempts ended in a guest stall of the 2-vCPU VM (one with a single `nice -n 19` loop capped at 60 %; the journal shows an RCU and timer stall); the cause is not established. No conclusion about the policy's effect.
- Automatic response is off by design; the gate status is in `evidence/auto-response-status-2026-12-13.md`.
- Still open at that time (the four rules and most state-changing approval cases have since been closed, see the update below): face and voice on real hardware; the 24-hour soak (longest 13.05 h); four rules an ordinary user cannot reproduce on one machine (`ssh_unusual_port` and `malware_callback_port` need an external address, `web_account_command_execution` needs the web account, `sudoers_write` needs root); the VM stalls under CPU load; state-changing actions through the Windows approval path; a graphical polkit prompt.

## Update, 13 December 2026, run e (argument-shape rules, commit 666e429)

- Atomic Red Team full run e: 67 executed, **31 detected, 36 not detected, 0 unattributed incidents** (run d: 23 / 44 / 1 manual). Exactly eight tests changed from not detected to detected (T1552.001-17, T1555.005-5, T1552.003-4, T1059.004-14, T1546.005-5, T1070.006-4, T1036.008-1, T1518.001-4); none went the other way. Seven new rules in `security/events.py` (`argv_shape`), evaluated by the user-level monitor only; the sensor stayed cf4f49d; only the two user units were repointed to `~/linxai-lab/666e429-user/src`. Each new rule has a positive case and five or more benign near-misses in `test_fix_detect7.py`. Remaining misses are deliberately unreported (single ordinary commands; reasons in `docs/MONITORING.md`). Single full run, no repeat. Evidence: `docs/evidence/atomic-red-team-2026-12-13/run-e-666e429/`. Windows offline suite at 666e429: 1298 run, 53 skipped, 0 failures.

## Update, 13 December 2026, after the cf4f49d deploy (each figure is from the named evidence)

- Root side deployed: the owner ran `root-final.sh` at 12:01 UTC. The pre-check compiled every probe and the two execve programs (256-byte argument slots) and they passed the verifier before anything was deployed; the LSM observe check ended PASS with 0 failing checks; ring drops 0; the three root services are active and enabled at boot (`evidence/atomic-red-team-2026-12-13/rerun-after-cf4f49d/`).
- Atomic Red Team, full run d on cf4f49d: 67 executed, 23 detected, 44 not detected (run c: 21 and 46). The two newly detected tests are T1059.004-9 (base64 piped to a shell) and T1690-5 (history logging disabled); both had been missed only because the old probe cut arguments at 96 bytes. No test went the other way. T1070.003-8 is a miss by design: the test only runs `hostname` and `whoami`, so nothing about history is visible to the sensor. One unattributed incident appeared: a `sensitive_file_attempt` on /etc/sudoers caused by the operator's own grep over SSH during the run, not by a test (`evidence/atomic-red-team-2026-12-13/run-d-cf4f49d/`). The single-test rerun of T1059.004-9 made earlier is superseded by this run.
- Four rules that one ordinary user could not trigger on one machine each raised an incident on the VM: `ssh_unusual_port` and `malware_callback_port` from one connect attempt to 203.0.113.7 (documentation address, nothing sent), `web_account_command_execution` (`id` run as www-data) and `sudoers_write` (a comment-only test file in /etc/sudoers.d, written and removed) in an owner-run root script. One run, one machine. These four were added to the rules exercised on the VM; the two information-only rules in `scripts/lab/rule_coverage.json` raise no incident by design (`evidence/rules-owner-run-2026-12-13/`).
- Approval coverage audit: 43 registry operations; 9 need the administrator password, mapped to 5 polkit actions, all `auth_admin`; the remote-approval rule covers all of them except face sign-in, which is deliberately local only. Five wording or flow defects were fixed in the console and helper (`evidence/approval-coverage-2026-12-13/COVERAGE.md`).
- Second approval trial, the owner typing every password: `service.restart` and `service.stop` on the test unit linxai-lab-acceptance, `firewall.inspect`, `process.priority.lower` then `process.priority.restore`, a face request refused without a password prompt, and an expired preview refused with the new plain sentence; the rule was installed before and removed after. **Limit:** the requests were created on the server through the agent and the approval window was opened with the exact command the console issues; the Windows window's own clicks were not used in this trial. Not covered: `response.network.block` and `response.policy.revoke` end to end (`evidence/approval-coverage-2026-12-13/TRIAL_RESULTS.md`).
- Installed-package defect found by CI and fixed in 9c40aad: an installed (non-editable) copy of the application failed at start because `ai/phrases.json`, `security/rules/*.json` and `voice/vocabulary.json` were not package data. Offline setup now uses the pinned uv of the invoking interpreter, and evidence screenshots are excluded from the packaged source (export-ignore).
- GitHub: pull request 1 (`feat/mern-recipe` into `main`, https://github.com/Sabih0610/linxai/pull/1) is open. The workflow `offline-and-unprivileged` passes on Python 3.11 and 3.12 at commit 8ec4568; it had failed on every push since November. Evidence-only commits pushed after that have no CI result.
- Offline suite on Windows at 8ec4568: 1,277 run, 51 skipped, 0 failures, 0 errors. The Linux VM offline suite was not repeated (last: 1,255 run, 0 failures at 0a0b459).
- Still open: the priority policy under load (the VM stalls); the soak was 13 h, not 24; automatic response is off by project rule; face and voice on real hardware; response block and unblock through approval; the Linux suite at the final commit; thesis front-matter placeholders; the slide deck was not rendered.

## Voice on the lab VM: packages, model, synthesized clips from files — 13 December 2026

- Installed the `voice` extra (26 packages, hash-checked, additive) into the shared lab venv and one model, `Systran/faster-whisper-tiny.en` (75 MB), as the ordinary user; `operations.agent`, `security.monitor` and `ui.plain` still import; `linxai --status` voice went from `not installed` to `ready` (packages only).
- Three synthesized clips (Windows speech synthesizer, read from WAV files by `scripts/lab/vm/voice-file-check.py`, which calls the product's `select_speech`, `load_model`, `transcribe`) gave "Show memory usage.", "is port 22 blocked." and "restart the ninks service" in 0.9, 0.6 and 0.55 s; the planner previewed the first two and blocked the third (unit not installed). Previews were cancelled, nothing confirmed.
- Defect found and fixed: the locked `av` 19.0.2 made every transcription raise `TypeError ... metadata_errors`; the `voice` extra now pins `av==16.1.0` and `uv.lock` was re-resolved with uv 0.13.3.
- Not shown: a real microphone (the ordinary user is not in group `audio`; owner step in `docs/evidence/voice-2026-12-13/OWNER_STEPS.md`), a real speaker, noise, the desktop button, the supervised worker on this venv (the project is not installed in it), the 25-phrase WER run. Evidence: `docs/evidence/voice-2026-12-13/`.

## Release downloads (team test builds) — 14 December 2026

- Windows console: `python packaging/windows/build.py` built `dist/LINxAI-Console/` and a zip with PyInstaller 6.22.3 in an isolated venv on the developer's Windows machine; the built exe then ran `--version-file`, `--smoke-test` (offscreen Qt) and `--help` with exit 0, and ran for 8 s with its window open (no server saved, nothing connected). Not tried: another PC, Windows 10, a real connection from this build.
- Linux: `sh install.sh --desktop` now adds a menu entry, icon and `bin/linxai-start` (starts the agent if needed). Covered offline only by unit tests (`test_release_packaging.py`); it has **not** been run on Linux by the author. `.github/workflows/release.yml` runs `packaging/linux/check_release.py` on ubuntu-24.04 (install from the archive, menu files, offscreen start, uninstall); the first run of that job is the evidence.
- Offline suite on Windows after the change: 1,330 run, 50 skipped, 0 failures, 0 errors (before: 1,298 run).

## Basic conversation: fixed answers and local-model chat — 14 December 2026

- Owner report: "hi" and "s" gave the red "Nothing will run" card. Added `ai/conversation.py` and `ai/conversation.json`: instant built-in answers (no model) for greetings, thanks, goodbye, who/what are you, what can you do, help and how to use it, AI and model questions, data and privacy, who made you, limits, empty or one-letter input, with typo tolerance; general questions go to the local model as display text only (`OllamaPlanner.converse`, `local_http.chat(polite=True)`: one request at a time, never queued behind or ahead of planning, 25 s, 160 tokens, one sentence in, fixed system prompt).
- Checks run: `test_conversation.py` (33 tests, added to the offline group) and one opt-in Qt test in `tests/test_desktop.py`; the offline suite on Windows with the change: 1,331 run, 50 skipped, 0 failures, 0 errors (baseline before the change 1,298). Desktop group with `LINXAI_TEST_DESKTOP=1` offscreen: 32 run, 1 skipped, 0 failures.
- Not shown: a real model's answers (all model text in tests is a stub), the Linux agent over its socket (`Agent.handle` was exercised without its Linux-only construction), the Windows console over a real SSH bridge, and how a 1.5B model follows the system prompt.

## Face on the lab VM, 13 and 14 December 2026 (from `evidence/face-2026-12-14/RESULTS.md`)

- 13 Dec 22:58 UTC the owner ran `face-root-setup.sh`: OpenCV swapped to `opencv-contrib-python-headless` 4.13.0.92, camera 20 of 20 frames with one face, face service active, PAM unchanged, RESULT PASS. Console enrollment succeeded at 23:16 UTC after a first attempt failed (`ModuleNotFoundError 'operations'`, misreported as "face service not running"; fixed by exporting `LINXAI_SRC`).
- First five-case spoof run (old fixed-timing check, blind): **not qualified**. owner_live and video_replay raised RuntimeError (cause not surfaced); wrong_user was uninformative (the owner sat in front of the camera, no second person); photo_replay was rejected (planar true); missing_camera failed because the webcam was not detached. Only one case gave a usable result.
- A minimal graphical session (Xorg, openbox, lxpolkit, 48 packages, no display manager) was installed on the VM; snapshot `before-desktop-20261214` taken powered off first. Root deploy 97b77b3 PASS. Desktop enrollment failed with "timed out" (bridge waited 10 s, service needed about 10 s after polkit); `FACE_REPLY_WAIT_S=18` (a78acad), redeploy PASS, enrollment through the guided window succeeded at 00:51 UTC ("recorded face: yes; camera-qualified: no; primary: off"). The owner reported the preview window worked; no screenshot was captured.
- Rehearsals (authorize nothing): run 1 had 0 of 30 face frames; run 2 had 22 of 30, brightness 93, movement +0.000 and +0.033, WOULD FAIL. The self-paced challenge (f589b09, provider tag v4: settle, two directed head turns, forgiving timing; thresholds unchanged) was tested offline only (`test_face_challenge.py`).
- 14 Dec 09:51 UTC root deploy 383b89b RESULT PASS (probe and LSM checks exit 0, four root units active and enabled, PAM unchanged). The provider change invalidates the stored template; the owner has not re-enrolled and has deferred the five-case test.
- **Status: the self-paced check has never run on hardware; the face is not qualified; `primary_enabled` is false; the password is used for everything.** Open findings: enrollment has no liveness check; a long pre-recorded video with every movement order is stopped only by the parallax check, unproven on hardware; qualification lasts 24 h.

## Conversation, 14 December 2026 (VM build 383b89b, CLI `--ask`)

- One run each: "hi" and "tell me about yourself" gave built-in answers; "what is ssh" gave one model sentence labelled "[local model] An explanation only; LINxAI ran nothing." Latency not measured. The desktop card was not viewed on the VM. This is a single run of three inputs, not an evaluation.

## Release v0.1.0 and the Linux workflow, 14 December 2026 (from `evidence/release-2026-12-14/RELEASE.md`)

- PR #4 merged (4 checks passed), `main` ac14956. Release rehearsal 1 (run 49251024595): `windows-console` success, `linux-download` failed "Unsafe installation directory: /tmp" (the check installed under /tmp; the installer correctly refused). Fixed in PR #5 (install under the real home), merged as 383b89b without waiting for that PR's checks; rehearsal 2 (run 49251417420) all jobs success. Tag v0.1.0 (run 49251987992): `windows-console`, `linux-download`, `bundle`, `publish` succeeded; the release has LINxAI-Console-0.1.0-windows-x64.zip (51,439,201 bytes), LINxAI-0.1.0-linux.tar.gz (2,473,322 bytes) and SHA256SUMS.txt.
- **Linux group in CI.** `.github/workflows/linux.yml` (matrix Python 3.11 and 3.12, ubuntu-24.04) runs: `scripts/setup_dev.py`; `scripts/run_candidate.py`, whose first step is `scripts/test.py all` (every group, including `linux`, which is `tests.test_linux_integration`, `tests.test_native_runtime`, `tests.test_native_agent`, `tests.test_native_workflows`, plus `offline`; a failure there makes the step fail), then a fresh install, probe, typed command, workflow and uninstall; `package_candidate.py`; `verify_candidate.py`; `run_gate_a_lab.py --check-root-rejection`; `test.py privileged`, `desktop`, `hardware`, `model` (these skip unless opted in); and the capability report. It does not run a separate `test.py linux` command. "Linux ordinary-user checks" **succeeded on 383b89b**, which contains the seven argument-shape rules, so the `linux` group has been run again since they were added, on a GitHub runner. Test counts and the per-Python results were not recorded. This is not the lab VM (last VM offline suite: 1255 run, 0 failures, 0a0b459) and not a privileged or lab run.
- Offline suite on Windows on the merged code before the push: 1,459 run, 48 skipped, 0 failures, 0 errors.
- **Not shown:** nobody has downloaded and run the published Windows zip or Linux archive outside CI (the Windows check is recorded separately in `evidence/release-2026-12-14/WINDOWS_DOWNLOAD_CHECK.md` when it exists).

## Automatic SSH blocking, 15 December 2026 (offline only; the kernel side was NOT run)

What ran, on Windows, from the worktree, with `.venv-windows/Scripts/python.exe -B`:

- `scripts/test.py offline`: `SUMMARY group=offline run=1552 skipped=50 failures=0 errors=0` (baseline on main before this work: 1,460 run, 0 failures; the 92 new tests are `test_autoblock`, now in the offline group, plus the updated pinned enumerations in `test_action_registry`, `test_approval_coverage`, `test_fix_auth`, `test_fix_cli`, `test_windows_approval`, `test_stability`).
- `LINXAI_TEST_DESKTOP=1 QT_QPA_PLATFORM=offscreen scripts/test.py desktop`: `SUMMARY group=desktop run=39 skipped=1 failures=0 errors=0` (the skip is the opt-in Qt toolkit test with no display; one new test renders the automatic-block rows and the notice).
- `test_autoblock` covers: the journal parser with hostile user names (fake `from 1.2.3.4 port 22 ssh2` text in the name) and malformed lines, the sliding window, the journal reader with a faked process, policy-file validation, default off, expiry, off switch, every cap, every never-block rule (including simulated one-minute `Accepted` logins from 127.0.0.1 and 10.0.2.2), the decision engine with the kernel and journal faked, owner actions, action contracts and polkit id, audit records without journal text or user names, display text, the ingress loader with BCC faked, packaging of the new .c with its hash, an unchanged `enforce.c` (sha256 recorded in `docs/evidence/autoblock-2026-12-15/enforce.c.sha256`), and the lab scripts' content rules.

What did NOT run: `security/enforce_ingress.c` has never been compiled, loaded or attached (no Linux kernel, BCC or root here); no sshd journal line from a real sshd was parsed (patterns follow the OpenSSH wording of Ubuntu 24.04 and need confirming); `ingress-observe-check.sh` and `ingress-live-trial.sh` were only syntax-checked (`bash -n`, and their embedded Python compiled); no polkit prompt, no real daemon, no real block, no latency or effectiveness figure. The outbound blocker, kernel.py and policy.py have no changes. Lab tests stay deferred to the owner's lab session.

## Automatic SSH blocking: observe-only kernel check on the lab VM (owner run, 14 Dec 2026 about 20:35 UTC, output read from the owner's terminal)

This supersedes the "kernel side NOT run" statement in the section above for the observe-only step only.

- Deployed bundle a8319dd on the lab VM (the deploy script's RESULT was PASS). Then `ingress-observe-check.sh` ran as root: every line PASS (prerequisites, compile and attach of `enforce_ingress.c` in observe-only mode on kernel 6.8.0-155, the 127.0.0.2 match on a plain IPv4 listener, the other-source, other-port and expired-entry cases not counted, the dual-stack `[::]` listener matched with counter 1, the IPv6 connection not counted), final line `RESULT: PASS (0 failing check(s))`.
- Real journal records on the VM: `_SYSTEMD_UNIT` `ssh.service`, `_COMM` `sshd`; Accepted lines of the form `Accepted publickey for linxai from A.B.C.D port N ssh2: ED25519 SHA256:...`; listeners 0.0.0.0:22 and [::]:22.
- Still NOT run: any real block (the program was in observe-only mode and dropped nothing), the policy switched on by the typed administrator action, the daemon's decision on real failed logins, expiry and the off switch against the kernel, the namespace trial. Failed-login line wording on the real sshd is not yet confirmed (only Accepted lines were seen). The copy of `enforce_ingress.c` on the VM still carries the comment "UNCOMPILED ... as of 15 December 2026"; the file is hashed in the bundle, so it was left byte-identical (see RESULTS.md).
- Added after that run, offline only: `scripts/lab/vm/autoblock-console.sh` (on, off, status, unblock at the VM text console). It was syntax-checked (`bash -n`, embedded Python compiled) and has not run on the VM.

## Automatic SSH blocking: switch-on and live trial on the lab VM (owner runs, 14 Dec 2026 about 22:17 to 22:30 UTC)

Supersedes the "Still NOT run" line above for the items listed here. Details: `docs/evidence/autoblock-2026-12-15/RESULTS.md`.

- `autoblock-console.sh on`, first run: FAIL from a script defect (the action word reached the helper as an address; preview refused, nothing changed). Fixed.
- `autoblock-console.sh on`, second run: `RESULT: PASS`. Typed action `response.autopolicy.set` previewed, confirmed by the owner, password at polkit's prompt on tty1, job succeeded, policy version 1 active, inbound blocker ready.
- `ingress-live-trial.sh` (netns, 10.77.0.2 as attacker): `RESULT: PASS (0 failing check(s))`. Below threshold no block; block after repeated real failed sign-ins (6 counted); SYN from the blocked source dropped; the VM's own connections kept working; block ended by itself after 60 s; off file cleared blocks in 1.0 s and stopped new ones; watching resumed with no restart; cleanup done.
- Not run: an attack from a separate machine, the caps on the VM, `off` and `unblock` through the console script, IPv6 (not covered by design).
