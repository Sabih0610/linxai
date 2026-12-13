# LEGACY package notes (CP-1, CP-2, CP-12), 11 December 2026

Everything was done on the Windows working tree with doubles. No VM, no WSL, no real command,
no state-changing git. New tests: `test_fix_legacy.py` (28 tests; 27 failed before the fix, the
28th pins the builder output for valid input and passed before and after).

## Defects

| ID | Status | Files and functions changed | Proof | Still open |
|---|---|---|---|---|
| CP-1 | FIXED, tested (doubles only; not run end to end on Linux) | `main.py`: `_run_root_command`, `_service_is_active`, `_rollback_nginx_dropin`, `_command_output`, `_command_failure` deleted; `_configure_nginx_port` and the systemd branch of `_stop_port_owner` now run nothing and return a refusal; new `_admin_refusal`; `process()` refuses root-needing plans before any dialogue, CIE or execution (outcome `refused`); the `getpass` + `sudo -S -v` block is deleted; `_run_suggested_command` refuses privileged suggestions. `executor/controller.py`: new `privileged_refusal`, `_argv_needs_root`, `PRIVILEGED_INTENTS`; `_build_command` (sudo prefix), `_authenticate_sudo` (face/password fallback) and the dead face block deleted. `executor/failure_advisor.py`: `_permission_denied`, `_missing_tool` no longer offer `sudo ...` / `apt install`. `executor/task_planner.py`: `_apt_install` holds no sudo. | `test_fix_legacy.LegacyTerminalHasNoRouteToRoot` (6), `LegacyControllerNeverEscalates` (6); `test_safety_regressions.ExecutionTests`, `PipelineGateTests` | The port/nginx dialogue code in `main.py` (about lines 487 to 1820) is now unreachable from `process()`; its sinks are safe. `_run_env_setup_retired` is also unreachable. Both could be deleted; I left them (large deletion, lead's call). The in-process eBPF branch under `os.geteuid() == 0` is dead because `main()` refuses root. |
| CP-2 | FIXED, tested | `executor/command_builder.py`: `_extract_roots` / `_build_file_find` refuse roots that are options or find operators; `_clean_service_target` validates a unit name; `_package_targets` validates package names; `_build_file_create` refuses a path starting with `-`; new `steps(command)` gives the shell-free form. `executor/controller.py`: `_run_subprocess` rewritten, new `_run_argv` (list, `stdin=DEVNULL`, no `shell`) and `_run_file_step` (in-process mkdir/touch/exclusive create); text that would need a shell is refused. `system/destructive_guard.py`: new `_check_find` (`-delete`, `-exec`, `-ok`, `-fprint*`, `-fls`). `main.py:_env_probe`: argument list. | `test_fix_legacy.BuilderRefusesOptionLikeSlots` (4), `ControllerRunsArgumentListsOnly` (7) | No `shell=True` is left in my files. `FORBIDDEN_COMMANDS` is still a substring match (old quirk, blocks a search for a file called `halt.txt`); not touched. |
| CP-12 | FIXED, tested (repository side); packaging half belongs to PACKAGING | `vps/manager.py`: `RejectPolicy` + `load_system_host_keys` instead of `AutoAddPolicy`; `sudo=True` is refused; `sudo -n bash -lc` removed. `systemd/linxai-core.service`, `systemd/linxai-ebpf.service`: retired stubs (`ExecStart=/bin/false`, impossible `ConditionPathExists`, no `[Install]`, no `User=`). `modules/install-*.sh`: print the supported path and `exit 1`. `config/servers.yaml`: `servers: {}`. `resources/monitor.py`: `ResourceManager(auto_renice=False)` default, observe only. | `test_fix_legacy.LegacyLeftoversAreInert` (5) | `VPSManager` still runs a raw `bash -lc <command>` on a known host as the ordinary remote user; it has no importer. `config/settings.json` untouched (nothing reads it; its hash is recorded in `docs/ENVIRONMENT_BASELINE.md`). |

Behaviour changes a user of the legacy terminal will notice:

- "restart nginx", "install htop", "start nginx on port 8080" and anything flagged `requires_sudo`
  now print one sentence that names `linxai --ask '<the request>'`; nothing is asked and nothing runs.
- File creation never overwrites an existing file (`~/.bashrc` case from the audit); a plain
  "create file" on an existing file only updates its time, as `touch` did.
- The legacy resource monitor shows CPU and memory but no longer lowers priorities by itself.

Names other packages import are unchanged: `executor.command_builder.SERVICE_ALIASES`, `build`
(same text for valid input, checked with `classify_fast`), `executor.face_auth.*` (file not
edited), `vps.server_types.VPSServer` (file not edited).

Existing tests edited in `test_safety_regressions.py` (each asserted the old behaviour or would
have become vacuous): `test_failure_reports_rollback_not_executed` (now an unprivileged plan),
`test_legacy_controller_never_runs_privileged_commands` (no `_authenticate_sudo` to patch; also
asserts refusal with `requires_sudo=False`), `test_subprocess_uses_thread_safe_session_option`
(asserts a list and no shell), `test_retry_cannot_execute_with_missing_or_invalid_decision` (now
proves the decision gate with an unprivileged retry), plus new `test_privileged_retry_is_refused_before_validation`.

## `grep -n "sudo\|getpass" main.py executor/*.py`: every remaining hit

- `main.py:4, 1834, 2776, 2829`: comments that say the code was removed.
- `main.py:176, 219`: process name `sudo` and path `/etc/sudoers` in the old in-process eBPF alert filter (data, not execution).
- `main.py:729, 748, 2024, 2664`: `"requires_sudo": False` in plan dictionaries.
- `main.py:996, 1042, 1469, 1510`: plans marked `requires_sudo = True` in the unreachable port dialogue; the mark makes the controller refuse them.
- `main.py:2608, 2779`: the flag is read as a reason to refuse.
- `main.py:3109`: the message that refuses to start as root.
- `executor/command_builder.py:73`: comment. `:79-83`: reads the `SUDO_USER` environment variable to find the home directory; executes nothing.
- `executor/controller.py:63-74, 98-100, 434-444`: the refusal list (`ESCALATION_TOOLS`, `SUDO_WORD`) and comments. `:341, 423, 498-514`: result field and docstrings.
- `executor/face_auth.py:323-324`: comment on the retired PAM socket.
- `executor/failure_advisor.py:188`: strips a leading `sudo` token when parsing a failed command.
- `executor/result.py:29-30, 43, 85, 89`: field names and docstrings of the result record.
- `getpass`: one hit, the comment at `main.py:2829`.

## Verify on the VM after the soak

Run as the ordinary user, from the repository root.

1. `.venv/bin/python -B -m unittest test_fix_legacy test_safety_regressions -v`
   Expected: 74 tests, OK (on Linux `os.setsid` exists, so the session option is exercised for real).
2. `.venv/bin/python -B main.py --no-ebpf --no-resource --command "show memory usage"`
   Expected: `free -h` figures and last line `success`. Needs Ollama only if the fast path misses.
3. `.venv/bin/python -B main.py --no-ebpf --no-resource --command "restart nginx"`
   Expected: `[needs administrator]` sentence naming `linxai --ask 'restart nginx'`, last line `refused`, no password prompt, and `sudo journalctl _COMM=sudo --since -1min` shows no sudo call from it.
4. `.venv/bin/python -B main.py --no-ebpf --no-resource --command "find hosts in /etc"`
   Expected: a result or "no results", never a password prompt (UNVERIFIED here: real `find` argument list).
5. `systemd-analyze verify systemd/linxai-core.service systemd/linxai-ebpf.service`
   Expected: no error; neither file is installed anywhere.

UNVERIFIED on this PC: real launches of `find`, `top`, `ss`, `systemctl status`, `cat /sys/class/net/*/address` through the new list path (tested with a fake `Popen` only); `paramiko.RejectPolicy` against a real host (tested with a fake module).

## Needed from other owners

- PACKAGING (`pyproject.toml:35, 38`): the packaging half of CP-1 / CP-12 (stop shipping `main`, `cie`, `logger`, `resources`, `system`, `vps.manager`, and the parts of `executor` not needed). Note for that work: `executor/command_builder.py` imports only `ui.safe_paths` and the standard library; `executor/controller.py` now imports `steps` from it and `system.destructive_guard`.
- Lead (`scripts/test.py`): register `test_fix_legacy` in the `offline` group.
- PLANNER, for information only: `build()` now returns `""` for a service target that is not a valid unit name, for package tokens that are options or paths, for a create path starting with `-`, and for find roots that are options.

## Documentation to update

- `docs/INSTALLATION.md` (about line 102) and `docs/OPERATIONS_SERVICE.md:41-44`: "The legacy terminal (`python3 main.py`) is unprivileged only. It never adds sudo and never reads a password; service, package and system-file changes are refused with a pointer to `linxai --ask`. It starts fixed argument lists, never a shell, and does not overwrite existing files."
- `docs/VM_LAB.md:252`: the repository files `systemd/linxai-core.service` and `systemd/linxai-ebpf.service` are now retired stubs that start nothing (no `User=ubuntu`).
- `docs/DEVELOPMENT_ENVIRONMENT.md:139`: `modules/install-*.sh` now only print the supported path and exit 1.
- `docs/SDS.md:114` / `docs/generate_docs.py:290`: `config/servers.yaml` is an empty retired example; the legacy VPS manager rejects unknown host keys and has no remote sudo.
- `docs/ACTION_CONTRACTS.md:184` ("The original CLI, CIE and `ExecutionController` are unchanged") is no longer true.
- Audit table: CP-1, CP-2, CP-12 rows can cite `test_fix_legacy.py`.

## Last test commands

- `python.exe -B -m unittest test_safety_regressions test_fix_legacy` : `Ran 74 tests ... OK`
- `python.exe -B scripts/test.py offline` (run once): `SUMMARY group=offline run=431 skipped=27 failures=1 errors=2`.
  The three are not mine and are in files another package is editing: `test_local_http.ModelTransportTests.test_absolute_deadline_prevents_drip_feed_extension` (error), `test_local_http...test_fixed_loopback_no_proxy_and_bounded_json` (fail), `test_stability.BoundedInputTests.test_model_request_drops_oldest_history_to_stay_under_the_cap` (error). `test_fix_legacy` is not in that group yet.
