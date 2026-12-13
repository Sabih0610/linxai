# PACKAGING fix notes, 11 December 2026

Everything was tested on the Windows tree only, against a temporary root or temporary home with
stand-ins for `systemctl`. No installer was run against a real system. Nothing was built,
downloaded or installed. Originals of every file I touched are in
`C:\Users\Sabih\AppData\Local\Temp\claude\s\765538211710\scratchpad\fix\packaging_orig\`
(`scripts/install_system.py` and `test_root_components.py` are untracked, so the snapshot ref has no
copy of them; diff against that folder).

## Defects

| ID | Status | Files and functions | Test (all in `test_fix_packaging.py` unless named) | Still open |
|---|---|---|---|---|
| RC-3 / CP-5 | FIXED, tested (temporary root) | `scripts/install_system.py`: `Installer.install` now validates everything first, writes the record with `state: "incomplete"` before the first change (`_save`), does the work in `_apply`, then marks it `installed`. A first install that fails is removed again (`_remove`, shared with `uninstall`) and says so; a failed upgrade keeps the incomplete record and says "rerun install, or uninstall". `status` shows `installed: false, state: "incomplete"`. Log event `install_failed` with `rolled_back`. | `test_first_install_that_fails_part_way_is_rolled_back`, `test_record_is_written_before_the_first_change_so_an_interrupted_install_can_be_removed` (Ctrl-C mid-install), `test_failed_upgrade_keeps_a_record_that_uninstall_and_a_second_install_accept`, `test_refusals_happen_before_anything_is_written`. Run against the original installer: 10 failures, 1 error. | A failed upgrade is not rolled back to the previous code (the old tree is not kept). Units are `Type=simple`, so `systemctl start` succeeds even if the daemon dies a moment later (missing BCC is caught earlier by `prerequisites`); the installer does not wait and re-check. A first-install rollback also removes `linxai-*` unit files or a trusted tree that an unrecorded manual deployment had put there. Never run on a real host. |
| RC-4 | FIXED, tested | `Installer.install`: after start/enable it asks `systemctl is-enabled` per unit and records `enabled_units`; `enabled` is true only when all are. `main` prints which units are not enabled. `status` adds `enabled_units`. | `test_enabled_state_is_what_systemd_reports_not_the_last_command_line` | None. |
| CP-7 | FIXED, tested | `Installer._remove`, `uninstall`: removes `/etc/linxai` when empty (always), and with `--purge` also the install log and `/var/lib/linxai-install`. A directory that still holds the owner's files stays and `main` says so. | `test_purge_leaves_no_file_and_no_linxai_directory`, `test_uninstall_without_purge_keeps_state_and_log_and_never_removes_the_owners_files` | With `--purge` the "uninstalled" event is no longer logged (the log is deleted); it is printed only. |
| CP-11 | FIXED, tested | `parse_service` now mirrors `operations.registry.normalize_service` (same pattern, aliases, length, unit-type suffixes) and refuses LINxAI's units plus `polkit.service` and `dbus.service` (AUTH asked for this; the set equals `operations.broker.PROTECTED_UNITS` today). **New finding in the same class:** the broker refuses to start with 0 or more than 32 services, while the installer wrote `services: []` by default and allowed 64. `install` now requires 1 to 32 `--service` units when it first writes `broker.json` and removes duplicates. | `test_installer_accepts_only_service_names_the_broker_accepts` (compares against the real `normalize_service` and `Broker`), `test_installer_never_writes_a_broker_configuration_the_broker_refuses`; `test_root_components.py` updated (three installs now pass a service; bad-name list extended). | The rule is duplicated because the installer runs as `python3 -I` and cannot import the registry; the test is the drift guard. It is one-directional: installer-accepted implies broker-accepted. **Lead decision:** `--service` is now mandatory on a first install. If you would rather have a broker with no managed services, AUTH must allow an empty list in `Broker.__init__` and `MIN_SERVICES` becomes 0. |
| RC-7 / CP-6 | FIXED, tested with doubles; UNVERIFIED on Linux | `scripts/install_app.py`: new `--user-services` and `--workspace PATH`. `integration_plan` builds `linxai-agent.service` and `linxai-monitor.service` from the `deployment/` templates with the real prefix in a quoted `ExecStart`, plus `linxai.desktop` when `--desktop` is given; refuses unsafe path characters and existing files before the prefix is created. `apply_integration` records the files (with hashes) in the receipt first, writes them, runs `systemctl --user daemon-reload` and `enable --now`, and prints the `loginctl enable-linger <user>` command without running it. `remove_integration` (called by `uninstall`) disables the units and deletes only recorded files that are unchanged. `main` returns 3 when the app installed but the units could not be enabled. `install.sh` comment updated. | `UserServiceTests` (13 tests; one is POSIX-only and skipped here) | Never run against a real `systemctl --user`. Admin password prompts for a service-started agent are untested (the installer prints that). Directories it creates (`~/.config/systemd/user`) are not removed on uninstall. With a running monitor, writing the units raises a `persistence_write_attempt` incident for the installer itself; that is correct detection, but should be documented. Lingering stays the owner's step, so on a machine where nobody logs in, detection still does not start at boot. |
| CA-04 | FIXED, tested; real versions UNVERIFIED | New `requirements/devices-os.json` declares `ncclient`, `pymodbus`, `paho.mqtt.client` with apt packages `python3-ncclient`, `python3-pymodbus`, `python3-paho-mqtt`. `install_app.py`: `os_python_version`, `device_libraries`, `device_library_lines` probe `/usr/bin/python3 -I`, print what is importable and the one `apt install` line for what is missing, and store versions in the receipt (`os_python_modules`). Nothing is installed. | `DeviceLibraryTests` (3 tests; one scans every embedded worker program for third-party imports and requires each to be declared) | **No extras added to `pyproject.toml`, on purpose:** the workers run under the OS interpreter and can never import from the app venv, and a new extra would need `uv lock`. `uv.lock` is unchanged. The apt package names and the version notes ("written for pymodbus 3.x with `slave=`, paho-mqtt 1.x constructor") come from reading the worker code, not from a run. Not included in the trusted archive (the workers are not root components). |
| CP-12 / CP-1 (packaging half) | FIXED, tested for the build input; wheel build UNVERIFIED | `pyproject.toml`: `py-modules = ["main"]` removed; `cie*`, `logger*`, `resources*`, `system*` removed from the package list; `executor`, `vps` stay as packages and new `[tool.linxai.wheel.only]` names the five files that ship (`executor/__init__.py`, `command_builder.py`, `face_auth.py`, `vps/__init__.py`, `server_types.py`). `scripts/setup_dev.py:clean_build_source` and `scripts/package_candidate.py:wheel_sources` build from a copy without the other files and without `main.py`. | `WheelContentTests` (3 tests); `test_candidate.py::test_installed_packages_only_import_installed_local_code` rewritten to check every import of the real build input file by file | I did not use dotted `py-modules`, because an editable (development) install would then lose `executor` and `vps` and the dev agent would fail to import `ai.fast_path`. Consequence: a bare `uv build` straight from the checkout still packages all of `executor/` and `vps/`; only the two supported build paths filter. `vps.VPSManager` (lazy legacy export) raises `ModuleNotFoundError` in the installed app; nothing supported uses it. Legacy modules inside `ai/` (`engine`, `chat`, `cache`, `context`) still ship: not in the brief, and `ai` is a supported package. |
| CP-8 | PARTLY (deliberately) | `deployment/linxai-sensor.service`, `linxai-policy.service`, `linxai-face.service`: added `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `SystemCallArchitectures=native`. These only filter system calls none of the three daemons use. | `RootUnitTests` (also asserts the known-breaking directives are absent) | Not added because I cannot be sure without a run; test one at a time on the VM: `ProtectSystem=strict` (best candidate: all daemon writes are in State/Runtime directories), `ProtectControlGroups=yes`, `ProtectClock=yes` (not for face: it switches on a device allowlist), `ProtectHostname=yes`, `RestrictNamespaces=yes`, `RestrictAddressFamilies=` (libbcc can open `AF_ALG`), `CapabilityBoundingSet=`, `SystemCallFilter=`, `ProtectKernelTunables=yes` and `ProtectKernelLogs=yes` (tracefs writes, kallsyms). **Must not be added:** `MemoryDenyWriteExecute` (BCC's in-process JIT, ctypes callbacks), `ProtectKernelModules` (hides the kernel headers BCC compiles against), `ProcSubset`/`ProtectProc` (sensor reads every `/proc/<pid>`), `PrivateNetwork` on policy (its qualification probe connects on the host network), `PrivateDevices` on face (camera). The broker unit is unchanged. |
| T-4 | FIXED for `test_gate_a.py`; UNVERIFIED on Linux | `test_gate_a.py`: `monitored_temporary`, `launcher_directory`; the launcher test now runs its stand-ins from a private directory under the home directory and skips when home is itself under `/tmp`, `/var/tmp` or `/dev/shm`. | `OfflineIsolationTests` | The launcher test is POSIX-only, so the changed path did not execute here. The other half of T-4 (agent warm-up and default `PolicyClient`/`FaceClient` used by `test_explain.py`, `test_network_planner.py`, `tests/test_native_agent.py`) is in files I do not own. |

Also changed: `scripts/run_gate_a_lab.py` follows CLI-AUDIT's CA-01 change (a state-changing typed
action now returns `confirmation_required` with exit code 3; the runner repeats it with
`--digest`). UNVERIFIED: Linux only.

## Verify on the VM after the soak

1. Offline group as the ordinary user: `.venv/bin/python -B scripts/test.py offline` and
   `.venv/bin/python -B -m unittest test_fix_packaging -v`. Expect no failure; on Linux the
   POSIX-only tests run (launcher test, managed uninstall with user services). Then
   `linxai --logs 50 --module security` (or the incident list): no new
   `temporary_executable_attempt` from the test run (T-4).
2. Wheel contents (CP-12): `sh install.sh --prefix "$HOME/linxai-check" --offline`, then
   `ls "$HOME"/linxai-check/venv/lib/python3.12/site-packages/{executor,vps}` shows only the five
   files, and `"$HOME/linxai-check/venv/bin/python" -I -c "import main"` fails with
   `ModuleNotFoundError`; `"$HOME/linxai-check/bin/linxai" memory.usage` works. The install output
   lists the three device libraries with versions or "missing" (CA-04); the receipt
   `~/linxai-check/.linxai-install.json` holds `os_python_modules`. Remove with
   `sh uninstall.sh --prefix "$HOME/linxai-check"`.
3. Development environment still works: `python3 scripts/setup_dev.py` then
   `.venv/bin/python -I -B -m operations.agent --help` (must import `executor.command_builder`).
4. User services (RC-7), from a console or desktop login of the lab account:
   `sh install.sh --prefix "$HOME/linxai-svc" --offline --user-services --workspace "$HOME/linxai-workspace"`.
   Expect "User services enabled and started", exit code 0, and
   `systemctl --user is-active linxai-agent.service linxai-monitor.service` both `active`;
   `linxai --status` shows the monitor ready. The owner then decides on
   `loginctl enable-linger <user>`; after that, reboot and check both are active before any login.
   `sh uninstall.sh --prefix "$HOME/linxai-svc"` must stop both and remove the two unit files.
   Stop the hand-started agent and monitor first (the monitor holds `~/.linxai/monitor.lock`).
5. Root installer (owner at the console, disposable snapshot recommended): rebuild the archive,
   `sudo /usr/bin/python3 -I scripts/install_system.py install --trusted linxai-trusted.tar --block-target 127.0.0.1:4444 --service linxai-lab-acceptance.service --enable`,
   then `sudo ... status`: `installed: true`, `enabled_units` lists all three. Then
   `systemctl is-active linxai-sensor linxai-policy` and `journalctl -u linxai-sensor -u linxai-policy -b --no-pager | tail`
   to confirm the four new unit directives did not stop BCC or the BPF LSM (CP-8), and
   `systemd-analyze security linxai-sensor.service` for the new score.
6. Uninstall, never yet run on the VM: `sudo ... uninstall --purge`, then
   `ls /etc/linxai /var/lib/linxai-install /usr/lib/linxai-trusted` must all be absent (or
   `/etc/linxai` kept with the message that it still holds the owner's files).
7. Optional, snapshot only (RC-3): install with a unit that cannot start (for example a bad
   `ExecStart` in a copy of the archive is refused by the manifest, so instead mask a unit:
   `sudo systemctl mask linxai-sensor.service` before a first install). Expect the error text
   "nothing is left installed" and `status` giving `{"installed": false}`.

## Needed from other owners

- AUTH, `operations/broker.py`, `Broker.__init__`: only if the lead wants a broker with no managed
  service: accept an empty `services` list (keep the upper bound 32). Then set `MIN_SERVICES = 0`
  in `scripts/install_system.py`. Otherwise nothing.
- Lead, `scripts/test.py`: register `test_fix_packaging` in the `offline` group.
- CLI-AUDIT / PLANNER / SENSOR (T-4 remainder): tests that build an `Agent` or call `serve()`
  should pass doubles for the model warm-up, `PolicyClient` and `FaceClient`.

## Documentation to update

- `docs/INSTALL_MANUAL.md:232`: "`--service UNIT`: a service the broker may start, stop or restart.
  At least one and at most 32 are required when `/etc/linxai/broker.json` is first written; the
  broker does not start with none." (was "up to 64 ... Without it, every service change is refused").
  Same for `docs/INSTALLATION.md:131` (`--service` is not optional on a first install).
- `docs/INSTALL_MANUAL.md:302-305`: replace "Nothing installs them" with: "`sh install.sh
  --user-services [--workspace DIR] [--desktop]` installs and enables the agent and monitor as your
  own user units and, with `--desktop`, the desktop entry; `sh uninstall.sh` removes them. They run
  while you are logged in; for boot-time start run `loginctl enable-linger <user>` yourself. Not yet
  run on the VM. Installing the units is reported by a running monitor as a persistence write."
- `docs/INSTALL_MANUAL.md:78-79`: the NETCONF and IoT modules are declared in
  `requirements/devices-os.json`; `sh install.sh` reports which the OS Python can import and the
  `apt install` line, and records the versions in the receipt. Still not verified on the VM.
- `docs/INSTALLATION.md` / installer section: a first install that fails is removed again; a failed
  upgrade is recorded as incomplete and `uninstall` works; `--purge` also removes the install log
  and an empty `/etc/linxai`; `status` reports `enabled_units` and, when relevant, `state: incomplete`;
  `install.sh` exit code 3 means installed but user services not enabled.
- Wherever the wheel contents are described (audit table rows for `<prefix>/venv/`): the installed
  application no longer contains `main`, `cie`, `logger`, `resources`, `system`, or any module of
  `executor`/`vps` other than the five named in `pyproject.toml`.
- CLI documentation for `scripts/run_gate_a_lab.py`: typed state-changing actions are two-step.

## Last test commands

- `.venv-windows/Scripts/python.exe -B scripts/test.py offline` gave
  `SUMMARY group=offline run=431 skipped=26 failures=0 errors=0` (does not include
  `test_fix_packaging`, which is not registered yet).
- `.venv-windows/Scripts/python.exe -B -m unittest test_fix_packaging test_root_components test_gate_a test_candidate test_dev_environment`
  gave `Ran 65 tests ... OK (skipped=4)`; `test_fix_packaging` alone: 30 tests, 1 skipped (POSIX-only).
