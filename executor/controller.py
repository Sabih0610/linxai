# executor/controller.py
# System Execution Controller for LINxAI.
#
# Receives a validated AI execution plan from the CIE.
# Handles:
#   - execution of built argument lists (never a shell) with stdout/stderr capture
#   - 30-second timeout guard
#   - refusal of everything that needs administrator rights (use `linxai --ask`)
#   - structured ExecutionResult output
#   - explicit reporting when generated rollback needs review
#
# The complete pipeline is:
#   AIEngine → CIE → ExecutionController → ExecutionResult
#
# This module NEVER receives a plan directly from the user.
# It only executes plans that CIE has already approved.

import os
import posixpath
import re
import time
import signal
import logging
import subprocess
import sys
import threading
import queue
from typing import Optional

from executor.command_builder import build as build_command, steps as command_steps
from executor.result import (
    ExecutionResult,
    make_blocked_result,
)
from system.destructive_guard import check_destructive_command

logger = logging.getLogger(__name__)

# Commands that must NEVER be executed regardless of what the AI says.
# This is a hard safety list — belt-and-suspenders after CIE approval.
FORBIDDEN_COMMANDS = {
    ":(){ :|:& };:",   # fork bomb
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "init 0",
    "init 6",
}

COMMAND_TIMEOUT_S = 30   # maximum seconds any single command may run
TIMEOUTS = {
    "package_install": 1200,
    "package_remove": 600,
    "package_update": 1200,
    "env_setup": 1800,
    "default": 30,
}
LONG_RUNNING_INTENTS = {"package_install", "package_remove", "package_update", "env_setup"}
QUERY_PARTIAL_SUCCESS_INTENTS = {"file_find", "grep", "diff"}

# Fix round 11 Dec 2026 (CP-1, CP-2). The legacy terminal has no route to root: it never adds
# sudo, never starts a program that asks for a password and never reads one. Whether a request
# needs administrator rights is decided here from the intent and from the program that would be
# started, not from the model's requires_sudo flag (which can only add a refusal).
PRIVILEGED_INTENTS = frozenset({
    "service_start", "service_stop", "service_restart", "service_enable", "service_disable", "service_reload",
    "package_install", "package_remove", "package_update", "user_add", "user_remove", "user_password",
    "firewall_add", "firewall_remove",
})
ESCALATION_TOOLS = frozenset({"sudo", "sudoedit", "su", "pkexec", "doas", "run0", "runuser", "systemd-run"})
PACKAGE_TOOLS = frozenset({"apt", "apt-get", "aptitude", "dpkg", "snap"})
SYSTEMCTL_READ_ONLY = frozenset({"status", "is-active", "is-enabled", "is-failed", "show", "cat", "list-units", "list-unit-files"})
SUDO_WORD = re.compile(r"(?:^|[\s;&|(`])sudo\b")
PRIVILEGED_REFUSAL = (
    "This needs administrator rights. The legacy terminal never runs privileged commands and never "
    "asks for a password. Use the supported path instead: linxai --ask \"<your request>\" shows a "
    "preview, and the operating system asks for authorization when you confirm it."
)
SHELL_REFUSAL = (
    "This command would need a shell to run. The legacy terminal only starts the fixed argument "
    "lists it builds itself, so nothing was run."
)


def _argv_needs_root(argv) -> bool:
    if not argv:
        return False
    tool = posixpath.basename(str(argv[0]))
    if tool in ESCALATION_TOOLS or tool in PACKAGE_TOOLS:
        return True
    if tool == "systemctl":      # an unprivileged `systemctl start` asks polkit for a password by itself
        verbs = [arg for arg in argv[1:] if not str(arg).startswith("-")]
        return not verbs or verbs[0] not in SYSTEMCTL_READ_ONLY
    return False


def privileged_refusal(intent: str, command: str = "", requires_sudo: bool = False) -> str | None:
    """Why the legacy terminal will not run this, or None when it needs no administrator rights."""
    if requires_sudo or intent in PRIVILEGED_INTENTS or SUDO_WORD.search(command or ""):
        return PRIVILEGED_REFUSAL
    if any(_argv_needs_root(step.get("argv")) for step in command_steps(command) or ()):
        return PRIVILEGED_REFUSAL
    return None


class ExecutionController:
    """
    Executes validated AI-generated system commands.

    Usage:
        controller = ExecutionController()
        result = controller.execute(plan)

        if result.is_success():
            print(result.stdout)
        else:
            print(result.stderr)
    """

    def __init__(self,
                 use_face_auth: bool = True,
                 timeout_s: int = COMMAND_TIMEOUT_S,
                 face_auth_server_required: bool = False):
        """
        Args:
            use_face_auth, face_auth_server_required: accepted for old callers and ignored.
                The controller runs nothing privileged, so it has nothing to authenticate
                (face authorization belongs to the root broker, security/face.py).
            timeout_s: maximum seconds a command may run before being killed.
        """
        self.use_face_auth = use_face_auth
        self.timeout_s = timeout_s
        self.face_auth_server_required = face_auth_server_required

        logger.info(
            f"ExecutionController ready — "
            f"unprivileged only, timeout={timeout_s}s"
        )

    def _is_forbidden(self, command: str) -> bool:
        """
        Hard safety check — rejects commands that must never run.
        This runs even if CIE approved the command.
        """
        return self._forbidden_reason(command) is not None

    def _forbidden_reason(self, command: str) -> str | None:
        """
        Returns the reason a command is forbidden, or None if it is allowed.
        """
        finding = check_destructive_command(command)
        if finding:
            logger.critical(
                f"FORBIDDEN COMMAND intercepted: '{command}' "
                f"targets protected path '{finding['path']}'"
            )
            return finding["reason"]

        cmd_lower = command.lower().strip()
        for forbidden in FORBIDDEN_COMMANDS:
            if forbidden in cmd_lower:
                logger.critical(
                    f"FORBIDDEN COMMAND intercepted: '{command}' "
                    f"matches pattern '{forbidden}'"
                )
                return (
                    f"Command '{command}' is in the forbidden list and "
                    f"was intercepted by the safety guard."
                )
        return None

    def _intent_timeout(self, intent: str, command: str = "") -> int:
        timeout = TIMEOUTS.get(intent, TIMEOUTS["default"])
        if timeout == TIMEOUTS["default"] and "git clone" in command.lower():
            return TIMEOUTS["env_setup"]
        return timeout

    def _is_long_running(self, intent: str, command: str) -> bool:
        if intent in LONG_RUNNING_INTENTS:
            return True
        lowered = command.lower()
        return (
            "git clone" in lowered
            or "apt install" in lowered
            or "apt-get install" in lowered
            or "apt update" in lowered
            or "apt-get update" in lowered
        )

    def _progress_notice(self, intent: str, command: str):
        if not self._is_long_running(intent, command):
            return
        print(
            "This may take several minutes (downloading/installing). "
            "Please wait…",
            flush=True,
        )

    def _reader_thread(self, stream, name: str, output_queue):
        try:
            for line in iter(stream.readline, ""):
                output_queue.put((name, line))
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def _capture_output_line(self, name: str, line: str, stdout_lines: list,
                             stderr_lines: list, echo: bool):
        if name == "stdout":
            stdout_lines.append(line)
        else:
            stderr_lines.append(line)
        if echo:
            stream = sys.stderr if name == "stderr" else sys.stdout
            print(line, end="", file=stream, flush=True)

    def _drain_output_queue(self, output_queue, stdout_lines: list,
                            stderr_lines: list, echo: bool):
        while True:
            try:
                name, line = output_queue.get_nowait()
            except queue.Empty:
                break
            self._capture_output_line(
                name, line, stdout_lines, stderr_lines, echo
            )

    def _run_file_step(self, step: dict) -> tuple:
        """A file_create step done in-process. Returns (return_code, stderr)."""
        path = step.get("mkdir") or step.get("touch") or step.get("write") or ""
        try:
            if "fail" in step:
                return 1, str(step["fail"])
            if "mkdir" in step:
                os.makedirs(path, exist_ok=True)
            elif "touch" in step:
                with open(path, "a", encoding="utf-8"):
                    pass
                os.utime(path, None)
            else:
                # Exclusive create: an existing file (a shell profile, a key, a config) is never replaced.
                with open(path, "x", encoding="utf-8", newline="") as handle:
                    handle.write(step["content"])
        except FileExistsError:
            if "mkdir" in step:
                return 1, f"{path} already exists and is not a directory."
            return 1, f"{path} already exists; the legacy terminal does not overwrite files."
        except OSError as e:
            return 1, f"{e.strerror or e}: {path}"
        return 0, ""

    def _run_argv(self, step: dict, intent: str, command: str, timeout_s: float,
                  stdout_lines: list, stderr_lines: list) -> tuple:
        """Starts one argument list without a shell. Returns (return_code, timed_out)."""
        t_start = time.perf_counter()
        popen_kwargs = {
            "stdin": subprocess.DEVNULL,       # a child can never prompt on the terminal
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL if step.get("discard_stderr") else subprocess.PIPE,
            "text": True,
            "errors": "replace",
        }
        if hasattr(os, "setsid"):
            # Linux/POSIX: create a process group for clean timeout kills.
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(list(step["argv"]), **popen_kwargs)

        own_stdout = []
        output_queue = queue.Queue()
        threads = [
            threading.Thread(
                target=self._reader_thread,
                args=(stream, name, output_queue),
                daemon=True,
            )
            for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr))
            if stream is not None
        ]
        for thread in threads:
            thread.start()

        keep = step.get("keep")
        echo_output = self._is_long_running(intent, command) and not keep
        timed_out = False
        while True:
            try:
                name, line = output_queue.get(timeout=0.1)
                self._capture_output_line(
                    name, line, own_stdout, stderr_lines, echo_output
                )
            except queue.Empty:
                pass

            if proc.poll() is not None:
                break
            if time.perf_counter() - t_start > timeout_s:
                timed_out = True
                break

        if timed_out:
            self._kill_process(proc)
            proc.wait()
        for thread in threads:
            thread.join(timeout=1)
        self._drain_output_queue(
            output_queue, own_stdout, stderr_lines, echo_output
        )

        return_code = proc.returncode
        if keep:                               # the fixed `| grep <word>` template, done in-process
            own_stdout = [line for line in own_stdout if keep in line]
            return_code = 0 if own_stdout else 1
        stdout_lines.extend(own_stdout)
        return return_code, timed_out

    def _run_subprocess(self, command: str, intent: str,
                         plan: dict, auth_method: str,
                         timeout_s: int) -> ExecutionResult:
        """
        Runs a built command without a shell: each step from the command builder is an
        argument list or a file operation done in-process (see command_builder.steps).
        Captures stdout, stderr, return code, and duration.
        Kills the process if it exceeds timeout_s.
        """
        t_start = time.perf_counter()
        stdout_lines = []
        stderr_lines = []

        def result(status: str, return_code: int, stderr: str) -> ExecutionResult:
            return ExecutionResult(
                status=status,
                return_code=return_code,
                stdout="".join(stdout_lines).strip(),
                stderr=stderr,
                command=command,
                intent=intent,
                duration_ms=int((time.perf_counter() - t_start) * 1000),
                requires_sudo=False,
                auth_method=auth_method,
                plan=plan,
            )

        steps = command_steps(command)
        if steps is None:
            return make_blocked_result(intent, command, SHELL_REFUSAL, plan)
        if any(_argv_needs_root(step.get("argv")) for step in steps):
            return make_blocked_result(intent, command, PRIVILEGED_REFUSAL, plan)

        self._progress_notice(intent, command)
        try:
            return_code = 0
            for step in steps:
                if "argv" in step:
                    remaining = timeout_s - (time.perf_counter() - t_start)
                    return_code, timed_out = self._run_argv(
                        step, intent, command, remaining, stdout_lines, stderr_lines
                    )
                    if timed_out:
                        message = f"Command timed out after {timeout_s} seconds."
                        logger.error(f"{message} Command: '{command}'")
                        return result("timeout", -3, message)
                else:
                    return_code, error = self._run_file_step(step)
                    if error:
                        stderr_lines.append(error + "\n")
                if return_code != 0:
                    break

            stderr = "".join(stderr_lines)
            status = "success" if return_code == 0 else "error"
            if intent in QUERY_PARTIAL_SUCCESS_INTENTS and return_code == 1:
                status = "success"
                return_code = 0
                note = "No results or partial results."
                stderr = f"{stderr.strip()}\n{note}".strip()

            logger.info(
                f"Executed: '{command}' → "
                f"exit={return_code}, {int((time.perf_counter() - t_start) * 1000)}ms"
            )
            return result(status, return_code, stderr.strip())

        except Exception as e:
            logger.error(f"Subprocess error for '{command}': {e}")
            return result("error", -99, str(e))

    def _kill_process(self, proc):
        try:
            if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _execute_rollback(self, plan: dict):
        """Do not implicitly execute a model-generated recovery command.

        Safe restoration requires captured prior state and the same operation
        authorization/validation path as forward execution. Until that service
        exists, preserve the suggestion for explicit review without running it.
        """
        rollback = plan.get("rollback", "")
        if rollback:
            logger.warning("Automatic rollback was not executed: recovery requires a validated state-based operation.")
        return {"status": "requires_review" if rollback else "not_required",
                "executed": False}

    def execute(self, plan: dict) -> ExecutionResult:
        """
        Main execution entry point.

        Args:
            plan: validated execution plan from AIEngine + approved by CIE.
                  Must contain: intent, command, requires_sudo, rollback.
                  The command is rebuilt from the intent and its slots; a plan that asks for
                  root (by flag, by intent or by program) is refused, never elevated.

        Returns:
            ExecutionResult with status, stdout, stderr, duration_ms, etc.
        """
        intent  = plan.get("intent", "unknown")
        command = build_command(intent, plan).strip()
        if command:
            plan["command"] = command
        requires_sudo = plan.get("requires_sudo", False)

        if command.startswith("df -h") and "--exclude-type" not in command:
            command = command + " --exclude-type=fuse.sshfs"
            plan["command"] = command

        # The legacy terminal never runs privileged commands (retired 6 Dec 2026; widened 11 Dec
        # 2026 from the requires_sudo flag to the intent and the program itself). There is no
        # sudo prefix, no face or password fallback and no prompt: administrative work goes
        # through `linxai --ask`, whose root broker asks the operating system for authorization.
        refusal = privileged_refusal(intent, command, requires_sudo is not False)
        if refusal:
            return make_blocked_result(intent, command, refusal, plan)

        if not command:
            return ExecutionResult(
                status="error",
                return_code=-1,
                stdout="",
                stderr="No command in execution plan.",
                command="",
                intent=intent,
                duration_ms=0,
                plan=plan,
            )

        # Hard safety check — even after CIE approval
        forbidden_reason = self._forbidden_reason(command)
        if forbidden_reason:
            return make_blocked_result(
                intent, command,
                forbidden_reason,
                plan
            )

        if command_steps(command) is None:
            return make_blocked_result(intent, command, SHELL_REFUSAL, plan)

        timeout_s = self._intent_timeout(intent, command)

        logger.info(
            f"Executing: intent='{intent}', "
            f"command='{command}'"
        )

        # Run the command
        result = self._run_subprocess(
            command,
            intent,
            plan,
            "none",
            timeout_s,
        )

        # Report recovery needs without executing a model-provided rollback.
        risk = plan.get("risk_level", "low")
        if not result.is_success() and risk in ("medium", "high"):
            recovery = self._execute_rollback(plan)
            if recovery["status"] == "requires_review":
                result.stderr = (result.stderr + "\nAutomatic rollback was not run; recovery requires a validated state-based operation.").strip()

        return result

    def execute_raw(self, command: str, intent: str = "raw",
                    requires_sudo: bool = False) -> ExecutionResult:
        """
        Kept for old callers. The command is rebuilt from the intent like any other plan, so
        free text is never run; an intent the builder does not know returns "No command".

        Args:
            command: ignored unless the builder reads a slot from it
            intent: builder intent
            requires_sudo: True is refused (nothing here elevates)

        Returns:
            ExecutionResult
        """
        plan = {
            "intent": intent,
            "command": command,
            "requires_sudo": requires_sudo,
            "risk_level": "low",
            "rollback": "",
            "pre_conditions": [],
        }
        return self.execute(plan)
