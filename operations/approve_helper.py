"""Approve ONE previewed administrator action from a terminal, for the Windows console.

Run on the server by the console through `ssh -t` (docs/WINDOWS_CONSOLE.md, section 9):

    python3 -B -m operations.approve_helper --job <job id> --digest <confirmation digest>

An ordinary-user program: no setuid, no listening port, no password handling. The password is typed
by the person into polkit's own text prompt (`pkttyagent`) in this terminal; this program never reads,
passes on or stores it. What it does, in order:

 1. asks the user's own agent for that job and refuses unless the agent issued exactly this job id
    and this digest, the job is still an unconfirmed administrator preview and has not expired;
 2. shows the action, target, risk and digest, and asks the person to type "yes";
 3. starts pkttyagent for the agent's process (the process polkit judges when the broker asks), and
    waits until it is registered;
 4. asks the agent to confirm that job with that digest, which is the existing path: the agent
    re-checks the digest and hands the request to the root broker, whose own polkit check asks for
    the password every time;
 5. waits for the job's verified result and prints it.

It cannot be given another operation: it never builds a request, only names a job the agent made.
One run approves one job; nothing is cached or reused. Anything unexpected ends as
"Not approved. Nothing was changed."
"""
import argparse
import hmac
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import sys
import time

from operations import ipc

JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
TTYAGENT = "/usr/bin/pkttyagent"
NOT_APPROVED = "Not approved. Nothing was changed."
WAIT_S = 200                    # the broker waits up to 160 s for the password
FINAL = frozenset({"succeeded", "failed", "cancelled", "unknown", "review_required", "interrupted_before_dispatch"})


class Refused(Exception):
    """A reason, in words, why this run must not go on. Nothing was changed."""


def agent_call(method, **fields):
    """One request to the user's own agent socket, with the same checks as operations.agent.AgentClient.
    Returns (result, agent_pid): the pid is the kernel's SO_PEERCRED value, not anything the agent said."""
    uid = os.getuid()
    path = Path.home() / ".linxai" / "agent.sock"
    folder = path.parent.lstat()
    info = path.lstat()
    if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != uid or folder.st_mode & 0o077
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077):
        raise Refused("The LINxAI agent's socket is not private to this account.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30)
        sock.connect(str(path))
        pid, peer_uid, _ = ipc.credentials(sock)
        if peer_uid != uid:
            raise Refused("The socket does not belong to your LINxAI agent.")
        ipc.send(sock, {"version": 1, "method": method, **fields})
        value = ipc.receive(sock, timeout=30)
    if value.get("status") != "ok":
        raise Refused(plain_reason(value.get("reason")))
    return value["result"], pid


EXPIRED = "This preview has expired or was already used (a preview lasts one minute). Ask again in the LINxAI window."


def plain_reason(reason):
    """The agent's refusal in words: never an exception class name (trial of 13 Dec 2026, case d)."""
    text = str(reason or "")
    if "Preview expired, consumed or absent" in text:
        return EXPIRED
    if not text:
        return "The agent refused the request."
    from ui.plain import plain_failure
    return plain_failure(text, "job")[:300]


def process_start(pid):
    return int(Path(f"/proc/{int(pid)}/stat").read_text().rpartition(")")[2].split()[19])


class TextAgent:
    """pkttyagent for a set of processes, in this terminal, until stop(). It talks to the person through
    the terminal itself; this program never sees what is typed."""

    REGISTER_SECONDS = 8      # how long to wait for the agent to register (it closes the notify descriptor)
    SETTLE_SECONDS = 0.4      # an agent that exits within this time after "registering" did not register
    # Class attributes so a test on a loaded machine can widen both bounds; the values above are the product's.

    def __init__(self, tool=TTYAGENT, popen=subprocess.Popen):
        self.tool, self.popen, self.child = tool, popen, None

    def start(self, subjects):
        """Register for the first subject polkit accepts; True when an agent is running."""
        info = os.stat(self.tool)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused("The polkit text agent is not a root-owned program, so it was not started.")
        for pid, start in subjects:
            read, write = os.pipe()
            try:
                child = self.popen([self.tool, "--notify-fd", str(write), "--process", f"{pid},{start}"],
                                   pass_fds=(write,), close_fds=True)
            except OSError:
                os.close(read); os.close(write)
                continue
            os.close(write)
            registered = False
            deadline = time.monotonic() + self.REGISTER_SECONDS
            while time.monotonic() < deadline:
                ready, _, _ = select.select([read], [], [], 0.2)
                if ready:                                # pkttyagent closes the descriptor once registered
                    registered = os.read(read, 1) == b""
                    break
                if child.poll() is not None:
                    break
            os.close(read)
            if registered:                               # a failed registration closes it too, by exiting
                try:
                    child.wait(self.SETTLE_SECONDS)
                    registered = False
                except subprocess.TimeoutExpired:
                    pass
            if registered:
                self.child = child
                return True
            self._end(child)
        return False

    @staticmethod
    def _end(child):
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(3)
            except Exception:
                child.kill()

    def stop(self):
        if self.child is not None:
            self._end(self.child)
            self.child = None


def describe(row):
    """The lines shown to the person: what the window showed, plus the exact request and digest."""
    from ui.plain import preview_card
    from ui.render import clean
    view = preview_card(row)
    request = row.get("request") if isinstance(row.get("request"), dict) else {}
    parameters = json.dumps(request.get("parameters"), sort_keys=True)[:400]
    conflicts = row.get("conflicts") if isinstance(row.get("conflicts"), dict) else {}
    notes = ["Note:   " + clean(f.get("detail") or f.get("code") or "", 200)
             for f in (conflicts.get("findings") or [])[:4] if isinstance(f, dict)]
    return [view["title"] + ".",
            "Where:  " + view["where"],
            "Risk:   " + view["risk"],
            *notes,
            "Action: " + clean(request.get("action", "?"), 60) + "  " + clean(parameters, 400),
            "Digest: " + row["digest"],
            "Code:   " + row["digest"][:12] + "   (the LINxAI window shows the same code)"]


def check(row, job, digest, now):
    """Refuse unless this is exactly what the agent issued and it can still be confirmed."""
    if not isinstance(row, dict) or row.get("id") != job:
        raise Refused("The agent did not issue this job.")
    if not isinstance(row.get("digest"), str) or not hmac.compare_digest(row["digest"], digest):
        raise Refused("The digest does not match the one the agent issued for this job.")
    if row.get("state") != "preview":
        raise Refused("This preview was already confirmed, cancelled or finished.")
    if not isinstance(row.get("expires"), (int, float)) or row["expires"] <= now:
        raise Refused("This preview has expired (a preview lasts one minute). Ask again in the LINxAI window.")
    if row.get("privilege") != "authenticated_admin":
        raise Refused("This helper only approves administrator actions.")
    from ui.plain import local_only
    if local_only(row):
        raise Refused(local_only(row))
    if row.get("interactive") is False:
        raise Refused("This request is an automatic one; it cannot be approved by hand.")


def run(job, digest, *, call=agent_call, agent=None, ask=input, out=print, clock=time.time, sleep=time.sleep, wait_s=WAIT_S):
    """Returns the exit status: 0 only for a verified success. `call`, `agent`, `ask` are replaceable for tests."""
    agent = agent or TextAgent()
    if not JOB_ID.match(job or "") or not DIGEST.match(digest or ""):
        out("This is not a job id and digest from the LINxAI window. " + NOT_APPROVED)
        return 2
    started = False
    try:
        row, pid = call("job", id=job)
        check(row, job, digest, clock())
        out("")
        for line in describe(row):
            out(line)
        out("")
        out("Type  yes  to approve exactly this, then enter your password when asked. Anything else cancels.")
        if ask("> ").strip().lower() != "yes":
            try:
                call("cancel", id=job)
            except Exception:
                pass
            out(NOT_APPROVED)
            return 1
        subjects = [(pid, process_start(pid))]
        try:
            subjects.append((os.getpid(), process_start(os.getpid())))
        except OSError:
            pass
        if not agent.start(subjects):
            raise Refused("The polkit text agent could not be registered, so no password prompt is possible.")
        call("confirm", id=job, digest=row["digest"])
        started = True
        out("Confirmed. The server's own prompt asks for the password; type it here.")
        deadline = clock() + wait_s
        final = {}
        for _ in range(int(wait_s) + 2):                    # bounded by count as well as by the clock
            if clock() >= deadline:
                break
            final, _ = call("job", id=job)
            if isinstance(final, dict) and final.get("state") in FINAL:
                break
            sleep(1)
        if not (isinstance(final, dict) and final.get("state") in FINAL):
            out("Still waiting after a long time; check the Jobs tab in the LINxAI window. Nothing is retried.")
            return 1
        return report(final, out)
    except Refused as error:
        if "Preview expired, consumed or absent" in str(error):     # the agent's own refusal, in plain words (trial of 13 Dec 2026)
            error = EXPIRED
        out(f"{error} {NOT_APPROVED}" if not started else str(error))
        return 1
    except Exception as error:                              # never a traceback in front of the person
        from ui.plain import plain_failure
        out(f"{plain_failure(f'{type(error).__name__}: {error}', 'job')} " + ("Check the Jobs tab." if started else NOT_APPROVED))
        return 1
    finally:
        agent.stop()


def report(final, out):
    from ui.plain import job_result, remote_not_approved
    result = job_result(final)
    headline = remote_not_approved(final) or result["headline"]
    out(headline)
    if not remote_not_approved(final):
        for line in result["lines"][:20]:
            out(line)
    out("You can close this window.")
    return 0 if result["ok"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--job", required=True)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args(argv)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Run this in a terminal (ssh -t). " + NOT_APPROVED)
        return 2
    return run(args.job, args.digest)


if __name__ == "__main__":
    raise SystemExit(main())
