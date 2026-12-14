"""Optional remote approval of administrator actions (Windows console, docs/WINDOWS_CONSOLE.md section 9).

Two small, passive pieces; neither can authorize anything:

* rule_text(owner): the ONE polkit rule the owner may install on purpose
  (`install_system.py install --allow-remote-approval`). polkit's policy for the broker's actions
  authorizes only an active local session, so an SSH session is refused without asking. The rule
  makes polkit ASK (administrator password, every time) for the owner's own processes whatever
  session they are in. It can only return AUTH_ADMIN or "no opinion": never yes, never a variant
  that caches the answer. scripts/install_system.py runs as `python3 -I` and cannot import this
  module, so it carries a copy of the same text; test_windows_approval compares the two.
* challenge_possible(): asks polkit, without interaction, whether it would CHALLENGE this agent
  for the service action (pkcheck exit 2). That is the console's "remote approval is enabled".
  A probe: it never starts an authentication and never grants anything.
"""
import re
import subprocess

RULE_FILE = "etc/polkit-1/rules.d/49-linxai-remote-approval.rules"
# The broker's own action ids (operations.broker.Polkit.authorize) except org.linxai.face.manage:
# enrolling a face needs the local camera and stays local.
ACTION_IDS = ("org.linxai.service.manage", "org.linxai.response.manage",
              "org.linxai.process.manage", "org.linxai.firewall.read", "org.linxai.autopolicy.manage")
OWNER_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")      # a portable Linux user name; no quote can occur in it
PROBE_ACTION = ACTION_IDS[0]


def rule_text(owner):
    if not isinstance(owner, str) or not OWNER_NAME.match(owner):
        raise ValueError("The owner account name is not a plain Linux user name")
    tests = " ||\n         ".join(f'action.id == "{name}"' for name in ACTION_IDS)
    return (
        "// LINxAI optional remote-approval rule. Installed only by: install_system.py install --allow-remote-approval\n"
        "// Removed by: install_system.py uninstall (or an install without that option).\n"
        "// For the account below and only for LINxAI's own broker actions: always ask for an administrator\n"
        "// password, even when the request comes from a remote (SSH) session. It never allows without\n"
        "// authentication and never remembers an approval. Everything else is left to polkit's own policy.\n"
        "polkit.addRule(function(action, subject) {\n"
        f'    if (subject.user == "{owner}" &&\n'
        f"        ({tests})) {{\n"
        "        return polkit.Result.AUTH_ADMIN;\n"
        "    }\n"
        "    return polkit.Result.NOT_HANDLED;\n"
        "});\n")


def challenge_possible(pid, start, uid, *, run=subprocess.run, tool="/usr/bin/pkcheck"):
    """True only when polkit answers "authentication would be asked" (pkcheck exit 2) for this process."""
    try:
        done = run([tool, "--action-id", PROBE_ACTION, "--process", f"{int(pid)},{int(start)},{int(uid)}"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False,
                   env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        return done.returncode == 2
    except Exception:
        return False
