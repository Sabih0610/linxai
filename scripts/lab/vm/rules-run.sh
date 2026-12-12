#!/bin/bash
# One harmless reproduction per adapted public rule (security/rules/*.json), as the ORDINARY user.
#     bash ~/linxai-lab/<label>/src/scripts/lab/vm/rules-run.sh
# Needs the sensor and the monitor running; then compare with the incident timeline:
#     python3 -B -m operations.cli --timeline 60
# or measure it:  LINXAI_TEST_COVERAGE=1 python3 -B scripts/lab/attack_coverage.py --only RC-01 ...
# Everything happens in one temporary directory that is removed on exit. The directory is made in the
# user's runtime directory (a tmpfs outside /tmp) because a program started from /tmp is taken first by
# the older temporary-directory rule. No root, no network (nothing leaves the machine), nothing installed,
# nothing destructive: a stand-in is a copy of /bin/true under another name; a destructive tool is
# only asked for its version, and only where the rule still matches that way.
# A rule that cannot be reproduced harmlessly here is marked "not reproduced on the lab" below.
set -uo pipefail
[ "$(id -u)" != 0 ] || { echo "run as the ordinary user, not root"; exit 1; }
BASE="${XDG_RUNTIME_DIR:-}"
[ -n "$BASE" ] && [ -d "$BASE" ] || { echo "no XDG_RUNTIME_DIR: a stand-in must run outside /tmp; nothing was run"; exit 1; }
WORK="$(mktemp -d "$BASE/linxai-rules.XXXXXX")" || exit 1
trap 'rm -r "$WORK"' EXIT
ran=0
standin() {                      # standin NAME: a copy of /bin/true called NAME, run once
    cp /bin/true "$WORK/$1" && "$WORK/$1"
}
case_run() {                     # case_run RULE-NAME COMMAND...
    local rule="$1"; shift
    printf '%-34s ' "$rule"
    "$@" > /dev/null 2>&1
    echo "ran (exit $?)"
    ran=$((ran + 1))
    sleep 1                      # keep the cases apart in time
}

# rule: hacktool_execution (Sigma a015e032)
case_run hacktool_execution standin gobuster
# rule: network_tool_execution (Falco "Launch Suspicious Network Tool on Host", warning list)
case_run network_tool_execution standin ngrep
# rule: network_tool_observed (Falco, information-only list: a note on the event, no incident)
case_run network_tool_observed standin dig
# rule: ssh_unusual_port (Falco): not reproduced on the lab (needs a public destination; loopback is excluded by design)
echo "ssh_unusual_port                   not reproduced on the lab"
# rule: bulk_data_removal_tool (Falco): the real shred, version query only
case_run bulk_data_removal_tool shred --version
# rule: user_management_tool (Falco, information-only): the real passwd, help text only
case_run user_management_tool passwd --help
# rule: web_account_command_execution (Sigma c0d3734d): not reproduced on the lab (needs a process of uid 33)
echo "web_account_command_execution      not reproduced on the lab"
# rule: service_directory_execution (Sigma a39d7fa7): a start of a path under /var/www that does not exist;
# the start fails, the attempt is what the sensor observes
case_run service_directory_execution sh -c '/var/www/linxai-rule-probe'
# rule: sudoers_write (Sigma ddb26b76): not reproduced on the lab (needs root)
echo "sudoers_write                      not reproduced on the lab"
# rule: insmod_execution (Sigma 106d7cbd): the real insmod, version query only (loads nothing)
case_run insmod_execution /usr/sbin/insmod --version
# rule: doas_execution (Sigma 067d8238)
case_run doas_execution standin doas
# rule: scheduled_job_at (Sigma d2d642d7)
case_run scheduled_job_at standin at
# rule: malware_callback_port (Sigma dbfc7c98): not reproduced on the lab (needs a public destination)
echo "malware_callback_port              not reproduced on the lab"

echo "$ran reproductions ran; compare with: python3 -B -m operations.cli --timeline 60"
