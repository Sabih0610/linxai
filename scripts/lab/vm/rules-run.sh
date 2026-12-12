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
standin() {                      # standin NAME [ARGUMENT...]: a copy of /bin/true called NAME, run once
    local name="$1"; shift
    cp /bin/true "$WORK/$name" && "$WORK/$name" "$@"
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

# --- rules that read the command line (needs the sensor's command-line capture to be on) ---------------
# The words in quotes below are arguments to the shell no-op ':' or to a stand-in copy of /bin/true;
# no download tool, no firewall tool and no attribute tool is run.
# rule: download_exec_from_temp (Sigma): a shell command line naming a downloader and /tmp
case_run download_exec_from_temp sh -c ': curl /tmp/linxai-rule-probe'
# rule: credential_file_copy_from_temp (Sigma): the rule needs "/tmp/" in the arguments, so this case uses its own
# mktemp -d under /tmp: an empty dummy file named passwd, copied within that directory (only cp is run, nothing
# is started from /tmp; no real credential file is read or written), removed at once.
CREDTMP="$(mktemp -d /tmp/linxai-rules-cred.XXXXXX)" && : > "$CREDTMP/passwd"
case_run credential_file_copy_from_temp cp "$CREDTMP/passwd" "$CREDTMP/copy"
[ -n "${CREDTMP:-}" ] && rm -r "$CREDTMP"
# rule: miner_command_line (Sigma): the shell no-op with a miner option as text
case_run miner_command_line sh -c ': --donate-level=0'
# rule: history_file_deletion (Sigma): rm -f of a history file that does not exist
case_run history_file_deletion rm -f "$WORK/.bash_history"
# rule: log_clearing_command (Sigma): rm -f of a path under /var/log that does not exist
case_run log_clearing_command rm -f /var/log/linxai-rule-probe
# rule: ufw_disable (Sigma): a stand-in named ufw, argument disable
case_run ufw_disable standin ufw disable
# rule: private_key_or_password_search (Falco): the real grep over an empty directory
mkdir "$WORK/empty"
case_run private_key_or_password_search grep -r -- 'BEGIN RSA PRIVATE' "$WORK/empty"
# rule: base64_pipe_to_shell (Sigma): the shell no-op with the words as text
case_run base64_pipe_to_shell sh -c ': base64 -d | sh '
# rule: wget_download_to_temp (Sigma): not reproduced on the lab (no download tool is run by the lab kit)
echo "wget_download_to_temp              not reproduced on the lab"
# rule: dd_process_memory_write (Sigma): not reproduced on the lab (destructive by nature)
echo "dd_process_memory_write            not reproduced on the lab"
# rule: immutable_attribute_removed (Sigma): a stand-in named chattr, argument -i
case_run immutable_attribute_removed standin chattr -i "$WORK/etc/passwd"
# rule: setuid_capability_set (Sigma): a stand-in named setcap, nothing is set
case_run setuid_capability_set standin setcap cap_setuid+ep "$WORK/etc/passwd"

echo "$ran reproductions ran; compare with: python3 -B -m operations.cli --timeline 60"
