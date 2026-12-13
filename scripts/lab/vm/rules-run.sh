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
# rule: ssh_unusual_port (Falco): not reproduced on the lab (the rule needs external == true, a public destination; a connect to
# 127.0.0.1 never matches it, so an ssh attempt at loopback would test nothing; owner-only, needs a deliberate outbound attempt)
echo "ssh_unusual_port                   not reproduced on the lab"
# rule: bulk_data_removal_tool (Falco): the real shred, version query only
case_run bulk_data_removal_tool shred --version
# rule: user_management_tool (Falco, information-only): the real passwd, help text only
case_run user_management_tool passwd --help
# rule: web_account_command_execution (Sigma c0d3734d): not reproduced on the lab (needs a process of uid 33, the web account:
# another account, so root; the owner may list the lab account in web_uids of ~/.linxai/monitor.json, which is a settings change)
echo "web_account_command_execution      not reproduced on the lab"
# rule: service_directory_execution (Sigma a39d7fa7): a start of a path under /var/www that does not exist;
# the start fails, the attempt is what the sensor observes
case_run service_directory_execution sh -c '/var/www/linxai-rule-probe'
# rule: sudoers_write (Sigma ddb26b76): not reproduced on the lab (needs root: for an ordinary user the built-in rule
# sensitive_file_attempt takes the open first, so this adapted rule is reached by uid 0 or a privileged process only)
echo "sudoers_write                      not reproduced on the lab"
# rule: insmod_execution (Sigma 106d7cbd): the real insmod, version query only (loads nothing)
case_run insmod_execution /usr/sbin/insmod --version
# rule: doas_execution (Sigma 067d8238)
case_run doas_execution standin doas
# rule: scheduled_job_at (Sigma d2d642d7)
case_run scheduled_job_at standin at
# rule: malware_callback_port (Sigma dbfc7c98): not reproduced on the lab (needs external == true; loopback never matches; owner-only)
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
# rule: wget_download_to_temp (Sigma): a stand-in named wget (a copy of /bin/true; nothing is downloaded) with the arguments -O /tmp/...
# the rule reads only the executed file name and the arguments
case_run wget_download_to_temp standin 'wget' -O /tmp/linxai-rule-probe http://127.0.0.1:1/
# rule: dd_process_memory_write (Sigma): a stand-in named dd (a copy of /bin/true; no byte is written anywhere) with of=/proc/1/mem as text
case_run dd_process_memory_write standin 'dd' 'of=/proc/1/mem'
# rule: immutable_attribute_removed (Sigma): a stand-in named chattr, argument -i
case_run immutable_attribute_removed standin chattr -i "$WORK/etc/passwd"
# rule: setuid_capability_set (Sigma): a stand-in named setcap, nothing is set
case_run setuid_capability_set standin setcap cap_setuid+ep "$WORK/etc/passwd"

# --- gaps found by the Atomic Red Team run of 13 Dec 2026 (built-in rules in security/events.py and security/discovery.py) -----------
# These need the root sensor and the monitor of this change deployed. Everything stays inside $WORK; nothing outside it is written.
# rule: persistence_write_attempt (more shell start-up files): an empty append to .shrc, .zshenv and fish's config.fish, by the shell
startup_append() { mkdir -p "$WORK/.config/fish"; : >> "$WORK/.shrc"; : >> "$WORK/.zshenv"; : >> "$WORK/.config/fish/config.fish"; }
case_run persistence_write_attempt startup_append
# rule: history_file_tampering. First the control that must NOT raise an incident: the shell itself creates and appends its history.
history_control() { : >> "$WORK/.bash_history"; }
case_run history_file_tampering_control_expect_none history_control
# a program that is not a shell truncates it (the open is by "truncate"), then replaces it by a link to /dev/null (argument form)
case_run history_file_tampering truncate -s 0 "$WORK/.bash_history"
case_run history_file_tampering ln -sf /dev/null "$WORK/.bash_history"
# the one-line shell form that names the file in its arguments
case_run history_file_tampering sh -c "cat /dev/null > $WORK/.zsh_history"
# rule: history_logging_disabled: a one-line shell whose arguments switch history off (nothing persists; the shell exits)
case_run history_logging_disabled sh -c 'export HISTSIZE=0; unset HISTFILE'
# rule: setuid_file_sweep (advisory on the stored event, no incident): a read-only search of one directory
case_run setuid_file_sweep find /usr/bin -maxdepth 1 -perm -4000
# rule: discovery_burst (advisory incident, low): seven different read-only discovery programs started one after the other by this script
discovery_run() { id; whoami; uname -a; hostname; uptime; lscpu; df; }
case_run discovery_burst discovery_run
# rule: memfd_executable_attempt (BP-011): a copy of /usr/bin/true is written into an anonymous memory file and executed from it
# (Python has no os.execveat: the first version of this case failed with AttributeError and tested nothing; the raw syscall 322 is used, as in BP-008)
case_run memfd_executable_attempt python3 -c 'import ctypes,os;fd=os.memfd_create("x");os.write(fd,open("/usr/bin/true","rb").read());a=(ctypes.c_char_p*2)(b"x",None);e=(ctypes.c_char_p*1)(None);ctypes.CDLL(None,use_errno=True).syscall(322,fd,b"",a,e,0x1000)'

# --- argument-shape rules added after the second pass over the Atomic Red Team misses (13 Dec 2026; security/events.py argv_shape) ---------
# Ordinary user, user-level monitor only (no root redeploy). Everything stays inside $WORK; nothing outside it is written or read.
# rule: credential_store_search (low advisory): a search for KeePass databases in an empty directory, and a search of a cloud-credential directory that does not exist
case_run credential_store_search find "$WORK/empty" -name '*.kdbx' -print
case_run credential_store_search find "$WORK/.oci/sessions" -name token -type f
# rule: database_history_read (low advisory): cat of an empty mysql history file made here
: > "$WORK/.mysql_history"
case_run database_history_read cat "$WORK/.mysql_history"
# rule: shell_spawn_escape (warning): awk starts a bare shell; its stdin is /dev/null so it exits at once
awk_escape() { awk 'BEGIN {system("/bin/sh &")}' < /dev/null; }
case_run shell_spawn_escape awk_escape
# rule: shell_command_logging_trap (warning): a DEBUG trap that appends $BASH_COMMAND to a file inside $WORK
trap_case() { bash -c "trap 'echo \"\$BASH_COMMAND\" >> $WORK/trap.txt' DEBUG
true"; }
case_run shell_command_logging_trap trap_case
# rule: timestamp_copied_from_system_file (low advisory): touch -r with /bin/sh as the reference, on a file made here
: > "$WORK/stamp.txt"
case_run timestamp_copied_from_system_file touch -r /bin/sh "$WORK/stamp.txt"
# rule: security_software_discovery (low advisory): grep for product names over /dev/null
case_run security_software_discovery grep -E 'falcond|nessusd|cbagentd|osqueryd' /dev/null
# rule: script_with_media_name (low advisory): sh runs a one-line script that is called image.png
printf '#!/bin/sh\n:\n' > "$WORK/image.png"
case_run script_with_media_name sh "$WORK/image.png"

echo "$ran reproductions ran; compare with: python3 -B -m operations.cli --timeline 60"
