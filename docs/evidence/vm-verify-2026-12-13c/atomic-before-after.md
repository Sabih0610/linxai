# Atomic allow-list, before (b: 0a0b459 user code, 02:29 UTC) and after (cf4f49d user code, 03:29 UTC)

Sensor/probe unchanged (ccf475a, 96-byte slots) in both runs. 67 executed both times, 0 unattributed incidents.
Detected: before 13, after 21.

| id | name | before | after |
|---|---|---|---|
| T1070.003-2 | Clear Bash history (echo) | not detected | DETECTED history_file_tampering |
| T1070.003-3 | Clear Bash history (cat dev/null) | not detected | DETECTED history_file_tampering |
| T1690-1 | Disable history collection | not detected | DETECTED history_logging_disabled |
| T1690-5 | Setting the HISTCONTROL environment variable | not detected | not detected |
| T1690-6 | Setting the HISTFILESIZE environment variable | not detected | DETECTED history_logging_disabled |
| T1690-7 | Setting the HISTSIZE environment variable | not detected | DETECTED history_logging_disabled |
| T1690-8 | Setting the HISTFILE environment variable | not detected | DETECTED history_logging_disabled |
| T1059.004-9 | Obfuscated command line scripts | not detected | not detected |
| T1070.003-6 | Clear history of a bunch of shells | not detected | DETECTED history_logging_disabled |
| T1070.003-8 | Use Space Before Command to Avoid Logging to History | not detected | not detected |
| T1690-10 | Setting the HISTIGNORE environment variable | not detected | DETECTED history_logging_disabled |
