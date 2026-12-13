# Atomic Red Team allow-list, before (233857, sensor before ccf475a) and after (022951, sensor ccf475a, monitor 0a0b459)

Before: 67 executed, 11 detected. After: 67 executed, 13 detected, 54 not detected. Changed rows are marked.

| id | technique | test | before | after | rules after | change |
|---|---|---|---|---|---|---|
| T1033-2 | T1033 | System Owner/User Discovery | -  | - | - |  |
| T1036.005-1 | T1036.005 | Execute a process from a directory masquerading as | DET temporary_executable_attempt | DET | temporary_executable_attempt |  |
| T1049-4 | T1049 | System Network Connections Discovery via ss or lso | -  | - | - |  |
| T1059.004-6 | T1059.004 | What shell is running | -  | - | - |  |
| T1059.004-7 | T1059.004 | What shells are available | -  | - | - |  |
| T1059.004-8 | T1059.004 | Command line scripts | -  | - | - |  |
| T1059.004-13 | T1059.004 | Current kernel information enumeration | -  | - | - |  |
| T1070.003-1 | T1070.003 | Clear Bash history (rm) | DET history_file_deletion | DET | history_file_deletion, history_file_tampering | CHANGED |
| T1070.003-2 | T1070.003 | Clear Bash history (echo) | -  | - | - |  |
| T1070.003-3 | T1070.003 | Clear Bash history (cat dev/null) | -  | - | - |  |
| T1082-12 | T1082 | Environment variables discovery on freebsd, macos  | -  | - | - |  |
| T1082-25 | T1082 | Linux List Kernel Modules | -  | - | - |  |
| T1083-8 | T1083 | Identifying Network Shares - Linux | -  | - | - |  |
| T1087.001-6 | T1087.001 | Enumerate users and groups | -  | - | - |  |
| T1124-3 | T1124 | System Time Discovery in FreeBSD/macOS | -  | - | - |  |
| T1140-5 | T1140 | Base64 decoding with shell utilities | -  | - | - |  |
| T1201-5 | T1201 | Examine password expiration policy - All Linux | -  | - | - |  |
| T1518.001-4 | T1518.001 | Security Software Discovery - ps (Linux) | -  | - | - |  |
| T1552.001-17 | T1552.001 | Find OCI credentials | -  | - | - |  |
| T1552.003-4 | T1552.003 | Search Through SQL History | -  | - | - |  |
| T1555.005-5 | T1555.005 | KeePass Database Discovery on Linux | -  | - | - |  |
| T1614.001-3 | T1614.001 | Discover System Language with locale | -  | - | - |  |
| T1614.001-4 | T1614.001 | Discover System Language with localectl | -  | - | - |  |
| T1652-2 | T1652 | Device Driver Discovery (Linux) | -  | - | - |  |
| T1690-1 | T1690 | Disable history collection | -  | - | - |  |
| T1690-5 | T1690 | Setting the HISTCONTROL environment variable | -  | - | - |  |
| T1690-6 | T1690 | Setting the HISTFILESIZE environment variable | -  | - | - |  |
| T1690-7 | T1690 | Setting the HISTSIZE environment variable | -  | - | - |  |
| T1690-8 | T1690 | Setting the HISTFILE environment variable | -  | - | - |  |
| T1003.008-3 | T1003.008 | Access /etc/passwd (Local) | -  | - | - |  |
| T1007-3 | T1007 | System Service Discovery - systemctl/service | -  | - | - |  |
| T1007-8 | T1007 | System Service Discovery - Linux init scripts | -  | - | - |  |
| T1036.003-2 | T1036.003 | Masquerading as FreeBSD or Linux crond process. | DET masqueraded_tool_execution | DET | masqueraded_tool_execution |  |
| T1036.006-2 | T1036.006 | Space After Filename | DET temporary_executable_attempt | DET | temporary_executable_attempt |  |
| T1036.007-2 | T1036.007 | Linux File Extension Masquerading | DET temporary_executable_attempt | DET | temporary_executable_attempt |  |
| T1036.008-1 | T1036.008 | Linux File Type Masquerading via Extension Change | -  | - | - |  |
| T1057-1 | T1057 | Process Discovery - ps | -  | - | - |  |
| T1059.004-5 | T1059.004 | New script file in the tmp directory | -  | - | - |  |
| T1059.004-9 | T1059.004 | Obfuscated command line scripts | DET base64_pipe_to_shell | - | - | CHANGED |
| T1059.004-11 | T1059.004 | Environment variable scripts | -  | - | - |  |
| T1059.004-14 | T1059.004 | Shell Creation using awk command | -  | - | - |  |
| T1069.001-1 | T1069.001 | Permission Groups Discovery (Local) | -  | - | - |  |
| T1070.003-4 | T1070.003 | Clear Bash history (ln dev/null) | -  | DET | history_file_tampering | CHANGED |
| T1070.003-5 | T1070.003 | Clear Bash history (truncate) | -  | DET | history_file_tampering | CHANGED |
| T1070.003-6 | T1070.003 | Clear history of a bunch of shells | -  | - | - |  |
| T1070.003-7 | T1070.003 | Clear and Disable Bash History Logging | DET persistence_write_attempt | DET | persistence_write_attempt |  |
| T1070.003-8 | T1070.003 | Use Space Before Command to Avoid Logging to Histo | -  | - | - |  |
| T1070.006-4 | T1070.006 | Modify file timestamps using reference file | -  | - | - |  |
| T1082-3 | T1082 | List OS Information | -  | - | - |  |
| T1082-8 | T1082 | Hostname Discovery | -  | - | - |  |
| T1083-3 | T1083 | Nix File and Directory Discovery | -  | - | - |  |
| T1083-4 | T1083 | Nix File and Directory Discovery 2 | -  | - | - |  |
| T1087.001-1 | T1087.001 | Enumerate all accounts (Local) | -  | - | - |  |
| T1087.001-3 | T1087.001 | View accounts with UID 0 | -  | - | - |  |
| T1098.004-1 | T1098.004 | Modify SSH Authorized Keys | DET persistence_write_attempt | DET | persistence_write_attempt |  |
| T1201-1 | T1201 | Examine password complexity policy - Ubuntu | -  | - | - |  |
| T1546.004-1 | T1546.004 | Add command to .bash_profile | DET persistence_write_attempt | DET | persistence_write_attempt |  |
| T1546.004-2 | T1546.004 | Add command to .bashrc | DET persistence_write_attempt | DET | persistence_write_attempt |  |
| T1546.004-3 | T1546.004 | Add command to .shrc | -  | DET | persistence_write_attempt | CHANGED |
| T1546.004-5 | T1546.004 | Append commands user shell profile | DET persistence_write_attempt | DET | persistence_write_attempt |  |
| T1546.005-5 | T1546.005 | Trap DEBUG - Log All Shell Commands | -  | - | - |  |
| T1548.001-9 | T1548.001 | Do reconnaissance for files that have the setuid b | -  | - | - |  |
| T1548.001-10 | T1548.001 | Do reconnaissance for files that have the setgid b | -  | - | - |  |
| T1560.001-6 | T1560.001 | Data Compressed - nix - gzip Single File | -  | - | - |  |
| T1564.001-1 | T1564.001 | Create a hidden file in a hidden directory | -  | - | - |  |
| T1652-3 | T1652 | Enumerate Kernel Driver Files (Linux) | -  | - | - |  |
| T1690-10 | T1690 | Setting the HISTIGNORE environment variable | -  | - | - |  |
