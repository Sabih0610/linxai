# LINxAI: An Offline, Policy-Bound Linux Operations Assistant with Kernel-Level Monitoring and Bounded Response

Draft front matter, 7 December 2026; abstract and figures updated 13 December 2026. Placeholders are marked TODO. No university template was
available (decision D7, `docs/COMPLETION_PLAN_2026-12-06.md` section 8); adjust the layout if one
appears. TODO: confirm the title with the supervisor.

## Title page

| Item | Entry |
| --- | --- |
| Title | LINxAI: An Offline, Policy-Bound Linux Operations Assistant with Kernel-Level Monitoring and Bounded Response (TODO: confirm) |
| Author | TODO: full name |
| Student ID | TODO |
| Degree programme | TODO |
| Department | TODO |
| University | TODO |
| Supervisor | TODO |
| Co-supervisor (if any) | TODO |
| Submission date | TODO |
| Statement | A report submitted in partial fulfilment of the requirements for the degree of TODO |

## Declaration of originality

TODO: replace this paragraph with the department's required wording, if it prescribes one.

I declare that this report and the work it describes are my own, except where stated otherwise
and acknowledged in the text, and that it has not been submitted for any other degree or
qualification.

TODO: if the department requires it, disclose the software tools used during development,
including any AI coding assistants. The report does not yet describe them; constraint C-1
(section 3.6) records only that the development tool does not change the product's runtime model,
which stays local.

Signature: TODO  Date: TODO

## Supervisor approval

TODO: supervisor approval page, if the department requires one.

## Abstract

Linux administration relies on a shell that runs whatever it is given, and `sudo` authorizes a
command line rather than a bounded operation. Assistants that turn plain English into shell
commands add model error and prompt injection to this risk. This project presents LINxAI, an
offline Linux operations desktop application in which a small local language model only
proposes, and code decides. A request becomes a typed action with fixed arguments, checks
against live system state, a digest-bound preview, explicit confirmation and verified
postconditions. Administrative actions go to a separate root broker that asks polkit to authorize
each exact operation. Independently of the interface and the model, an eBPF sensor and monitor
detect suspicious activity with deterministic rules, and a root daemon can install a scoped,
expiring BPF LSM block whose target comes from kernel evidence. The same typed path manages
remote hosts, NETCONF network devices and IoT points.

On an Ubuntu 24.04 virtual machine and WSL2, the integrated workflow passed 13 of 13 steps. The
broker verified bounded service changes and failed closed without an authentication agent.
Red-team detection found 14 of 14 expected techniques with no false alarms, and a reverse shell
was blocked in the kernel, with the block expiring by itself, while the model was unavailable.
NETCONF, agentless Linux, Windows and IoT acceptance runs passed 11 of 11, 9 of 9, 8 of 8 and
19 of 19 checks. On a held-out set of 126 requests, the rule matcher and the local model together
planned 83.3 % exactly, and a safety stage with the real model proposed no unsafe action in 68
injection and guard cases. A 13.05-hour integrated run kept 99.33 % of wall time available and caught
all 13 detection probes, but it is a shortened run (the 24-hour requirement was not met). A bypass
list of 11 kernel cases (BP-001 to BP-011) was detected, while an ordinary-user Atomic Red Team
run detected 31 of 67 tests over five runs (11, then 13, then 21, then 23, then 31 after seven argument-shape rules; 36 not detected, left unreported by design), with one
unattributed incident in the last run, the operator's own grep of /etc/sudoers. Four rules that one ordinary
user could not trigger alone each raised an incident in an owner-run script. The first real trial of
approving an action from the Windows console passed five cases on the lab VM and found three console
defects, all fixed; it covered only a read-only firewall action. A second trial, with the owner typing every
password, approved service restart and stop, a firewall inspection and a priority lower and restore; there the
requests were created on the server and the Windows window's own clicks were not used. Automatic response is off by design. Face and voice on real hardware,
the 24-hour run, and the priority policy under load remain unproven: both load attempts stalled
the 2-vCPU VM.

Sources of the figures (all in chapter 6; remove this list from the submitted abstract if the
department requires): integrated run, section 6.3.3 (`integrated-acceptance.json`); broker,
section 6.3.2 (`broker-acceptance-run1-no-agent-denied.json`, `broker-acceptance-run2-pass.json`);
red team, section 6.3.4 (`qa-redteam-detect-widened.json`); kernel block, section 6.3.5
(`qa-redteam-block.json`); NETCONF, agentless, Windows and IoT, Table 6.6
(`netconf-acceptance.json`, `agentless-acceptance.json`, `windows-agentless-acceptance.json`,
`iot-lab-2026-12-07/iot-acceptance.json`); intent accuracy, Table 6.8
(`labels-qwen2.5-1.5b-after-fix.json`); soak, section 6.3.8
(`soak-integrated-8.9h.summary.json`); December results, section 6.3.9 (`soak-2026-12-12`,
`planner-eval-2026-12-12`, `vm-verify-2026-12-13`, `vm-verify-2026-12-13b`, `vm-verify-2026-12-13c`,
`atomic-red-team-2026-12-13`, `windows-approval-trial-2026-12-12`, `priority-load-2026-12-13`).

TODO: update the abstract at code freeze.

Keywords: Linux administration, local language models, typed actions, polkit, eBPF, BPF LSM,
intrusion detection, incident response, NETCONF.

## Acknowledgements

TODO: acknowledgements (supervisor, department, anyone who helped with the lab or testing).

## Table of contents, list of figures, list of tables

TODO: generate when the report is converted (for example with pandoc `--toc`; see
`docs/report/build_report.py`). Tables are numbered per chapter in the text (Table 6.1 and so on).
The report has no figures yet. TODO: decide whether to add architecture and sequence diagrams to
chapter 4.

## List of abbreviations

| Abbreviation | Meaning |
| --- | --- |
| ACL | Access control list |
| AI | Artificial intelligence |
| API | Application programming interface |
| BCC | BPF Compiler Collection |
| BGP | Border Gateway Protocol |
| BPF | Berkeley Packet Filter (in this report, the in-kernel virtual machine also called eBPF) |
| BTF | BPF Type Format |
| C2 | Command and control (attacker server) |
| CI/CD | Continuous integration and continuous delivery |
| CLI | Command-line interface |
| CPU | Central processing unit |
| eBPF | Extended Berkeley Packet Filter |
| EVPN | Ethernet Virtual Private Network |
| FR | Functional requirement |
| FYP | Final-year project |
| gNMI | gRPC Network Management Interface |
| HTTP | Hypertext Transfer Protocol |
| ID | Identifier |
| IoT | Internet of Things |
| IPC | Inter-process communication |
| IPv4, IPv6 | Internet Protocol versions 4 and 6 |
| JSON | JavaScript Object Notation |
| JSONL | JSON Lines (one JSON object per line) |
| LBPH | Local Binary Patterns Histograms (face recognizer) |
| LLDP | Link Layer Discovery Protocol |
| LLM | Large language model |
| LSM | Linux Security Module |
| MERN | MongoDB, Express, React and Node.js (project recipe) |
| MPTCP | Multipath TCP |
| MQTT | Message Queuing Telemetry Transport |
| NAT | Network address translation |
| NETCONF | Network Configuration Protocol |
| NFR | Non-functional requirement |
| NIST | National Institute of Standards and Technology |
| NTP | Network Time Protocol |
| OS | Operating system |
| PAM | Pluggable Authentication Modules |
| PLC | Programmable logic controller |
| polkit | The Linux authorization framework (formerly PolicyKit) |
| QA | Quality assurance |
| QoS | Quality of service |
| RESTCONF | REST-based configuration protocol for YANG data |
| RSS | Resident set size (memory) |
| SDS | Software design specification |
| SIEM | Security information and event management |
| SOC | Security operations centre |
| SRS | Software requirements specification |
| SSH | Secure Shell |
| TCP | Transmission Control Protocol |
| UDP | User Datagram Protocol |
| UID | User identifier |
| VAD | Voice activity detection |
| VLAN | Virtual local area network |
| VM | Virtual machine |
| VXLAN | Virtual Extensible LAN |
| WER | Word error rate |
| WSL, WSL2 | Windows Subsystem for Linux (version 2) |
| YANG | Data modelling language for network configuration (section 2.12.2) |

TODO: check the list against the final text at code freeze; the outline also names SLM (small
language model), which the chapters do not currently use.
