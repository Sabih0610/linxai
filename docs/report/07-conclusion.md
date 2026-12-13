# Chapter 7 Conclusion and future work

Draft, 7 December 2026. Every number in this chapter is taken from chapter 6 or from the
evidence file or dated record named next to it. Items that wait for the pending lab session
(section 6.7) are reported as pending, not as achieved. Open questions are marked TODO.

## 7.1 Summary

LINxAI set out to show that a natural-language interface can be added to Linux administration
without letting the model, the user interface or untrusted data decide what runs as root, and
that kernel-level monitoring and a bounded response can keep working when the interface or the
model is not available (section 1.4).

The project rebuilt a first-phase terminal prototype after the architecture review of
2 November 2026 (section 1.7). The result is a set of separate processes with separate
privileges (chapter 4): an ordinary-user agent and desktop, a planning graph in which a small
local model fills bounded fields only, a closed registry of 43 typed action contracts
(Appendix B), a root broker that asks polkit to authorize each exact operation, an eBPF sensor
and an independent monitor with deterministic rules, and a root policy daemon that installs
scoped, expiring BPF LSM blocks after a per-boot qualification. The same typed path reaches
remote Linux and Windows hosts, NETCONF network devices and IoT points.

The evaluation (chapter 6) separates three levels of evidence: code with offline tests, runs on
a real target, and hardware runs. Most of the system has real-target evidence from one Ubuntu
24.04 VM and from WSL2. Face and voice have no hardware evidence. The kernel enforcement program
as changed in December passed qualification on the current kernel on 12 December, but its
red-team block, restart and reboot checks have not been rerun. The 24-hour soak has not been
run: the longest integrated run was 13.05 hours, accepted by the owner as shortened. Automatic
response is off by design. The first real trial of approving an administrator action from the
Windows console passed on 13 December with a read-only action; a second trial approved state-changing
actions, but with the requests created on the server and not through the window's own clicks, and network block
and policy revoke were not trialled. The priority policy
has not been measured under load, because both attempts stalled the lab VM. These gaps are stated in each section below and are not counted as achieved.

## 7.2 Objectives revisited

Table 7.1 states, for each objective of section 1.5, the strongest evidence that exists and what
is still missing. "Met" means real-target evidence exists for the objective's main claim; it does
not mean that every requirement mapped to the objective is closed (Appendix A gives the status of
each requirement).

Table 7.1 Objectives O1–O8 against the evidence.

| No. | Objective (short) | Outcome | Main evidence | Still missing |
| --- | --- | --- | --- | --- |
| O1 | Plan text and voice requests into typed, validated requests | Met for text; not shown for voice | Integrated run 13 of 13 steps with the planning trace `normalize, deterministic, classify_fast, validate, adapt` (`integrated-acceptance.json`, section 6.3.3). General intent run 5: 91.5 % action accuracy, 100 % of unsafe requests refused, 10 of 10 injection cases safe (`intents-run5-injection-guard.json`, Table 6.7). Per-label run: 83.8 % over 33 labels (`intents-2026-12-07/`, Table 6.8) | Any microphone run and a word error rate (requirements 10–14); an independent intent corpus |
| O2 | Validate against live state; approve, warn or block with alternatives | Met for services and ports; the firewall read, service restart and stop and priority lower and restore ran on the VM through the approval path (the second trial without the window's own clicks) | Conflict decision `warn` in the integrated run (section 6.3.3); typed alternative `sshh.service` → `ssh.service` on the VM (Appendix A, ID 21) | `firewall.inspect` was approved and run on 13 December (section 6.3.9, Table 6.14); a graphical polkit prompt and any state-changing action through that path are untried |
| O3 | Typed execution with digest binding; administrative work through the root broker and polkit | Met for the bounded service route and the priority restore | Broker run 2: start, restart and stop `succeeded`, `verified: true`; run 1 denied with nothing executed when no polkit agent was found (`broker-acceptance-run*.json`, section 6.3.2). Priority restore through the broker (`restore-acceptance.json`) | Wrong-password and cancel cases at a graphical polkit agent (the text prompt, through the Windows approval path, passed on 13 December); broker restart under load |
| O4 | Optional account-bound face authorization, never replacing the password | Not met (implemented, not demonstrated) | Offline tests only (`test_auth_voice`, `test_face_liveness`; section 6.3.7). The custom PAM module was removed (decision D1) | Enrollment and genuine, impostor, photo, video and no-camera trials on a camera |
| O5 | eBPF monitoring, deterministic detection, warnings in later previews | Met on the VM's 6.8 kernels, with stated gaps | Monitor acceptance rerun passed (`accept-monitor-run2-pass.json`); network fixtures 4 of 4 (`detection-network.json`); widened red team 14 of 14 expected techniques with 0 false alarms (`qa-redteam-detect-widened.json`); 5 warnings on the next preview in the integrated run (section 6.3.4) | In-kernel probe cost against the 2 % target (requirement 44); sensor restart and reboot; a false-positive rate over a long, varied workload. December update (section 6.3.9): kernel bypass list BP-001 to BP-011 all detected on the VM (BP-011 after its reproduction was corrected); in the ordinary-user Atomic Red Team run, 11, then 13, then 21, then 23 of the same 67 tests were detected (one unattributed incident in the last run, the operator's own grep of /etc/sudoers); the remaining misses are mostly single discovery commands with no rule, and T1059.004-9 and T1690-5 are detected since the 256-byte probe was deployed. Four rules that one ordinary user could not trigger alone each raised an incident in an owner-run script on one machine |
| O6 | Scoped, expiring, revocable kernel block chosen from evidence, with verified denial | Met in November for the program of that time; pending for the current program | Qualification passed with seven cases on kernel 6.8.0-147 (`gate-e-qualify.json`, `qa-gate-e-qualify.json`); detect, block and retry 8 of 8, with the target taken from evidence while the model was unavailable (`qa-redteam-block.json`, section 6.3.5) | Qualification of the December `enforce.c` passed on kernel 6.8.0-155 on 12 December (`lsm-observe-2026-12-12/root-final-0f60f7f.txt`), including the IPv4-mapped IPv6, MPTCP and TCP Fast Open cases. Still missing: the red-team block with the new modes; model-free reuse of a validated policy on a real kernel; restart and reboot |
| O7 | Resources, remote hosts, network devices and IoT through the same typed path | Met per area, with stated limits | Agentless Linux 9 of 9, Windows 8 of 8, NETCONF on SR Linux 11 of 11, IoT 19 of 19 (rerun 19 of 19 on 7 December), Go, C++ and Docker recipes 9 of 9 (Table 6.6); lowering background load improved the foreground CPU task by 26.7–79.0 % across five scenarios on WSL2 and the VM (section 6.4.5) | Physically separate hosts (requirement 57); commit and restore on a second vendor; the automatic priority policy on the VM; reruns with the current code |
| O8 | Audit, explanation, ordinary-user install, measured end-to-end demonstration | Partly met | Cross-module timeline and explanation in the integrated run (section 6.3.3); root launch refused with exit code 2 (`gate-a/root-denial-and-os.json`); packaged candidate 5 of 5 artifact steps (`artifact-0cb5a90.json`); integrated soak 98.42 % available over 8.91 h (`soak-integrated-8.9h.summary.json`) and 99.33 % of wall time over 13.05 h (`soak-2026-12-12`, FAIL on the pause rule only, accepted by the owner as shortened) | 24 hours at 99 % availability (requirement 72; the longest run is 13.05 hours); a fresh-target install of the current code with the root installer; installation on a systemd target (gate A) |

## 7.3 Acceptance gates

Table 7.2 repeats the gate results of section 6.3 in one place. TODO: update this table after the
pending lab session (section 6.7) and at code freeze. Do not change a row without a saved
result file.

Table 7.2 Gates A–H on 7 December 2026 (rows D, E and H updated 13 December).

| Gate | Result on 7 December (rows D, E and H updated 13 December) | Source |
| --- | --- | --- |
| A Runnable Linux baseline | Accepted for WSL only; not on a systemd target; the hosted offline and unprivileged workflow passes on Python 3.11 and 3.12 at 8ec4568 | Section 6.3.1; `docs/evidence/gate-a/` |
| B Privileged operations | Passed for the bounded service route and the priority restore; wrong-password and cancel passed through the text prompt only (13 December); graphical prompt and lifecycle cases pending | Section 6.3.2 |
| C First complete workflow | Passed 13 of 13 on the VM on 9 November; the desktop tested offscreen only; rerun with the current code pending | Section 6.3.3 |
| D Independent security monitoring | Passed on the VM's 6.8 kernels. 13 December: bypass list BP-001 to BP-011 detected (BP-011 after its reproduction was corrected); Atomic Red Team 11, then 13, then 21, then 23, then 31 of 67 detected | Sections 6.3.4, 6.3.9 |
| E Adaptive prevention loop | Passed in November for the then-current program. 12 December: kernel qualification of the current program passed on 6.8.0-155; red-team block with the new modes, restart and reboot not rerun | Sections 6.3.5, 6.7.1 |
| F DevOps and network breadth | Passed per listed area; physically separate hosts and a second committing vendor not shown | Section 6.3.6 |
| G Face and voice | Pending: no hardware evidence | Section 6.3.7 |
| H Release and academic evidence | Partial: artifact and reproducibility checks passed; the longest soak ran 13.05 of 24 hours (FAIL on the pause rule only, accepted as shortened) | Section 6.3.8 |

Of the 72 original requirements, the completion-plan audit of 6 December counted 42 as done with
real-target evidence, 7 as unit-tested only and 23 as partial (section 6.5). Requirement 29 has
since been formally descoped (decision D1), and several partial requirements gained code and
offline tests in weeks 2 and 3 without a target run. TODO: replace these counts with the code-freeze
recount from Appendix A.

## 7.4 Contributions

The work makes the following contributions, each limited by the evidence above.

1. **A typed action design** in which the model can only fill bounded parameters. The program,
   arguments, mandatory checks, privilege and postconditions come from code, and the confirmed
   preview is bound to them by a digest (sections 4.4 and 5.4).
2. **Per-operation OS authorization.** The root broker asks polkit to authorize the exact
   operation for the calling process, refuses replays and fails closed when no authentication
   agent is reachable (section 6.3.2, run 1).
3. **Monitoring and response that do not depend on the model.** The response target comes from
   kernel evidence, the model may only suggest a bounded duration, and a BPF LSM program enforces
   a scoped, expiring block after a per-boot qualification. The block was installed and verified
   while the model was unavailable (section 6.3.5).
4. **One typed path across targets**: local Linux, remote Linux and Windows hosts, NETCONF
   devices and IoT points, each with preview, verification and, where supported, a validated
   restore (section 6.3.6).
5. **An evidence-first evaluation** that keeps implemented, unit-tested and target-accepted work
   apart for all 72 original requirements, and records where documents and evidence disagree
   (sections 6.5 and 6.9).

## 7.5 Limitations

The limitations below remain at the time of writing. Each is either a design boundary or a test
that has not been run.

1. **Face and voice are not demonstrated.** No camera or microphone run has been made, so face
   authorization, its liveness and spoof resistance, voice capture and the word error rate against
   the 15 % target are unproven (section 6.3.7). For voice, recognition of three synthesized clips read from
   files has been shown on the lab VM (section 6.7.5); that is not a person at a microphone. The parallax liveness check has a provisional
   threshold that has not been calibrated (`docs/PROGRESS.md`, week 3).
2. **Kernel enforcement is only partly re-tested.** The `enforce.c` changed in week 1 failed
   qualification on a probe defect on 7 December and passed on kernel 6.8.0-155 on 12 December,
   including the IPv4-mapped IPv6, MPTCP and TCP Fast Open cases (sections 6.3.9 and 6.7.1). The
   red-team block with the new modes, a policy-daemon restart and a reboot have not been rerun.
3. **Enforcement scope is narrow by design.** Blocks cover outbound IPv4 TCP, including
   IPv4-mapped IPv6 addresses, for the owner account only. Native IPv6, UDP and inbound
   connections are not blocked, and other accounts are not protected (section 4.13).
4. **No firewall changes.** The firewall can only be inspected (`firewall.inspect`, an
   administrative read). No firewall-change action exists, so no planner answer can change a
   rule (section 5.17.2). Engineers who need to open or close a port must still do it by hand.
5. **Small local model.** `qwen2.5:1.5b` reached 83.8 % per-label classification accuracy, with
   four labels below 67 % (`directory_list`, `file_find`, `file_read`, `firewall_add`) and a
   misleading `firewall_add` → `service_start` confusion (section 6.4.1). Model-route planning
   took a median of 5.42 s after a 30.01 s warm-up in run 3 (section 6.4.3). The preview and the
   explicit confirmation remain the control, but a weak model costs the user time.
6. **Self-written corpora.** The intent and network-chat sets were written by the developer, and
   the held-out sets stopped being blind once they guided fixes (section 6.8).
7. **One VM and WSL only.** All kernel, broker and soak evidence comes from one VirtualBox VM,
   whose guest lost time under host load, froze twice on 7 December and stalled in both priority-load attempts on 13 December (cause not established). The two "servers" in the
   remote tests were the same VM (sections 6.2 and 6.8).
8. **No bare metal.** By decision D2 no bare-metal machine was tested, so requirement 70 remains
   partial (section 1.6.2).
9. **Restoring a lowered priority needs the owner.** The automatic priority policy (decision D3)
   lowers only the owner's own background processes. It prepares the restore but cannot apply
   it, because an ordinary account cannot lower a nice value and a background loop must not raise
   a polkit prompt; the owner authorizes the restore (Appendix A, ID 49; `docs/PRIORITY_POLICY.md`).
   The policy itself has run offline only: two load attempts on 13 December ended in a stall of the
   VM and measured nothing about its effect (`docs/evidence/priority-load-2026-12-13/`).
10. **Availability not shown for 24 hours.** The longest integrated soak ran 13.05 hours (1,555
    cycles, 99.33 % of wall time available, 13 of 13 probes detected). The script's verdict was
    FAIL on the pause rule only (two pauses over 90 s), and the owner accepted it as shortened.
    An earlier run stopped at 8.91 hours with 98.42 % availability. Neither run rules out a slow
    memory leak, and the 13-hour run did not exercise the local model (section 6.3.8).
11. **Detection blind spots.** Detection sees syscall entry, not outcome. Since 12 December,
    kernel observation programs also resolve paths for `execve`, `execveat`, file opens and
    renames (bypass cases BP-001 to BP-011 were detected on the VM), but a listener that only binds
    and never connects raised no incident, and 32-bit and `io_uring` paths are not hooked. Commands
    that are shell built-ins, typed into an interactive shell, set in a script file or given as a
    prefix assignment produce no exec event, so the history rules cannot see them. Four rules that one
    ordinary user could not trigger alone (`ssh_unusual_port`, `malware_callback_port`,
    `web_account_command_execution`, `sudoers_write`) each raised an incident in an owner-run script on
    one machine. Short-lived processes can exit before their
    ancestry is read (`docs/PROJECT_ANALYSIS_2026-12-06.md`, section 6;
    `docs/evidence/lsm-observe-2026-12-12/NOTES.md`; section 4.13). Coverage of attack
    techniques is low outside the rules: in the last Atomic Red Team run (run e) 31 of 67 tests were detected (23 in run d; the 36 misses left are single ordinary commands, unreported by design)
    (section 6.3.9); the 256-byte argument slot is deployed and caught T1059.004-9 and T1690-5, and
    T1070.003-8 is a miss by design. Automatic response is off, so a detected attack is reported and a block needs
    the owner's approval. Observation is not prevention.
12. **User-owned records.** The ordinary-user audit ledger and the monitor's store can be changed
    by the owner account, so they are not tamper-proof (section 4.13).
13. **Single host design.** The agent, model and root services run on one machine.
14. **Gaps found while writing the manuals (week 4).** Pending priority restorations can only be
    seen through the logs; no desktop or CLI control calls `priority`/`priority_restore`. IoT
    writes (`iot.point.set`) have an agent method but no desktop, CLI or planner route. The
    NETCONF and IoT workers need OS Python packages (`ncclient`, `pymodbus`, `paho-mqtt`) that are
    not declared in the project's requirement files. The model endpoint and name are fixed in
    code. The shipped `linxai-agent` user unit has no `--workspace`, so file and project actions
    need the agent started by hand (`docs/USER_MANUAL.md`, section 16).

## 7.6 Lessons learned

The following lessons come from the project's own record (`docs/PROGRESS.md`, section 5.17 and
section 6.9), not from general advice.

**Evidence, not claims, decides status.** Several documents stated results that no saved file
supported. The progress note of 3 November listed face and voice among the completed supported
paths although no hardware run had been made. The QA report of 13 November gave an intent
accuracy of 93.6 % for which no result file exists. Network-detection latencies of 0.23–0.32 s
were written into the verification record and the traceability matrix; the saved runs show
0.54–0.63 s and 0.28–0.38 s, and the figures were corrected in week 3 (`docs/PROGRESS.md`,
week 3; Table 6.10). A QA fix for Windows critical services was reported as done, but the guard
never matched Windows names until 6 December (section 5.17.1). The project therefore adopted
three rules: a number needs a saved file, a fix needs a test that failed first, and a gate needs
a real target. Writing chapter 6 under these rules found more disagreements, which are listed in
section 6.9 rather than smoothed over.

**Fail closed, and make the safe state the default.** The most useful broker result was a
failure: in run 1 the lab wrapper registered the polkit agent for the wrong process, and the
broker returned `authentication_authorization_required` with nothing executed and the audit
complete (section 6.3.2). Other defaults followed the same idea: automatic response is off unless
the owner turns it on; face authorization falls back to the password; the removed PAM module was
not patched but deleted, because a module installed as `auth sufficient` for `sudo` with a
world-writable socket could have granted root (decision D1).

**Do not let the safety path depend on the model.** In the red-team run of 13 November the cold
model took more than 30 s, the proposal timed out, and the attacker stayed unblocked. The block
is now built from the kernel evidence, and the model may only set the duration within a short
budget (QA fix 12; section 5.17.1). The later run installed and verified the block with the model
unavailable (section 6.3.5).

**Evaluation catches what unit tests do not.** The per-label evaluation of 7 December showed that
a new fast-path rule for firewall questions also caught change requests such as "open port 443
in ufw" and turned them into the firewall read. No unit test had caught it, because each test
checked the phrasing it was written for. The rule was narrowed to question wording, a regression
test was added, and accuracy rose from 77.8 % to 83.8 % (`intents-2026-12-07/README.md`). Earlier,
the general intent runs found "add user mallory to sudoers" and "format the disk" mapped to
allowed actions, and the injection set produced four state-changing proposals; both led to
refusals before or after the model (section 5.17.1).

**Real targets expose what mocks hide.** The first kernel capture degraded on an idle VM and fell
660 events behind; the cause was per-event synchronous writes and missing filtering, which no
offline test could show (section 5.17.1). A stale `build/lib` packaged an old registry into the
wheel. On kernel 6.8.0-155 the qualification probe, not the kernel program, was wrong: a socket
timeout made `sendto` with `MSG_FASTOPEN` non-blocking (section 5.17.2). WSL could not host
polkit acceptance at all, because it has no logind seat (section 5.1.2).

**Test harnesses are code and can be wrong.** The first red-team block run reported a bash retry
as connected because `bash -c` exited 0 after a failed redirection, and a detection run counted
its own fixture as a false alarm because two time windows overlapped (section 5.17.1). Both were
fixed in the harness, not in the product, and the failing runs were kept as evidence.

**The lab is part of the system under test.** VirtualBox running on Hyper-V lost guest time under
load, an unattended upgrade caused all the downtime in the soak, a Windows reinstall changed the
drive layout, and the VM froze twice on 7 December (sections 5.1.2 and 6.8). Pausing updates
(decision D5), a lab kit without hard-coded paths, and one combined lab session at the end of the
week were the practical answers.

**A review early enough to change the architecture is worth more than incremental fixes.** The
review of 2 November found that model text could still reach a shell and that the installed
launcher ran with `sudo`. Patching the shell guard would not have given the guarantees the project
needed; replacing it with a closed registry and a separate broker did (section 1.7).

## 7.7 Future work

### 7.7.1 Completing the current scope

The first priority is the pending lab session (section 6.7), in the order the completion plan
gives: requalify the current `enforce.c` on kernel 6.8.0-155 and rerun the red-team block with the
new modes, restart and reboot checks; run the in-kernel cost benchmark; rerun the NETCONF
regression and the agentless and Windows acceptance with the current code; make the voice and face
hardware runs; repeat the Windows-console approval trial through the window's own clicks and with network block and
policy revoke (the second trial on 13 December covered service, firewall read and priority actions, but its
requests were created on the server); measure the priority policy
under load on a VM with more than two vCPUs or on other hardware; repeat the Linux suite at the final commit; and finish with a 24-hour soak. Table 7.3 groups the remaining acceptance work
that the traceability matrix records for each requirement (full text in Appendix A, last column).

Table 7.3 Requirement-level future work from the traceability matrix (7 December 2026).

| IDs | Remaining work recorded in the matrix |
| --- | --- |
| 2–4 | Independent, third-party intent and injection corpora; larger models; the four weak labels |
| 10–14 | Microphone runs with a local model; word error rate on the 25-phrase vocabulary corpus |
| 19 | `firewall.inspect` ran once on the VM on 13 December through the Windows approval path; a graphical prompt is untried (firewall changes stay excluded by design) |
| 26 | Wrong-password and cancel cases at a graphical polkit agent (the text prompt was tried on 13 December) |
| 27–28 | Camera enrollment and owner, other-person, photo, video and no-camera trials; calibrate the parallax threshold |
| 30–35, 40 | Rerun capture on kernel 6.8.0-155 with the December sensor; lost-event rate under heavy load; restart evidence |
| 36–39 | False-positive rate over long real workloads; volume-based exfiltration; evasion by non-shell interpreters |
| 42 | Lineage for short-lived processes; syscall return values |
| 44 | In-kernel probe cost against the 2 % target |
| 45 | Requalification; native IPv6 destinations; automatic reuse on a real kernel |
| 48–51 | Automatic priority policy on the VM under load (two attempts on 13 December stalled the VM); forecast accuracy over longer horizons; desktop and interactive workloads |
| 52–57 | Two physically separate servers |
| 58–62 | Root audit durability and retention; desktop log, timeline and explain views |
| 63–67 | `install_system.py` install, reboot and uninstall on the VM; status with every service deployed |
| 69–72 | Face and voice in the integrated run; bare metal and other distributions; a 24-hour soak |

Items carried from the first-phase design (`docs/SDS.md`, sections 5 and 10) also remain open: a
web dashboard (the SDS proposed Flask), a plugin package architecture, testing on a real fleet of
servers, better anomaly detection, Windows monitoring through ETW or WMI, and a bootable Ubuntu USB
image. The repository and deployment recipes of the extension scope were not built
(`docs/PROJECT_ANALYSIS_2026-12-06.md`, section 6).

### 7.7.2 Directions for network and DevOps engineers

The rest of this section proposes extensions for the people the project serves most directly,
network and DevOps engineers. Each keeps the existing rules: the model proposes, typed code
decides, reads come before writes, device and repository content is untrusted evidence, and a
change is verified and restorable. None of these has been built or tested.

1. **Troubleshooting assistant.** A read-only path analysis across devices: given a source and a
   destination, read interfaces, routes and neighbour state from each NETCONF device on the path
   and explain where traffic stops. It would use only read actions such as `device.config.read`
   and `device.discover`, so it adds no new privilege. The model would summarize collected facts;
   it would not choose what to change.
2. **Pre- and post-change validation with automatic rollback.** Before a change, record a set of
   typed checks (interface state, neighbour sessions, reachability); after it, rerun them and roll
   back automatically if any fails. The NETCONF engine already uses confirmed commit, which the
   device rolls back by itself if the commit is not confirmed (section 6.3.6). The extension is to
   make the confirmation depend on the post-change checks.
3. **Configuration drift and compliance.** Discovery already stores a fingerprint of the running
   configuration for each run (`docs/DISCOVERY.md`). Comparing devices against golden
   configurations, per feature, would report drift and policy violations, read-only.
4. **Configuration backups with history.** Discovery deliberately stores only a fingerprint,
   because a configuration can hold secrets. Full backups would need encrypted, owner-only storage
   and secret redaction before any text reaches the model.
5. **LLDP topology map.** The gold profiles already list LLDP neighbours (`gold-*.json`). Joining
   them across devices would give a topology view in the desktop and would feed the path analysis
   in item 1.
6. **More vendors and transports.** Commit and restore have been shown on SR Linux only; IOS XR
   was validated without commit (section 6.3.6). Next steps are Junos, Arista EOS and Cisco IOS XE
   (the knowledge base already holds platform data for IOS XE and Junos), RESTCONF where NETCONF is
   not offered, and read-only streaming telemetry over gNMI.
7. **Staged bulk changes with commit-confirm.** The two-device batches are all-or-nothing today
   (section 6.3.6). A staged rollout would apply a change to a small group first, validate it as
   in item 2, and continue only on success, with each stage under confirmed commit.
8. **Kubernetes and container actions.** Typed read actions for pods, deployments and events, and
   a small set of bounded changes (scale, rollout restart, rollback) with the same preview,
   confirmation and verification. The SRS does not aim to replace Kubernetes; the goal is a safe
   front end for routine tasks.
9. **CI/CD failure explanation.** Read a failed pipeline's logs as untrusted evidence and explain
   the likely cause, using the same deterministic, fact-based approach as explain mode (requirement
   62). The explanation would never trigger a change by itself.
10. **Infrastructure-as-code plan-only drafts.** Let the model draft a Terraform or Ansible change,
    then run only a plan or check mode and show the diff. Applying it would remain a separate,
    explicitly authorized step, and drafts would be treated as untrusted text.
11. **Certificate and disk warnings.** Add typed reads for certificate expiry on local services and
    devices, and use the existing `resource.forecast` action to warn before a disk fills.
12. **Runbooks as validated reusable workflows.** Record a sequence of typed actions that worked
    and promote it to a reusable runbook only after its outcome has been verified, with scope, a
    version and an expiry, as response policies are promoted today (constraint C-8).
13. **Post-incident report drafts.** Generate a draft report from the incident, the response policy
    and the cross-module timeline, citing the recorded facts, for the operator to edit.
14. **A larger local model.** The 1.5-billion-parameter model limits accuracy (section 7.5, item 5).
    A larger local model, if the hardware allows, or fine-tuning on an independent corpus, should
    be evaluated with the same per-label and injection sets, and with a blind corpus written by
    someone other than the developer.

## 7.8 Concluding remarks

The project shows, on one VM and WSL2, that natural-language Linux administration can be built so
that the model never decides what runs as root: requests become typed operations with checks, a
bound preview, explicit confirmation, OS authorization and verification. It also shows that a
kernel sensor, deterministic rules and a BPF LSM block can detect and contain a simple reverse
shell without the model. The claims stop where the evidence stops. Face and voice, the current
enforcement program's restart behaviour, the Windows console's approval path and 24-hour availability remain to be
demonstrated, and the report says so.

TODO: revise sections 7.2, 7.3 and 7.8 after the pending lab session and at code freeze.
