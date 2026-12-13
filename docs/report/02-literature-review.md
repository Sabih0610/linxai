# Chapter 2 Literature review

Draft, 7 December 2026.

> **Note to the author.** Every reference in this chapter is marked **[verify]**. Each one was
> chosen because it is a well-known work or official documentation, but titles, author lists,
> years, venues and URLs were written from memory and have not been checked against the
> originals. Before submission, open each source, confirm the details, confirm that the text
> here describes it fairly, and then remove the mark. Remove any reference that cannot be found.
> Claims about third-party tools describe their documented purpose only; they were not tested
> in this project. No statistics from other works are quoted in this draft on purpose.

## 2.1 Introduction

LINxAI combines ideas from several fields that are usually studied apart: natural-language
interfaces to the operating system, language-model agents, local inference, speech and face
interfaces, kernel observability and enforcement, host intrusion detection, incident response,
privilege separation, configuration management and network automation. This chapter reviews
each field briefly, with a focus on the problems that shaped the design in chapter 4. Section
2.12 then compares existing approaches and states the gap that LINxAI addresses.

## 2.2 Natural-language interfaces to the shell

Translating English into shell commands has been studied as a semantic-parsing task. NL2Bash
(Lin et al., 2018) provided a corpus of English descriptions paired with Bash one-liners and
baseline translation models. The NLC2CMD competition at NeurIPS 2020 (Agarwal et al., 2021)
evaluated systems on the same kind of task and discussed how to score a predicted command
against a reference. Both works treat the output as a command string. Their metrics measure
whether the string is close to the reference, not whether running it would be safe in the
current state of a particular machine.

With large language models, this translation moved from research into everyday tools.
Examples include ShellGPT, GitHub Copilot in the command line, and Open Interpreter. According
to their documentation, these tools generate a command or a short program from a request and
usually show it to the user, who then chooses whether to run it in the normal shell or
interpreter **[verify each tool's current behaviour]**. This is a useful safeguard, but the
decision rests entirely on the user reading the generated text correctly. Once accepted, the
command runs with the user's full rights, and with `sudo` it runs as root. Nothing ties the
confirmation to checks of live state, and nothing verifies the outcome afterwards.

LINxAI keeps the idea of a preview and a confirmation, but changes what is previewed. The user
does not confirm model text. They confirm a typed action whose program, arguments, checks and
postconditions come from fixed code (section 4.4).

## 2.3 Language-model agents and tool use

An LLM agent uses a model to choose actions, calls tools, observes the results and continues.
ReAct (Yao et al., 2023) interleaves reasoning steps with tool actions and observations.
Toolformer (Schick et al., 2023) showed that a model can learn when to call external APIs.
Frameworks such as LangGraph express an agent as a graph of steps with explicit state and
routing **[verify]**. Benchmarks have since measured agents in operating-system settings.
AgentBench (Liu et al., 2024) includes an operating-system environment, and InterCode (Yang et
al., 2023) provides interactive Bash and SQL environments with execution feedback.

These works mostly measure whether an agent completes a task. Safety is studied separately.
ToolEmu (Ruan et al., 2024) used a language model to emulate tool execution so that risky agent
behaviour could be found without real damage, and reported that agents often take risky actions
when instructions are underspecified **[verify the exact framing]**. The common theme is that
an agent which can call a general tool, such as a shell, has the full power of that tool.

LINxAI uses a bounded planning graph (normalize, deterministic rules, fast classification,
phrase matcher, plan cache, model, validate, adapt) built so that it can run on LangGraph or on a small built-in runner
(`ai/workflow.py`). The graph does not loop through tools. Its only output is one typed
request, which then goes through validation, preview, confirmation and authorization outside the
model.

## 2.4 Safety problems of model-driven operations

Three safety problems from the literature are directly relevant.

**Wrong or harmful output.** A model may produce a plausible command that is wrong for the
system it runs on, or that is destructive. Model output also carries labels that look like
controls, such as a "risk level" or "requires sudo". These are themselves model output and can
be wrong.

**Excessive agency.** The OWASP Top 10 for LLM Applications lists prompt injection and
excessive agency among the main risks of LLM-based applications (OWASP Foundation, 2023 and
later editions) **[verify list names and edition]**. Excessive agency means giving a model more
functions, permissions or autonomy than the task needs. OWASP's AI Agent Security Cheat Sheet
(OWASP Foundation, n.d.) recommends keeping authorization outside the model and treating tool
outputs and memory as untrusted. The NIST AI Risk Management Framework (NIST, 2023) gives a
general structure for managing such risks but does not prescribe controls for this setting.

**Prompt injection.** Perez and Ribeiro (2022) showed that instructions inside user input can
override a model's intended task ("goal hijacking"). Greshake et al. (2023) described indirect
prompt injection, in which the instructions arrive in data that the application retrieves, such
as a web page or a document, rather than from the user. For an operations tool the "data"
includes file contents, log lines, command output, remote device replies and security events.
Any of these may contain text written by an attacker.

These problems lead to three design rules used in LINxAI: model output never authorizes
anything; untrusted evidence never becomes an instruction; and the set of things the model can
cause is limited to a closed list of typed actions with bounded parameters. The project also
added a guard that refuses state-changing proposals when the request text is quoted, translated
or phrased as an override (`ai/local_planner.py`).

## 2.5 Local and offline inference

Running models locally avoids sending system data to a third party and works without a
network. Small open-weight models make this practical on ordinary hardware. The Qwen2.5 family
(Qwen Team, 2024) includes models from 0.5 billion parameters upwards. Runtimes such as
llama.cpp (Gerganov, n.d.) and Ollama (Ollama, n.d.) load quantized weights and serve them on
a local port **[verify]**. Ollama can constrain output to JSON or to a given JSON schema
**[verify the feature and version]**, which helps a planner reject malformed answers.

The cost is accuracy and latency. A small model is more likely to misclassify a request than a
large hosted model, and a cold start can take much longer than a warm request. LINxAI therefore
puts deterministic rules and a fast-path classifier before the model, uses the model only to
choose an intent and fill slots, and validates every answer against a schema. Its own accuracy
and latency measurements are reported in chapter 6, not taken from the literature.

## 2.6 Speech interfaces

Whisper (Radford et al., 2023) is a speech recognition model trained on a large amount of
weakly supervised multilingual audio, released with open weights. Earlier end-to-end systems
such as Deep Speech (Hannun et al., 2014) showed that neural networks could replace much of the
traditional speech pipeline. faster-whisper re-implements Whisper inference on the CTranslate2
engine for lower CPU cost **[verify]**. Voice activity detection (VAD) selects the parts of an
audio stream that contain speech; the WebRTC VAD, available in Python as `webrtcvad`, is a
common lightweight choice **[verify]**.

Speech recognition is usually evaluated by word error rate (WER). General-purpose models are
not trained on Linux vocabulary such as unit names, paths and flags, so their error on technical
commands may be higher than on everyday speech. Requirement 14 sets a target WER of 15 % or
lower on technical vocabulary. In LINxAI a transcript only ever fills the request box and
produces a preview; it never confirms an operation.

## 2.7 Kernel observability with eBPF

The original BSD Packet Filter (McCanne and Jacobson, 1993) ran small filter programs inside the
kernel to select network packets. Extended BPF (eBPF) generalized this into a verified
in-kernel virtual machine whose programs can attach to many kernel events, including kprobes,
tracepoints and network hooks, and share data with user space through maps and buffers
(Gregg, 2019) **[verify]**. The BPF Compiler Collection (BCC) compiles C programs at load time
and provides Python bindings (IO Visor Project, n.d.).

Observability tools built on eBPF can record process execution, network connections and file
opens with low overhead and with kernel-level process identity. An observation at syscall entry
does not by itself say whether the call later succeeded, and it does not prevent it.

## 2.8 Kernel enforcement: LSM and BPF LSM

The Linux Security Modules framework (Wright et al., 2002) adds hooks at security-relevant
kernel operations so that a module can allow or deny them. SELinux (Loscocco and Smalley, 2001)
and AppArmor are the best-known users. Since Linux 5.7, BPF programs can attach to LSM hooks
("BPF LSM"), so a loaded program can return an error such as `-EPERM` and refuse an operation
(Linux kernel documentation, n.d.) **[verify the kernel version]**. BPF LSM must be compiled in
and listed in the active LSM order at boot.

Several open-source projects apply eBPF to runtime security:

- **Falco** (CNCF project, originally from Sysdig) evaluates rules over a stream of system
  events and raises alerts. Its documentation presents it mainly as a detection and alerting
  tool, with responses handled by separate components **[verify]**.
- **Tetragon** (Cilium project) provides eBPF-based security observability and documents
  runtime enforcement, such as sending a signal to a process or overriding the return value of
  selected kernel functions, configured through tracing policies **[verify]**.
- **Tracee** (Aqua Security) traces system events with eBPF and applies behavioural signatures
  for detection and forensics **[verify]**.

These tools are mature and far broader than LINxAI's sensor. They are configured by
administrators with policy files. They do not plan operations from natural language, and their
enforcement policies are written by people. A key point for this project is the difference
between a post-event signal and a refusal: killing a process after it has connected does not
prove that the connection was prevented. LINxAI uses BPF LSM hooks (`socket_connect` and
`socket_sendmsg`) so that a matching connection attempt fails, and it verifies the denial with a
test connection before reporting containment.

## 2.9 Host intrusion detection

Denning (1987) proposed an intrusion-detection model based on audit records and statistical
profiles of normal behaviour. Forrest et al. (1996) showed that short sequences of system calls
can describe normal process behaviour, so that deviations can indicate intrusion. Practical host
intrusion detection systems such as OSSEC and its fork Wazuh combine log analysis, file integrity
checking and rule-based alerts **[verify]**. The Linux Audit framework (`auditd`) records
kernel audit events according to configured rules **[verify]**.

Two broad approaches appear across this work. Signature or rule-based detection matches known
patterns, gives explainable alerts and misses new behaviour. Anomaly-based detection can flag
new behaviour but tends to produce false positives and needs clean training data. MITRE ATT&CK
(Strom et al., 2018) is a widely used knowledge base of adversary tactics and techniques, which
helps describe what a rule is meant to catch.

LINxAI uses fixed deterministic rules (`security/events.py` and the typed rule files in
`security/rules/`, some adapted by hand from public Falco and Sigma rule sets;
`docs/THIRD_PARTY_RULES.md`), for example sensitive credential
file access by a non-root process, execution from temporary directories, known attack tools, a
shell with a TCP socket on its standard input or output, and writes to persistence locations.
A separate novelty score (`security/lake.py`) is advisory only and never creates an incident or
a response. TODO: map each rule to ATT&CK technique IDs in chapter 4 or an appendix and verify
each mapping on the ATT&CK site.

## 2.10 Incident response practice

NIST SP 800-61 Revision 2 (Cichonski et al., 2012) describes an incident response life cycle:
preparation; detection and analysis; containment, eradication and recovery; and post-incident
activity. Revision 3 (Nelson et al., 2025) re-frames incident response around the NIST
Cybersecurity Framework 2.0 **[verify year and title]**. ISO/IEC 27035 gives a comparable
international process **[verify part and year]**. Common themes are that containment should be
proportionate and reversible where possible, that evidence must be preserved, and that actions
must be recorded.

Security orchestration tools automate parts of this cycle through playbooks. Automation reduces
response time but raises the cost of a wrong decision: an automated block on the wrong target
is itself an outage. This is the motivation for LINxAI's response design: the response target
comes from kernel evidence, not from the model; the scope (account, address, port) and duration
are limited by a root-owned configuration; every policy expires and can be revoked; automatic
reuse is off by default; and success is reported only after the kernel is seen to deny the
connection.

## 2.11 Privilege separation and authorization

Saltzer and Schroeder (1975) set out design principles that still guide this area, including
least privilege, complete mediation, fail-safe defaults and separation of privilege. Provos,
Friedl and Honeyman (2003) applied privilege separation to OpenSSH by splitting it into a small
privileged monitor and an unprivileged child that handles untrusted network input.

On Linux, `sudo` lets permitted users run commands as root after authentication
(sudo project, n.d.). Pluggable Authentication Modules (PAM) let administrators choose how
programs authenticate users (Samar and Schemers, 1995) **[verify]**. Neither decides what a
privileged operation is: `sudo` authorizes a command line, and PAM answers "is this the user?".
polkit (freedesktop.org, n.d.) provides authorization for privileged "mechanisms" that serve
unprivileged clients. The mechanism names an action, and polkit decides, according to
installed policy, whether the calling process may perform it, possibly after asking the user to
authenticate. polkit's own documentation stresses that the mechanism must treat its caller as
untrusted **[verify wording]**.

LINxAI follows the mechanism pattern. A small root broker accepts only typed requests, rebuilds
the operation itself, and asks polkit through `pkcheck` whether the calling process may perform
that exact operation, passing the action, target, operation ID and digest as details. The user
interface, the agent and the model stay unprivileged.

### 2.11.1 Face recognition and presentation attacks

Viola and Jones (2001) introduced a fast cascade face detector, available in OpenCV as Haar
cascades. Local Binary Pattern Histograms (Ahonen et al., 2006) describe a face by local
texture and are a light-weight recognition method also available in OpenCV. Both are well
understood but are not state of the art for accuracy or spoof resistance.

A face system can be fooled by a photograph or a video replay. ISO/IEC 30107-3 (2017) defines
how to test and report presentation attack detection **[verify]**. NIST SP 800-63B (Grassi et
al., 2017) treats biometrics as usable only together with a physical authenticator and sets
conditions on their use **[verify the exact conditions]**. These sources explain why LINxAI
treats face only as an optional, per-operation alternative to the password, keeps it off by
default, and requires a recorded qualification run (owner, wrong user, photo replay, video
replay, missing camera) before it can be used.

## 2.12 Configuration management and network automation

### 2.12.1 Configuration management

CFEngine (Burgess, 1995) introduced declarative, convergent host configuration. Later tools such
as Puppet, Chef, Salt and Ansible follow related ideas; Ansible applies YAML playbooks over SSH
without an agent on the managed host (Red Hat, n.d.) **[verify]**. "Infrastructure as code"
(Morris, 2016) describes managing such definitions like software. Two properties from this
field shaped LINxAI: idempotency (running a recipe twice does not change the result) and
reporting what changed. LINxAI's project recipes are idempotent and never overwrite the owner's
edits, but LINxAI is not a configuration-management system for fleets.

### 2.12.2 Network device automation

NETCONF (Enns et al., 2011, RFC 6241) is a protocol for installing and reading device
configuration, usually carried over SSH (Wasserman, 2011, RFC 6242). It defines datastores
including a candidate configuration, validation, and a confirmed commit that rolls back
automatically unless confirmed. YANG (Bjorklund, 2016, RFC 7950) is the data-modelling language
for this configuration, and RESTCONF (Bierman et al., 2017, RFC 8040) offers a similar model
over HTTP. OpenConfig defines vendor-neutral YANG models (OpenConfig, n.d.) **[verify]**.
NAPALM provides a common Python interface to several vendors' devices and documents which
operations each driver supports (NAPALM, n.d.). Batfish (Fogel et al., 2015) analyses
configurations before they are deployed.

LINxAI uses NETCONF with candidate, validate and confirmed commit, reads back the result, and
keeps a single-use restore. Its natural-language path maps a request to one of a fixed set of
typed configuration features, grounded in a capability profile of the specific device.

### 2.12.3 IoT protocols and remote access

Modbus (Modbus Organization, 2012) and MQTT (OASIS, 2019) are common protocols for industrial
and IoT devices. Neither was designed with strong authentication by default, which is why
LINxAI allowlists named points, checks value bounds, and requires authenticated, and off
loopback encrypted, MQTT sessions. Remote hosts are reached through SSH (Ylonen and Lonvick,
2006, RFC 4251) with pinned host keys.

## 2.13 Gap analysis

Table 2.1 summarizes the reviewed approaches against the properties LINxAI aims to combine. It
is a qualitative reading of the cited works and documentation, not a test of the tools.
**[verify every third-party row against current documentation]**

Table 2.1 Comparison of approaches (author's reading).

| Approach | Natural-language planning | Local model | Typed actions, no raw shell | Per-operation OS authorization | Kernel detection | Kernel refusal (not only a kill) | Verified, bounded response | Network devices / IoT |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NL-to-shell research (NL2Bash, NLC2CMD) | yes (offline task) | varies | no (command strings) | not addressed | no | no | no | no |
| LLM terminal assistants (ShellGPT, Copilot CLI, Open Interpreter) | yes | some can use local models | no (shell text or code) | no (`sudo` if used) | no | no | no | no |
| Agent frameworks (ReAct-style, LangGraph) | yes | depends on setup | depends on the tools given | not addressed | no | no | no | no |
| Falco | no | n/a | n/a | n/a | yes | not its main purpose | via other components | no |
| Tetragon | no | n/a | n/a | n/a | yes | yes (policy-defined) | policies written by people | no |
| Tracee | no | n/a | n/a | n/a | yes | not its main purpose | no | no |
| OSSEC / Wazuh | no | n/a | n/a | n/a | log/file based | no | active-response scripts | no |
| Ansible and similar | no | n/a | modules, but shell module exists | `become` (sudo) | no | no | no | yes (network modules) |
| NETCONF tooling (NAPALM, ncclient) | no | n/a | yes (structured config) | device credentials | no | no | no | yes |
| **LINxAI** | yes | yes (Ollama, qwen2.5:1.5b) | yes (closed registry) | yes (broker + polkit, exact operation) | yes (BCC sensor, 9 rules) | yes (BPF LSM, IPv4 TCP outbound) | yes (evidence target, scoped, expiring, verified) | yes (NETCONF, Modbus, MQTT) |

The gap is not that any single capability is new. Each exists in mature tools. The gap is the
combination, under one trust model, of: (a) natural-language planning by a local model that can
never authorize anything; (b) a closed set of typed operations with checks and postconditions
that the model cannot change; (c) operating-system authorization of the exact operation the
user previewed; (d) monitoring and enforcement that keep running without the interface or the
model; and (e) a response path in which the model's influence is limited to a bounded duration,
and success is claimed only after verification. LINxAI also differs in scale and maturity: it
covers a narrow set of actions, rules and enforcement modes, and is evaluated on one virtual
machine and a WSL2 lab, as chapter 6 reports.

## References

All entries are **[verify]**. TODO: choose the final citation style (IEEE or Harvard) and
reformat.

- Agarwal, M., et al. (2021). NeurIPS 2020 NLC2CMD Competition: Translating Natural Language to
  Bash Commands. *Proceedings of Machine Learning Research*, 133 (NeurIPS 2020 Competition and
  Demonstration Track). [verify]
- Ahonen, T., Hadid, A. and Pietikäinen, M. (2006). Face Description with Local Binary
  Patterns: Application to Face Recognition. *IEEE Transactions on Pattern Analysis and Machine
  Intelligence*, 28(12). [verify]
- Bierman, A., Bjorklund, M. and Watsen, K. (2017). *RESTCONF Protocol*. RFC 8040, IETF.
  https://www.rfc-editor.org/rfc/rfc8040 [verify]
- Bjorklund, M. (Ed.) (2016). *The YANG 1.1 Data Modeling Language*. RFC 7950, IETF.
  https://www.rfc-editor.org/rfc/rfc7950 [verify]
- Burgess, M. (1995). Cfengine: a site configuration engine. *USENIX Computing Systems*, 8(3).
  [verify]
- Cichonski, P., Millar, T., Grance, T. and Scarfone, K. (2012). *Computer Security Incident
  Handling Guide*. NIST Special Publication 800-61 Revision 2. National Institute of Standards
  and Technology. [verify]
- Denning, D. E. (1987). An Intrusion-Detection Model. *IEEE Transactions on Software
  Engineering*, SE-13(2). [verify]
- Enns, R., Bjorklund, M., Schoenwaelder, J. and Bierman, A. (Eds.) (2011). *Network
  Configuration Protocol (NETCONF)*. RFC 6241, IETF. https://www.rfc-editor.org/rfc/rfc6241
  [verify]
- Falco project (n.d.). *Falco documentation*. https://falco.org/docs/ [verify]
- Fogel, A., Fung, S., Pedrosa, L., Walraed-Sullivan, M., Govindan, R., Mahajan, R. and
  Millstein, T. (2015). A General Approach to Network Configuration Analysis. *12th USENIX
  Symposium on Networked Systems Design and Implementation (NSDI 15)*. [verify]
- Forrest, S., Hofmeyr, S. A., Somayaji, A. and Longstaff, T. A. (1996). A Sense of Self for
  Unix Processes. *Proceedings of the 1996 IEEE Symposium on Security and Privacy*. [verify]
- freedesktop.org (n.d.). *polkit Reference Manual*, including "Writing polkit applications".
  https://www.freedesktop.org/software/polkit/docs/latest/ [verify]
- Gerganov, G., et al. (n.d.). *llama.cpp*. https://github.com/ggerganov/llama.cpp [verify]
- GitHub (n.d.). *GitHub Copilot in the CLI* documentation. https://docs.github.com/ [verify]
- Grassi, P. A., et al. (2017). *Digital Identity Guidelines: Authentication and Lifecycle
  Management*. NIST Special Publication 800-63B. [verify; check whether SP 800-63-4 should be
  cited instead]
- Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T. and Fritz, M. (2023). Not What
  You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt
  Injection. *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security
  (AISec '23)*. [verify]
- Gregg, B. (2019). *BPF Performance Tools: Linux System and Application Observability*.
  Addison-Wesley. [verify]
- Hannun, A., et al. (2014). Deep Speech: Scaling up end-to-end speech recognition.
  arXiv:1412.5567. [verify]
- IO Visor Project (n.d.). *BCC: BPF Compiler Collection*. https://github.com/iovisor/bcc
  [verify]
- ISO/IEC (2017). *ISO/IEC 30107-3:2017 Information technology — Biometric presentation attack
  detection — Part 3: Testing and reporting*. [verify]
- ISO/IEC (n.d.). *ISO/IEC 27035 Information security incident management* (parts 1–3).
  [verify part numbers and years]
- LangChain (n.d.). *LangGraph documentation*. https://langchain-ai.github.io/langgraph/
  [verify]
- Lin, X. V., Wang, C., Zettlemoyer, L. and Ernst, M. D. (2018). NL2Bash: A Corpus and Semantic
  Parser for Natural Language Interface to the Linux Operating System. *Proceedings of LREC
  2018*. [verify]
- Linux kernel documentation (n.d.). *LSM BPF Programs*.
  https://docs.kernel.org/bpf/prog_lsm.html [verify]
- Liu, X., et al. (2024). AgentBench: Evaluating LLMs as Agents. *International Conference on
  Learning Representations (ICLR 2024)*. [verify]
- Loscocco, P. and Smalley, S. (2001). Integrating Flexible Support for Security Policies into
  the Linux Operating System. *Proceedings of the FREENIX Track, USENIX Annual Technical
  Conference 2001*. [verify]
- McCanne, S. and Jacobson, V. (1993). The BSD Packet Filter: A New Architecture for User-level
  Packet Capture. *Proceedings of the USENIX Winter 1993 Conference*. [verify]
- Modbus Organization (2012). *MODBUS Application Protocol Specification V1.1b3*. [verify]
- Morris, K. (2016). *Infrastructure as Code: Managing Servers in the Cloud*. O'Reilly Media.
  [verify]
- NAPALM project (n.d.). *NAPALM documentation: supported devices*.
  https://napalm.readthedocs.io/en/latest/support/index.html [verify]
- Nelson, A., Rekhi, S., Souppaya, M. and Scarfone, K. (2025). *Incident Response
  Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community
  Profile*. NIST Special Publication 800-61 Revision 3. [verify year, authors and title]
- NIST (2023). *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*. NIST AI 100-1.
  [verify]
- OASIS (2019). *MQTT Version 5.0*. OASIS Standard. [verify]
- Ollama (n.d.). *Ollama documentation*. https://github.com/ollama/ollama [verify]
- Open Interpreter (n.d.). *Open Interpreter documentation*.
  https://github.com/OpenInterpreter/open-interpreter [verify]
- OpenConfig (n.d.). *OpenConfig data models*. https://openconfig.net [verify]
- OWASP Foundation (2023). *OWASP Top 10 for Large Language Model Applications*. [verify
  edition; a 2025 edition may supersede it]
- OWASP Foundation (n.d.). *AI Agent Security Cheat Sheet*.
  https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html [verify]
- Perez, F. and Ribeiro, I. (2022). Ignore Previous Prompt: Attack Techniques For Language
  Models. *NeurIPS 2022 ML Safety Workshop*; arXiv:2211.09527. [verify]
- Provos, N., Friedl, M. and Honeyman, P. (2003). Preventing Privilege Escalation.
  *Proceedings of the 12th USENIX Security Symposium*. [verify]
- Qwen Team (2024). Qwen2.5 Technical Report. arXiv:2412.15115. [verify]
- Radford, A., Kim, J. W., Xu, T., Brockman, G., McLeavey, C. and Sutskever, I. (2023). Robust
  Speech Recognition via Large-Scale Weak Supervision. *Proceedings of the 40th International
  Conference on Machine Learning (ICML 2023)*; arXiv:2212.04356 (2022). [verify]
- Red Hat (n.d.). *Ansible documentation*. https://docs.ansible.com [verify]
- Ruan, Y., et al. (2024). Identifying the Risks of LM Agents with an LM-Emulated Sandbox.
  *International Conference on Learning Representations (ICLR 2024)*. [verify]
- Saltzer, J. H. and Schroeder, M. D. (1975). The Protection of Information in Computer
  Systems. *Proceedings of the IEEE*, 63(9). [verify]
- Samar, V. and Schemers, R. (1995). *Unified Login with Pluggable Authentication Modules
  (PAM)*. Open Software Foundation RFC 86.0. [verify]
- Schick, T., et al. (2023). Toolformer: Language Models Can Teach Themselves to Use Tools.
  *Advances in Neural Information Processing Systems 36 (NeurIPS 2023)*. [verify]
- ShellGPT (n.d.). *shell_gpt*. https://github.com/TheR1D/shell_gpt [verify]
- Strom, B. E., Applebaum, A., Miller, D. P., Nickels, K. C., Pennington, A. G. and Thomas,
  C. B. (2018). *MITRE ATT&CK: Design and Philosophy*. The MITRE Corporation. [verify; a
  revised edition exists]
- sudo project (n.d.). *Sudo documentation*. https://www.sudo.ws [verify]
- SYSTRAN (n.d.). *faster-whisper*. https://github.com/SYSTRAN/faster-whisper [verify]
- Tetragon project (n.d.). *Tetragon documentation: Enforcement*.
  https://tetragon.io/docs/concepts/enforcement/ [verify]
- Tracee project, Aqua Security (n.d.). *Tracee documentation*.
  https://github.com/aquasecurity/tracee [verify]
- Viola, P. and Jones, M. (2001). Rapid Object Detection using a Boosted Cascade of Simple
  Features. *Proceedings of the 2001 IEEE Conference on Computer Vision and Pattern Recognition
  (CVPR)*. [verify]
- Wasserman, M. (2011). *Using the NETCONF Protocol over Secure Shell (SSH)*. RFC 6242, IETF.
  [verify]
- Wazuh (n.d.). *Wazuh documentation*. https://documentation.wazuh.com [verify]
- Wiseman, J. (n.d.). *py-webrtcvad: Python interface to the WebRTC Voice Activity Detector*.
  https://github.com/wiseman/py-webrtcvad [verify]
- Wright, C., Cowan, C., Smalley, S., Morris, J. and Kroah-Hartman, G. (2002). Linux Security
  Modules: General Security Support for the Linux Kernel. *Proceedings of the 11th USENIX
  Security Symposium*. [verify]
- Yang, J., Prabhakar, A., Narasimhan, K. and Yao, S. (2023). InterCode: Standardizing and
  Benchmarking Interactive Coding with Execution Feedback. *Advances in Neural Information
  Processing Systems 36 (NeurIPS 2023), Datasets and Benchmarks Track*. [verify]
- Yao, S., Zhao, J., Yu, D., Du, N., Shafran, I., Narasimhan, K. and Cao, Y. (2023). ReAct:
  Synergizing Reasoning and Acting in Language Models. *International Conference on Learning
  Representations (ICLR 2023)*; arXiv:2210.03629 (2022). [verify]
- Ylonen, T. and Lonvick, C. (Ed.) (2006). *The Secure Shell (SSH) Protocol Architecture*.
  RFC 4251, IETF. [verify]
