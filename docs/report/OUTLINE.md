# LINxAI final-year-project report: outline

Draft, 7 December 2026. Format follows decision D7 in `docs/COMPLETION_PLAN_2026-12-06.md`
(section 8): no university template is available, so the report uses standard FYP chapters.
Requirements 1–72 (`docs/REQUIREMENTS_INVENTORY.md`) are the full original scope and keep their
IDs throughout. Adjust this outline if a template appears.

Files in this folder (state on 7 December 2026):

| File | Content | State |
| --- | --- | --- |
| `00-front-matter.md` | Title page, declaration, supervisor approval, abstract, acknowledgements, contents note, abbreviations | first draft; title page, declaration and acknowledgements are TODO placeholders; abstract to revise after the lab session |
| `01-introduction.md` | 1 Introduction | first draft |
| `02-literature-review.md` | 2 Literature review | first draft; every reference marked [verify] |
| `03-requirements.md` | 3 Requirements | first draft |
| `04-design.md` | 4 Design | first draft |
| `05-implementation.md` | 5 Implementation | first draft; excerpts to recheck at code freeze |
| `06-testing-evaluation.md` | 6 Testing and evaluation | first draft; pending lab results marked TODO (section 6.7) |
| `07-conclusion.md` | 7 Conclusion and future work | first draft; gate and objective tables to update after the lab session |
| `appendix-a-requirements.md` | Appendix A Requirement inventory 1–72 and status | generated; do not edit by hand |
| `appendix-b-actions.md` | Appendix B Action contract catalogue | generated; do not edit by hand |
| `appendix-c-evidence.md` | Appendix C Evidence index (`docs/evidence/`) | generated; do not edit by hand |
| `generate_appendices.py` | Writes appendices A–C from `docs/REQUIREMENTS_TRACEABILITY.md`, the completion plan, `operations/registry.py` and `docs/evidence/` | run `.venv-windows/Scripts/python.exe -B docs/report/generate_appendices.py` (or `.venv/bin/python` on Linux) at code freeze |
| `build_report.py` | Joins 00–07 and the appendices into `dist/report/LINxAI-report.md`; prints word counts and remaining TODO and [verify] markers | run after the generator; conversion to .docx or .pdf (for example with pandoc) is left to the author |
| `OUTLINE.md` | This outline | kept up to date with the files above |

The appendix letters below follow the outline's original plan. Only A, B and C (the evidence
index, planned as E) are generated so far; the generated evidence index is lettered C. TODO:
fix the final appendix lettering when the remaining appendices are written.

Rule for every chapter: a number in the report must come from a named evidence file or test
run. Results belong in chapter 6, not in chapters 3 and 4.

## Front matter (`00-front-matter.md`)

- Title page, declaration of originality, supervisor approval page.
  TODO: obtain the department's wording for the declaration, if any.
- Abstract (about 250 words): problem, approach (typed actions, broker, independent monitor,
  bounded response), main results from chapter 6, main limits (face/voice hardware, kernel
  requalification). Write last.
- Acknowledgements.
- Table of contents, list of figures, list of tables.
- List of abbreviations: BPF, eBPF, LSM, BCC, polkit, PAM, NETCONF, YANG, LLM, SLM, VAD, WER,
  SOC, SIEM, IoT, MQTT, Modbus, IPC, JSONL, FR, NFR.

## Chapter 1 Introduction (`01-introduction.md`)

- Problem: shell commands run without state checks; sudo grants broad power; AI command
  assistants add model error and prompt injection; monitoring is separate from administration.
- Aim, objectives O1–O8 and how they map to gates A–H.
- Scope, extended scope and what was descoped (custom PAM, decision D1; bare metal, D2; raw
  shell; firewall changes; native IPv6 enforcement).
- Evidence feeding it: `docs/SRS.md` sections 1–4, `docs/REQUIREMENTS_INVENTORY.md`,
  `docs/COMPLETION_PLAN_2026-12-06.md` section 8, `docs/ARCHITECTURE_REVIEW_2026-11-02.md`
  section 1.

## Chapter 2 Literature review (`02-literature-review.md`)

- Natural language to shell, LLM agents and tool use, and their safety problems (hallucinated
  commands, excessive agency, direct and indirect prompt injection).
- Local and offline inference; speech recognition; face recognition and presentation attacks.
- Kernel observability and enforcement (eBPF, LSM, BPF LSM, Falco, Tetragon, Tracee), host
  intrusion detection, incident response practice (NIST SP 800-61, MITRE ATT&CK).
- Privilege separation and authorization (sudo, PAM, polkit), configuration management
  (CFEngine, Ansible), network automation (NETCONF, YANG, OpenConfig), IoT protocols.
- Gap analysis table showing what LINxAI combines. No repo evidence; all references must be
  checked against the originals before submission.

## Chapter 3 Requirements (`03-requirements.md`)

- Stakeholders, user classes and operating environment (Ubuntu 24.04, not the 22.04 that the
  SRS assumed).
- Functional requirements 1–72 grouped by area A–I, mapped to the checked-in SRS FR-01–FR-12,
  plus the agreed extension scope (desktop, DevOps recipes, NETCONF, IoT, agentless, SOC,
  response memory) without invented IDs.
- Non-functional requirements NFR-01–NFR-07 with the measurable targets the inventory gives
  (IDs 3, 14, 44, 57, 72), and constraints C-1 onwards from `AGENTS.md`.
- Acceptance gates A–H. Evidence feeding it: `docs/REQUIREMENTS_TRACEABILITY.md` (status only),
  `docs/ARCHITECTURE_REVIEW_2026-11-02.md` section 5, `docs/IMPLEMENTATION_PLAN.md`.

## Chapter 4 Design (`04-design.md`)

- Process architecture and trust boundaries: desktop, ordinary-user agent, planner, registry,
  jobs, root broker with polkit, face service, sensor, monitor, policy daemon with `enforce.c`,
  audit ledgers, remote/agentless/NETCONF/IoT workers.
- Data flow of one request (text → plan → typed preview → confirm → broker → verify → audit)
  and of one incident (event → rule → incident → bounded response → kernel policy → verify).
- Security design decisions with reasons, data stores, deployment units.
- Evidence feeding it: the code in `operations/`, `security/`, `ai/`, `ui/`, `deployment/`;
  `docs/BROKER.md`, `docs/ACTION_CONTRACTS.md`, `docs/OPERATIONS_SERVICE.md`,
  `docs/ARCHITECTURE_REVIEW_2026-11-02.md` section 4.

## Chapter 5 Implementation (`05-implementation.md`)

- Development environment and method: Windows host, VirtualBox Ubuntu 24.04.4 VM, WSL2
  network/IoT lab, `scripts/setup_dev.py`, locked dependencies (`pyproject.toml`, `uv.lock`),
  one milestone at a time, test groups. Sources: `docs/DEVELOPMENT_ENVIRONMENT.md`,
  `docs/VM_LAB.md`, `docs/evidence/vm-lab-2026-11-08/environment.txt`.
- One section per subsystem, showing short code extracts that matter: registry contract and
  digest binding (`operations/registry.py`, `operations/jobs.py`), broker and `pkcheck`
  binding (`operations/broker.py`), planning graph and injection guard (`ai/workflow.py`,
  `ai/local_planner.py`), detection rules (`security/events.py`), BPF LSM program
  (`security/enforce.c`) and qualification (`security/kernel.py`), response authority
  (`security/policy.py`, `security/response.py`), face service (`security/face.py`), voice
  pipeline (`voice/pipeline.py`), NETCONF engine (`operations/_netconf_config_program.py`),
  desktop (`ui/desktop.py`).
- Deviations from the June SRS/SDS and why: JSON assets instead of YAML (52), OpenSSH instead
  of Paramiko (53), sounddevice instead of PyAudio (10), ordinary-user installer instead of
  `sudo bash install.sh` (63), PAM removed (29, D1), attack simulation as red-team scripts
  instead of a `--attack-sim` flag (43), legacy `main.py` path kept but neutered (L1–L3).
- Defects found and fixed during development, from `docs/PROJECT_ANALYSIS_2026-12-06.md`
  section 3 and the K/O/U/L tables in the completion plan section 4.

## Chapter 6 Testing and evaluation (`06-testing-evaluation.md`)

- Test strategy: offline, linux, privileged, desktop, hardware and model groups
  (`scripts/test.py`, `docs/VERIFICATION.md`); lab-gated `accept_*` runners; mocks are not
  acceptance. Evidence: `docs/evidence/candidate/native-final-suite.json`,
  `docs/evidence/gate-a/`.
- Results per gate A–H with the evidence file for each run:
  - B broker: `docs/evidence/vm-lab-2026-11-08/broker-acceptance-run2-pass.json`,
    `broker-acceptance-run1-no-agent-denied.json`, `restore/restore-acceptance.json`.
  - C integrated: `docs/evidence/vm-lab-2026-11-08/integrated-acceptance.json`.
  - D monitoring and detection: `docs/evidence/vm-lab-2026-11-08/monitor/`,
    `detection-network.json`, `detection-lineage.json`,
    `docs/evidence/qa-2026-11-13/qa-redteam-detect*.json`.
  - E kernel response: `docs/evidence/vm-lab-2026-11-08/gate-e/gate-e-qualify.json`,
    `docs/evidence/qa-2026-11-13/qa-gate-e-qualify.json`, `qa-redteam-block.json`; the
    pending requalification on kernel 6.8.0-155 (`docs/PROGRESS.md`, 7 Dec entry).
  - F remote and devices: `remote-acceptance.json`, `agentless-acceptance.json`,
    `docs/evidence/windows-lab-2026-11-09/`, `docs/evidence/netconf-lab-2026-11-09/`,
    `docs/evidence/netconf-lab-2026-11-10/`, `docs/evidence/iot-lab-2026-11-09/`,
    `docs/evidence/discovery-2026-11-10/`, `docs/evidence/qa-2026-11-13/recipes-validation.json`.
  - G face and voice: no evidence yet. TODO after the hardware runs (completion plan section 7).
  - H release: `docs/evidence/candidate/artifact-0cb5a90.json`,
    `docs/evidence/vm-lab-2026-11-08/soak/`.
- Measurements: intent accuracy and latency (`docs/evidence/vm-lab-2026-11-08/intents/`,
  `docs/evidence/intents-2026-12-07/`), sensor overhead and resource benefit
  (`docs/evidence/vm-lab-2026-11-08/bench/`), soak availability (`soak/*.summary.json`).
- Requirement status table 1–72 (DONE, DONE-CODE, PARTIAL, DESCOPED) taken from the final
  traceability matrix at code freeze, threats to validity (one VM, VirtualBox on Hyper-V time
  loss, same-host "multi-server", self-written intent corpus, no bare metal).

## Chapter 7 Conclusion and future work (`07-conclusion.md`)

- Objectives O1–O8 revisited with one line of evidence each.
- Limitations that remain: face and voice assurance, IPv4-only TCP outbound enforcement,
  detection blind spots listed in `docs/PROJECT_ANALYSIS_2026-12-06.md` section 6, user-owned
  ledger not tamper-proof, small-model accuracy.
- Future work: SDS section 10 items (Flask dashboard, plugins, Windows ETW, bootable USB),
  native IPv6 and inbound enforcement, repository/deployment recipes, remote health view,
  wider vendor coverage, independent intent corpus, fine-tuning.
- Reflection on method: acceptance gates, evidence-first status, what changed after the
  2 November architecture review.

## References

- Single list, one style (TODO: choose IEEE or Harvard; the drafts use author–year).
- Every entry in chapter 2 is marked [verify] until checked against the original.

## Appendices

- A. Requirement inventory 1–72 with final status (from `docs/REQUIREMENTS_INVENTORY.md` and
  the final `docs/REQUIREMENTS_TRACEABILITY.md`).
- B. Action contract catalogue: all typed actions in `operations/registry.py` with privilege,
  timeout, mandatory checks and postconditions (generate from code, do not retype).
- C. Polkit actions and root configuration files (`deployment/org.linxai.service.policy`,
  `deployment/*.example.json`, `deployment/*.service`).
- D. Test inventory and commands (`scripts/test.py`, `docs/VERIFICATION.md`).
- E. Evidence index: every file under `docs/evidence/` with date, environment and what it
  shows (`docs/evidence/vm-lab-2026-11-08/README.md` as a start).
- F. User and installation manual (from `docs/INSTALLATION.md`, `docs/APPLICATION.md`; check
  wording at code freeze because these files are being edited).
- G. Lab setup (from `docs/VM_LAB.md`).
- H. Decision record D1–D7 (completion plan section 8).
- I. Demo script (completion plan section 10).
