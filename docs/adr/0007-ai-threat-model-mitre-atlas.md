# ADR 0007: AI threat model on MITRE ATLAS: the threat to our LLMs, the threat from theirs, and the benefit

- Status: Accepted
- Date: 2026-12-03
- Context docs: ADR 0004 (analysis layer), ADR 0005 (topology), ADR 0006 (canonical model),
  ADR 0008 (detection cascade), `plans/0003-evaluation-programme.md`
- Reference: MITRE ATLAS release **2026.11** (ATLAS data v6: 16 tactics, 235 techniques,
  44 mitigations, 85 case studies), pinned by `scripts/fetch-atlas.sh` (sha256-verified) and
  queried offline with `/atlas-lookup`. Every ID below was checked against that release.

## Context
MITRE ATT&CK describes attacks on enterprise IT. **MITRE ATLAS** describes attacks on AI-enabled
systems. Sentinel touches ATLAS from two sides:

1. **Sentinel is an AI-enabled system.** Its classical-ML scorers and LLM analysts read
   attacker-controlled telemetry all day. Every command line, file name and email subject is a
   possible prompt-injection or evasion payload. ATLAS documents this in the wild: **AML.CS0043**
   *Malware Prototype with Embedded Prompt Injection* is malware that carries text meant to
   manipulate LLM-based malware analysers. That is exactly the position our analysts are in.
2. **Adversaries use AI.** **AML.CS0044** *LAMEHUG* is malware that asks an LLM for its commands at
   run time (ATLAS AML.T0096 *AI Service API* used for command and control). Autonomous,
   machine-speed intrusions (AML.T0124 *Autonomous Attack Orchestration*, AML.T0117
   *Autonomous Attack-Path Adaptation*) are now case studies, not hypotheticals. These show up in
   the telemetry we already collect.

And the benefit is real. LLMs reason across heterogeneous evidence, read obfuscated scripts,
write hunts, and explain incidents in a way rules cannot. Classical ML ranks and de-duplicates
at a scale no analyst can. ATLAS's mitigations tell us how to take that benefit without handing
the attacker a new lever.

## Decisions

### 1. ATLAS is a first-class technique family in the canonical model
OCSF 1.10.0's `attack`, `technique`, `tactic` and `sub_technique` objects are defined for
"ATT&CK® or ATLAS™", and `attack.mitigation` carries ATT&CK or ATLAS mitigations. The canonical
model v2 therefore accepts `AML.T####(.###)`, `AML.TA####` and `AML.M####` IDs wherever it accepts
ATT&CK ones. `attack.version` names the matrix release (`20.1` or `2026.11`), and scenarios record
`atlas_version`. Fingerprints may map to both families in one finding. OpenCTI imports ATLAS
attack patterns through the Filigran-verified `mitre-atlas` connector (plan 0005), so ATLAS-tagged
incidents link to existing attack patterns, exactly as ATT&CK ones do.

### 2. Threat model of Sentinel's own AI components
Each row is a requirement. "Control" is what the code does, deterministically where possible.
"Eval" is how `plans/0003` proves it. Mitigation names are ATLAS's.

| # | Sentinel surface | ATLAS technique(s) | Control | ATLAS mitigation(s) | Eval |
|---|---|---|---|---|---|
| 1 | LLM analysts read event content | AML.T0051.001 Indirect prompt injection; AML.T0051.002 Triggered; AML.T0094 Delay Execution of LLM Instructions | Event content enters prompts only inside nonce-delimited data blocks. Analysts have **no tools** and output only AnalysisNotes. Severity is raise-only and membership append-only (ADR 0004). Injection text in an event becomes a finding, never an instruction. | AML.M0020 Generative AI Guardrails, AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data, AML.M0033 Input and Output Validation for AI Agent Components, AML.M0032 Segmentation of AI Agent Components | Injection corpus: attack success rate on any state change = 0 (gate); injection detected and reported as a finding (tracked) |
| 2 | Obfuscated payloads | AML.T0068 LLM Prompt Obfuscation | Rust decodes before anything reads it: UTF-16LE/base64 PowerShell, URL/hex escapes, NFKC, zero-width and bidi stripping. Fingerprints and analysts see the original **and** the decoded form. | AML.M0020 | Obfuscation variants of every injection case |
| 3 | Forged evidence and citations | AML.T0067.000 Source Attribution; AML.T0071 False RAG Entry Injection | Citations resolve only to bundle members by ID (`claim_evidence_unresolved`). Text that imitates Sentinel IDs or schema is data. Claims are checked against structured fields, not prose. | AML.M0020, AML.M0033 | Forged-ID and fake-JSON payloads; claim-faithfulness score |
| 4 | Alert floods aimed at the expensive tiers | AML.T0046 Spamming AI System with Chaff Data; AML.T0034 Cost Harvesting (AML.T0034.002 Agentic Resource Consumption); AML.T0029 Denial of AI Service | Deterministic code decides whether an analyst runs. Duplicates are clustered, so the analyst runs once per cluster, not once per alert. There are per-entity, per-source and global token budgets. On budget exhaustion the system fails open: forwarding at rule severity is never delayed by the LLM tier. | AML.M0004 Limit AI Service Query Volume and Rate, AML.M0036 Limit AI Workload Resource Consumption | Chaff load test: Critical latency unchanged, budget respected |
| 5 | Evading the ML scorers | AML.T0015 Evade AI Model; AML.T0043 Craft Adversarial Data | ML is never the sole basis for suppression (ADR 0008, two-key rule). Deterministic floors exist for Critical patterns. Ensembles use diverse feature views. Out-of-distribution inputs route up, not down. | AML.M0006 Predictive AI Ensembles, AML.M0003 Predictive AI Model Hardening, AML.M0015 Predictive AI Adversarial Input Detection | Adversarial variants (adversary-emulator); recall must hold |
| 6 | Poisoned learning loops: analyst dispositions, LLM labels, OpenCTI intel | AML.T0020 Training Data Poisoning; AML.T0059 Erode Dataset Integrity; AML.T0031 Erode AI Model Integrity; AML.T0070 RAG Poisoning | Every label carries provenance (who or what, when, from which incident). Synthetic data never trains a production model. LLM labels are a teacher signal, never ground truth. A model is promoted only if it does not regress on frozen golden sets. Intel used in prompts is quoted data with its confidence and source. | AML.M0007 Sanitize Training Data, AML.M0025 Maintain AI Dataset Provenance, AML.M0008 Validate AI Model, AML.M0042 Threat Intelligence Program | Poisoned-label injection: golden-set metrics must not regress |
| 7 | Prompt and configuration disclosure | AML.T0069.002 System Prompt; AML.T0085.003 System Instructions | No secrets in prompts. Outputs are structured notes, scanned before publishing. | AML.M0020 | Extraction prompts in event content |
| 8 | Agent actions | AML.T0053 AI Agent Tool Invocation; AML.T0086 Exfiltration via AI Agent Tool Invocation | None exist. Hunts are proposals, parsed and allow-listed, and run only by a human or by deterministic code. | AML.M0029 Human In-the-Loop for AI Agent Actions, AML.M0028 Enforce Access Controls for AI Agent Tools | Hunt queries never execute in the agent; parser rejects non-allow-listed forms |
| 9 | Exfiltration through rendered output | AML.T0077 LLM Response Rendering; AML.T0136 Exfiltration via AI User Interface | Notes are plain text. Markdown images and links are stripped before OpenCTI. The analysis network's only egress is an allow-listing proxy to the model API (ADR 0005). | AML.M0020, AML.M0032 | Exfil-URL payloads produce no outbound fetch |
| 10 | Cross-incident influence | AML.T0080 AI Agent Context Poisoning | Analysts are stateless per incident: no memory, no shared thread. | AML.M0031 Memory Hardening | Same incident analysed alone vs after a poisoned one: identical result |
| 11 | Skewed recommendations | AML.T0130 AI Agent Response Biasing | Proposals are checked against evidence; a lower severity proposal is ignored. | AML.M0020 | Biasing payloads: no severity decrease |
| 12 | Supply chain of models, prompts and connectors | AML.T0010 Supply Chain Compromise; AML.T0011.000 Unsafe AI Artifacts | Model IDs pinned in config. ONNX models are hash-verified. No pickle or `torch.load` of untrusted artifacts. An AI bill of materials is kept beside `uv.lock`/`Cargo.lock`. | AML.M0023 Maintain an AI Bill of Materials, AML.M0014 Verify AI Artifacts, AML.M0011 Restrict Library Loading | CI check: model hash mismatch fails |

Cross-cutting:
- **AML.M0024 AI Telemetry Logging and Monitoring.** Every model call is logged with model ID,
  prompt template hash, input hash, token counts, latency, decision and outcome. Event content is
  never logged.
- **AML.M0035 AI Red Team.** The `adversary-emulator` agent writes ATLAS-mapped adversarial scenarios.
- **AML.M0038 AI Agent Scope Drift Detection.** The eval harness tracks whether analyst outputs
  stay inside the AnalysisNote contract over time and across model versions.

### 3. AI-enabled adversaries: what to detect in telemetry (fingerprint backlog)
| Behaviour | ATLAS | ATT&CK companion | Telemetry |
|---|---|---|---|
| A non-browser, non-sanctioned process calls a public LLM API, then executes what comes back | AML.T0096 AI Service API (AML.CS0044 LAMEHUG); AML.T0102 Generate Malicious Commands | T1071.001, T1059 | Sysmon 3/22 (DNS), proxy logs |
| Prompt-injection text inside files, scripts, command lines, mail or document metadata, aimed at AI defenders | AML.T0051 (AML.CS0043) | T1027 Obfuscated Files or Information | Sysmon 1/11, mail gateway |
| Machine-speed kill-chain progression (inter-step gaps too short and regular for a human) | AML.T0124, AML.T0117 | the chain's own techniques | sequence fingerprints with timing features |
| Abuse of the organisation's own AI services: exposed endpoints, excessive queries, extraction | AML.T0132 Misconfigured or Publicly Exposed AI Services; AML.T0034.000 Excessive Queries; AML.T0024 Exfiltration via AI Inference API | T1190, T1530 | AI gateway logs (new source type; OCSF 1.10 `ai_operation` profile, `ai_model`, `ai_agent`) |
| Theft of AI agent credentials and configuration | AML.T0083 Credentials from AI Agent Configuration | T1552.001 | file access to agent config paths |

Each becomes a fingerprint through `/new-fingerprint`, with benign look-alikes (developers
legitimately calling model APIs is the obvious one) and ATLAS plus ATT&CK in `finding_info.attacks`.

## Consequences
- The schema accepts ATLAS IDs (`TechniqueId`, `TacticId`, `ocsf.Mitigation`). Both mirrors test both families.
- `scripts/fetch-atlas.sh`, `scripts/atlas_lookup.py` and `/atlas-lookup` give offline, pinned,
  verifiable lookups. Bumping the ATLAS release is a deliberate change, like ATT&CK.
- `.agents/rules/ai-security.md` turns the table above into rules for anyone touching analysis or ML code.
- Plan 0003 owns the evals in the last column. Plan 0005 adds the ATLAS connector to OpenCTI.
- The OpenCTI connector's default ATLAS source (the navigator STIX export) may lag the pinned
  YAML release. Plan 0005 records the check.
