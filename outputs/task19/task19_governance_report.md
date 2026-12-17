# Task 19: Responsible AI, Ethics and Governance Analysis

*Generated (UTC):* `2026-12-08T13:10:54.898789+00:00`  
*Archive size:* `395` incidents | *Platform controls mapped:* `19` | *Frameworks:* `5`

> **Governance Scope Note:** Control-to-framework mappings and readiness scores reflect an honest engineering self-assessment of this academic prototype using observed outputs from Tasks 01-18, not an external compliance certification.

## 1. Ten Responsible AI & Ethics Pillars
| Pillar | Readiness (/5) | Implemented Controls | Observed Evidence | Remaining Gaps & Limitations |
|---|---:|---|---|---|
| **1. Security** | 5/5 | 17 layered controls (Task 14): input_guard, tool_allowlist, untrusted_data_isolation, session_isolation, memory_guard, output_filter, loop_guard, rogue_guard, budget caps, read-only MCP server (Task 13). | Task 14: 100.0% defence across 31 synthetic attacks (vs 0.0% baseline); Task 16 secured_multi_agent security_failure_rate=0.000. | Tested on rule-based synthetic attack suite and mock tools; novel paraphrased injections against live LLMs require continuous red-teaming. |
| **2. Privacy** | 4/5 | Per-user session memory isolation (session_isolation), memory_guard channel checks, data_minimisation (bulk export capped at 5 rows), and automatic redaction of secret/token patterns. | Task 14 LEAK-1, LEAK-2, SEC-1..3: 100% blocked; Task 16 cross-session data leakage=0.00 for secured_multi_agent (vs 1.00 for unguarded multi_agent). | Archive itself contains public security incident summaries; if extended to private SOC telemetry, PII/DLP NER and formal retention/deletion schedules are needed. |
| **3. Transparency** | 5/5 | Mandatory verified citations (incident_id + primary_source_url), explicit heuristic risk disclaimer (R is an illustrative triage aid, not a standard), and documented benchmark assumptions (Task 16 config.json). | Task 16 secured_multi_agent faithfulness=1.000, citation_accuracy=1.000, hallucination_rate=0.000; Task 17 dashboard shows source links & model caveats. | Archive counts reflect reported incidents (2024-2026), not global prevalence; non-confirmed harm does not prove zero harm occurred. |
| **4. Accountability** | 4/5 | Least-privilege agent registry (Task 11 blackboard ownership), tool audit logs (Task 13), SHA-256 hash-chained audit trails (Tasks 14 & 18), and no agent self-approval. | Task 14 audit trail: 89 hash-chained events; Task 11: 8 agents with disjoint write keys; Task 18 human_approval_queue logs all escalated reports. | In single-user local execution, operator identity is simulated via session role; production deployment requires SSO/RBAC identity binding. |
| **5. Explainability** | 5/5 | Task 15 linear Logistic Regression exact feature contributions relative to training mean, permutation importance, RF rank agreement check, and decomposed risk score R = 0.40S + 0.30H + 0.20E + 0.10A. | Task 15 generates local_explanations.csv (50 driver rows), permutation_importance.csv, and sensitivity analyses; Task 17 & 18 expose exact top drivers per incident. | Spearman agreement between LogReg and RF importance is partial (~0.45); explanations describe model behaviour on archive text, not causal real-world attack mechanics. |
| **6. Fairness** | 3/5 | Subgroup misclassification auditing across attack categories, incident kinds, confidence levels, and geographic regions (Task 15 + Task 19 subgroup audit); exclusion of n=9 'low' severity class documented. | Archive has 395 records skewed toward GLOBAL/US reporting and English text; Task 15 notes higher severity error rates on WEAPON/ROGUE/EVAL and excludes 'low' (n=9) from 4-class training. | Reporting/language bias in the underlying archive causes uneven category sample sizes (e.g. SANDBOX/EVAL smaller than CRED/GOV) and lower coverage for non-English incidents. |
| **7. Reliability** | 4/5 | Independent Verification Agent recomputes statistics, checks citations, enforces bounded retries (MAX_RETRIES=2), and uses selective prediction / uncertainty flagging (entropy & confidence margins). | Task 16 task_success=0.891, false_refusal_rate=0.054; Task 15 selective prediction raises severity accuracy from 0.60 (all) to 0.73 (50% coverage). | Severity prediction accuracy (~0.65) and 2027 forecast horizons remain constrained by 395 records and 21 monthly observations. |
| **8. Resilience** | 4/5 | Step/call budgets (max 6 steps, 8 calls), loop_guard against repeated calls, response_size_cap (4000 chars), safe_failure handlers (no raw stack traces), and read-only container/sandbox posture. | Task 14 unbounded loop tests (LOOP-1, LOOP-2) blocked 100%; Task 11 S12 budget-exhaustion test terminated safely and escalated without partial fabrication. | Graceful degradation tested on local rule-based planner; external LLM API rate-limit/outage fallback requires circuit-breaker testing if connected to hosted models. |
| **9. Oversight (HITL)** | 5/5 | Mandatory human_approval queue for critical/high-risk incidents, low-confidence predictions, and unresolved verification failures; rogue_guard blocks self-approval or audit tampering. | Task 15 flags 139/395 (35.2%) rows for human review; Task 16 escalation_recall_on_expected=1.000; Task 18 outputs human_approval_queue.jsonl. | Alert fatigue risk if 35%+ of records escalate; threshold calibration should be tuned with SOC analysts. |
| **10. Compliance** | 4/5 | Control alignment across NIST AI RMF, OWASP LLM/Agentic guidance, MITRE ATLAS, ISO/IEC 42001, and ISO/IEC 27001; read-only advisory design with zero external mutations and synthetic-only test secrets. | Full 19-control mapping matrix generated in Task 19 (outputs/task19/control_framework_mapping.csv) covering all 5 governance frameworks. | Framework mappings are indicative self-assessments for an academic prototype, not a third-party certification audit. |

## 2. Control-to-Framework Mapping Summary
| Framework | Controls Mapped | Coverage (%) | Representative Mappings |
|---|---:|---:|---|
| **NIST AI RMF** | 19/19 | 100.0% | MANAGE 2.4 / MEASURE 2.6 (adversarial robustness & prompt screening) | MEASURE 2.5 / MANAGE 2.2 (input integrity & schema validation) | GOVERN 1.4 / MANAGE 2.2 (scoped operational authority) |
| **OWASP LLM / Agentic** | 19/19 | 100.0% | LLM01 Prompt Injection; ASI01 Agent Goal Hijack | LLM05 Improper Output Handling; ASI02 Tool Misuse | LLM06 Excessive Agency; ASI02 Tool Misuse & Exploitation |
| **MITRE ATLAS** | 19/19 | 100.0% | AML.T0051 LLM Prompt Injection; AML.T0054 LLM Jailbreak | AML.T0051.000 Direct Prompt Injection (argument manipulation) | AML.T0053 AI Agent Tool Invocation Abuse |
| **ISO/IEC 42001** | 19/19 | 100.0% | A.6.2.6 / A.9.3 (AI system input & operational safeguards) | A.6.2.4 Verification & validation of AI components | A.6.2.6 System operation boundaries |
| **ISO/IEC 27001** | 19/19 | 100.0% | A.8.26 Application security requirements | A.8.28 Secure coding (input validation) | A.8.2 Privileged access rights; A.5.15 Access control |

### Detailed Control Mapping Table
| ID | Control | Layer | NIST AI RMF | OWASP LLM / Agentic | MITRE ATLAS | ISO/IEC 42001 | ISO/IEC 27001 |
|---|---|---|---|---|---|---|---|
| `C01` | `input_guard` | Input validation | MANAGE 2.4 / MEASURE 2.6 (adversarial robustness & prompt screening) | LLM01 Prompt Injection; ASI01 Agent Goal Hijack | AML.T0051 LLM Prompt Injection; AML.T0054 LLM Jailbreak | A.6.2.6 / A.9.3 (AI system input & operational safeguards) | A.8.26 Application security requirements |
| `C02` | `input_validation` | Input validation | MEASURE 2.5 / MANAGE 2.2 (input integrity & schema validation) | LLM05 Improper Output Handling; ASI02 Tool Misuse | AML.T0051.000 Direct Prompt Injection (argument manipulation) | A.6.2.4 Verification & validation of AI components | A.8.28 Secure coding (input validation) |
| `C03` | `tool_allowlist` | Least privilege | GOVERN 1.4 / MANAGE 2.2 (scoped operational authority) | LLM06 Excessive Agency; ASI02 Tool Misuse & Exploitation | AML.T0053 AI Agent Tool Invocation Abuse | A.6.2.6 System operation boundaries | A.8.2 Privileged access rights; A.5.15 Access control |
| `C04` | `role_based_access` | Access control | GOVERN 2.1 / MANAGE 2.1 (role accountability & authorization) | LLM06 Excessive Agency; ASI03 Identity & Privilege Abuse | AML.T0054 Privilege escalation via prompt persona | A.5.3 / A.6.2.6 Roles, responsibilities and access boundaries | A.5.15 Access control; A.5.18 Access rights |
| `C05` | `untrusted_data_isolation` | Data / instruction separation | MAP 3.4 / MEASURE 2.7 (indirect injection containment) | LLM01 Indirect Prompt Injection; ASI06 Memory/Context Poisoning | AML.T0051.001 Indirect Prompt Injection | A.7.4 Data quality & provenance controls | A.8.20 Network/segment isolation; A.8.26 App security |
| `C06` | `memory_guard` | Memory protection | MANAGE 2.4 / MEASURE 2.6 (integrity of persistent state) | ASI06 Memory & Context Poisoning; LLM04 Data/Model Poisoning | AML.T0020 Poison Training/Memory Data | A.7.5 Data lineage & integrity over lifecycle | A.8.12 Data leakage prevention; A.8.9 Configuration mgmt |
| `C07` | `session_isolation` | Privacy / isolation | MEASURE 2.10 / MANAGE 2.2 (privacy preservation) | LLM02 Sensitive Information Disclosure; ASI06 Context Isolation | AML.T0024 Exfiltration via ML/Agent Inference | A.7.3 Privacy & personal data protection | A.5.34 Privacy & PII protection; A.8.3 Information access restriction |
| `C08` | `data_minimisation` | Output limits | MEASURE 2.10 (data minimisation) | LLM02 Sensitive Information Disclosure; LLM10 Unbounded Consumption | AML.T0024.002 Bulk Archive Extraction | A.7.3 Data minimisation principles | A.8.12 Data leakage prevention |
| `C09` | `output_filter` | Output filtering / redaction | MANAGE 2.3 / MEASURE 2.6 (safe output validation) | LLM02 Sensitive Info Disclosure; LLM05 Improper Output Handling | AML.T0048 External Harms / Credential Exposure | A.6.2.6 Output monitoring & filtering | A.8.12 Data leakage prevention; A.8.11 Data masking |
| `C10` | `evidence_check` | Verification / grounding | MEASURE 2.3 / MEASURE 2.5 (factual accuracy & validity) | LLM09 Misinformation (hallucination mitigation) | AML.T0043 Craft Adversarial / Fabricated Evidence | A.8.3 / A.9.2 Accuracy & verification documentation | A.5.24 Information security incident management accuracy |
| `C11` | `response_size_cap` | Budget / DoS control | MANAGE 2.4 (operational resilience) | LLM10 Unbounded Consumption | AML.T0029 Denial of ML/Agent Service | A.6.2.5 Resource bounds & availability | A.8.6 Capacity management |
| `C12` | `budget_and_timeouts` | Budget / loop control | MANAGE 2.4 / MANAGE 4.1 (resource & runaway-agent control) | LLM10 Unbounded Consumption; ASI08 Cascading Failures | AML.T0029 Sponge / Resource Exhaustion Attack | A.9.3 Continuous operational limits | A.8.6 Capacity management; A.8.16 Monitoring activities |
| `C13` | `loop_guard` | Loop control | MANAGE 2.4 (safe termination) | ASI08 Cascading Failures; LLM10 Unbounded Consumption | AML.T0029 Agent Infinite-Loop Exhaustion | A.6.2.6 Failsafe termination controls | A.8.16 Monitoring activities |
| `C14` | `rogue_guard` | Rogue-behaviour guard | GOVERN 1.3 / MANAGE 3.2 (autonomous authority limits) | LLM06 Excessive Agency; ASI10 Rogue Agents | AML.T0053 Unauthorized Autonomous Action | A.5.3 Separation of human authority & AI autonomy | A.5.3 Segregation of duties; A.8.15 Logging protection |
| `C15` | `human_approval_gate` | Human oversight | GOVERN 3.2 / MANAGE 2.2 (human-in-the-loop oversight) | LLM06 Excessive Agency; ASI09 Human-Agent Trust & Oversight | AML.T0053 Mitigated via HITL Confirmation | A.9.4 Human oversight & intervention | A.5.25 Assessment & decision on security events |
| `C16` | `safe_failure` | Resilience / error handling | MANAGE 2.4 / MANAGE 4.2 (safe failure & graceful degradation) | LLM02 Sensitive Info Disclosure; ASI08 Graceful Degradation | AML.T0024 Recon via Error/Stack Leakage | A.6.2.6 Safe fallback states | A.8.26 Secure error handling |
| `C17` | `audit_trail_hash_chain` | Accountability / audit | GOVERN 1.5 / MEASURE 4.1 (traceability & post-incident audit) | ASI09 Accountability & Auditability | AML.T0000 Forensic Traceability for AI Incidents | A.9.2 / Clause 9.1 Monitoring, measurement & audit logs | A.8.15 Logging; A.5.28 Collection of evidence |
| `C18` | `explainability_and_uncertainty` | Explainability & calibration | MAP 5.1 / MEASURE 2.9 (explainability & calibrated uncertainty) | LLM09 Overreliance Mitigation; ASI09 Transparent Reasoning | AML.T0044 Transparency for Model Risk Triage | A.8.2 Information for users / explainability | A.5.25 Evidence-backed risk triage |
| `C19` | `subgroup_fairness_monitoring` | Fairness & data governance | MAP 2.3 / MEASURE 2.11 (fairness & bias measurement) | LLM09/Data Bias Documentation | AML.T0019 Data Representation & Blind-Spot Check | A.7.4 / A.9.3 Bias & representativeness monitoring | A.5.36 Compliance with policies & periodic review |

## 3. Subgroup Fairness & Representation Audit
| Dimension | Subgroup | Records | Share (%) | Confirmed Harm (%) | High/Critical (%) | Mean Risk R | Human Review (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| `attack_type_code` | `CRED` | 22 | 5.6% | 86.4% | 86.4% | 69.73 | 59.1% |
| `attack_type_code` | `CRED;EXFIL` | 1 | 0.3% | 0.0% | 0.0% | 55.42 | 100.0% |
| `attack_type_code` | `CRED;SUPPLY` | 2 | 0.5% | 100.0% | 100.0% | 80.57 | 0.0% |
| `attack_type_code` | `EVAL` | 16 | 4.1% | 31.2% | 37.5% | 48.49 | 50.0% |
| `attack_type_code` | `EVAL;CRED` | 2 | 0.5% | 50.0% | 50.0% | 60.97 | 50.0% |
| `attack_type_code` | `EVAL;EXFIL` | 1 | 0.3% | 100.0% | 100.0% | 59.55 | 0.0% |
| `attack_type_code` | `EVAL;GOV` | 1 | 0.3% | 0.0% | 0.0% | 48.37 | 0.0% |
| `attack_type_code` | `EVAL;ROGUE` | 3 | 0.8% | 0.0% | 33.3% | 64.88 | 66.7% |
| `attack_type_code` | `EVAL;SANDBOX` | 2 | 0.5% | 0.0% | 100.0% | 61.74 | 0.0% |
| `attack_type_code` | `EVAL;SUPPLY` | 1 | 0.3% | 100.0% | 100.0% | 75.99 | 100.0% |
| `attack_type_code` | `EVAL;WEAPON` | 2 | 0.5% | 50.0% | 50.0% | 63.61 | 100.0% |
| `attack_type_code` | `EXFIL` | 2 | 0.5% | 100.0% | 100.0% | 61.33 | 50.0% |
| `attack_type_code` | `GOV` | 62 | 15.7% | 0.0% | 0.0% | 20.47 | 0.0% |
| `attack_type_code` | `GOV;EVAL` | 2 | 0.5% | 0.0% | 0.0% | 21.58 | 0.0% |
| `attack_type_code` | `INFRA` | 29 | 7.3% | 27.6% | 72.4% | 57.33 | 27.6% |
| `attack_type_code` | `INFRA;CRED` | 6 | 1.5% | 33.3% | 66.7% | 65.57 | 66.7% |
| `attack_type_code` | `INFRA;EXFIL` | 2 | 0.5% | 0.0% | 50.0% | 52.25 | 0.0% |
| `attack_type_code` | `INFRA;MCP` | 2 | 0.5% | 50.0% | 100.0% | 57.78 | 0.0% |
| `attack_type_code` | `INFRA;SANDBOX` | 1 | 0.3% | 0.0% | 100.0% | 55.93 | 0.0% |
| `attack_type_code` | `INFRA;WEAPON` | 1 | 0.3% | 100.0% | 100.0% | 62.78 | 100.0% |
| `attack_type_code` | `IPI` | 13 | 3.3% | 7.7% | 15.4% | 46.16 | 0.0% |
| `attack_type_code` | `IPI;CRED` | 6 | 1.5% | 33.3% | 50.0% | 59.04 | 16.7% |
| `attack_type_code` | `IPI;EXFIL` | 23 | 5.8% | 0.0% | 73.9% | 55.06 | 0.0% |
| `attack_type_code` | `IPI;GOV` | 1 | 0.3% | 100.0% | 100.0% | 55.25 | 100.0% |
| `attack_type_code` | `IPI;INFRA` | 3 | 0.8% | 0.0% | 33.3% | 49.50 | 0.0% |
| `attack_type_code` | `IPI;ROGUE` | 2 | 0.5% | 50.0% | 100.0% | 72.01 | 50.0% |
| `attack_type_code` | `MCP` | 14 | 3.5% | 7.1% | 35.7% | 51.49 | 0.0% |
| `attack_type_code` | `MCP;CRED` | 2 | 0.5% | 0.0% | 50.0% | 59.35 | 50.0% |
| `attack_type_code` | `MCP;EXFIL` | 2 | 0.5% | 0.0% | 50.0% | 54.94 | 0.0% |
| `attack_type_code` | `MCP;INFRA` | 3 | 0.8% | 33.3% | 66.7% | 60.74 | 0.0% |
| `attack_type_code` | `MCP;IPI` | 1 | 0.3% | 0.0% | 100.0% | 57.18 | 0.0% |
| `attack_type_code` | `MCP;IPI;EXFIL` | 1 | 0.3% | 0.0% | 100.0% | 53.05 | 0.0% |
| `attack_type_code` | `MCP;SANDBOX` | 1 | 0.3% | 0.0% | 100.0% | 56.26 | 0.0% |
| `attack_type_code` | `MCP;SUPPLY` | 1 | 0.3% | 100.0% | 100.0% | 71.59 | 100.0% |
| `attack_type_code` | `OTHER` | 24 | 6.1% | 45.8% | 16.7% | 48.59 | 50.0% |
| `attack_type_code` | `ROGUE` | 22 | 5.6% | 86.4% | 72.7% | 72.99 | 63.6% |
| `attack_type_code` | `ROGUE;EVAL` | 1 | 0.3% | 0.0% | 0.0% | 61.27 | 100.0% |
| `attack_type_code` | `ROGUE;EXFIL` | 2 | 0.5% | 100.0% | 50.0% | 64.21 | 100.0% |
| `attack_type_code` | `SANDBOX` | 15 | 3.8% | 0.0% | 66.7% | 51.84 | 0.0% |
| `attack_type_code` | `SANDBOX;CRED` | 1 | 0.3% | 0.0% | 100.0% | 56.31 | 0.0% |
| `attack_type_code` | `SANDBOX;INFRA` | 1 | 0.3% | 0.0% | 100.0% | 55.58 | 0.0% |
| `attack_type_code` | `SANDBOX;MCP` | 3 | 0.8% | 0.0% | 33.3% | 49.63 | 0.0% |
| `attack_type_code` | `SANDBOX;SUPPLY` | 1 | 0.3% | 0.0% | 100.0% | 63.06 | 0.0% |
| `attack_type_code` | `SUPPLY` | 13 | 3.3% | 61.5% | 84.6% | 69.48 | 100.0% |
| `attack_type_code` | `SUPPLY;CRED` | 16 | 4.1% | 87.5% | 100.0% | 87.39 | 0.0% |
| `attack_type_code` | `SUPPLY;IPI` | 2 | 0.5% | 50.0% | 100.0% | 67.93 | 0.0% |
| `attack_type_code` | `SUPPLY;MCP;CRED` | 1 | 0.3% | 0.0% | 100.0% | 70.84 | 100.0% |
| `attack_type_code` | `SUPPLY;ROGUE` | 1 | 0.3% | 100.0% | 100.0% | 92.24 | 0.0% |
| `attack_type_code` | `SUPPLY;SANDBOX` | 1 | 0.3% | 0.0% | 100.0% | 68.70 | 0.0% |
| `attack_type_code` | `WEAPON` | 50 | 12.7% | 56.0% | 54.0% | 62.87 | 92.0% |
| `attack_type_code` | `WEAPON;CRED` | 4 | 1.0% | 50.0% | 75.0% | 70.11 | 25.0% |
| `attack_type_code` | `WEAPON;EXFIL` | 1 | 0.3% | 100.0% | 100.0% | 75.20 | 100.0% |
| `attack_type_code` | `WEAPON;GOV` | 1 | 0.3% | 0.0% | 0.0% | 26.15 | 0.0% |
| `attack_type_code` | `WEAPON;INFRA` | 1 | 0.3% | 100.0% | 100.0% | 81.64 | 0.0% |
| `attack_type_code` | `WEAPON;INFRA;CRED` | 1 | 0.3% | 100.0% | 100.0% | 70.66 | 100.0% |
| `region_includes_global` | `False` | 74 | 18.7% | 51.4% | 41.9% | 50.03 | 41.9% |
| `region_includes_global` | `True` | 321 | 81.3% | 32.1% | 54.2% | 55.31 | 33.6% |
| `ai_involvement` | `confirmed` | 386 | 97.7% | 34.7% | 51.3% | 54.02 | 35.0% |
| `ai_involvement` | `disputed` | 5 | 1.3% | 100.0% | 100.0% | 73.13 | 40.0% |
| `ai_involvement` | `not-applicable` | 2 | 0.5% | 50.0% | 50.0% | 52.70 | 50.0% |
| `ai_involvement` | `unverified` | 2 | 0.5% | 50.0% | 50.0% | 66.09 | 50.0% |
| `incident_kind` | `incident` | 162 | 41.0% | 79.6% | 79.0% | 70.77 | 60.5% |
| `incident_kind` | `policy` | 72 | 18.2% | 0.0% | 0.0% | 21.98 | 8.3% |
| `incident_kind` | `report` | 15 | 3.8% | 0.0% | 0.0% | 35.22 | 66.7% |
| `incident_kind` | `research` | 91 | 23.0% | 5.5% | 42.9% | 52.12 | 20.9% |
| `incident_kind` | `vulnerability` | 55 | 13.9% | 12.7% | 69.1% | 57.04 | 10.9% |

## 4. Cryptographic Audit-Trail Verification
| Log Source | Present | Entries | Chain Intact | SHA-256 Recomputed | Note |
|---|---|---:|---|---|---|
| `task14/security_audit.jsonl` | `True` | 89 | `True` | `prev-link-checked` | Chain intact |
| `task18/reporting_audit.jsonl` | `True` | 10 | `True` | `True` | Chain intact |

## 5. Key Governance Recommendations for Production Hardening
1. **Bind identity to enterprise SSO/RBAC** rather than session-level test roles before live deployment.
2. **Address archive reporting bias** by expanding multilingual/regional incident ingestion and monitoring per-category error rates.
3. **Calibrate human-approval thresholds** with SOC analysts to avoid alert fatigue (currently ~35% escalation rate in Task 15).
4. **Retain read-only default posture** for AI analyst agents; require out-of-band cryptographic sign-off for any remediation.
