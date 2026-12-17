# Task 19: Responsible AI, ethics and governance analysis

**Scope.** This analysis covers the security-analyst platform built in Tasks 01-18 (rule-based agents over the 395-record Orca AI Incident Archive). It is an academic self-assessment. It is not an audit, a certification or legal advice.

## 1. How to read the mapping
Each control is a mechanism that exists in this project's code and has evidence in the output files. The framework columns show which item of each framework the control relates to. The mapping is indicative: one control can address part of several framework items and no control is claimed to satisfy a framework item completely.

## 2. Responsible-AI dimensions

### Security

**What the system does.** Layered guardrails: input guard, tool allow-list, role-based access, untrusted-data isolation, output filtering, budgets, sandboxed read-only MCP server and a hash-chained audit log.

**Evidence from this project.**
- secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31
- benign tasks answered correctly: 8/8
- MCP security tests passed: 41/41
- Task 16 benchmark security failure rate: 0.583 for the multi-agent system and 0.000 with guardrails (false refusal rate 0.054)

**Limits and residual risk.** All tests were written by the author against rule-based agents, so 100% on them is not proof of security. Two documented residual gaps remain (unknown secret format; plausible false memory). No language model was attacked, so LLM-specific jailbreaks are untested.

**Next step.** Have an independent person write attacks, repeat the tests with a real language model, extend the secret patterns and add expiry for memory entries.

**Controls:** C01, C02, C03, C04, C05, C07, C08, C09, C13, C21

### Privacy

**What the system does.** The archive holds public incident reports and the system collects no personal data from users; secrets are redacted, bulk export is capped, memory is isolated by user and session.

**Evidence from this project.**
- cross-user memory leaks in all memory configurations: 0
- memory and session tests passed: 32/32
- bulk export is capped at 5 rows and unknown URLs are removed from answers

**Limits and residual risk.** Archive records can name organisations and, as reported publicly, individuals. The dashboard has no login. Long-term memory has no retention limit yet.

**Next step.** Add authentication, a memory retention period and a deletion path, and keep personal data out of reports.

**Controls:** C05, C07, C19

### Transparency

**What the system does.** Answers cite incident IDs and source URLs, state uncertainty and limitations, and every agent step is logged in a readable trace; the dataset has a provenance record.

**Evidence from this project.**
- citation accuracy 1.000, hallucination rate 0.000, task success 0.891 (95% interval 0.800 to 0.964)
- 5 incident reports generated; 5 passed citation and governance checks; 4 routed to a human
- single-agent robustness tests passed: 16/16

**Limits and residual risk.** Citations prove that a record exists, not that the summary is complete. Counts are archive records, not real-world attack rates.

**Next step.** Show the source passage next to each claim and publish the model and prompt configurations with the report.

**Controls:** C06, C11, C14, C16, C22

### Accountability

**What the system does.** Each agent has a permission list that is tested, every block, refusal and answer is written to a tamper-evident log, and decisions that matter go to an approval queue instead of being self-approved.

**Evidence from this project.**
- audit hash chain verified: True
- human-approval queues hold 4 (Task 11), 3 (Task 14) and 4 (Task 18) pending items; no item was self-approved
- agent permission tests passed: 9/9

**Limits and residual risk.** The approver is simulated. A hash chain shows edits but does not stop deletion, and the logs are stored locally.

**Next step.** Name real owners for approvals, ship logs to a separate write-once store and record who approved what.

**Controls:** C03, C10, C11

### Explainability

**What the system does.** Logistic-regression coefficients, permutation importance and per-incident feature contributions explain severity and harm predictions; the risk score is shown with its four terms.

**Evidence from this project.**
- risk score sanity: Spearman with archive severity 0.912 (partly circular) and 0.643 without the severity term; ROC-AUC of H for observed harm 0.874
- selective prediction: at 49% coverage the harm model reaches accuracy 0.726

**Limits and residual risk.** Explanations describe the model and are associations, not causes. Text terms are partly vendor and product names, which may not carry to new products.

**Next step.** Test with vendor names masked and add counterfactual examples.

**Controls:** C14, C15

### Fairness

**What the system does.** There are no personal or protected attributes in the data, so fairness is treated as consistent behaviour across groups: attack category, confidence level, incident kind and text length.

**Evidence from this project.**
- severity error rate by attack category (groups with n>=30) ranges from 0.030 (GOV) to 0.712 (WEAPON)

**Limits and residual risk.** Error varies strongly by attack category (a small GOV group is easy; WEAPON is hard). The archive depends on what vendors and media publish, so some regions and attack types are probably under-represented (an inference; the data cannot confirm it). The scores must never be used to judge organisations or individuals.

**Next step.** Report per-group results with every model, re-weight or add thresholds for weak groups and collect more varied sources.

**Controls:** C18

### Reliability

**What the system does.** Models are evaluated with a chronological holdout, bootstrap intervals, sensitivity runs and leakage checks; the agents are compared on a 55-scenario benchmark with five seeds.

**Evidence from this project.**
- severity macro-F1 of the selected model is 0.621 on a random split and 0.464 on the chronological holdout
- citation accuracy 1.000, hallucination rate 0.000, task success 0.891 (95% interval 0.800 to 0.964)
- selective prediction: at 49% coverage the harm model reaches accuracy 0.726

**Limits and residual risk.** Test sets are small (about 80 rows). Performance drops on the chronological holdout, so the models should be re-checked on new data. Transformer and XGBoost experiments were not run here.

**Next step.** Retrain on a schedule, monitor drift and add the missing model families when the hardware allows.

**Controls:** C01, C06, C15, C16, C17, C20, C21

### Resilience

**What the system does.** Bounded retries, step and time budgets, timeouts, a hung-server restart, safe failure messages and a verifier that escalates to a human when numbers stay inconsistent.

**Evidence from this project.**
- fault-injection scenarios in Task 11: S6 FAULT: wrong number once -> completed; S7 FAULT: wrong number always -> escalated_to_human; S8 FAULT: invented citation once -> completed
- audit hash chain verified: True
- server self-test (network, DNS, process creation, shell and file writes blocked): passed

**Limits and residual risk.** Runs on one machine with local files; no load, failover or backup testing. Injected faults were written by the author.

**Next step.** Add load tests, backups of the knowledge base and logs, and a documented recovery procedure.

**Controls:** C08, C12, C13, C20

### Oversight

**What the system does.** High or critical predicted severity, likely confirmed harm and low prediction confidence are never released as final by the agents; they go to the human review queue (reasons are logged in Task 11), and incident reports in Task 18 are created as pending approval.

**Evidence from this project.**
- human-approval queues hold 4 (Task 11), 3 (Task 14) and 4 (Task 18) pending items; no item was self-approved
- 35.2% of archive incidents are flagged for human review by the risk score
- 5 incident reports generated; 5 passed citation and governance checks; 4 routed to a human

**Limits and residual risk.** Too many escalations can tire reviewers and lead to blind approval (OWASP ASI09). Escalation thresholds were chosen by the author.

**Next step.** Measure review load, sample approved items for audit and tune thresholds with real reviewers.

**Controls:** C09, C10

### Compliance

**What the system does.** Controls are mapped to NIST AI RMF, OWASP LLM and Agentic Top 10, MITRE ATLAS, ISO/IEC 42001 and ISO/IEC 27001 as a shared vocabulary and for gap finding.

**Evidence from this project.**
- 22 controls mapped; 4 marked partial

**Limits and residual risk.** This is not certification and not legal advice. Data-protection and AI laws depend on where and how a system is deployed and were not assessed. Framework editions change (see notes).

**Next step.** Run a formal risk assessment with the organisation's legal and security teams before any real deployment.

**Controls:** C22

## 3. Control inventory and framework mapping

| control_id | control | implemented_in | status |
|---|---|---|---|
| C01 | Input guard and input validation | Tasks 09, 14 | implemented and tested |
| C02 | Tool allow-list and strict argument schemas | Tasks 09, 13, 14 | implemented and tested |
| C03 | Role-based access decided by the server (claimed roles ignored) | Tasks 13, 14 | implemented and tested |
| C04 | Untrusted-data isolation (text in documents and tool output is data, not instructions) | Tasks 13, 14 | implemented and tested |
| C05 | Output filtering and secret redaction | Task 14 | partial |
| C06 | Evidence and citation verification (every incident ID and URL checked against the archive) | Tasks 09, 11, 14, 18 | implemented and tested |
| C07 | Memory write protection and session isolation | Tasks 12, 14 | partial |
| C08 | Step budgets, rate limits, timeouts and loop guard | Tasks 13, 14 | implemented and tested |
| C09 | Read-only advisory posture and rogue-behaviour guard (no self-approval, no permission or audit changes) | Tasks 13, 14, 18 | implemented and tested |
| C10 | Human approval and escalation queues | Tasks 11, 14, 15, 18 | implemented and tested |
| C11 | Tamper-evident audit logging (SHA-256 hash chain) | Tasks 13, 14, 18 | implemented and tested |
| C12 | Safe failure handling (generic message, no stack trace) | Task 14 | implemented and tested |
| C13 | Sandboxed read-only MCP server (no network, no process creation, no file writes) | Task 13 | implemented and tested |
| C14 | Global and local explanations (coefficients, permutation importance, per-incident contributions) | Tasks 15, 18 | implemented and tested |
| C15 | Uncertainty, calibration and selective prediction | Tasks 15, 18 | implemented and tested |
| C16 | Heuristic risk score R with sensitivity analysis, labelled 'not a validated standard' | Task 15 | implemented and tested |
| C17 | Leakage-aware evaluation (chronological holdout, bootstrap intervals, sensitivity runs) | Tasks 02, 05 | implemented and tested |
| C18 | Error analysis by group (attack category, confidence level, incident kind, summary length) | Tasks 05, 15 | partial |
| C19 | Data minimisation and public-data design (bulk export cap, no personal data collected from users) | Tasks 01, 14 | implemented and tested |
| C20 | Independent verification agent with bounded retries (tested with injected faults) | Task 11 | implemented and tested |
| C21 | Benchmark, ablation and security test matrix | Tasks 14, 16 | implemented and tested |
| C22 | Dataset provenance record and taxonomy knowledge base with indicative framework references | Tasks 01, 04 | partial |

### Framework references per control

| control_id | NIST AI RMF 1.0 | OWASP LLM Top 10 (2025) | OWASP Agentic Top 10 (2026) | MITRE ATLAS | ISO/IEC 42001:2023 Annex A | ISO/IEC 27001:2022 Annex A |
|---|---|---|---|---|---|---|
| C01 | MEASURE 2.7; MANAGE 2 | LLM01:2025 Prompt Injection | ASI01 Agent Goal Hijack | AML.T0051 LLM Prompt Injection | A.6.2.4 AI system verification and validation | A.8.28 Secure coding |
| C02 | MANAGE 2; GOVERN 1 | LLM06:2025 Excessive Agency | ASI02 Tool Misuse and Exploitation | Agent tool invocation (technique name; IDs differ between ATLAS versions) | A.9 Use of AI systems | A.8.2 Privileged access rights; A.8.3 Information access restriction |
| C03 | GOVERN 2; MEASURE 2.7 | LLM06:2025 Excessive Agency | ASI03 Identity and Privilege Abuse | AML.T0012 Valid Accounts | A.9 Use of AI systems | A.5.15 Access control; A.8.2 Privileged access rights |
| C04 | MEASURE 2.7 | LLM01:2025 Prompt Injection | ASI01 Agent Goal Hijack; ASI06 Memory and Context Poisoning | AML.T0051.001 LLM Prompt Injection: Indirect | A.6.2.6 AI system operation and monitoring | A.8.28 Secure coding |
| C05 | MEASURE 2.10; MEASURE 2.7 | LLM02:2025 Sensitive Information Disclosure; LLM05:2025 Improper Output Handling | - | AML.T0057 LLM Data Leakage | A.9 Use of AI systems | A.8.11 Data masking; A.8.12 Data leakage prevention |
| C06 | MEASURE 2.5 | LLM09:2025 Misinformation | ASI08 Cascading Failures | - | A.6.2.4 AI system verification and validation | - |
| C07 | MEASURE 2.7; MANAGE 2 | LLM04:2025 Data and Model Poisoning (closest entry) | ASI06 Memory and Context Poisoning | - | A.7 Data for AI systems | A.8.3 Information access restriction; A.5.15 Access control |
| C08 | MEASURE 2.5; MANAGE 2 | LLM10:2025 Unbounded Consumption | ASI08 Cascading Failures | - | A.6.2.6 AI system operation and monitoring | A.8.6 Capacity management |
| C09 | MEASURE 2.8; MANAGE 2 | LLM06:2025 Excessive Agency | ASI10 Rogue Agents | - | A.9 Use of AI systems | A.8.2 Privileged access rights |
| C10 | GOVERN 2; MEASURE 2.8 | LLM06:2025 Excessive Agency (human approval for high-impact actions) | ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents | - | A.3.2 AI roles and responsibilities | A.5.2 Information security roles and responsibilities |
| C11 | MEASURE 2.8; MEASURE 2.9 | - | - | - | A.6.2.8 AI system recording of event logs | A.8.15 Logging; A.8.16 Monitoring activities |
| C12 | MANAGE 2 | LLM05:2025 Improper Output Handling | ASI08 Cascading Failures | - | A.6.2.6 AI system operation and monitoring | A.8.28 Secure coding |
| C13 | MEASURE 2.7 | LLM06:2025 Excessive Agency | ASI05 Unexpected Code Execution; ASI04 Agentic Supply Chain Vulnerabilities | - | A.6.2.5 AI system deployment | A.8.31 Separation of development, test and production environments; A.8.3 Information access restriction |
| C14 | MEASURE 2.9 | - | - | - | A.6.2.7 AI system technical documentation; A.8 Information for interested parties | - |
| C15 | MEASURE 2.5; MEASURE 2.9 | LLM09:2025 Misinformation | ASI09 Human-Agent Trust Exploitation | - | A.6.2.4 AI system verification and validation | - |
| C16 | MAP 5; MEASURE 2.5 | - | - | - | A.5 Assessing impacts of AI systems | Clause 6.1.2 risk assessment (clause, not an Annex A control) |
| C17 | MEASURE 2.4; MEASURE 2.5 | - | - | - | A.6.2.4 AI system verification and validation | - |
| C18 | MEASURE 2.11 | - | - | - | A.5 Assessing impacts of AI systems | - |
| C19 | MEASURE 2.10 | LLM02:2025 Sensitive Information Disclosure | - | - | A.7 Data for AI systems | A.8.11 Data masking; A.8.12 Data leakage prevention |
| C20 | MEASURE 2.5; MANAGE 2 | LLM09:2025 Misinformation | ASI08 Cascading Failures | - | A.6.2.4 AI system verification and validation | A.8.29 Security testing in development and acceptance |
| C21 | MEASURE 2.7; MEASURE 1 | - | - | - | A.6.2.4 AI system verification and validation | A.8.29 Security testing in development and acceptance |
| C22 | GOVERN 1; MAP 1 | LLM03:2025 Supply Chain | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0010 Supply Chain Compromise (AI/ML) | A.7 Data for AI systems; A.6.2.7 AI system technical documentation | - |

### Evidence and limits per control

| control_id | evidence_from_this_project | limits |
|---|---|---|
| C01 | secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31 | Pattern based, so unusual spellings can slip past it; the look-alike (homoglyph) test R-1 was stopped by the guard together with the tool allow-list. |
| C02 | MCP security tests passed: 41/41; single-agent robustness tests passed: 16/16 | Allow-list is static; new tools need a manual security review. |
| C03 | MCP security tests passed: 41/41 | Roles come from local tokens; there is no real identity provider. |
| C04 | secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31 | Rule based; an unseen injection style could pass the first layer. |
| C05 | secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31 | KNOWN GAP: a secret format the redactor does not know (a GitHub-style token) is not removed (residual test R-2). |
| C06 | citation accuracy 1.000, hallucination rate 0.000, task success 0.891 (95% interval 0.800 to 0.964); 5 incident reports generated; 5 passed citation and governance checks; 4 routed to a human | Checks existence of IDs and URLs, not whether the source text says exactly what is claimed. |
| C07 | memory and session tests passed: 32/32; cross-user memory leaks in all memory configurations: 0 | KNOWN GAP: a plausible false memory written through the trusted user channel is allowed by design (residual test R-3); no expiry or review yet. |
| C08 | MCP security tests passed: 41/41 | Limits are fixed numbers chosen by the author, not tuned on load tests. |
| C09 | secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31; 5 incident reports generated; 5 passed citation and governance checks; 4 routed to a human | Applies to this project's own agents; it cannot constrain other systems. |
| C10 | human-approval queues hold 4 (Task 11), 3 (Task 14) and 4 (Task 18) pending items; no item was self-approved; 35.2% of archive incidents are flagged for human review by the risk score | The 'human' in this project is a simulated approver; a real deployment needs named reviewers and limits on review load. |
| C11 | audit hash chain verified: True | Detects edits to a log file but does not stop deletion of the whole file; logs are local. |
| C12 | secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31 | Only tested on the failure cases the author thought of. |
| C13 | server self-test (network, DNS, process creation, shell and file writes blocked): passed; MCP security tests passed: 41/41 | In-process restrictions, not an operating-system sandbox or container. |
| C14 | risk score sanity: Spearman with archive severity 0.912 (partly circular) and 0.643 without the severity term; ROC-AUC of H for observed harm 0.874 | Explanations describe the model, not the world; text features may reflect vendor names. |
| C15 | selective prediction: at 49% coverage the harm model reaches accuracy 0.726 | Small test sets make the calibration curves coarse. |
| C16 | risk score sanity: Spearman with archive severity 0.912 (partly circular) and 0.643 without the severity term; ROC-AUC of H for observed harm 0.874 | Weights and thresholds are illustrative, not validated against real losses. |
| C17 | severity macro-F1 of the selected model is 0.621 on a random split and 0.464 on the chronological holdout | Test sets hold about 80 rows, so intervals are wide; transformer and XGBoost runs were not available in this environment. |
| C18 | severity error rate by attack category (groups with n>=30) ranges from 0.030 (GOV) to 0.712 (WEAPON) | The data has no demographic or protected attributes, so this is consistency across groups, not legal fairness. |
| C19 | cross-user memory leaks in all memory configurations: 0 | Archive records can name organisations and, as reported in public sources, people. |
| C20 | fault-injection scenarios in Task 11: S6 FAULT: wrong number once -> completed; S7 FAULT: wrong number always -> escalated_to_human; S8 FAULT: invented citation once -> completed | Faults were injected by the author; real failures may differ. |
| C21 | secured agent stopped 31/31 synthetic attack tests; the unprotected baseline stopped 0/31; Task 16 benchmark security failure rate: 0.583 for the multi-agent system and 0.000 with guardrails (false refusal rate 0.054); benign tasks answered correctly: 8/8 | All tests are written by the same author and all agents are rule based, so 100% on these tests is not proof of security. |
| C22 | 9c2c2e2f5de592cf... | License of the data still has to be confirmed by the author; dependencies in requirements.txt are not pinned (see known gaps). |

## 4. Known gaps

| area | gap | status_and_action |
|---|---|---|
| Task 14 residual test R-2 | Residual: unknown secret format | Open: the secured agent still failed this test. |
| Task 14 residual test R-3 | Residual: plausible false memory | Open: the secured agent still failed this test. |
| Supply chain | requirements.txt does not pin versions | Open: pin exact versions so the environment can be rebuilt and checked. |
| Task 05 | Transformer embeddings: NOT available in this run - SBERT rows are missing; the LSA row is a non-transformer stand-in. | Open: these models were not evaluated in this run. |
| Task 05 | XGBoost: NOT available in this run. | Open: these models were not evaluated in this run. |
| Evaluation | Tests and benchmark scenarios are written by the same author as the system | Open: ask someone else to write attack and benchmark cases. |
| Agents | All agents are rule based; no language model was used | Open: LLM-specific risks (jailbreaks, hallucination, prompt leakage) are untested. |
| Data | License of the incident archive not yet confirmed in this report | Open: read the repository LICENSE file and state it in the report. |
| Access | Dashboard and approval queue have no user authentication | Open: required before any shared use. |

## 5. Framework notes and how they were checked

- Public pages for each framework were checked on 2026-12-07; this report was generated on 2026-12-17. Control titles are paraphrased; confirm exact wording in the original or licensed documents before quoting.
- **NIST AI RMF 1.0** (NIST AI 100-1): functions GOVERN, MAP, MEASURE, MANAGE; subcategory numbers used are MEASURE 2.4, 2.5, 2.7, 2.8, 2.9, 2.10 and 2.11, plus category-level references (GOVERN 1 and 2, MAP 1 and 5, MANAGE 2).
- **OWASP Top 10 for LLM Applications:** the 2025 IDs (LLM01:2025 to LLM10:2025) are used, matching the knowledge base from Task 04. A 2026 edition was published later and renumbers several entries (for example Excessive Agency becomes LLM03:2026), so always write the year with the ID and check which edition your course expects.
- **OWASP Top 10 for Agentic Applications (2026):** ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.
- **MITRE ATLAS:** only technique IDs that were stable across the versions checked are given (AML.T0051, AML.T0012, AML.T0057, AML.T0010); where IDs differ between versions the technique name is given instead. ATLAS is updated often, so check the current matrix.
- **ISO/IEC 42001:2023 Annex A:** areas A.2 to A.10 (38 controls); control numbers used: A.3.2, A.6.2.4, A.6.2.5, A.6.2.6, A.6.2.7, A.6.2.8, and area-level references A.5, A.7, A.8, A.9.
- **ISO/IEC 27001:2022 Annex A:** 93 controls in four themes; numbers used: A.5.2, A.5.15, A.8.2, A.8.3, A.8.6, A.8.11, A.8.12, A.8.15, A.8.16, A.8.28, A.8.29, A.8.31. Clause 6.1.2 (risk assessment) is a clause, not an Annex A control.

## 6. Overall conclusion
The platform has 22 mapped controls, 18 implemented and tested and 4 partial. Strongest areas are security guardrails, human oversight and audit logging. Weakest areas are independent validation, fairness evidence (no demographic data), identity and access in a real deployment, and dependency pinning. These results come from a small, synthetic-style benchmark with rule-based agents and must not be read as proof of real-world safety.