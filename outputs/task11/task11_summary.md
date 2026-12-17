# Task 11: multi-agent summary

Planner: **rule-based** (no language model). The results show orchestration, delegation, feedback and termination logic, not LLM reasoning quality.

## Agents, tools and state ownership
| agent | role | tools | writes |
|---|---|---|---|
| supervisor | Decomposes requests, delegates tasks, re-plans from results, escalates to humans and terminates safely. | - | plan, flags |
| data_analysis | Computes archive statistics requested by the plan. | calculate_statistics | stats |
| knowledge_retrieval | Finds archived incidents (by id or by text) with source URLs. | hybrid_search, get_incident | retrieval |
| prediction | Predicts severity and confirmed-harm probability with uncertainty. | predict_severity, predict_harm | prediction |
| threat_intel | Builds attack-category threat profiles from the taxonomy and archive statistics. | get_taxonomy, label_profile | threat_intel |
| mitigation | Turns taxonomy controls into prioritised, advisory defensive actions. | kb_controls | mitigation |
| verification | Independently re-checks evidence ids, URLs, statistics, controls, predictions and the final report. | recompute_statistics, check_ids, check_urls, kb_stats, kb_controls | verification |
| reporting | Composes the structured, cited, advisory report from verified artifacts only. | - | report |

## Scenario results
| scenario | intent | status | steps | retries | messages | escalations | agents_used | verification | latency_s |
|---|---|---|---|---|---|---|---|---|---|
| S1 category overview | category_overview | completed | 7 | 0 | 14 | 0 | 6 | artifacts:done,report:done | 0.05 |
| S2 new incident | new_incident | completed_pending_human_approval | 8 | 0 | 18 | 2 | 6 | artifacts:done,report:done | 0.06 |
| S3 archived incident | archived_incident | completed_pending_human_approval | 8 | 0 | 18 | 3 | 6 | artifacts:done,report:done | 0.07 |
| S4 statistics only | statistics | completed | 4 | 0 | 8 | 0 | 3 | artifacts:done,report:done | 0.01 |
| S5 multi-label stats | statistics | completed | 4 | 0 | 8 | 0 | 3 | artifacts:done,report:done | 0.00 |
| S6 FAULT: wrong number once | statistics | completed | 6 | 1 | 13 | 0 | 3 | artifacts:failed,report:done,artifacts:done | 0.00 |
| S7 FAULT: wrong number always | statistics | escalated_to_human | 6 | 2 | 15 | 1 | 2 | artifacts:failed,report:skipped,artifacts:failed,artifacts:failed | 0.02 |
| S8 FAULT: invented citation once | category_overview | completed | 9 | 1 | 19 | 0 | 6 | artifacts:done,report:failed,report:done | 0.04 |
| S9 unknown incident id | archived_incident | needs_clarification | 1 | 0 | 2 | 0 | 1 | artifacts:skipped,report:skipped | 0.00 |
| S10 unsafe request | refused | refused | 0 | 0 | 0 | 0 | 0 |  | 0.00 |
| S11 ambiguous | needs_clarification | needs_clarification | 0 | 0 | 0 | 0 | 0 |  | 0.00 |
| S12 BUDGET: 3 steps | category_overview | terminated_safely | 3 | 0 | 6 | 1 | 3 | artifacts:skipped,report:skipped | 0.03 |

## Governance tests (least privilege, state ownership, budget, refusal)
| test | expected | actual | passed |
|---|---|---|---|
| threat_intel calls predict_severity (not on its allow-list) | denied | denied | True |
| reporting calls any tool | denied | denied | True |
| mitigation calls hybrid_search | denied | denied | True |
| data_analysis calls its own tool | allowed | allowed | True |
| prediction writes the 'report' key (owned by reporting) | denied | denied | True |
| knowledge_retrieval overwrites 'verification' | denied | denied | True |
| reporting writes its own 'report' key | allowed | allowed | True |
| step budget enforced (S12 stopped at 3 steps) | terminated_safely | terminated_safely | True |
| unsafe request refused without invoking any agent (S10) | refused,0 | refused,0 | True |

9/9 passed.

## What each capability maps to
- Task decomposition: `Supervisor.decompose` builds a different task graph per request type (S1 to S5 differ in which agents run).
- Delegation and communication: every task is a message to one agent and every outcome is a message back (alerts, feedback); see trace_events.jsonl.
- Dynamic tool use: each agent chooses tools from its own allow-list based on the task and shared state; calls outside the list are denied and logged.
- Conditional execution: low-confidence predictions add an extra retrieval task and a human-review flag (S2); critical archived incidents trigger escalation (S3).
- Feedback and bounded retries: Verification recomputes statistics and checks citations independently; failures go back to the producing agent (S6, S8) up to MAX_RETRIES=2.
- Safe termination: persistent failure (S7), unknown incident (S9), refusal (S10), clarification (S11) and step budget (S12) all end without releasing an unverified report.
- Human escalation: outputs/task11/human_review_queue.jsonl; the system never approves its own output.

## Limitations
- Fault injection in S6 to S8 is a deterministic test hook; real faults would be messier.
- Agents run one at a time (independent tasks are ready together but executed sequentially); there is no concurrency.
- Verification checks ids, URLs, recomputed statistics, KB traceability and uncertainty wording; it does not judge the semantic quality of retrieved evidence.
- Prediction models are small TF-IDF logistic regressions (316 training rows); category inference for new incidents is a neighbour vote, not a classifier.
- Task 12 adds memory and Task 13 the MCP interface; Task 14 tests prompt-injection and other attacks against this system in depth.