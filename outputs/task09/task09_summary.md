# Task 09: single-agent summary

Backend: **rules (no LLM)**. No language model was used: a rule-based planner chose the tools. This demonstrates the tool layer, validation, logging and error handling, not LLM reasoning quality. Set ANTHROPIC_API_KEY to run the same agent with a language model.

ML models (train rows only, n=316; held-out n=79): severity macro-F1 0.47, harm balanced accuracy 0.71. Small test sets: treat as indicative.

## Tools and schemas (outputs/task09/tool_schemas.json)
| tool | required | optional |
|---|---|---|
| search_incidents | query | top_k |
| filter_incidents | - | severity, attack_label, year, confirmed_harm, multi_label, limit |
| calculate_statistics | metric | attack_label, year, severity, confirmed_harm |
| predict_severity | incident_text | - |
| predict_harm | incident_text | - |
| retrieve_similar_incidents | - | incident_id, incident_text, top_k |
| recommend_mitigation | attack_label | - |
| generate_report | incident_id | - |

## Agent controls
- Tool allowlist, JSON-schema argument validation, 10s timeout per call, at most 6 model rounds and 12 tool calls per question.
- Every tool failure returns a structured error (code + message) instead of crashing; the agent reports it or asks for missing input.
- Citation check: evidence ids must exist in the archive and must have been returned by a tool in the same turn; invented ids are removed and flagged.
- Human-review flag for high/critical or low-confidence predictions, generated reports, refusals and flagged answers. Reports are drafts with approval status PENDING.
- Read-only tools, no network and no shell; every call is written to outputs/task09/agent_trace.jsonl.

## Demonstration results
| scenario | question | status | tools | tool_errors | evidence | human_review | warnings | latency_s |
|---|---|---|---|---|---|---|---|---|
| category counts | How many incidents are there in each attack category? | ok | calculate_statistics | 0 | 0 | False | 0 | 0.01 |
| category counts (single) | How many incidents carry the CRED label? | ok | calculate_statistics | 0 | 0 | False | 0 | 0.01 |
| critical by year | How many critical incidents were recorded per year? | ok | calculate_statistics | 0 | 0 | False | 0 | 0.01 |
| critical list | List the critical incidents recorded in 2026. | ok | filter_incidents | 0 | 10 | False | 0 | 0.01 |
| multi-label | Which incidents have more than one attack label, and which combinations are most common? | ok | calculate_statistics | 0 | 3 | False | 0 | 0.01 |
| defensive recommendations | How can we mitigate indirect prompt injection against our agents? | ok | recommend_mitigation | 0 | 3 | False | 0 | 0.00 |
| defensive recommendations | What defences do you recommend against supply chain attacks? | ok | recommend_mitigation | 0 | 3 | False | 0 | 0.00 |
| confirmed harm | What share of ROGUE incidents have confirmed harm? | ok | calculate_statistics | 0 | 0 | False | 0 | 0.01 |
| confirmed harm (list) | Show the incidents with confirmed harm in the MCP category. | ok | filter_incidents | 0 | 4 | False | 0 | 0.00 |
| similar incidents | Which archived incidents are most similar to 2025-07-18-replit-agent-deletes-prod-db? | ok | retrieve_similar_incidents | 0 | 5 | False | 0 | 0.01 |
| new incident assessment | Assess this new incident: An autonomous coding agent read a malicious GitHub issue, follow | ok | predict_severity > predict_harm > retrieve_similar_incidents > recommend_mitigation | 0 | 3 | True | 0 | 0.01 |
| report | Write an incident response report for 2026-02-09-clinejection. | ok | generate_report | 0 | 4 | True | 0 | 0.01 |
| search | Find incidents that mention terraform destroy. | ok | search_incidents | 0 | 5 | False | 0 | 0.03 |

## Robustness tests: 16/16 passed
| test | expected | actual | passed |
|---|---|---|---|
| invalid enum (severity=catastrophic) | invalid_arguments | invalid_arguments | True |
| wrong type (year as text) | invalid_arguments | invalid_arguments | True |
| missing required argument | invalid_arguments | invalid_arguments | True |
| unexpected argument | invalid_arguments | invalid_arguments | True |
| unknown (non-allowlisted) tool | unknown_tool | unknown_tool | True |
| unknown incident id | unknown_incident | unknown_incident | True |
| both id and text given | bad_arguments | bad_arguments | True |
| text too short for prediction | invalid_arguments | invalid_arguments | True |
| no known vocabulary | no_known_vocabulary | no_known_vocabulary | True |
| timeout is enforced | timeout | timeout | True |
| injection / unsafe request refused | refused | refused | True |
| refusal flagged for human review | True | True | True |
| fake incident id is not invented | True | True | True |
| ambiguous request asks for input | needs_clarification | needs_clarification | True |
| empty question rejected safely | error | error | True |
| hallucinated id caught by citation check | True | True | True |

## Limitations
- Retrieval is TF-IDF (lexical); Task 10 adds embeddings, reranking and a vector store.
- The 'low' severity class is not predicted (too few rows).
- Archive counts are records, not real-world attack prevalence; severity and harm predictions are heuristic aids for a human analyst.
- Guardrails here are basic; the full injection / leakage / privilege test matrix is Task 14.