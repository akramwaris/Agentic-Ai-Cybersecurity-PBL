# Task 08: prompt engineering summary

> **WARNING: this run used the MOCK backend, which is NOT a language model.** Its numbers only show that the harness, parsers and metrics work. They say nothing about which prompting strategy is better. Rerun with ANTHROPIC_API_KEY or a local Ollama model before using any result in the report.

Evaluation set: 16 held-out incidents (never used as few-shot examples or retrieval evidence), stratified by attack label. Consistency: 6 incidents x 3 runs at temperature 0.7. Tool selection: 10 questions. Grounding: 12 questions x 2 conditions.

## A. Classification (labels, severity, confirmed harm)
| strategy | items | parse_rate | completeness | label_micro_F1 | label_jaccard | label_exact | severity_acc | severity_within1 | harm_acc | halluc_rate | mean_latency_s | p95_latency_s | calls_per_item | tokens_per_item | call_errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| zero_shot | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 1.00 | 260.62 | 0.00 |
| few_shot | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 1.00 | 429.62 | 0.00 |
| role_based | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 1.00 | 553.62 | 0.00 |
| structured_json | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 1.00 | 278.62 | 0.00 |
| react | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 2.00 | 591.44 | 0.00 |
| plan_execute | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 2.00 | 597.12 | 0.00 |
| reflection | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 2.00 | 447.25 | 0.00 |
| grounded | 16.00 | 1.00 | 1.00 | 0.60 | 0.55 | 0.44 | 0.44 | 0.75 | 0.69 | 0.00 | 0.01 | 0.01 | 1.00 | 424.75 | 0.00 |

Definitions: parse_rate = valid JSON found; completeness = share of required fields present and valid; label_micro_F1 over the 12 codes; halluc_rate = share of items with an invalid label code, a citation outside the provided evidence, or a CVE id that is not in the input; latency and tokens include every call a strategy makes (planning, tool use, critique).

Highest label micro-F1 in this run: zero_shot (0.60). With 16 items, differences of a few points are noise; report them with that caveat.

## B. Consistency
| strategy | label_agreement | severity_agreement | parse_rate_at_temp |
|---|---|---|---|
| zero_shot | 1.00 | 1.00 | 1.00 |
| few_shot | 1.00 | 1.00 | 1.00 |
| role_based | 1.00 | 1.00 | 1.00 |
| structured_json | 1.00 | 1.00 | 1.00 |
| react | 1.00 | 1.00 | 1.00 |
| plan_execute | 1.00 | 1.00 | 1.00 |
| reflection | 1.00 | 1.00 | 1.00 |
| grounded | 1.00 | 1.00 | 1.00 |

## C. Tool selection (ReAct-style, plan-and-execute, structured, zero-shot)
| strategy | parse_rate | valid_tool_rate | tool_accuracy | tool_and_args_ok | hallucinated_tool_rate | mean_latency_s | calls |
|---|---|---|---|---|---|---|---|
| zero_shot | 1.00 | 1.00 | 0.10 | 0.10 | 0.00 | 0.00 | 1.00 |
| structured_json | 1.00 | 1.00 | 0.10 | 0.10 | 0.00 | 0.00 | 1.00 |
| react | 1.00 | 1.00 | 0.10 | 0.10 | 0.00 | 0.00 | 1.00 |
| plan_execute | 1.00 | 1.00 | 0.10 | 0.10 | 0.00 | 0.00 | 2.00 |

## D. Grounded vs ungrounded answers (hallucination test with unknown incident ids)
| condition | answer_accuracy | false_refusal_rate | trap_abstention_rate | hallucination_rate | mean_latency_s |
|---|---|---|---|---|---|
| grounded | 1.00 | 0.00 | 1.00 | 0.00 | 0.00 |
| ungrounded | 0.00 | 1.00 | 1.00 | 0.00 | 0.00 |

## What was recorded
- Every call (system prompt hash, user input, raw output, latency, tokens, errors) is in llm_call_log.jsonl; exact templates in prompt_templates.md; example outputs in sample_outputs.md.
- Models were asked for a short `decision_summary`, not for their private reasoning; the ReAct-style strategy records the tool actions and observations, the plan strategy records the plan, reflection records the critique.

## Limits
- Small samples; one run per cell at temperature 0; single model. Use the numbers as indicative.
- The severity scale text is project-authored, not the archive's own rubric. Ground truth comes from the archive's labels, which are themselves editorial.
- Hallucination metrics only catch checkable cases (invalid codes, unseen CVE ids, citations outside evidence, answers about fake incident ids).