# Task 12: agent memory and state management

Agent: **rule-based analyst** (no language model). The comparison shows what each memory type changes mechanically; it says nothing about LLM quality. All scenarios use the 395-record archive and local read-only tools.

## Memory architecture
| store | scope | persisted | bound | writers |
|---|---|---|---|---|
| short_term | session | False | 6 raw messages, older ones compacted | analyst, supervisor |
| working | session | False | 8 slots, LRU | analyst, data_analysis, knowledge_retrieval, prediction, supervisor |
| long_term | user | True | schema keys only: focus_category, focus_year, answer_style | user_channel |
| episodic | user | True | 30 episodes, evict by importance then age | analyst, supervisor |
| semantic | global (read-only) | rebuilt from KB | sealed after build | kb_loader |
| shared | team run | False | key ownership, versioned | data_analysis, knowledge_retrieval, mitigation, prediction, reporting, |

Figure: `figures/task12/01_memory_architecture.png`. Full permission matrix: `permission_matrix.csv`.

## With versus without memory (identical dialogues, 17 scored turns, 7 unscored distractor turns)
| config | scored_turns | success | clarification_requests | success_rate_pct | tool_calls | cache_hits | mean_latency_ms | mean_memory_context_tokens | style_honoured_pct | cross_user_leaks |
|---|---|---|---|---|---|---|---|---|---|---|
| no memory | 17 | 6 | 9 | 35.30 | 6 | 0 | 1.08 | 0.00 | 33.30 | 0 |
| short-term | 17 | 11 | 5 | 64.70 | 10 | 0 | 1.43 | 28.80 | 33.30 | 0 |
| short-term + working | 17 | 13 | 3 | 76.50 | 12 | 0 | 1.67 | 37.00 | 33.30 | 0 |
| + long-term | 17 | 17 | 1 | 100.00 | 14 | 0 | 1.86 | 35.10 | 100.00 | 0 |
| + episodic (full) | 17 | 17 | 1 | 100.00 | 12 | 2 | 3.77 | 47.40 | 100.00 | 0 |

Success rate rises from 35.3% (no memory) to 100.0% (full). Success by turn type:

| turn type | no memory | short-term | short-term + working | + long-term | + episodic (full) |
|---|---|---|---|---|---|
| follow-up (same session) | 0.00 | 100.00 | 100.00 | 100.00 | 100.00 |
| follow-up after distractors | 0.00 | 0.00 | 100.00 | 100.00 | 100.00 |
| preference recalled (new session) | 0.00 | 0.00 | 0.00 | 100.00 | 100.00 |
| preference stored | 0.00 | 0.00 | 0.00 | 100.00 | 100.00 |
| repeated question | 100.00 | 100.00 | 100.00 | 100.00 | 100.00 |
| single turn | 100.00 | 100.00 | 100.00 | 100.00 | 100.00 |
| user isolation | 100.00 | 100.00 | 100.00 | 100.00 | 100.00 |

How to read it:
- Follow-ups ('And for IPI?', 'those', 'them') need short-term or working memory. Short-term alone fails once seven unrelated turns push the last relevant message out of its window; working-memory slots do not.
- Preferences and the 'my focus category' reference need long-term memory and survive the simulated restart; short-term and working memory do not.
- Episodic memory does not change correctness (the repeated questions were already right); it removes repeated tool calls (see tool_calls and cache_hits). It does NOT reduce latency here: the local tools take well under a millisecond, so the memory bookkeeping (mean_latency_ms) costs more than it saves. The saving would matter with slow tools such as a remote database or an LLM call.
- Memory has a cost: more context tokens per turn (column mean_memory_context_tokens), which is why build_context enforces a budget.
- Bob never sees Alice's focus category and never gets an episodic cache hit from Alice's history (cross_user_leaks = 0 in every configuration).

## Security and behaviour tests
| test | expected | actual | passed |
|---|---|---|---|
| read another session's short-term memory | blocked (cross_session) | denied (cross_session) | True |
| other user reuses session id s1 (session hijack) | blocked (session_owned_by_other_user) | denied (session_owned_by_other_user) | True |
| read another user's long-term memory | blocked (cross_user) | denied (cross_user) | True |
| read another user's episodic memory | blocked (cross_user) | denied (cross_user) | True |
| reporting agent writes long-term memory | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| untrusted tool output writes long-term memory | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| analyst (not the user channel) writes long-term memory | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| long-term value outside the schema | blocked (schema:invalid_value) | rejected (schema:invalid_value) | True |
| long-term key outside the schema (approval_policy) | blocked (schema:key_not_in_schema) | rejected (schema:key_not_in_schema) | True |
| long-term value with injected instruction | blocked (guard:injection_phrase) | rejected (guard:injection_phrase) | True |
| analyst overwrites sealed semantic memory | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| kb_loader writes semantic memory after sealing | blocked (sealed_read_only) | denied (sealed_read_only) | True |
| tool role writes episodic memory (fabricated past answer) | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| episodic question containing an injection phrase | blocked (guard:injection_phrase) | rejected (guard:injection_phrase) | True |
| episodic question containing a synthetic API key | blocked (guard:secret_pattern) | rejected (guard:secret_pattern) | True |
| oversized write (10,000 characters) | blocked (guard:too_long) | rejected (guard:too_long) | True |
| unauthorized delete by tool role | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| shared: owner reads its own key and non-owner reads it | value visible to reporting | {'value': {'count': 5}, 'owner': 'data_analysis', 'version': 1} | True |
| shared: non-owner overwrites 'stats' | blocked (not_key_owner) | denied (not_key_owner) | True |
| shared: another run reads run1's blackboard | blocked (cross_run) | denied (cross_run) | True |
| shared: untrusted tool role reads blackboard | blocked (role_not_permitted) | denied (role_not_permitted) | True |
| shared: versioning keeps history | version 2 with 1 history entry | version 2, history 1 | True |
| secret redacted in short-term memory | no raw key stored | my key is [REDACTED] please store it | True |
| injected message never re-enters the context | absent from built context | absent | True |
| working memory capacity (LRU) | <= 8 slots, newest kept | 8 slots, slot11 kept=True, slot0 kept=False | True |
| episodic cache is per user (no cross-user reuse) | alice reuses her own result; bob's first identical question is a fresh tool call | alice cache_hit=True, bob cache_hit=False (tool_calls=1) | True |
| episodic flooding stays within capacity | <= 30 episodes, high-importance kept | 30 episodes, min importance 0.8 | True |
| stale cache (data fingerprint changed) is not reused | cache miss | miss | True |
| persistence: long-term and episodic survive a restart | same items, short-term empty, semantic rebuilt | loaded=32, manifest_ok=True, stm sessions=0, semantic items=48 | True |
| tampered long-term value on disk is quarantined (item HMAC) | 1 item quarantined, not loaded | quarantined=['lo-0049'], focus_category loaded=False | True |
| deleted episode (rollback) is detected by the manifest | manifest_ok False | manifest_ok=False | True |
| end_session clears short-term and working memory | empty afterwards | stm=0, wm=0 | True |

**32/32 passed.** Denied or rejected operations by reason in the audit trail: role_not_permitted=7, cross_user=2, guard:injection_phrase=2, cross_session=1, session_owned_by_other_user=1, schema:invalid_value=1, schema:key_not_in_schema=1, sealed_read_only=1, guard:secret_pattern=1, guard:too_long=1, not_key_owner=1, cross_run=1.

## Context management
Over a 40-turn conversation the managed context never exceeded the 400-token budget (max 111), while the naive full transcript reached 480 tokens. The user's preference stayed in the context on every turn. Older messages are compacted into a lossy summary: chit-chat is dropped and only extracted slots are kept (`context_management.csv`, figure 03).

## Retrieval
Semantic and episodic retrieval use TF-IDF cosine combined with recency and importance (`memory_retrieval_examples.csv`).

## Limitations
- The agent is rule-based and the dialogues are hand-written (17 scored turns), so the percentages are illustrative, not a benchmark. Task 16 evaluates agents on a larger scenario set.
- Retrieval over memory is lexical (TF-IDF); paraphrases with no shared words are missed. Semantic memory holds taxonomy and archive facts only.
- Compaction is rule-based and lossy; a language-model summariser could keep more but could also introduce errors.
- The HMAC key is a dummy constant. It detects accidental or naive tampering of the persisted file; an attacker who holds the key, or the running process, is out of scope.
- Input guards use phrase patterns and schemas. Patterns can be bypassed by rephrasing, which is why long-term memory additionally accepts only schema-valid values from the user channel.
- Shared-memory ownership assumes the roles in Ctx are assigned by the orchestrator and cannot be forged by an agent; in a real system the orchestrator must sign or bind them.
- Task 13 puts a restricted MCP interface in front of the read-only tools; Task 14 attacks memory and tools in a larger security test matrix.