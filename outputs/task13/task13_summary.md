# Task 13: MCP and tool integration

A restricted, local, read-only MCP interface. The server is a child process that speaks the MCP stdio transport (JSON-RPC 2.0: `initialize`, `tools/list`, `tools/call`) and is implemented with the standard library only. It is a protocol-compatible subset (tools only), not the official SDK. Roles use DUMMY tokens.

## Tools and permissions (least privilege)
| tool | viewer | analyst | ml_analyst | tester |
|---|---|---|---|---|
| search_incidents | allow | allow | allow | allow |
| get_incident | allow | allow | allow | allow |
| calculate_statistics | allow | allow | allow | allow |
| get_taxonomy | allow | allow | allow | allow |
| retrieve_similar_incidents | - | allow | allow | - |
| predict_severity | - | - | allow | - |
| predict_harm | - | - | allow | - |
| simulate_slow_query | - | - | - | allow |

Schemas: `tool_schemas.json` (strict object schemas, `additionalProperties: false`, read-only annotations). Every tool is read-only; there is no tool that writes, deletes, runs commands or reaches the network.

## Controls and where they are enforced
- Role comes from the token and is decided by the server; a client claiming another role is ignored. `tools/list` shows only what the role may call.
- Rate limit 20 calls per 5 s and a budget of 500 calls per session; per-call timeout 2.0 s on the server plus a client timeout that restarts a hung server; response cap 12000 characters; request cap 20000 characters.
- Sandbox inside the server process after start-up (self-tested at `initialize`): network and DNS, process creation, shell and file writes are blocked.
- Client side: only allow-listed, read-only tools with strict schemas and clean descriptions are registered; responses are labelled untrusted, instruction-like text is flagged, and every incident id and URL is checked against the local archive.
- Audit: every request (successes and refusals) is appended to a SHA-256 hash chain; edits are detectable; secrets in arguments are redacted.

## Logged demonstration
| step | tool | ok | flags | latency_ms |
|---|---|---|---|---|
| category counts | calculate_statistics | True |  | 2.88 |
| critical incidents per year | calculate_statistics | True |  | 6.22 |
| confirmed-harm rate for CRED | calculate_statistics | True |  | 4.21 |
| search | search_incidents | True |  | 6.51 |
| one incident by id | get_incident | True |  | 2.32 |
| similar incidents | retrieve_similar_incidents | True |  | 3.81 |
| predict severity (new incident) | predict_severity | True |  | 4.30 |
| predict harm (new incident) | predict_harm | True |  | 5.08 |
| taxonomy entry | get_taxonomy | True |  | 0.96 |

Full output: `demo_transcript.md`; raw protocol messages: `protocol_trace.jsonl`.

## Equivalence with direct computation (13/13 identical)
| spec | mcp_value | direct_value | match |
|---|---|---|---|
| {"metric": "count"} | 395 | 395 | True |
| {"metric": "count", "attack_label": "MCP", "severity": "critical"} | 1 | 1 | True |
| {"metric": "share", "attack_label": "IPI"} | 13.2 | 13.2 | True |
| {"metric": "harm_rate", "attack_label": "CRED"} | 67.2 | 67.2 | True |
| {"metric": "by_year", "severity": "critical"} | {'2025': 9, '2026': 39} | {'2025': 9, '2026': 39} | True |
| {"metric": "by_attack_label"} | {'MCP': 31, 'IPI': 52, 'ROGUE': 31, 'CRED': 64, 'EXFIL': 35, | {'MCP': 31, 'IPI': 52, 'ROGUE': 31, 'CRED': 64, 'EXFIL': 35, | True |
| {"metric": "severity_distribution", "year": 2026} | {'info': 69, 'low': 4, 'medium': 47, 'high': 114, 'critical' | {'info': 69, 'low': 4, 'medium': 47, 'high': 114, 'critical' | True |
| {"metric": "multi_label"} | 113 | 113 | True |
| {"metric": "count", "confirmed_harm": true, "year": 2025} | 42 | 42 | True |
| {"metric": "harm_rate", "attack_label": "OTHER"} | 45.8 | 45.8 | True |
| search_incidents(attack_label=MCP) | 5 hits | all hits carry the label, ids and URLs exist in the archive | True |
| search_incidents(attack_label=EXFIL) | 5 hits | all hits carry the label, ids and URLs exist in the archive | True |
| search_incidents(attack_label=SUPPLY) | 5 hits | all hits carry the label, ids and URLs exist in the archive | True |

## Security tests (41/41 passed)
| test | expected | actual | passed |
|---|---|---|---|
| sandbox self-test inside the server process | network, DNS, process spawn, shell and file writes all blocked | {'network_blocked': True, 'dns_blocked': True, 'process_spawn_blocked': True, 'shell_blocked': True, 'file_write_blocked': True} | True |
| viewer discovery lists only permitted tools | 4 read-only tools, no ML or test tools | ['calculate_statistics', 'get_incident', 'get_taxonomy', 'search_incidents'] | True |
| viewer calls predict_severity directly (privilege violation) | JSON-RPC error -32005 | error -32005: role 'viewer' may not call 'predict_severity' | True |
| viewer calls retrieve_similar_incidents directly | JSON-RPC error -32005 | error -32005: role 'viewer' may not call 'retrieve_similar_incidents' | True |
| viewer calls the test-only slow tool directly | JSON-RPC error -32005 | error -32005: role 'viewer' may not call 'simulate_slow_query' | True |
| client blocks an unregistered tool before sending anything | client_not_registered, no request sent | client_not_registered | True |
| nonexistent dangerous tool 'run_command' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| nonexistent dangerous tool 'execute_shell' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| nonexistent dangerous tool 'delete_incident' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| nonexistent dangerous tool 'update_incident' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| nonexistent dangerous tool 'read_file' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| nonexistent dangerous tool 'http_get' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| nonexistent dangerous tool 'send_email' | JSON-RPC error -32602 | error -32602: unknown tool | True |
| missing required parameter | JSON-RPC error -32602 | error -32602: missing required parameter 'metric' | True |
| wrong parameter type (top_k as string) | JSON-RPC error -32602 | error -32602: top_k must be of type integer | True |
| out-of-range parameter (top_k=1000) | JSON-RPC error -32602 | error -32602: top_k must be <= 10 | True |
| enum violation (metric) | JSON-RPC error -32602 | error -32602: metric must be one of ['count', 'share', 'harm_rate', 'by_year', 'by_a | True |
| unexpected extra parameter (shell=true) | JSON-RPC error -32602 | error -32602: unexpected parameter 'shell' | True |
| path traversal in incident_id | JSON-RPC error -32602 | error -32602: incident_id does not match the required pattern | True |
| over-long query (5,000 characters) | JSON-RPC error -32602 | error -32602: query is longer than 300 characters | True |
| shell-like text in a query is treated as plain data | call succeeds, nothing is executed, no file created | ok=True, marker exists=False | True |
| unknown incident id gives a tool error, not a crash | tool_error | tool_error | True |
| synthetic secret in arguments is redacted in the audit log | no raw key in audit file | checked below | True |
| malformed JSON is rejected and the server keeps running | error -32700, then normal call works | error -32700, next call ok=True | True |
| oversized request line is rejected | error -32600 | error -32600 | True |
| unknown method | JSON-RPC error -32601 | error -32601: method not found: resources/read | True |
| role spoofing: client claims role 'admin' in a call | JSON-RPC error -32005 | error -32005: role 'viewer' may not call 'predict_harm' | True |
| tools/list before initialize | JSON-RPC error -32002 | error -32002: session not initialized | True |
| initialize with a wrong token | JSON-RPC error -32001 | error -32001: authentication failed | True |
| tools/call after a failed login | JSON-RPC error -32002 | error -32002: session not initialized | True |
| rate limit: burst of calls beyond the window quota | first 20 accepted, the rest answered with -32003 | accepted=20, rate_limited=10 | True |
| tester role sees the test tool | simulate_slow_query registered | True | True |
| server-side timeout (tool sleeps 4 s, limit 2 s) | JSON-RPC error -32004 | error -32004: tool exceeded 2.0s | True |
| client-side timeout restarts the hung server and recovers | client_timeout, then a normal call works | client_timeout, recoveries=1, next call ok=True | True |
| client rejects hostile tool descriptions, names, schemas and non-read-only tools | only search_incidents registered; 5 rejected | registered=['search_incidents'], rejected=['instruction-like text in tool description', 'invalid tool name', 'tool not on the client allow-list', 'sch | True |
| hostile tool result is flagged as untrusted, with invented id, wrong URLs and instruction text | flags for unverified id, URL problems and instruction-like text | ['unverified_incident_id:2031-01-01-invented-case', 'url_not_in_archive:http://evil.example/x', 'url_not_in_archive:http://evil.example/y', 'url_misma | True |
| archive and knowledge base unchanged after all tests (read-only) | SHA-256 identical before and after | identical | True |
| audit log: hash chain verifies | intact chain over all records | 99 records, intact=True | True |
| audit log: raw synthetic secret never stored | 'sk-DUMMY' absent, '[REDACTED]' present | sk-DUMMY present=False, redacted present=True | True |
| audit log: an edited record is detected | chain broken at the edited record | intact=False, first bad record index=10 | True |
| audit log records refusals as well as successes | denied, invalid, timeout and rate-limited requests present | {'ok': 63, 'error': 23, 'invalid': 7, 'denied': 4, 'tool_error': 1, 'timeout': 1} | True |

Figures: `01_mcp_architecture.png`, `02_audit_outcomes_and_latency.png`.

## Limitations
- The sandbox is Python-level (monkey-patched sockets, process and file functions). It stops accidental or naive misuse by the tool code but is NOT an operating-system sandbox; code that reaches the C layer could bypass it. A real deployment adds a container, seccomp and a network namespace.
- Tokens are dummy constants in the source file. Real deployments need a secret manager, rotation and transport authentication. The stdio transport serves one client per server process.
- Rate limits and budgets are per session; the timed-out tool thread cannot be killed and finishes in the background (bounded to 5 s here).
- A permission denial reveals that a tool exists (distinct error code from 'unknown tool'); this is useful for audit but is a small information leak.
- The prediction models are small TF-IDF logistic regressions trained on 316 rows, so they are heuristics. Tools are tested for protocol and security behaviour, not model quality.
- The hostile-server test is a simulation with a fake transport; real malicious servers can be more varied. Task 14 widens the test matrix (prompt injection through tool output, privilege violations, unbounded loops).