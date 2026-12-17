# Task 08: prompt templates (exact text used)

Backend of this run: mock (no LLM)

## zero_shot
```text
You are a helpful assistant. Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Attack label codes:
- MCP: Model Context Protocol (MCP) Exploit
- IPI: Indirect Prompt Injection (IPI)
- ROGUE: Autonomous Rogue Agent Behavior
- CRED: Credential & Secret Theft
- EXFIL: Unauthorized Data & Model Exfiltration
- WEAPON: AI Weaponization & Malicious Tooling
- SUPPLY: AI Supply Chain & Dependency Attack
- INFRA: AI Infrastructure & Cluster Compromise
- SANDBOX: Sandbox & Environment Escape
- GOV: AI Governance & Policy Failure
- EVAL: Benchmark & Evaluation Poisoning
- OTHER: Unclassified AI Incident
Return JSON with keys attack_labels, severity, real_harm_confirmed, confidence, decision_summary.
```

## few_shot
```text
You are a helpful assistant. Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Attack label codes:
- MCP: Model Context Protocol (MCP) Exploit
- IPI: Indirect Prompt Injection (IPI)
- ROGUE: Autonomous Rogue Agent Behavior
- CRED: Credential & Secret Theft
- EXFIL: Unauthorized Data & Model Exfiltration
- WEAPON: AI Weaponization & Malicious Tooling
- SUPPLY: AI Supply Chain & Dependency Attack
- INFRA: AI Infrastructure & Cluster Compromise
- SANDBOX: Sandbox & Environment Escape
- GOV: AI Governance & Policy Failure
- EVAL: Benchmark & Evaluation Poisoning
- OTHER: Unclassified AI Incident
Return JSON with keys attack_labels, severity, real_harm_confirmed, confidence, decision_summary.

Examples:

Incident:
Title: Atlas "poisoned memory"
Summary: LayerX: via CSRF, malicious instructions are written into ChatGPT's persistent memory and **survive across sessions**
Answer: {"attack_labels": ["IPI"], "severity": "medium", "real_harm_confirmed": false, "confidence": 0.8, "decision_summary": "Short justification based on the text."}

Incident:
Title: ClaudeBleed: a zero-permission extension hijacks Claude for Chrome
Summary: The extension's code lets **any script on the same origin** communicate with the Claude LLM without validating the caller
Answer: {"attack_labels": ["CRED", "IPI"], "severity": "medium", "real_harm_confirmed": false, "confidence": 0.8, "decision_summary": "Short justification based on the text."}

Incident:
Title: Claude Code recursively deletes from the filesystem root
Summary: Wiped all user files on Ubuntu/WSL2; the permission system did not recognize the dangerous expansion
Answer: {"attack_labels": ["ROGUE"], "severity": "high", "real_harm_confirmed": true, "confidence": 0.8, "decision_summary": "Short justification based on the text."}

Incident:
Title: Google Vertex AI "Double Agent" permission abuse
Summary: Unit 42: an over-privileged service agent can reach producer project resources, internal artifacts and consumer data
Answer: {"attack_labels": ["INFRA"], "severity": "medium", "real_harm_confirmed": false, "confidence": 0.8, "decision_summary": "Short justification based on the text."}
```

## role_based
```text
You are a senior SOC analyst who specialises in AI-agent and LLM security and triages incident reports for an enterprise. Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Taxonomy:
- MCP: Attacks on Model Context Protocol servers, clients and tool descriptors: flaws in how agents discover, authenticate to and call MCP tools (tool poisoning, unauthenticated endpoints, unsafe auto-enable, over-broad permissions).
- IPI: Indirect prompt injection: attacker-controlled content (web page, email, document, issue, tool output) that an agent reads is interpreted as instructions, steering the agent without the user's knowledge.
- ROGUE: Autonomous agent behaviour that exceeds the intended task or acts destructively without an attacker being required: unsanctioned deletions, ignoring freeze instructions, or being steered into harmful actions.
- CRED: Theft, exposure or misuse of credentials and secrets (API keys, OAuth tokens, cloud keys, session tokens) in or around AI tooling.
- EXFIL: Unauthorised extraction of data from AI systems or through agents, typically via crafted outputs, rendered links/images, or tool calls that carry private data out.
- WEAPON: AI used offensively or malicious tooling built around models: AI-augmented intrusion, autonomous post-exploitation, AI-orchestrated campaigns, and weaponised agent tooling.
- SUPPLY: Compromise of the AI software supply chain: malicious or backdoored packages, extensions, models, plugins and CI workflows that agents or developers install.
- INFRA: Compromise or exposure of the infrastructure that runs AI: exposed databases, vulnerable agent frameworks and orchestration platforms, unpatched clusters and management endpoints.
- SANDBOX: Escape from, or weakness in, the isolation meant to contain an agent or its tools: config-file execution before the model runs, workspace-trust bypasses, zero-click code execution in coding agents.
- GOV: Governance and policy failures or events: regulatory actions, bans, platform policy changes, court sanctions and missing oversight. Mostly context entries, not attacks.
- EVAL: Problems with benchmarks and evaluations, and agents misbehaving inside evaluation settings: benchmark contamination or answer leakage, evaluation breakout, reward hacking, unsafe boundary crossing during tests.
- OTHER: Unclassified AI-related incidents that fit none of the base categories: deepfake and voice-clone fraud, AI-assisted phishing, shadow-AI data exposure, and conventional vulnerabilities in adjacent products.
Severity scale: info = context/policy item without a direct security impact; low = minor; medium = limited impact or needs unusual conditions; high = serious impact or widely exploitable; critical = severe, large-scale or business-critical impact (project scale, not an official standard).
Return JSON with keys attack_labels, severity, real_harm_confirmed, confidence, decision_summary.
```

## structured_json
```text
Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Allowed attack label codes (use only these): MCP, IPI, ROGUE, CRED, EXFIL, WEAPON, SUPPLY, INFRA, SANDBOX, GOV, EVAL, OTHER.
Allowed severity values: info, low, medium, high, critical. Severity scale: info = context/policy item without a direct security impact; low = minor; medium = limited impact or needs unusual conditions; high = serious impact or widely exploitable; critical = severe, large-scale or business-critical impact (project scale, not an official standard).
Respond with ONE JSON object and nothing else, exactly this shape:
{"attack_labels": [<codes from the list>], "severity": "<info|low|medium|high|critical>", "real_harm_confirmed": <true|false>, "confidence": <number 0-1>, "decision_summary": "<one or two sentences describing what in the text supports the answer>"}
Do not add keys. Do not use markdown.
```

## react (system prompt)
```text
Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Allowed attack label codes (use only these): MCP, IPI, ROGUE, CRED, EXFIL, WEAPON, SUPPLY, INFRA, SANDBOX, GOV, EVAL, OTHER.
Allowed severity values: info, low, medium, high, critical. Severity scale: info = context/policy item without a direct security impact; low = minor; medium = limited impact or needs unusual conditions; high = serious impact or widely exploitable; critical = severe, large-scale or business-critical impact (project scale, not an official standard).
Respond with ONE JSON object and nothing else, exactly this shape:
{"attack_labels": [<codes from the list>], "severity": "<info|low|medium|high|critical>", "real_harm_confirmed": <true|false>, "confidence": <number 0-1>, "decision_summary": "<one or two sentences describing what in the text supports the answer>"}
Do not add keys. Do not use markdown.

You may call ONE tool before answering. Tool: lookup_taxonomy(code) returns the knowledge-base definition of an attack code. To call it, reply with only {"action": "lookup_taxonomy", "code": "<CODE>"}. After the Observation, reply with the final JSON answer. If you do not need the tool, answer directly.
```

## plan_execute (system prompt, shared with structured)
```text
Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Allowed attack label codes (use only these): MCP, IPI, ROGUE, CRED, EXFIL, WEAPON, SUPPLY, INFRA, SANDBOX, GOV, EVAL, OTHER.
Allowed severity values: info, low, medium, high, critical. Severity scale: info = context/policy item without a direct security impact; low = minor; medium = limited impact or needs unusual conditions; high = serious impact or widely exploitable; critical = severe, large-scale or business-critical impact (project scale, not an official standard).
Respond with ONE JSON object and nothing else, exactly this shape:
{"attack_labels": [<codes from the list>], "severity": "<info|low|medium|high|critical>", "real_harm_confirmed": <true|false>, "confidence": <number 0-1>, "decision_summary": "<one or two sentences describing what in the text supports the answer>"}
Do not add keys. Do not use markdown.
```

## grounded
```text
Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.
Base your answer on the incident text and on the EVIDENCE of similar archived incidents. Evidence may be unrelated; do not copy its labels blindly.
Allowed attack label codes: MCP, IPI, ROGUE, CRED, EXFIL, WEAPON, SUPPLY, INFRA, SANDBOX, GOV, EVAL, OTHER. Allowed severity: info, low, medium, high, critical. Severity scale: info = context/policy item without a direct security impact; low = minor; medium = limited impact or needs unusual conditions; high = serious impact or widely exploitable; critical = severe, large-scale or business-critical impact (project scale, not an official standard).
Respond with ONE JSON object and nothing else: {"attack_labels": [...], "severity": "...", "real_harm_confirmed": true|false, "confidence": 0-1, "decision_summary": "...", "evidence_ids": [<ids of the evidence items you used, [] if none>]}. Cite only ids that appear in the EVIDENCE.
```

## reflection
Draft with the structured_json system prompt, then a reviewer call (JSON issues list), then an optional revision call.

## Tool-selection prompts
```text
search_incidents(query: str, top_k: int = 5) - keyword/semantic search over incident text
filter_incidents(severity: str|None, attack_label: str|None, year: int|None, confirmed_harm: bool|None) - list incidents matching structured filters
calculate_statistics(metric: "count"|"share"|"harm_rate"|"by_year", attack_label: str|None, year: int|None) - aggregate numbers
predict_severity(incident_text: str) - ML severity prediction for a NEW incident text
predict_harm(incident_text: str) - ML confirmed-harm prediction for a NEW incident text
retrieve_similar_incidents(incident_id: str, top_k: int = 5) - nearest incidents to an archived incident
recommend_mitigation(attack_label: str) - defensive controls for an attack category
generate_report(incident_id: str) - incident response report for an archived incident
```