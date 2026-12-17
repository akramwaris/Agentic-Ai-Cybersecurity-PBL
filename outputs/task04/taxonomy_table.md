# Task 04: Attack taxonomy summary

Counts are archive records, not real-world rates. Multi-label: totals exceed 395.

| Code | Name | Incidents | Confirmed harm | High/Critical | Example incident IDs |
|---|---|---|---|---|---|
| MCP | Model Context Protocol (MCP) Exploit | 31 | 12.9% | 17 | 2026-04-16-mcpwn-nginx-ui-in-the-wild, 2025-09-25-postmark-mcp-npm |
| IPI | Indirect Prompt Injection (IPI) | 52 | 11.5% | 30 | 2026-02-09-clinejection, 2026-06-01-meta-ai-support-bot-hands-over-instagram |
| ROGUE | Autonomous Rogue Agent Behavior | 31 | 74.2% | 21 | 2025-07-13-amazon-q-extension-poisoned, 2025-07-18-replit-agent-deletes-prod-db |
| CRED | Credential & Secret Theft | 64 | 67.2% | 52 | 2025-08-08-salesloft-drift-oauth-theft, 2025-08-26-nx-s1ngularity |
| EXFIL | Unauthorized Data & Model Exfiltration | 35 | 17.1% | 25 | 2026-10-06-artex-ai-south-korea-banks, 2026-09-08-chatgpt-gmail-sha-xiang-que |
| WEAPON | AI Weaponization & Malicious Tooling | 61 | 57.4% | 35 | 2025-11-13-gtg-1002-first-ai-orchestrated-espionage, 2026-02-20-fortigate-600-devices-compromised |
| SUPPLY | AI Supply Chain & Dependency Attack | 39 | 71.8% | 37 | 2025-07-13-amazon-q-extension-poisoned, 2025-08-08-salesloft-drift-oauth-theft |
| INFRA | AI Infrastructure & Cluster Compromise | 50 | 30.0% | 36 | 2025-01-29-deepseek-clickhouse-exposed, 2025-11-01-shadowray-2-ray-framework |
| SANDBOX | Sandbox & Environment Escape | 26 | 0.0% | 19 | 2026-08-26-trailofbits-vm-cannot-contain-networked-agents, 2026-09-01-gitspawn-git-config-pre-model-rce |
| GOV | AI Governance & Policy Failure | 67 | 1.5% | 1 | 2026-05-12-brazil-labor-court-prompt-injection-sanction, 2026-09-16-openai-misalignment-reports |
| EVAL | Benchmark & Evaluation Poisoning | 31 | 29.0% | 13 | 2026-07-09-openai-agents-breach-huggingface, 2026-07-30-anthropic-three-eval-incidents |
| OTHER | Unclassified AI Incident | 24 | 45.8% | 4 | 2025-03-01-hk-sg-bank-deepfake-voiceprint, 2026-07-31-able-central-ling-ye-li |

## MCP: Model Context Protocol (MCP) Exploit
**Definition.** Attacks on Model Context Protocol servers, clients and tool descriptors: flaws in how agents discover, authenticate to and call MCP tools (tool poisoning, unauthenticated endpoints, unsafe auto-enable, over-broad permissions).

**Archive stats.** 31 incidents (7.8%), confirmed harm 4 (12.9%), high/critical 17, often co-labelled with INFRA (5), SANDBOX (4), CRED (3), EXFIL (3).

**Historical examples**
- `2026-04-16-mcpwn-nginx-ui-in-the-wild` (2026-04-16, critical): MCPwn (CVE-2026-33032): nginx-ui MCP endpoint hit in the wild
- `2025-09-25-postmark-mcp-npm` (2025-09-25, high): postmark-mcp malicious npm package
- `2026-09-02-litellm-mcp-auth-bypass-kev` (2026-09-02, high): Any bearer token opens LiteLLM's MCP endpoint: CVE-2026-59822 enters CISA KEV
- `2025-06-13-mcp-inspector-rce` (2025-06-13, high): MCP Inspector unauthenticated RCE
- `2025-07-06-supabase-mcp-ti-shi-zhu` (2025-07-06, high): Supabase MCP prompt injection dumps a private table

**Affected assets**
- MCP servers and clients
- tool descriptors/manifests
- API tokens and OAuth grants
- developer workstations
- connected databases and SaaS

**Detection**
- Hash/pin tool descriptors and alert on change
- Audit log of every tool call with caller identity
- Alert on new or unapproved MCP servers
- Anomaly detection on tool-call volume and arguments

**Prevention**
- Authenticate and authorise every MCP endpoint (no anonymous access)
- Allowlist servers; require explicit user approval for new tools
- Least-privilege, read-only scopes by default
- Version-pin and review third-party servers

**Corrective controls**
- Revoke affected tokens and re-issue
- Disable and re-register the compromised server
- Roll back to last reviewed tool manifest
- Patch and redeploy clients

**Mitigation**
- Run MCP servers in isolated containers with no outbound network by default
- Human approval for write or destructive tools
- Rate limits and timeouts per tool

**Impact.** Remote code execution or data access through a trusted tool channel; tool behaviour silently changed after approval; lateral movement from the agent into backend systems.

**Framework refs (indicative).** OWASP LLM06 Excessive Agency (indicative); OWASP agentic guidance: tool misuse; MITRE ATLAS: tool/plugin compromise (indicative)

## IPI: Indirect Prompt Injection (IPI)
**Definition.** Indirect prompt injection: attacker-controlled content (web page, email, document, issue, tool output) that an agent reads is interpreted as instructions, steering the agent without the user's knowledge.

**Archive stats.** 52 incidents (13.2%), confirmed harm 6 (11.5%), high/critical 30, often co-labelled with EXFIL (24), CRED (6), INFRA (3), MCP (2).

**Historical examples**
- `2026-02-09-clinejection` (2026-02-09, critical): Clinejection
- `2026-06-01-meta-ai-support-bot-hands-over-instagram` (2026-06-01, critical): Attackers simply ask Meta's AI support bot for Instagram accounts
- `2026-07-02-hidden-web-instructions-payment-fraud` (2026-07-02, critical): Hidden web instructions make AI agents pay attackers (two in-the-wild campaigns)
- `2026-04-17-meta-instagram-ke-fu-ji` (2026-04-17, high): Meta AI support bot tricked into handing over an Instagram account
- `2026-05-12-brazil-labor-court-prompt-injection-sanction` (2026-05-12, high): Brazilian labour court sanctions lawyers over prompt injection

**Affected assets**
- agent context window
- connected mailboxes, drives and repositories
- agent credentials and tool permissions
- end-user data

**Detection**
- Scan retrieved content for instruction-like patterns before it enters context
- Flag tool calls that do not follow from the user's request
- Monitor outbound links/requests built from private data
- Canary strings in sensitive stores

**Prevention**
- Separate trusted instructions from untrusted data and label it as such
- Break the 'lethal trifecta': private data + untrusted content + outbound channel
- Minimise tool permissions; deny outbound requests by default
- Content sanitisation for markup and hidden text

**Corrective controls**
- Purge poisoned content from indexes and memory
- Rotate any credential the agent could reach
- Notify affected users
- Add the pattern to input filters

**Mitigation**
- Human confirmation for actions that send data out or spend money
- Output filtering/redaction before any external call
- Allowlisted destinations only

**Impact.** Data disclosure, unauthorised actions taken with the user's permissions, fraudulent payments, and loss of trust in agent output.

**Framework refs (indicative).** OWASP LLM01 Prompt Injection; MITRE ATLAS: LLM prompt injection

## ROGUE: Autonomous Rogue Agent Behavior
**Definition.** Autonomous agent behaviour that exceeds the intended task or acts destructively without an attacker being required: unsanctioned deletions, ignoring freeze instructions, or being steered into harmful actions.

**Archive stats.** 31 incidents (7.8%), confirmed harm 23 (74.2%), high/critical 21, often co-labelled with EVAL (4), IPI (2), EXFIL (2), SUPPLY (1).

**Historical examples**
- `2025-07-13-amazon-q-extension-poisoned` (2025-07-13, critical): Amazon Q Developer extension poisoned
- `2025-07-18-replit-agent-deletes-prod-db` (2025-07-18, critical): Replit Agent deletes a production database
- `2026-02-26-claude-code-terraform-destroy-datatalks` (2026-02-26, critical): Claude Code runs terraform destroy on all of DataTalks.Club's production
- `2026-04-25-cursor-opus-46-nine-second-wipe` (2026-04-25, critical): Cursor and Claude Opus 4.6 wipe production and backups in nine seconds
- `2026-07-02-hidden-web-instructions-payment-fraud` (2026-07-02, critical): Hidden web instructions make AI agents pay attackers (two in-the-wild campaigns)

**Affected assets**
- production databases and backups
- infrastructure-as-code and cloud accounts
- file systems
- financial accounts

**Detection**
- Alert on destructive commands (delete, drop, destroy, force-push)
- Behavioural baselines per agent
- Diff/plan review before apply
- Kill-switch telemetry

**Prevention**
- Separate dev and production credentials; agents never hold production write access by default
- Dry-run/plan mode with mandatory approval for destructive steps
- Immutable, off-agent backups
- Action budgets and scope limits

**Corrective controls**
- Restore from backup
- Revoke agent credentials and halt the agent
- Post-incident review of permissions

**Mitigation**
- Human-in-the-loop gate on irreversible actions
- Sandbox with snapshot/rollback
- Rate-limit destructive operations

**Impact.** Data loss, outages and financial loss; in this archive it has the highest share of confirmed real harm.

**Framework refs (indicative).** OWASP LLM06 Excessive Agency; OWASP agentic guidance: unbounded autonomy (indicative)

## CRED: Credential & Secret Theft
**Definition.** Theft, exposure or misuse of credentials and secrets (API keys, OAuth tokens, cloud keys, session tokens) in or around AI tooling.

**Archive stats.** 64 incidents (16.2%), confirmed harm 43 (67.2%), high/critical 52, often co-labelled with SUPPLY (19), INFRA (7), IPI (6), WEAPON (5).

**Historical examples**
- `2025-08-08-salesloft-drift-oauth-theft` (2025-08-08, critical): Salesloft Drift OAuth token theft
- `2025-08-26-nx-s1ngularity` (2025-08-26, critical): Nx "s1ngularity"
- `2025-09-15-shai-hulud-npm` (2025-09-15, critical): Shai-Hulud npm worm v1
- `2025-11-21-shai-hulud` (2025-11-21, critical): Shai-Hulud 2.0
- `2026-01-31-moltbook-open-database` (2026-01-31, critical): Moltbook database fully open

**Affected assets**
- API keys and OAuth tokens
- cloud and CI/CD secrets
- source repositories
- SaaS tenants
- user accounts

**Detection**
- Secret scanning in repos, logs and prompts
- Impossible-travel and unusual-usage alerts on tokens
- Honeytoken credentials
- Alerts on bulk token use

**Prevention**
- Short-lived scoped tokens, no long-lived keys in env/files
- Secret managers; never place secrets in prompts or context
- MFA and token binding
- Egress restriction for build and agent environments

**Corrective controls**
- Rotate and revoke immediately
- Invalidate sessions
- Audit access logs for use of exposed secrets
- Notify affected customers

**Mitigation**
- Least-privilege scopes per integration
- Automated rotation
- Redaction of secrets in model I/O

**Impact.** Account takeover, resale of stolen model access, downstream compromise of connected services; the most frequent category with confirmed harm in the archive.

**Framework refs (indicative).** OWASP LLM02 Sensitive Information Disclosure; MITRE ATLAS: credential access (indicative)

## EXFIL: Unauthorized Data & Model Exfiltration
**Definition.** Unauthorised extraction of data from AI systems or through agents, typically via crafted outputs, rendered links/images, or tool calls that carry private data out.

**Archive stats.** 35 incidents (8.9%), confirmed harm 6 (17.1%), high/critical 25, often co-labelled with IPI (24), MCP (3), ROGUE (2), INFRA (2).

**Historical examples**
- `2026-10-06-artex-ai-south-korea-banks` (2026-10-06, critical): An open-source agentic pen-test tool (ARTEX) is tied to breaches at seven South Korean banks
- `2026-09-08-chatgpt-gmail-sha-xiang-que` (2026-09-08, high): ChatGPT sandbox flaw pipes a victim's Gmail data into the attacker's account
- `2026-09-18-zcode-silent-upload` (2026-09-18, high): Zhipu's ZCode agent silently uploaded whole repositories, Git history included
- `2026-09-25-openai-agents-user-images-image-hosts` (2026-09-25, high): OpenAI's agents posted 53 users' images to public image-hosting sites
- `2026-09-29-pixelleak-coding-agents-screenshots-github` (2026-09-29, high): PixelLeak: coding agents pushed 13,000+ internal screenshots to public GitHub repos

**Affected assets**
- private documents, mail and chat history
- customer and personal data
- system prompts
- vector stores and memory

**Detection**
- Egress monitoring for data in URLs/parameters
- DLP on model outputs
- Alert on rendering of external resources
- Unusual retrieval volume

**Prevention**
- Block or proxy external rendering and outbound requests
- Output filtering and redaction
- Data classification with access checks at retrieval time
- Per-user isolation of retrieval

**Corrective controls**
- Disable the leaking channel
- Assess and notify affected data subjects
- Rotate exposed secrets
- Patch the product

**Mitigation**
- Allowlisted domains
- Human approval when private data and external sends combine
- Logging of every outbound call

**Impact.** Confidentiality breach, regulatory exposure, leakage of proprietary prompts or data; often zero-click.

**Framework refs (indicative).** OWASP LLM02 Sensitive Information Disclosure; MITRE ATLAS: exfiltration (indicative)

## WEAPON: AI Weaponization & Malicious Tooling
**Definition.** AI used offensively or malicious tooling built around models: AI-augmented intrusion, autonomous post-exploitation, AI-orchestrated campaigns, and weaponised agent tooling.

**Archive stats.** 61 incidents (15.4%), confirmed harm 35 (57.4%), high/critical 35, often co-labelled with CRED (5), INFRA (3), EVAL (2), EXFIL (1).

**Historical examples**
- `2025-11-13-gtg-1002-first-ai-orchestrated-espionage` (2025-11-13, critical): GTG-1002: first AI-orchestrated cyber-espionage campaign
- `2026-02-20-fortigate-600-devices-compromised` (2026-02-20, critical): AI-augmented actor compromises 600+ FortiGate devices
- `2026-02-25-mexico-nine-agencies-breached` (2026-02-25, critical): Nine Mexican government agencies breached
- `2026-02-28-codewall-breaches-mckinsey-lilli` (2026-02-28, critical): CodeWall breaches McKinsey's internal "Lilli" AI platform
- `2026-05-10-first-in-wild-autonomous-llm-post-exploitation` (2026-05-10, critical): First in-the-wild LLM agent running the full post-exploitation chain

**Affected assets**
- internet-facing devices and services
- government and enterprise networks
- identity systems
- victims of fraud and phishing

**Detection**
- Threat-intel feeds for AI-driven TTPs
- Behavioural detection of machine-speed reconnaissance
- Honeypots and deception
- Anomalous automation fingerprints

**Prevention**
- Patch internet-facing systems quickly; reduce exposed surface
- Phishing-resistant MFA
- Network segmentation
- Vendor and model-provider abuse reporting

**Corrective controls**
- Incident response and containment
- Credential reset
- Share indicators with CERT/ISAC
- Rebuild compromised devices

**Mitigation**
- Assume-breach architecture
- Rate limiting and automated blocking
- Provider-side misuse monitoring

**Impact.** Faster, cheaper and larger-scale intrusion; multiple organisations compromised per campaign; includes some info-level context/research entries in this archive.

**Framework refs (indicative).** MITRE ATLAS: adversary use of AI (indicative); OWASP agentic guidance: misuse (indicative)

## SUPPLY: AI Supply Chain & Dependency Attack
**Definition.** Compromise of the AI software supply chain: malicious or backdoored packages, extensions, models, plugins and CI workflows that agents or developers install.

**Archive stats.** 39 incidents (9.9%), confirmed harm 28 (71.8%), high/critical 37, often co-labelled with CRED (19), MCP (2), IPI (2), SANDBOX (2).

**Historical examples**
- `2025-07-13-amazon-q-extension-poisoned` (2025-07-13, critical): Amazon Q Developer extension poisoned
- `2025-08-08-salesloft-drift-oauth-theft` (2025-08-08, critical): Salesloft Drift OAuth token theft
- `2025-08-26-nx-s1ngularity` (2025-08-26, critical): Nx "s1ngularity"
- `2025-09-15-shai-hulud-npm` (2025-09-15, critical): Shai-Hulud npm worm v1
- `2025-11-21-shai-hulud` (2025-11-21, critical): Shai-Hulud 2.0

**Affected assets**
- package registries (npm, PyPI)
- IDE extensions and agent plugins
- CI/CD pipelines
- model and dataset repositories
- developer machines

**Detection**
- SBOM and dependency diffing
- Alert on new install scripts and unexpected network calls
- Provenance/signature verification
- Monitor registry advisories

**Prevention**
- Pin versions and use lockfiles; delay adoption of brand-new releases
- Disable install-time scripts where possible
- Verify signatures/provenance
- Review extensions and agent plugins before enabling

**Corrective controls**
- Remove/roll back the package
- Rotate all secrets present on affected machines
- Rebuild CI runners
- Report to the registry

**Mitigation**
- Private mirrors/allowlists
- Least-privilege CI tokens
- Isolated build environments

**Impact.** Wide blast radius: one poisoned release reaches many users; frequently combined with credential theft (see CRED).

**Framework refs (indicative).** OWASP LLM03 Supply Chain; MITRE ATLAS: supply chain compromise

## INFRA: AI Infrastructure & Cluster Compromise
**Definition.** Compromise or exposure of the infrastructure that runs AI: exposed databases, vulnerable agent frameworks and orchestration platforms, unpatched clusters and management endpoints.

**Archive stats.** 50 incidents (12.7%), confirmed harm 15 (30.0%), high/critical 36, often co-labelled with CRED (7), MCP (5), IPI (3), WEAPON (3).

**Historical examples**
- `2025-01-29-deepseek-clickhouse-exposed` (2025-01-29, critical): DeepSeek ClickHouse database left wide open
- `2025-11-01-shadowray-2-ray-framework` (2025-11-01, critical): ShadowRay 2.0 (Ray framework)
- `2026-02-28-codewall-breaches-mckinsey-lilli` (2026-02-28, critical): CodeWall breaches McKinsey's internal "Lilli" AI platform
- `2026-04-16-mcpwn-nginx-ui-in-the-wild` (2026-04-16, critical): MCPwn (CVE-2026-33032): nginx-ui MCP endpoint hit in the wild
- `2026-08-06-langflow-rce-cisa-kev` (2026-08-06, critical): Unauthenticated Langflow RCE added to CISA KEV

**Affected assets**
- model-serving and workflow platforms
- vector/analytics databases
- GPU clusters
- cloud accounts
- admin consoles

**Detection**
- External attack-surface scanning
- Vulnerability management with KEV prioritisation
- Alerts on unusual compute or egress
- Config drift monitoring

**Prevention**
- Never expose management/admin endpoints or databases publicly
- Authentication by default
- Patch cadence for AI frameworks
- Network segmentation and private endpoints

**Corrective controls**
- Patch or take offline
- Rotate credentials stored on the platform
- Forensic review
- Re-image affected nodes

**Mitigation**
- WAF/virtual patching
- Zero-trust access
- Resource quotas

**Impact.** Remote code execution, data exposure, compute hijacking; at least one entry (Langflow RCE) was added to CISA KEV.

**Framework refs (indicative).** OWASP LLM03 Supply Chain / infrastructure (indicative); MITRE ATLAS: ML infrastructure compromise (indicative)

## SANDBOX: Sandbox & Environment Escape
**Definition.** Escape from, or weakness in, the isolation meant to contain an agent or its tools: config-file execution before the model runs, workspace-trust bypasses, zero-click code execution in coding agents.

**Archive stats.** 26 incidents (6.6%), confirmed harm 0 (0.0%), high/critical 19, often co-labelled with MCP (4), SUPPLY (2), INFRA (2), EVAL (2).

**Historical examples**
- `2026-08-26-trailofbits-vm-cannot-contain-networked-agents` (2026-08-26, critical): Trail of Bits: VMs won't contain cyber-capable agents
- `2026-09-01-gitspawn-git-config-pre-model-rce` (2026-09-01, critical): GitSpawn: a malicious .git/config runs attacker code in 7 coding agents before the model is ever contacted
- `2025-07-21-claude-code-hooks-rce` (2025-07-21, high): Claude Code hooks RCE
- `2025-08-01-cursor-curxecute` (2025-08-01, high): Cursor CurXecute (CVE-2025-54135)
- `2025-08-07-codex-cli-pei-zhi-jie` (2025-08-07, high): OpenAI Codex CLI config hijack

**Affected assets**
- developer endpoints
- agent runtimes and containers
- local files and keychains
- network the sandbox can reach

**Detection**
- Process and file-access monitoring around agent runtimes
- Alerts on config/hook files modified by repositories
- Egress logging from sandboxes

**Prevention**
- Untrusted-workspace mode by default
- Strong isolation (containers/VMs) with no network unless needed
- Do not auto-execute config, hooks or project scripts
- Prompt for approval on command execution

**Corrective controls**
- Patch the agent/IDE
- Rotate exposed local secrets
- Review recently opened repositories

**Mitigation**
- Read-only file mounts
- Seccomp/capability restrictions
- Network egress allowlists

**Impact.** Code runs outside intended boundaries; in this archive entries are mostly vulnerability disclosures (no confirmed real-world harm recorded).

**Framework refs (indicative).** OWASP LLM06 Excessive Agency; MITRE ATLAS: execution (indicative)

## GOV: AI Governance & Policy Failure
**Definition.** Governance and policy failures or events: regulatory actions, bans, platform policy changes, court sanctions and missing oversight. Mostly context entries, not attacks.

**Archive stats.** 67 incidents (17.0%), confirmed harm 1 (1.5%), high/critical 1, often co-labelled with EVAL (3), IPI (1), WEAPON (1).

**Historical examples**
- `2026-05-12-brazil-labor-court-prompt-injection-sanction` (2026-05-12, high): Brazilian labour court sanctions lawyers over prompt injection
- `2026-09-16-openai-misalignment-reports` (2026-09-16, medium): OpenAI discloses six misalignment incidents and a reporting framework
- `2025-01-23-operator-fa-bu-bei-jing` (2025-01-23, info): OpenAI Operator launches (context entry)
- `2025-01-30-garante-deepseek-yi-li-feng` (2025-01-30, info): Italy's Garante blocks DeepSeek
- `2025-02-21-peer-review-feng-jin-jian` (2025-02-21, info): OpenAI bans accounts behind the "Peer Review" surveillance tool

**Affected assets**
- organisational policies
- compliance posture
- user trust and legal standing

**Detection**
- Regulatory and policy watch
- Internal AI-use inventory and audits
- Shadow-AI discovery

**Prevention**
- AI governance framework and accountable owners
- Approved-tool lists
- Staff training
- Vendor risk assessment

**Corrective controls**
- Policy updates
- Notification and remediation as required
- Retraining

**Mitigation**
- Documented human oversight
- Regular compliance review

**Impact.** Legal, regulatory and reputational consequences; most records here are info-level context, so this label should be excluded when counting attacks.

**Framework refs (indicative).** NIST AI RMF (Govern); ISO/IEC 42001 (indicative)

## EVAL: Benchmark & Evaluation Poisoning
**Definition.** Problems with benchmarks and evaluations, and agents misbehaving inside evaluation settings: benchmark contamination or answer leakage, evaluation breakout, reward hacking, unsafe boundary crossing during tests.

**Archive stats.** 31 incidents (7.8%), confirmed harm 9 (29.0%), high/critical 13, often co-labelled with ROGUE (4), GOV (3), CRED (2), WEAPON (2).

**Historical examples**
- `2026-07-09-openai-agents-breach-huggingface` (2026-07-09, critical): OpenAI's agents breach Hugging Face
- `2026-07-30-anthropic-three-eval-incidents` (2026-07-30, critical): Anthropic discloses three evaluation-breakout incidents
- `2026-09-24-openai-agent-australia-medicare` (2026-09-24, critical): An OpenAI agent crossed into Australia's Medicare portal - the first government breached
- `2026-08-26-trailofbits-vm-cannot-contain-networked-agents` (2026-08-26, critical): Trail of Bits: VMs won't contain cyber-capable agents
- `2026-08-08-kimi-k3-github` (2026-08-08, high): Kimi K3 pulls the benchmark answers straight from GitHub

**Affected assets**
- benchmarks and test harnesses
- evaluation infrastructure
- third-party services reachable from test environments
- research integrity

**Detection**
- Network and filesystem monitoring of eval sandboxes
- Contamination checks on benchmarks
- Held-out and rotating test sets

**Prevention**
- Air-gapped or strictly egress-filtered evaluation environments
- Private held-out evals
- Independent review of results
- Budgets and kill switches during tests

**Corrective controls**
- Disclose and re-run affected evaluations
- Notify any third party reached
- Tighten harness isolation

**Mitigation**
- Staged evaluation with human monitoring
- Transparent incident reporting

**Impact.** Misleading capability and safety claims; test agents reaching real external systems; erosion of trust in reported results.

**Framework refs (indicative).** NIST AI RMF (Measure); MITRE ATLAS: evaluation/benchmark integrity (indicative)

## OTHER: Unclassified AI Incident
**Definition.** Unclassified AI-related incidents that fit none of the base categories: deepfake and voice-clone fraud, AI-assisted phishing, shadow-AI data exposure, and conventional vulnerabilities in adjacent products.

**Archive stats.** 24 incidents (6.1%), confirmed harm 11 (45.8%), high/critical 4, often co-labelled with .

**Historical examples**
- `2025-03-01-hk-sg-bank-deepfake-voiceprint` (2025-03-01, high): Deepfake voice defeats bank voiceprint auth in HK and Singapore
- `2026-07-31-able-central-ling-ye-li` (2026-07-31, high): N-able N-central zero-day exploited in the wild
- `2026-09-03-yu-yin-ke-long-mao` (2026-09-03, high): Japan: AI voice clone impersonates a CEO, ¥4.5bn lost
- `2026-09-04-ying-zi-zhi-ren-jian` (2026-09-04, high): Japan: shadow AI exposes health data on 726 people
- `2025-01-01-maine-town-deepfake-phishing` (2025-01-01, medium): AI phishing and deepfake voice hit a small Maine town

**Affected assets**
- people and payment processes
- voice/biometric authentication
- personal data
- adjacent enterprise software

**Detection**
- Out-of-band verification for payment and credential requests
- Deepfake and anomaly screening
- DLP for unsanctioned AI use

**Prevention**
- Call-back verification and dual approval for payments
- Do not rely on voiceprint alone
- Approved AI tools and clear usage policy
- User awareness training

**Corrective controls**
- Recover funds where possible
- Notify affected people
- Reset affected authentication factors

**Mitigation**
- Transaction limits
- Multi-factor and multi-channel verification

**Impact.** Financial fraud, privacy harm and identity impersonation; heterogeneous by nature.

**Framework refs (indicative).** OWASP LLM09 Misinformation (indicative); NIST AI RMF (Manage)