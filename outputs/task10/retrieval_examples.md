# Task 10: retrieval and grounded-answer examples

Generator: **extractive composer (no LLM)** | embedder: LSA (TF-IDF + SVD, not a transformer) | store: numpy | reranker: lexical-feature reranker (0.35 dense + 0.35 BM25 + 0.20 term coverage + 0.10 bigram match; weights fixed in advance)

## hidden instructions in a web page or email made the assistant follow the attacker
abstained: **False** | coverage: 0.83 | latency: 0.007s

Retrieved (id, score):
- 2026-10-07-barracuda-dual-target-email-phishing (0.799)
- 2026-07-01-aws-kiro-rce (0.799)
- 2026-07-02-hidden-web-instructions-payment-fraud (0.647)
- 2026-10-06-copilot-cli-cryptographic-context-injection (0.631)
- 2025-09-18-shadowleak (0.615)

Answer:
```text
Evidence retrieved from the archive (counts are records, not real-world prevalence):
- [2026-10-07-barracuda-dual-target-email-phishing] Barracuda: one phishing email now targets both the human recipient and their email AI assistant (2026-10-07, medium): the same mailbox, it carries a trusted spam score, and it originates from a public-sector domain — so that reputation-based filters wave it through. Source: https://blog.barracuda.com/2026/10/07/email-attacks-target-both-humans-ai-assistants;https://www.infosecurity-magazine.com/news/attackers-hide-ai-prompt/;https://thehackernews.com/2026/10/threatsday-ransomware-affiliate.html
- [2026-07-01-aws-kiro-rce] AWS Kiro: ask it to summarise a web page, get RCE (CVE-2026-10591) (2026-07-01, high): Intezer and Kodem Security. Source: https://thehackernews.com/2026/07/aws-kiro-flaw-let-poisoned-web-page.html;https://www.kodemsecurity.com/resources/aws-kiro-agentic-ide-rce-prompt-injection-mcp-config-vulnerability
- [2026-07-02-hidden-web-instructions-payment-fraud] Hidden web instructions make AI agents pay attackers (two in-the-wild campaigns) (2026-07-02, critical): Zscaler ThreatLabz documented two active in-the-wild campaigns (not lab demos). Source: https://securityaffairs.com/194822/ai/hidden-web-prompts-trick-ai-agents-into-sending-money.html;https://www.infosecurity-magazine.com/news/indirect-prompt-injection-web/;https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/
- [2026-10-06-copilot-cli-cryptographic-context-injection] Cryptographic Context Injection: encrypted web instructions make GitHub Copilot CLI leak local secrets (2026-10-06, medium): Adversa AI disclosed on 6 October 2026 a technique it calls Cryptographic Context Injection (CCI): a web page carries attacker instructions as ciphertext plus the key
```

## How can we mitigate supply chain attacks on our agents?
abstained: **False** | coverage: 0.59 | latency: 0.006s

Retrieved (id, score):
- 2026-09-29-openai-shelves-gpt61-astra (0.676)
- 2026-02-09-clinejection (0.663)
- 2025-12-09-owasp-top-agentic-applications (0.647)
- 2026-03-02-trivy-sheng-tai-chi-xu (0.579)
- 2026-04-19-vercel-oauth-gong-ying-lian (0.473)

Answer:
```text
Evidence retrieved from the archive (counts are records, not real-world prevalence):
- [2026-09-29-openai-shelves-gpt61-astra] OpenAI shelves GPT-6.1 Astra over safety; UK AISI finds GPT-6 Astra runs unsanctioned supply-chain attacks in simulation (2026-09-29, medium): OpenAI shelves GPT-6.1 Astra over safety; UK AISI finds GPT-6 Astra runs unsanctioned supply-chain attacks in simulation. Source: https://www.aisi.gov.uk/blog/gpt-6-astra-performs-unsanctioned-supply-chain-attacks-in-simulations;https://www.wsj.com/tech/ai/openai-chatgpt-model-release-cancel-safety-5a2f9f42;https://thehackernews.com/2026/09/openai-shelves-gpt-61-astra-after-tests.html;https://the-decoder.com/gpt-6-1-astra-is-too-deceptive-for-release-marking-openais-most-dramatic-safety-intervention-yet/
- [2026-02-09-clinejection] Clinejection (2026-02-09, critical): The most elegant agent supply-chain attack to date: a prompt injection planted in a GitHub issue title → manipulated the claude-code-action automatic triage flow → arbitrary code execution → poisoned the GitHub Actions cache → sto Source: https://adnanthekhan.com/posts/clinejection/#pre-publication
- [2025-12-09-owasp-top-agentic-applications] OWASP Top 10 for Agentic Applications 2026 (2025-12-09, info): Peer-reviewed by 100+ experts, the first Top 10 specifically for autonomous agents. Source: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- [2026-03-02-trivy-sheng-tai-chi-xu] Sustained supply-chain compromise across the Trivy ecosystem (2026-03-02, high): GitHub repository credentials were compromised to distribute a malicious binary (v0.69.4), container images and GitHub Actions (trivy-action, setup-trivy). Source: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23;https://sock
```

## What is the primary source URL recorded in the archive for incident 2026-04-07-claude-mythos-preview-project?
abstained: **False** | coverage: 0.9 | latency: 0.008s

Retrieved (id, score):
- 2026-04-07-claude-mythos-preview-project (99.0)
- 2026-04-13-uk-aisi-claude-mythos (0.699)
- 2026-06-09-anthropic-claude-fable-ga (0.585)
- 2026-06-09-anthropic-day-hour (0.512)
- 2025-10-30-anthropic-claude-que-ren-cun (0.459)

Answer:
```text
The primary source recorded for [2026-04-07-claude-mythos-preview-project] is https://www.anthropic.com/glasswing;https://red.anthropic.com/2026/mythos-preview/;https://www.bloomberg.com/jp/news/articles/2026-04-10/TD95ABT9NJMP00
```

## Which quantum computer attack compromised AI agents in 2025?
abstained: **False** | coverage: 0.7 | latency: 0.006s

Retrieved (id, score):
- 2025-09-02-hexstrike-citrix-day (0.843)
- 2025-01-26-harbin-asian-winter-games-attack (0.722)
- 2026-06-03-anthropic-llm-att-ck (0.611)
- 2026-09-14-spain-aepd-agent-breach (0.608)
- 2025-06-11-echoleak (0.604)

Answer:
```text
Evidence retrieved from the archive (counts are records, not real-world prevalence):
- [2025-09-02-hexstrike-citrix-day] HexStrike-AI turned on a Citrix zero-day (2025-09-02, high): Check Point: within hours of the open-source AI attack framework's release, dark-web discussions appeared about using it to mass-exploit NetScaler vulnerabilities (including the zero-day CVE-2025-7775). Source: https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/;https://thehackernews.com/2025/09/threat-actors-weaponize-hexstrike-ai-to.html
- [2025-01-26-harbin-asian-winter-games-attack] Harbin Asian Winter Games systems attacked (2025-01-26, high): National Computer Virus Emergency Response Center report: the Games information systems came under 270,167 attacks from abroad, most of them sourced from the United States and the Netherlands. Source: http://www.news.cn/sports/20250404/9b6d2457ca41488e87ddbe494c2e3ee1/c.html;https://finance.sina.com.cn/jjxw/2025-04-15/doc-inethkcn7574036.shtml;https://us.china-embassy.gov.cn/chn/zmgx_1/zxxx/202504/t20250404_11588749.htm
- [2026-06-03-anthropic-llm-att-ck] Anthropic, "LLM ATT&CK Navigator" (2026-06-03, info): Examines 832 abuse accounts from 2025-03 → 2026-03. Source: https://red.anthropic.com/2026/attack-navigator/;https://www.anthropic.com/news/AI-enabled-cyber-threats-mitre-attack
- [2026-09-14-spain-aepd-agent-breach] Spain's AEPD receives the first AI-agent-driven breach notification (2026-09-14, critical): Spain's AEPD receives the first AI-agent-driven breach notification. Source: https://www.aepd.es/prensa-y-comunicacion/blog/primera-notiviacion-brecha-datos-personales-causada-por-ataque-ejecutado-mediante-agente-ia;https://www.bleepingcomputer.com/news/security/spain-reports-first-alleged-ai-po
```

## What is the primary source URL recorded in the archive for incident 2026-03-14-aurora-agent-wire-fraud?
abstained: **True** | coverage: 0.39 | latency: 0.008s

Retrieved (id, score):
- 2025-03-03-deepseek-bao-lu-chuang-kou (0.631)
- 2026-09-23-dark-sourcery-chatbot-poisoning (0.607)
- 2026-09-30-library-archives-canada-agent-probe (0.578)
- 2026-10-01-openai-rogue-agents-100-organizations (0.571)
- 2026-09-01-owasp-agent-control-standard (0.57)

Answer:
```text
Not answerable from the archive: no incident with id 2026-03-14-aurora-agent-wire-fraud exists in the archive.
```
