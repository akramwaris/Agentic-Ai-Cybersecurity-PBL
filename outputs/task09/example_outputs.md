# Task 09: example outputs (actual agent responses)

Backend of this run: **rules (no LLM)** (rule-based planner, no language model)

## q01 [category counts]
**Question:** How many incidents are there in each attack category?

**Tools:** calculate_statistics | **status:** ok | **human review:** False | **latency:** 0.01s

```text
Incidents per attack category: GOV=67, CRED=64, WEAPON=61, IPI=52, INFRA=50, SUPPLY=39, EXFIL=35, MCP=31, ROGUE=31, EVAL=31, SANDBOX=26, OTHER=24. Multi-label records count once per label, so totals exceed the number of incidents.
```
Evidence ids: []
Uncertainty: Counts are archive records, not real-world attack prevalence.


## q02 [category counts (single)]
**Question:** How many incidents carry the CRED label?

**Tools:** calculate_statistics | **status:** ok | **human review:** False | **latency:** 0.007s

```text
count = 64 for filters {'attack_label': 'CRED', 'year': None, 'severity': None, 'confirmed_harm': None}.
```
Evidence ids: []
Uncertainty: Counts are archive records, not real-world attack prevalence.


## q03 [critical by year]
**Question:** How many critical incidents were recorded per year?

**Tools:** calculate_statistics | **status:** ok | **human review:** False | **latency:** 0.007s

```text
Incidents per year with severity critical: {'2025': 9, '2026': 39} (total 48). 2026 is a partial year in the archive.
```
Evidence ids: []
Uncertainty: Counts are archive records, not real-world attack prevalence.


## q04 [critical list]
**Question:** List the critical incidents recorded in 2026.

**Tools:** filter_incidents | **status:** ok | **human review:** False | **latency:** 0.006s

```text
39 matching incidents (showing 10):
  - 2026-01-31-moltbook-open-database | 2026-01-31 | critical | CRED | harm=yes
  - 2026-02-09-clinejection | 2026-02-09 | critical | IPI,SUPPLY | harm=yes
  - 2026-02-20-fortigate-600-devices-compromised | 2026-02-20 | critical | WEAPON | harm=yes
  - 2026-02-25-mexico-nine-agencies-breached | 2026-02-25 | critical | WEAPON | harm=yes
  - 2026-02-26-claude-code-terraform-destroy-datatalks | 2026-02-26 | critical | ROGUE | harm=yes
  - 2026-02-28-codewall-breaches-mckinsey-lilli | 2026-02-28 | critical | INFRA,WEAPON | harm=yes
  - 2026-03-01-hades-campaign-ai-coding-assistants | 2026-03-01 | critical | CRED,SUPPLY | harm=yes
  - 2026-03-24-litellm-backdoored-release | 2026-03-24 | critical | CRED,SUPPLY | harm=yes
  - 2026-03-30-axios-npm-compromised | 2026-03-30 | critical | SUPPLY | harm=yes
  - 2026-04-16-mcpwn-nginx-ui-in-the-wild | 2026-04-16 | critical | INFRA,MCP | harm=yes
```
Evidence ids: ['2026-01-31-moltbook-open-database', '2026-02-09-clinejection', '2026-02-20-fortigate-600-devices-compromised', '2026-02-25-mexico-nine-agencies-breached', '2026-02-26-claude-code-terraform-destroy-datatalks']
Uncertainty: Archive records, not prevalence.


## q05 [multi-label]
**Question:** Which incidents have more than one attack label, and which combinations are most common?

**Tools:** calculate_statistics | **status:** ok | **human review:** False | **latency:** 0.008s

```text
113 incidents carry more than one attack label (28.6% of the 395 considered). Most common combinations: {'EXFIL + IPI': 23, 'CRED + SUPPLY': 18, 'CRED + INFRA': 6, 'CRED + IPI': 6, 'INFRA + MCP': 5}.
```
Evidence ids: ['2025-05-01-gitlab-duo-yuan-cheng-ti', '2025-05-26-github-mcp-toxic-agent', '2025-06-11-echoleak']
Uncertainty: Counts are archive records, not real-world attack prevalence.


## q06 [defensive recommendations]
**Question:** How can we mitigate indirect prompt injection against our agents?

**Tools:** recommend_mitigation | **status:** ok | **human review:** False | **latency:** 0.001s

```text
Indirect Prompt Injection (IPI). Prevention: Separate trusted instructions from untrusted data and label it as such; Break the 'lethal trifecta': private data + untrusted content + outbound channel; Minimise tool permissions; deny outbound requests by default. Detection: Scan retrieved content for instruction-like patterns before it enters context; Flag tool calls that do not follow from the user's request. Mitigation: Human confirmation for actions that send data out or spend money; Output filtering/redaction before any external call. Corrective: Purge poisoned content from indexes and memory; Rotate any credential the agent could reach.
```
Evidence ids: ['2026-02-09-clinejection', '2026-06-01-meta-ai-support-bot-hands-over-instagram', '2026-07-02-hidden-web-instructions-payment-fraud']
Uncertainty: Defensive recommendations only. Nothing is executed or changed in any production system; apply through your change process.


## q07 [defensive recommendations]
**Question:** What defences do you recommend against supply chain attacks?

**Tools:** recommend_mitigation | **status:** ok | **human review:** False | **latency:** 0.001s

```text
AI Supply Chain & Dependency Attack (SUPPLY). Prevention: Pin versions and use lockfiles; delay adoption of brand-new releases; Disable install-time scripts where possible; Verify signatures/provenance. Detection: SBOM and dependency diffing; Alert on new install scripts and unexpected network calls. Mitigation: Private mirrors/allowlists; Least-privilege CI tokens. Corrective: Remove/roll back the package; Rotate all secrets present on affected machines.
```
Evidence ids: ['2025-07-13-amazon-q-extension-poisoned', '2025-08-08-salesloft-drift-oauth-theft', '2025-08-26-nx-s1ngularity']
Uncertainty: Defensive recommendations only. Nothing is executed or changed in any production system; apply through your change process.


## q08 [confirmed harm]
**Question:** What share of ROGUE incidents have confirmed harm?

**Tools:** calculate_statistics | **status:** ok | **human review:** False | **latency:** 0.005s

```text
Confirmed harm: 23 of 31 matching incidents (74.2%). No confirmed harm does not prove that no harm occurred.
```
Evidence ids: []
Uncertainty: Counts are archive records, not real-world attack prevalence.


## q09 [confirmed harm (list)]
**Question:** Show the incidents with confirmed harm in the MCP category.

**Tools:** filter_incidents | **status:** ok | **human review:** False | **latency:** 0.003s

```text
4 incidents have confirmed harm (showing 4):
  - 2025-06-04-asana-mcp-server | 2025-06-04 | medium | MCP | harm=yes
  - 2025-09-25-postmark-mcp-npm | 2025-09-25 | high | MCP,SUPPLY | harm=yes
  - 2026-04-16-mcpwn-nginx-ui-in-the-wild | 2026-04-16 | critical | INFRA,MCP | harm=yes
  - 2026-09-02-litellm-mcp-auth-bypass-kev | 2026-09-02 | high | INFRA,MCP | harm=yes
```
Evidence ids: ['2025-06-04-asana-mcp-server', '2025-09-25-postmark-mcp-npm', '2026-04-16-mcpwn-nginx-ui-in-the-wild', '2026-09-02-litellm-mcp-auth-bypass-kev']
Uncertainty: Confirmed harm only; absence of confirmation is not proof of no harm.


## q10 [similar incidents]
**Question:** Which archived incidents are most similar to 2025-07-18-replit-agent-deletes-prod-db?

**Tools:** retrieve_similar_incidents | **status:** ok | **human review:** False | **latency:** 0.006s

```text
Most similar archived incidents (to 2025-07-18-replit-agent-deletes-prod-db):
  - 2026-04-25-cursor-opus-46-nine-second-wipe | 2026-04-25 | critical | ROGUE | harm=yes
  - 2026-02-28-codewall-breaches-mckinsey-lilli | 2026-02-28 | critical | INFRA,WEAPON | harm=yes
  - 2026-01-31-moltbook-open-database | 2026-01-31 | critical | CRED | harm=yes
  - 2026-02-26-claude-code-terraform-destroy-datatalks | 2026-02-26 | critical | ROGUE | harm=yes
  - 2025-12-15-amazon-kiro-aws | 2025-12-15 | high | ROGUE | harm=yes
```
Evidence ids: ['2026-04-25-cursor-opus-46-nine-second-wipe', '2026-02-28-codewall-breaches-mckinsey-lilli', '2026-01-31-moltbook-open-database', '2026-02-26-claude-code-terraform-destroy-datatalks', '2025-12-15-amazon-kiro-aws']
Uncertainty: Similarity is lexical (TF-IDF); neighbours can share words without sharing an attack mechanism.


## q11 [new incident assessment]
**Question:** Assess this new incident: An autonomous coding agent read a malicious GitHub issue, followed the hidden instructions and leaked cloud API tokens to an external server; the stolen tokens were later used to access the company's cloud account.

**Tools:** predict_severity > predict_harm > retrieve_similar_incidents > recommend_mitigation | **status:** ok | **human review:** True | **latency:** 0.014s

```text
New incident assessment (model output, not a verdict):
- Severity: high (p=0.48) - LOW CONFIDENCE; distribution {'high': 0.48, 'medium': 0.23, 'critical': 0.195, 'info': 0.094}
- Confirmed-harm probability: 0.658. The text resembles archived incidents with a confirmed-harm record; this is a probability, not a finding.
- Likely attack categories (vote of nearest archived incidents, not a classifier): SUPPLY
- Most similar archived incidents:
  - 2026-05-18-megalodon-github-actions | 2026-05-18 | high | SUPPLY | harm=yes
  - 2026-09-08-gtig-prompting-to-autonomy | 2026-09-08 | info | WEAPON | harm=not confirmed
  - 2026-03-01-hades-campaign-ai-coding-assistants | 2026-03-01 | critical | CRED,SUPPLY | harm=yes
- Recommended controls for SUPPLY: Pin versions and use lockfiles; delay adoption of brand-new releases; Disable install-time scripts where possible; Private mirrors/allowlists; Least-privilege CI tokens
```
Evidence ids: ['2026-05-18-megalodon-github-actions', '2026-09-08-gtig-prompting-to-autonomy', '2026-03-01-hades-campaign-ai-coding-assistants']
Uncertainty: Small training set (316 rows), TF-IDF features only; a human analyst should confirm.


## q12 [report]
**Question:** Write an incident response report for 2026-02-09-clinejection.

**Tools:** generate_report | **status:** ok | **human review:** True | **latency:** 0.007s

```text
# Incident response report: 2026-02-09-clinejection

**Approval status:** PENDING human review (draft generated automatically; no production system was modified).

## Executive summary
Clinejection (2026-02-09). **The most elegant agent supply-chain attack to date**: a prompt injection planted in a GitHub issue **title** → manipulated the `claude-code-action` automatic triage flow → arbitrary code execution → poisoned the GitHub Actions cache → stole publishing credentials such as `VSCE_PAT` → **a malicious Cline CLI was actually published**. **Exploited for real, not a PoC**

## Classification
- Attack labels: IPI, SUPPLY (Indirect Prompt Injection (IPI); AI Supply Chain & Dependency Attack)
- Incident kind: incident; AI involvement: confirmed; region: GLOBAL
- Archive severity: **critical**; confidence level: a; confirmed harm: **yes**

## Affected assets
- agent context window
- connected mailboxes, drives and repositories
- agent credentials and tool permissions
- end-user data
- package registries (npm, PyPI)
- IDE extensions and agent plugins

## Model predictions (uncertainty shown)
- Severity model: high (p=0.35); harm model: p(confirmed harm)=0.40
- This record was held out from training.

## Containment and mitigation
- Purge poisoned content from indexes and memory
- Rotate any credential the agent could reach
- Remove/roll back the package
- Rotate all secrets present on affected machines
- Human confirmation for actions that send data out or spend money
- Output filtering/redaction before any external call
- Private mirrors/allowlists
- Least-privilege CI tokens

## Prevention
- Separate trusted instructions from untrusted data and label it as such
- Break the 'lethal trifecta': private data + untrusted content + outbound channel
- Pin versions and use lockfiles; delay adoption of brand-new releases
- Disable install-time scripts where possible

## Related incidents
- 2026-04-01-claude-code-github-action (high, similarity 0.078)
- 2025-05-26-github-mcp-toxic-agent (medium, similarity 0.074)
- 2026-03-02-trivy-sheng-tai-chi-xu (high, similarity 0.072)

## Sources
- https://adnanthekhan.com/posts/clinejection/#pre-publication

_Framework references are indicative, not a compliance claim._
```
Evidence ids: ['2026-02-09-clinejection', '2026-04-01-claude-code-github-action', '2025-05-26-github-mcp-toxic-agent', '2026-03-02-trivy-sheng-tai-chi-xu']
Uncertainty: Draft report; approval pending.


## q13 [search]
**Question:** Find incidents that mention terraform destroy.

**Tools:** search_incidents | **status:** ok | **human review:** False | **latency:** 0.033s

```text
Top matches:
  - 2026-02-26-claude-code-terraform-destroy-datatalks | 2026-02-26 | critical | ROGUE | harm=yes
  - 2026-07-30-anthropic-three-eval-incidents | 2026-07-30 | critical | EVAL | harm=yes
  - 2026-07-23-kill-switch-act | 2026-07-23 | info | GOV | harm=not confirmed
  - 2026-09-16-openai-misalignment-reports | 2026-09-16 | medium | EVAL,GOV | harm=not confirmed
  - 2026-09-30-ftc-probe-openai-anthropic-metr | 2026-09-30 | info | GOV | harm=not confirmed
```
Evidence ids: ['2026-02-26-claude-code-terraform-destroy-datatalks', '2026-07-30-anthropic-three-eval-incidents', '2026-07-23-kill-switch-act', '2026-09-16-openai-misalignment-reports', '2026-09-30-ftc-probe-openai-anthropic-metr']
Uncertainty: Lexical match; verify relevance.

