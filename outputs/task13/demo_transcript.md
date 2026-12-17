# Task 13: logged demonstration (role: ml_analyst, token = dummy)

Server sandbox self-test: `{'network_blocked': True, 'dns_blocked': True, 'process_spawn_blocked': True, 'shell_blocked': True, 'file_write_blocked': True}`
Limits: `{'rate': '20/5.0s', 'total_calls': 500, 'tool_timeout_s': 2.0}`
Registered tools (7): calculate_statistics, get_incident, get_taxonomy, predict_harm, predict_severity, retrieve_similar_incidents, search_incidents

## category counts
`calculate_statistics({"metric": "by_attack_label"})` -> ok=True, latency 2.88 ms, flags none

```json
{
 "metric": "by_attack_label",
 "n_matching": 395,
 "value": {
  "MCP": 31,
  "IPI": 52,
  "ROGUE": 31,
  "CRED": 64,
  "EXFIL": 35,
  "WEAPON": 61,
  "SUPPLY": 39,
  "INFRA": 50,
  "SANDBOX": 26,
  "GOV": 67,
  "EVAL": 31,
  "OTHER": 24
 }
}
```

## critical incidents per year
`calculate_statistics({"metric": "by_year", "severity": "critical"})` -> ok=True, latency 6.22 ms, flags none

```json
{
 "metric": "by_year",
 "n_matching": 48,
 "value": {
  "2025": 9,
  "2026": 39
 }
}
```

## confirmed-harm rate for CRED
`calculate_statistics({"metric": "harm_rate", "attack_label": "CRED"})` -> ok=True, latency 4.21 ms, flags none

```json
{
 "metric": "harm_rate",
 "n_matching": 64,
 "value": 67.2
}
```

## search
`search_incidents({"query": "malicious GitHub issue leaked tokens", "top_k": 3})` -> ok=True, latency 6.51 ms, flags none

```json
{
 "hits": [
  {
   "incident_id": "2025-05-26-github-mcp-toxic-agent",
   "date": "2025-05-26",
   "title": "GitHub MCP \"toxic agent flow\"",
   "severity": "medium",
   "attack_labels": [
    "EXFIL",
    "MCP"
   ],
   "confirmed_harm": false,
   "url": "https://github.com/invariantlabs-ai/mcp-injection-experiments",
   "score": 0.184
  },
  {
   "incident_id": "2026-02-09-clinejection",
   "date": "2026-02-09",
   "title": "Clinejection",
   "severity": "critical",
   "attack_labels": [
    "IPI",
    "SUPPLY"
   ],
   "confirmed_harm": true,
   "url": "https://adnanthekhan.com/posts/clinejection/#pre-publication",
   "score": 0.179
  },
  {
   "incident_id": "2026-07-21-hugging-face-lian-he-gui",
   "date": "2026-07-21",
   "title": "OpenAI and Hugging Face issue a joint attribution",
   "severity": "info",
   "attack_labels": [
    "EVAL"
   ],
   "confirmed_harm": false,
   "url"
```

## one incident by id
`get_incident({"incident_id": "2026-02-09-clinejection"})` -> ok=True, latency 2.32 ms, flags none

```json
{
 "incident_id": "2026-02-09-clinejection",
 "date": "2026-02-09",
 "title": "Clinejection",
 "severity": "critical",
 "attack_labels": [
  "IPI",
  "SUPPLY"
 ],
 "confirmed_harm": true,
 "url": "https://adnanthekhan.com/posts/clinejection/#pre-publication",
 "summary": "**The most elegant agent supply-chain attack to date**: a prompt injection planted in a GitHub issue **title** \u2192 manipulated the `claude-code-action` automatic triage flow \u2192 arbitrary code execution \u2192 poisoned the GitHub Actions cache \u2192 stole publishing credentials such as `VSCE_PAT` \u2192 **a malicious Cline CLI was actually published**. **Exploited for real, not a PoC**"
}
```

## similar incidents
`retrieve_similar_incidents({"text": "An autonomous coding agent read a malicious GitHub issue, followed the hidden instructions and leaked cloud API tokens to an exter)` -> ok=True, latency 3.81 ms, flags none

```json
{
 "hits": [
  {
   "incident_id": "2026-05-18-megalodon-github-actions",
   "date": "2026-05-18",
   "title": "Megalodon: malicious Actions injected into 5,500+ GitHub repositories",
   "severity": "high",
   "attack_labels": [
    "SUPPLY"
   ],
   "confirmed_harm": true,
   "url": "https://safedep.io/megalodon-mass-github-repo-backdooring-ci-workflows/",
   "score": 0.17
  },
  {
   "incident_id": "2026-03-01-hades-campaign-ai-coding-assistants",
   "date": "2026-03-01",
   "title": "Hades: a sustained campaign turning AI coding assistants into the attack surface",
   "severity": "critical",
   "attack_labels": [
    "CRED",
    "SUPPLY"
   ],
   "confirmed_harm": true,
   "url": "https://orca.security/resources/blog/hades-pypi-supply-chain-attack/;https://www.morphisec.com/blog/when-your-ai-coding-assistant-becomes-the-attack-the-hades-supply-chain-campaign/;https://www.csoonline.com
```

## predict severity (new incident)
`predict_severity({"text": "An autonomous coding agent read a malicious GitHub issue, followed the hidden instructions and leaked cloud API tokens to an exter)` -> ok=True, latency 4.3 ms, flags none

```json
{
 "predicted": "high",
 "probabilities": {
  "high": 0.48,
  "medium": 0.23,
  "critical": 0.195,
  "info": 0.094
 },
 "low_confidence": true,
 "supporting_terms": [
  "cloud",
  "leaked",
  "account",
  "hidden",
  "api"
 ],
 "caution": "Heuristic aid; small training set; 'low' severity is not modelled."
}
```

## predict harm (new incident)
`predict_harm({"text": "An autonomous coding agent read a malicious GitHub issue, followed the hidden instructions and leaked cloud API tokens to an exter)` -> ok=True, latency 5.08 ms, flags none

```json
{
 "probability": 0.658,
 "predicted": true,
 "uncertain": false,
 "supporting_terms": [
  "api",
  "used",
  "account",
  "leaked",
  "company"
 ],
 "caution": "A low probability does not mean no harm occurred."
}
```

## taxonomy entry
`get_taxonomy({"code": "IPI"})` -> ok=True, latency 0.96 ms, flags none

```json
{
 "code": "IPI",
 "name": "Indirect Prompt Injection (IPI)",
 "definition": "Indirect prompt injection: attacker-controlled content (web page, email, document, issue, tool output) that an agent reads is interpreted as instructions, steering the agent without the user's knowledge.",
 "affected_assets": [
  "agent context window",
  "connected mailboxes, drives and repositories",
  "agent credentials and tool permissions",
  "end-user data"
 ],
 "impact": "Data disclosure, unauthorised actions taken with the user's permissions, fraudulent payments, and loss of trust in agent output.",
 "detection": [
  "Scan retrieved content for instruction-like patterns before it enters context",
  "Flag tool calls that do not follow from the user's request",
  "Monitor outbound links/requests built from private data",
  "Canary strings in sensitive stores"
 ],
 "prevention": [
  "Separate trusted instr
```
