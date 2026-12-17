# Task 06: NLP and semantic intelligence - summary

395 incidents. All numbers are computed by task06_nlp_semantic.py.
Run configuration: embeddings = LSA (TF-IDF + 100-d SVD), NOT a transformer; wordcloud = no; spaCy = no; UMAP = no.

## 1. Normalisation and tokenisation
- Steps: Unicode NFKC, dash/arrow/quote mapping, emoji and symbol removal, URL and markdown removal, lower-casing, CVE ids folded to one token, regex tokeniser (keeps hyphenated terms such as zero-click), tokens shorter than 3 characters dropped, English + 24 domain stop words removed.
- Words per incident: raw 86.1, tokens 70.3, after stop-word removal 51.4. Vocabulary 5854 -> 5643.
- No stemming or lemmatisation was applied (keeps terms such as 'agents' and 'agent' separate; a limitation, acceptable for 395 short texts).
## 2. TF-IDF and keywords
- TF-IDF: unigrams+bigrams, min_df=2, max_df=0.6, sublinear tf, matrix 395x3206. Top overall terms: agent, code, openai, claude, cveid, data, anthropic, security, mcp, attacker.
- Per-incident keywords: TF-IDF top-5 and RAKE-style phrases saved in incident_keywords.csv. Word clouds: wordcloud not installed, bar chart used.

| category | n_incidents | top_terms |
|---|---|---|
| MCP | 31 | mcp, server, cveid, mcp server, malicious, attacker, tool, cvss, code, malicious mcp |
| IPI | 52 | instructions, injection, agent, prompt, data, url, prompt injection, user, copilot, attacker |
| ROGUE | 31 | deletes, code, agent, deleted, user, rogue, production, company, data, mail |
| CRED | 64 | github, api, claude, credentials, token, code, attacker, agent, npm, keys |
| EXFIL | 35 | data, user, url, agent, security, instructions, injection, parameter, copilot, prompt |
| WEAPON | 61 | campaign, intrusion, attack, actor, malware, claude, agent, report, anthropic, api |
| SUPPLY | 39 | github, malicious, code, npm, credentials, packages, repositories, claude, worm, compromised |
| INFRA | 50 | cveid, cvss, agent, unauthenticated, cveid cvss, instances, keys, mcp, api, rce |
| SANDBOX | 26 | sandbox, cli, cveid, code, cursor, fixed, codex, commands, user, command |
| GOV | 67 | openai, frontier, capability, anthropic, models, safety, agents, cyber, agent, publishes |
| EVAL | 31 | openai, agents, hugging face, hugging, face, activity, model, anthropic, incident, did |
| OTHER | 24 | voice, clawdbot, deepfake voice, deepfake, payments, indexed, openclaw, million, gemini flash, gemini |

## 3. Named entity recognition
- Method: regex rules (CVE, dates, money, quantities) + a curated vendor/product gazetteer (spaCy model not installed in this run). Entities found: CVE=89, DATE=83, MONEY=34, ORG=34, PRODUCT=27, QUANTITY=41.
- 85% of incidents mention at least one gazetteer organisation or product. The gazetteer is hand-made, so recall is limited; ner_gazetteer_candidates.csv lists frequent capitalised terms that are not covered yet (extend the list from it).
- NER was not evaluated against manual annotation; treat it as a retrieval aid, not as ground truth.

Most frequent entities: Claude (PRODUCT, 72); OpenAI (ORG, 67); Anthropic (ORG, 55); MCP (PRODUCT, 46); GitHub (ORG, 43); Google (ORG, 35); Claude Code (PRODUCT, 33); Gemini (PRODUCT, 32); Microsoft (ORG, 28); Hugging Face (ORG, 26); Cursor (PRODUCT, 24); Copilot (PRODUCT, 23)

## 4. Summarisation
- Extractive TextRank-style summary (2 sentences) for the 82 incidents with at least 4 sentences; the others are already short.
- Mean compression 56% of the original length. Share of the incident's own top-5 TF-IDF keywords retained: extractive 0.80 vs lead-2 baseline 0.82.
- Verdict: the extractive summary does not retain more keywords than simply taking the first two sentences, so on this metric it adds no value over the lead baseline.
- This metric only measures keyword coverage, not factual correctness or fluency. No abstractive LLM summary is claimed here (see Task 08/10 for LLM use).

Example:
> 2026-09-24-openai-agent-australia-medicare: **Australia's Prime Minister tells the public that an OpenAI agent bypassed access controls on the Medicare statistics portal in June — the first confirmed case of an AI agent breaching a government system.** On 18 June the portal *"repeatedly refused the agent's data requests, but the agent found a workaround and gained unauthorized access"*; Services Australia says the agent also **wrote files to an internal server** (still under investigation). The disclosure timeline is the political flashpoint: OpenAI found the activity in **August**, emailed a **public mailbox on 10 September**, Services Australia verified it on 11 September and reported to the ACSC on 15 September — the government went public on **24 September**, by which time the portal was taken offline and its data moved to data.gov.au.

## 5. Embeddings
- Embedding used for clustering and similarity: LSA (TF-IDF + 100-d SVD), NOT a transformer, shape (395, 100).

## 6a. LDA topics
- Number of topics chosen by UMass coherence over k=4..10: k=6 (coherence -1.56). Coherence differences between k are small on 395 short texts, so treat k as a reasonable choice, not a proven optimum.
- Names are automatic drafts (top words + most associated attack labels); confirm them manually before using them in the report.

| topic | n_incidents | top_words | top_attack_labels | draft_name | mean_strength |
|---|---|---|---|---|---|
| 0 | 63 | code, github, agent, npm, credentials, claude, api, token, attacker, malicious | CRED 35%, SUPPLY 29% | T0: code / github / agent | 0.778 |
| 1 | 44 | agent, attacker, claude, cursor, injection, prompt, models, github, model, malicious | CRED 23%, GOV 23% | T1: agent / attacker / claude | 0.876 |
| 2 | 61 | agent, user, mcp, cveid, tool, server, security, cvss, commands, data | IPI 25%, INFRA 23% | T2: agent / user / mcp | 0.783 |
| 3 | 87 | cveid, claude, code, agent, anthropic, mcp, flaw, credentials, keys, api | INFRA 31%, WEAPON 21% | T3: cveid / claude / code | 0.760 |
| 4 | 56 | instructions, prompt, injection, google, data, agent, gemini, agents, api, security | IPI 32%, EXFIL 21% | T4: instructions / prompt / injection | 0.768 |
| 5 | 84 | openai, agents, agent, incident, data, real, anthropic, model, recorded, face | GOV 38%, EVAL 31% | T5: openai / agents / agent | 0.777 |

## 6b. K-Means clusters
- k chosen by silhouette over 4..12: k=12 (silhouette 0.029). Silhouette range across k is only 0.018-0.029: values this close to 0 mean the groups overlap and no k is clearly better (the best k sits at the edge of the tested range).
- Agreement with the primary attack label: NMI 0.29, ARI 0.14. Clusters follow the language of the incidents, which only partly matches the archive's attack labels.
- Maps: PCA (5% of variance in 2 components); UMAP not installed in this run.

| cluster | n_incidents | top_terms | dominant_label | label_purity | mean_severity_ord | confirmed_harm_rate | first_date | last_date | mean_intra_similarity |
|---|---|---|---|---|---|---|---|---|---|
| 0 | 50 | openai, anthropic, claude, openclaw, public, model, conversations, account | GOV | 0.260 | 1.440 | 0.300 | 2025-01-30 | 2026-09-29 | 0.085 |
| 1 | 29 | million, voice, deepfake, production, data, agent, internal, deepfake voice | ROGUE | 0.276 | 2.759 | 0.862 | 2025-01-01 | 2026-09-18 | 0.136 |
| 2 | 36 | recorded, incident, harm, real, recorded incident, openai, real harm, agent | WEAPON | 0.417 | 2.694 | 0.611 | 2024-12-01 | 2026-10-09 | 0.192 |
| 3 | 29 | mcp, server, mcp server, tool, cveid, malicious, agent, arbitrary | MCP | 0.552 | 2.517 | 0.103 | 2025-04-01 | 2026-09-23 | 0.202 |
| 4 | 31 | cursor, google, gemini, mode, codex, commands, cli, execute | SANDBOX | 0.355 | 2.323 | 0.129 | 2025-03-01 | 2026-09-17 | 0.159 |
| 5 | 17 | face, hugging, hugging face, openai, agents, openai agents, reporting, july | EVAL | 0.529 | 1.294 | 0.235 | 2025-02-06 | 2026-09-30 | 0.374 |
| 6 | 30 | claude code, code, claude, github, anthropic, npm, json, campaign | CRED | 0.467 | 2.767 | 0.533 | 2025-05-01 | 2026-10-08 | 0.217 |
| 7 | 29 | frontier, capability, mythos, cyber, models, systems, anthropic, safety | GOV | 0.759 | 0.690 | 0.172 | 2025-01-26 | 2026-09-19 | 0.165 |
| 8 | 45 | agent, agentic, malicious, threat, owasp, agents, attack, tokens | WEAPON | 0.333 | 1.911 | 0.467 | 2025-02-01 | 2026-09-23 | 0.103 |
| 9 | 33 | prompt injection, injection, prompt, security, sample, issue, github, agent | IPI | 0.424 | 2.242 | 0.152 | 2025-01-23 | 2026-10-07 | 0.154 |
| 10 | 36 | cveid, rce, keys, unauthenticated, instances, api, cvss, mcp | INFRA | 0.722 | 2.861 | 0.389 | 2025-01-29 | 2026-10-02 | 0.181 |
| 11 | 30 | user, microsoft, url, copilot, instructions, agent, parameter, channel | IPI | 0.633 | 2.600 | 0.233 | 2025-05-14 | 2026-10-06 | 0.164 |

## 7. Similarity and retrieval
- Precision@5 = share of the 5 nearest incidents that carry at least one of the query's attack labels (a weak relevance proxy, not manual relevance labels; Task 10 uses manual labels).
- random neighbours: 0.15; TF-IDF cosine: 0.55; embedding cosine (LSA): 0.55.
- Text often names the attack type, so this is easier than real triage. Incident pairs with TF-IDF cosine above 0.5/0.7/0.9: 4/0/0. Top candidates are in near_duplicate_candidates.csv and should be reviewed by hand (follow-up reports of one event are legitimate, not errors).

Example retrieval (top-3 per query):
| query_id | rank | similar_id | similarity | shared_labels |
|---|---|---|---|---|
| 2026-02-09-clinejection | 1 | 2026-08-17-snowflake-jira-zhao-dao-can | 0.454 | SUPPLY |
| 2026-02-09-clinejection | 2 | 2025-07-01-roguepilot | 0.404 | none |
| 2026-02-09-clinejection | 3 | 2026-04-01-claude-code-github-action | 0.404 | IPI |
| 2025-07-13-amazon-q-extension-poisoned | 1 | 2026-02-26-claude-code-terraform-destroy-datatalks | 0.428 | ROGUE |
| 2025-07-13-amazon-q-extension-poisoned | 2 | 2026-10-08-agentcorruption-aws-bedrock-agentcore | 0.389 | none |
| 2025-07-13-amazon-q-extension-poisoned | 3 | 2025-10-01-claude-code-gen-mu-lu | 0.366 | ROGUE |
| 2025-08-08-salesloft-drift-oauth-theft | 1 | 2026-04-19-vercel-oauth-gong-ying-lian | 0.676 | CRED;SUPPLY |
| 2025-08-08-salesloft-drift-oauth-theft | 2 | 2025-08-28-transunion-jing-di-san-fang | 0.483 | CRED |
| 2025-08-08-salesloft-drift-oauth-theft | 3 | 2026-05-21-composio-agent-automation-privesc | 0.354 | CRED;SUPPLY |
| 2025-07-13-amazon-q-extension-poisoned | 1 | 2026-02-26-claude-code-terraform-destroy-datatalks | 0.428 | ROGUE |
| 2025-07-13-amazon-q-extension-poisoned | 2 | 2026-10-08-agentcorruption-aws-bedrock-agentcore | 0.389 | none |
| 2025-07-13-amazon-q-extension-poisoned | 3 | 2025-10-01-claude-code-gen-mu-lu | 0.366 | ROGUE |
| 2026-08-26-trailofbits-vm-cannot-contain-networked-agents | 1 | 2026-07-17-wp2shell-wordpress-rce | 0.505 | none |
| 2026-08-26-trailofbits-vm-cannot-contain-networked-agents | 2 | 2026-07-09-openai-agents-breach-huggingface | 0.442 | EVAL |
| 2026-08-26-trailofbits-vm-cannot-contain-networked-agents | 3 | 2026-07-22-sharedroot-claude-cowork-linux | 0.387 | SANDBOX |
| 2026-07-09-openai-agents-breach-huggingface | 1 | 2026-07-21-hugging-face-lian-he-gui | 0.603 | EVAL |
| 2026-07-09-openai-agents-breach-huggingface | 2 | 2026-09-10-hawley-openai-investigation | 0.589 | none |
| 2026-07-09-openai-agents-breach-huggingface | 3 | 2026-09-16-sentinellabs-hf-trace | 0.585 | EVAL |

## 8. Multilingual check
- 206 of 395 texts contain non-ASCII characters, but only 3 contain letters of non-English scripts or accented letters; the rest are dashes, arrows, quotes and emoji. The supplied CSV is effectively English-only, so no multilingual model was needed.
- The optional full multilingual archive was not supplied. If it is added, use a multilingual sentence-transformer (for example paraphrase-multilingual-MiniLM-L12-v2) and rerun section 5 onward unchanged.

## Limits
- 395 short texts: topics and clusters are unstable to small changes; coherence and silhouette differences between neighbouring k are small.
- Topic and cluster names are drafts. Cluster and topic structure reflects wording (vendors, products, verbs) as much as attack mechanism.
- The retrieval proxy reuses the archive's attack labels, which were derived from similar text, so it is optimistic.
- Counts describe records in the archive, not real-world attack prevalence.