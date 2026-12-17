# Task 03: EDA interpretations (counts are records in the archive, not real-world attack rates)

## Chart 1: Attack types
- File: `figures\task03\01_attack_types.png`
- **Interpretation:** The 395 incidents carry 511 labels. The most frequent are GOV (67), CRED (64), WEAPON (61); the rarest are OTHER (24) and SANDBOX (26). 113 incidents have more than one label.
- **Cybersecurity implication:** No single attack type dominates: the threat surface is spread over credentials, weaponisation, injection, infrastructure and supply chain. GOV counts governance items, which are not attacks (see Chart 9).
- **Actionable insight:** Plan defences against several categories at once, starting with the frequent real attack types, and exclude GOV when counting attacks.

## Chart 2: Severity
- File: `figures\task03\02_severity.png`
- **Interpretation:** High (157) is the largest class, then medium (94), info (87) and critical (48). 'low' has only 9 records. High plus critical make up 51.9% of the archive.
- **Cybersecurity implication:** About half of the records are rated high or critical, so the archive is skewed toward serious cases. Severity is the archive editors' rating, not a measured loss. The 'low' class is too small to learn from.
- **Actionable insight:** Build triage playbooks for high and critical first; treat 'low' as too small for modelling (merge or exclude it in Task 05).

## Chart 3: Confirmed harm
- File: `figures\task03\03_confirmed_harm.png`
- **Interpretation:** Harm is confirmed in 141 incidents (35.7%); 254 (64.3%) have no confirmed harm.
- **Cybersecurity implication:** 'No confirmed harm' does not prove that no harm happened: many records are research, policy or vulnerability items, where harm may not apply or may never have been assessed.
- **Actionable insight:** Record 'harm unknown' separately from 'no harm' in incident reports, and never present unconfirmed items as safe.

## Chart 4: Monthly trend
- File: `figures\task03\04_monthly_trend.png`
- **Interpretation:** Monthly counts rise from about 7 per month in early 2025 to between 26 and 31 per month in May-August 2026. September 2026 has 80 records, 5.6 times the average of the other months (14.3). October 2026 is a partial month (data ends on 2026-10-09).
- **Cybersecurity implication:** More records may reflect more attacks, more reporting or wider archive coverage; the data cannot separate these. The September spike is an outlier that would distort any forecast.
- **Actionable insight:** Do not read the trend as global attack prevalence. In forecasting (Task 07) flag September 2026 as an outlier and test the models with and without it.

## Chart 5: Yearly counts
- File: `figures\task03\05_yearly_counts.png`
- **Interpretation:** 2024 has 1 record, 2025 has 121 and 2026 has 273 (up to 2026-10-09). 2026 already holds 69.1% of all records.
- **Cybersecurity implication:** The archive effectively starts in 2025 and 2026 is incomplete, so year totals are not comparable. Rapid growth is also what a young archive looks like.
- **Actionable insight:** Compare monthly rates rather than yearly totals, and treat 2024 as noise.

## Chart 6: Regions
- File: `figures\task03\06_regions.png`
- **Interpretation:** 313 incidents (79.2%) are tagged 'GLOBAL'. After that come US (34) and CN (19). 19 different region strings exist, many of them combinations.
- **Cybersecurity implication:** Most cases are tagged global, probably because tools, models and protocols are shared across countries (an inference). The region field says where a case is reported and says little about where it happened.
- **Actionable insight:** Do not build region-specific risk models from this field; use it only as context in reports.

## Chart 7: AI involvement
- File: `figures\task03\07_ai_involvement.png`
- **Interpretation:** AI involvement is 'confirmed' in 386 of 395 records (97.7%). Only 9 records are disputed, unverified or not applicable.
- **Cybersecurity implication:** The archive is built around AI-agent cases, so this field barely varies and carries little predictive signal. The few disputed cases are where attribution is uncertain.
- **Actionable insight:** Do not use ai_involvement as a predictor; for the risk score's autonomy term use attack type and incident kind instead.

## Chart 8: Incident kind
- File: `figures\task03\08_incident_kind.png`
- **Interpretation:** Only 162 records (41.0%) are real incidents. The rest are research (91), policy (72), vulnerability (55) and report (15) items.
- **Cybersecurity implication:** The archive mixes real attacks with papers, rules and vulnerability notes. Counting all rows as 'attacks' would overstate real-world activity.
- **Actionable insight:** Filter incident_kind == 'incident' when estimating how often attacks cause harm, and show the kind next to every statistic.

## Chart 9: Attack type vs severity
- File: `figures\task03\09_attack_vs_severity.png`
- **Interpretation:** SUPPLY has the highest share of critical cases (44%), followed by WEAPON (28%) and CRED (25%). GOV is 97% 'info' and almost never rated higher.
- **Cybersecurity implication:** Severity depends strongly on attack type: supply-chain compromise, weaponisation and credential theft are rated most severe, while governance items are informational. This also means attack type alone predicts severity partly.
- **Actionable insight:** Put supply-chain integrity checks (signed packages, dependency review) and secret management at the top of the control backlog.

## Chart 10: Attack type vs harm
- File: `figures\task03\10_attack_vs_harm.png`
- **Interpretation:** Confirmed harm is highest for ROGUE (74%), SUPPLY (72%) and CRED (67%). It is below 20% for EXFIL, MCP, IPI, GOV, SANDBOX.
- **Cybersecurity implication:** Credential theft, supply-chain and rogue-agent cases already cause confirmed damage. 83% of the records with the low-harm labels (EXFIL, MCP, IPI, SANDBOX) are research or vulnerability items, so this is potential harm, not proof of safety.
- **Actionable insight:** Treat the low-harm categories as emerging risks to monitor and test, not as low priority.

## Chart 11: Confidence level
- File: `figures\task03\11_confidence.png`
- **Interpretation:** Level 'a' covers 339 records (85.8%), 'b' 51, 'c' 2 and 'd' 3. The harm rate is 33% at level a and 49% at level b; levels c and d have only 5 records, too few to read.
- **Cybersecurity implication:** Almost all records are in the top evidence grade, so the field barely separates strong from weak evidence. The meaning of the grades is assumed and still has to be checked in the archive documentation.
- **Actionable insight:** Do not model the confidence field as a strong predictor; verify the grade definitions and report them as an uncertainty note.

## Chart 12: Landmark events
- File: `figures\task03\12_landmark_events.png`
- **Interpretation:** 137 records (34.7%) are landmark events. They hold 43 of the 48 critical incidents. Confirmed harm: 52% for landmark vs 27% for the rest.
- **Cybersecurity implication:** 'Landmark' is closely tied to high severity, so it may be assigned partly because an incident was severe. Using it to predict severity risks circular reasoning.
- **Actionable insight:** Run severity models with and without is_landmark_event and report both; use landmark cases as reference scenarios for testing defences.

## Chart 13: Source counts
- File: `figures\task03\13_sources.png`
- **Interpretation:** source_count equals 1 in every record. The 395 records come from 183 domains; the largest are genai.owasp.org (21), thehackernews.com (17), openai.com (14). 57 records share a URL with another record.
- **Cybersecurity implication:** Each record rests on one primary source, and several of the largest domains are vendor or standards sites, so independent confirmation is limited and the archive may reflect what gets published.
- **Actionable insight:** Cite the URL for every answer in RAG and reports, mark single-source facts as such, and do not use source_count as a feature.

## Chart 14: Attack co-occurrence
- File: `figures\task03\14_cooccurrence.png`
- **Interpretation:** The strongest pair is IPI with EXFIL (24 incidents, 46.2% of all IPI incidents). Next is CRED with SUPPLY (19 incidents, 48.7% of all SUPPLY incidents). 113 incidents carry more than one label.
- **Cybersecurity implication:** These pairs look like attack chains: injection used to exfiltrate data, and supply-chain compromise used to steal credentials. Defending one step in isolation leaves the next step open.
- **Actionable insight:** Layer controls along the chain (input filtering plus egress control; dependency integrity plus secret rotation) and test multi-step scenarios.

## Chart 15: Word cloud
- File: `figures\task03\15_word_cloud.png`
- **Interpretation:** The ten most frequent words are: agent, code, data, openai, security, cve, agents, user, claude, attacker. Product and company names (for example AI vendors and code platforms) appear among the leading terms.
- **Cybersecurity implication:** Vendor and tool names are strong text signals, so NLP models may learn names instead of attack behaviour and then fail on new products.
- **Actionable insight:** In Task 06 and Task 10 test a version with vendor names masked, to check that retrieval and classification rely on behaviour.

## Chart 16: Monthly trend by kind
- File: `figures\task03\16_monthly_by_kind.png`
- **Interpretation:** The September 2026 spike appears in every kind: 32 incidents, 13 research, 17 policy, 13 vulnerability and 5 report items.
- **Cybersecurity implication:** A spike across all kinds points to a change in archive collection effort rather than a single new attack wave. This is an inference; the data cannot prove it.
- **Actionable insight:** Ask the archive maintainers about collection changes in September 2026, and keep that month out of trend claims until clarified.

## Chart 17: Severity by year
- File: `figures\task03\17_severity_by_year.png`
- **Interpretation:** High plus critical make up 42% of the 2025 records and 56% of the 2026 records.
- **Cybersecurity implication:** A higher share of severe cases in 2026 could mean more serious attacks or a change in what gets recorded; the archive cannot tell which.
- **Actionable insight:** Check severity drift before training on one period and testing on another; use a chronological holdout in Task 05.

## Chart 18: Kind vs severity and harm
- File: `figures\task03\18_kind_vs_severity_harm.png`
- **Interpretation:** All policy (72) and report (15) items are 'info' with no confirmed harm. Real incidents have a confirmed-harm rate of 80%, research only 5%.
- **Cybersecurity implication:** Kind almost decides whether severity is 'info' and whether harm was confirmed. This is the main leakage risk found in Task 02 and explains why simple models may look better than they are.
- **Actionable insight:** Evaluate harm models on kind == 'incident' only and report severity results with and without incident_kind as a feature.
