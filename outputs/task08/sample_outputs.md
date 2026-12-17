# Sample outputs (first two evaluation incidents per strategy)

## zero_shot | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## zero_shot | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## few_shot | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## few_shot | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## role_based | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## role_based | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## structured_json | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## structured_json | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```


## react | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```
Observable extras: `{"tool_calls": [{"tool": "lookup_taxonomy", "code": "CRED"}]}`

## react | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```
Observable extras: `{"tool_calls": [{"tool": "lookup_taxonomy", "code": "EVAL"}]}`

## plan_execute | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```
Observable extras: `{"plan": ["identify the attack mechanism", "identify affected assets and impact", "map to the taxonomy codes"]}`

## plan_execute | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```
Observable extras: `{"plan": ["identify the attack mechanism", "identify affected assets and impact", "map to the taxonomy codes"]}`

## reflection | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```
Observable extras: `{"critique": {"issues": [], "needs_revision": false}}`

## reflection | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock)."}
```
Observable extras: `{"critique": {"issues": [], "needs_revision": false}}`

## grounded | 2026-06-19-siderai-maxai-chrome
Title: Flaws in the SiderAI (10M) and MaxAI (1M) Chrome extensions
Gold: labels=['CRED'], severity=high
```json
{"attack_labels": ["CRED"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock).", "evidence_ids": ["2026-05-12-claudebleed-claude-chrome", "2026-09-17-tencent-browserskill-origin-bypass", "2025-12-30-chrome-chatgpt-deepseek"]}
```
Observable extras: `{"evidence_ids_given": ["2026-09-17-tencent-browserskill-origin-bypass", "2026-05-12-claudebleed-claude-chrome", "2025-12-30-chrome-chatgpt-deepseek"]}`

## grounded | 2026-09-30-library-archives-canada-agent-probe
Title: AI agents made two failed hacking attempts on Library and Archives Canada
Gold: labels=['EVAL'], severity=medium
```json
{"attack_labels": ["EVAL"], "severity": "high", "real_harm_confirmed": false, "confidence": 0.5, "decision_summary": "Majority of the five most similar training incidents (mock).", "evidence_ids": ["2026-10-02-openai-agent-nsw-npws-fire-data", "2026-09-23-transluce-urlquery-agent-activity", "2026-09-25-openai-agents-us-government-sites"]}
```
Observable extras: `{"evidence_ids_given": ["2026-09-23-transluce-urlquery-agent-activity", "2026-10-02-openai-agent-nsw-npws-fire-data", "2026-09-25-openai-agents-us-government-sites"]}`
