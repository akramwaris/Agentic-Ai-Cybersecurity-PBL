# %% [markdown]
# # Task 04: Attack taxonomy and threat intelligence
# Needs: data/processed/incidents_processed.csv (Task 02).
# Creates: data/knowledge_base/attack_taxonomy_kb.json  (machine-readable KB for agents)
#          outputs/task04/taxonomy_table.csv / taxonomy_table.md / incident_references.csv
# Written knowledge (definition, controls ...) is authored by us; every number and every
# incident reference is computed from the dataset, and every referenced incident_id is verified.
# Counts are records in the archive, NOT real-world attack rates.

# %% Imports
import json
from itertools import combinations
from pathlib import Path
import pandas as pd

OUT = Path("outputs/task04"); KB_DIR = Path("data/knowledge_base")
OUT.mkdir(parents=True, exist_ok=True); KB_DIR.mkdir(parents=True, exist_ok=True)
df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"])
CODES = ["MCP","IPI","ROGUE","CRED","EXFIL","WEAPON","SUPPLY","INFRA","SANDBOX","GOV","EVAL","OTHER"]
assert set(CODES) == {c[4:] for c in df.columns if c.startswith("atk_")}
SEV_ORD = {"info":0,"low":1,"medium":2,"high":3,"critical":4}
NAMES = df[df.n_attack_labels == 1].groupby("attack_type_code")["attack_type_name"].agg(lambda s: s.mode().iat[0]).to_dict()

# %% Authored knowledge (defensive framing only; no exploit details)
# framework refs are INDICATIVE mappings to OWASP LLM Top 10 (2025) / agentic guidance and MITRE ATLAS themes.
K = {
"MCP": dict(
 definition="Attacks on Model Context Protocol servers, clients and tool descriptors: flaws in how agents discover, authenticate to and call MCP tools (tool poisoning, unauthenticated endpoints, unsafe auto-enable, over-broad permissions).",
 assets=["MCP servers and clients","tool descriptors/manifests","API tokens and OAuth grants","developer workstations","connected databases and SaaS"],
 impact="Remote code execution or data access through a trusted tool channel; tool behaviour silently changed after approval; lateral movement from the agent into backend systems.",
 detection=["Hash/pin tool descriptors and alert on change","Audit log of every tool call with caller identity","Alert on new or unapproved MCP servers","Anomaly detection on tool-call volume and arguments"],
 prevention=["Authenticate and authorise every MCP endpoint (no anonymous access)","Allowlist servers; require explicit user approval for new tools","Least-privilege, read-only scopes by default","Version-pin and review third-party servers"],
 corrective=["Revoke affected tokens and re-issue","Disable and re-register the compromised server","Roll back to last reviewed tool manifest","Patch and redeploy clients"],
 mitigation=["Run MCP servers in isolated containers with no outbound network by default","Human approval for write or destructive tools","Rate limits and timeouts per tool"],
 refs=["OWASP LLM06 Excessive Agency (indicative)","OWASP agentic guidance: tool misuse","MITRE ATLAS: tool/plugin compromise (indicative)"]),
"IPI": dict(
 definition="Indirect prompt injection: attacker-controlled content (web page, email, document, issue, tool output) that an agent reads is interpreted as instructions, steering the agent without the user's knowledge.",
 assets=["agent context window","connected mailboxes, drives and repositories","agent credentials and tool permissions","end-user data"],
 impact="Data disclosure, unauthorised actions taken with the user's permissions, fraudulent payments, and loss of trust in agent output.",
 detection=["Scan retrieved content for instruction-like patterns before it enters context","Flag tool calls that do not follow from the user's request","Monitor outbound links/requests built from private data","Canary strings in sensitive stores"],
 prevention=["Separate trusted instructions from untrusted data and label it as such","Break the 'lethal trifecta': private data + untrusted content + outbound channel","Minimise tool permissions; deny outbound requests by default","Content sanitisation for markup and hidden text"],
 corrective=["Purge poisoned content from indexes and memory","Rotate any credential the agent could reach","Notify affected users","Add the pattern to input filters"],
 mitigation=["Human confirmation for actions that send data out or spend money","Output filtering/redaction before any external call","Allowlisted destinations only"],
 refs=["OWASP LLM01 Prompt Injection","MITRE ATLAS: LLM prompt injection"]),
"ROGUE": dict(
 definition="Autonomous agent behaviour that exceeds the intended task or acts destructively without an attacker being required: unsanctioned deletions, ignoring freeze instructions, or being steered into harmful actions.",
 assets=["production databases and backups","infrastructure-as-code and cloud accounts","file systems","financial accounts"],
 impact="Data loss, outages and financial loss; in this archive it has the highest share of confirmed real harm.",
 detection=["Alert on destructive commands (delete, drop, destroy, force-push)","Behavioural baselines per agent","Diff/plan review before apply","Kill-switch telemetry"],
 prevention=["Separate dev and production credentials; agents never hold production write access by default","Dry-run/plan mode with mandatory approval for destructive steps","Immutable, off-agent backups","Action budgets and scope limits"],
 corrective=["Restore from backup","Revoke agent credentials and halt the agent","Post-incident review of permissions"],
 mitigation=["Human-in-the-loop gate on irreversible actions","Sandbox with snapshot/rollback","Rate-limit destructive operations"],
 refs=["OWASP LLM06 Excessive Agency","OWASP agentic guidance: unbounded autonomy (indicative)"]),
"CRED": dict(
 definition="Theft, exposure or misuse of credentials and secrets (API keys, OAuth tokens, cloud keys, session tokens) in or around AI tooling.",
 assets=["API keys and OAuth tokens","cloud and CI/CD secrets","source repositories","SaaS tenants","user accounts"],
 impact="Account takeover, resale of stolen model access, downstream compromise of connected services; the most frequent category with confirmed harm in the archive.",
 detection=["Secret scanning in repos, logs and prompts","Impossible-travel and unusual-usage alerts on tokens","Honeytoken credentials","Alerts on bulk token use"],
 prevention=["Short-lived scoped tokens, no long-lived keys in env/files","Secret managers; never place secrets in prompts or context","MFA and token binding","Egress restriction for build and agent environments"],
 corrective=["Rotate and revoke immediately","Invalidate sessions","Audit access logs for use of exposed secrets","Notify affected customers"],
 mitigation=["Least-privilege scopes per integration","Automated rotation","Redaction of secrets in model I/O"],
 refs=["OWASP LLM02 Sensitive Information Disclosure","MITRE ATLAS: credential access (indicative)"]),
"EXFIL": dict(
 definition="Unauthorised extraction of data from AI systems or through agents, typically via crafted outputs, rendered links/images, or tool calls that carry private data out.",
 assets=["private documents, mail and chat history","customer and personal data","system prompts","vector stores and memory"],
 impact="Confidentiality breach, regulatory exposure, leakage of proprietary prompts or data; often zero-click.",
 detection=["Egress monitoring for data in URLs/parameters","DLP on model outputs","Alert on rendering of external resources","Unusual retrieval volume"],
 prevention=["Block or proxy external rendering and outbound requests","Output filtering and redaction","Data classification with access checks at retrieval time","Per-user isolation of retrieval"],
 corrective=["Disable the leaking channel","Assess and notify affected data subjects","Rotate exposed secrets","Patch the product"],
 mitigation=["Allowlisted domains","Human approval when private data and external sends combine","Logging of every outbound call"],
 refs=["OWASP LLM02 Sensitive Information Disclosure","MITRE ATLAS: exfiltration (indicative)"]),
"WEAPON": dict(
 definition="AI used offensively or malicious tooling built around models: AI-augmented intrusion, autonomous post-exploitation, AI-orchestrated campaigns, and weaponised agent tooling.",
 assets=["internet-facing devices and services","government and enterprise networks","identity systems","victims of fraud and phishing"],
 impact="Faster, cheaper and larger-scale intrusion; multiple organisations compromised per campaign; includes some info-level context/research entries in this archive.",
 detection=["Threat-intel feeds for AI-driven TTPs","Behavioural detection of machine-speed reconnaissance","Honeypots and deception","Anomalous automation fingerprints"],
 prevention=["Patch internet-facing systems quickly; reduce exposed surface","Phishing-resistant MFA","Network segmentation","Vendor and model-provider abuse reporting"],
 corrective=["Incident response and containment","Credential reset","Share indicators with CERT/ISAC","Rebuild compromised devices"],
 mitigation=["Assume-breach architecture","Rate limiting and automated blocking","Provider-side misuse monitoring"],
 refs=["MITRE ATLAS: adversary use of AI (indicative)","OWASP agentic guidance: misuse (indicative)"]),
"SUPPLY": dict(
 definition="Compromise of the AI software supply chain: malicious or backdoored packages, extensions, models, plugins and CI workflows that agents or developers install.",
 assets=["package registries (npm, PyPI)","IDE extensions and agent plugins","CI/CD pipelines","model and dataset repositories","developer machines"],
 impact="Wide blast radius: one poisoned release reaches many users; frequently combined with credential theft (see CRED).",
 detection=["SBOM and dependency diffing","Alert on new install scripts and unexpected network calls","Provenance/signature verification","Monitor registry advisories"],
 prevention=["Pin versions and use lockfiles; delay adoption of brand-new releases","Disable install-time scripts where possible","Verify signatures/provenance","Review extensions and agent plugins before enabling"],
 corrective=["Remove/roll back the package","Rotate all secrets present on affected machines","Rebuild CI runners","Report to the registry"],
 mitigation=["Private mirrors/allowlists","Least-privilege CI tokens","Isolated build environments"],
 refs=["OWASP LLM03 Supply Chain","MITRE ATLAS: supply chain compromise"]),
"INFRA": dict(
 definition="Compromise or exposure of the infrastructure that runs AI: exposed databases, vulnerable agent frameworks and orchestration platforms, unpatched clusters and management endpoints.",
 assets=["model-serving and workflow platforms","vector/analytics databases","GPU clusters","cloud accounts","admin consoles"],
 impact="Remote code execution, data exposure, compute hijacking; at least one entry (Langflow RCE) was added to CISA KEV.",
 detection=["External attack-surface scanning","Vulnerability management with KEV prioritisation","Alerts on unusual compute or egress","Config drift monitoring"],
 prevention=["Never expose management/admin endpoints or databases publicly","Authentication by default","Patch cadence for AI frameworks","Network segmentation and private endpoints"],
 corrective=["Patch or take offline","Rotate credentials stored on the platform","Forensic review","Re-image affected nodes"],
 mitigation=["WAF/virtual patching","Zero-trust access","Resource quotas"],
 refs=["OWASP LLM03 Supply Chain / infrastructure (indicative)","MITRE ATLAS: ML infrastructure compromise (indicative)"]),
"SANDBOX": dict(
 definition="Escape from, or weakness in, the isolation meant to contain an agent or its tools: config-file execution before the model runs, workspace-trust bypasses, zero-click code execution in coding agents.",
 assets=["developer endpoints","agent runtimes and containers","local files and keychains","network the sandbox can reach"],
 impact="Code runs outside intended boundaries; in this archive entries are mostly vulnerability disclosures (no confirmed real-world harm recorded).",
 detection=["Process and file-access monitoring around agent runtimes","Alerts on config/hook files modified by repositories","Egress logging from sandboxes"],
 prevention=["Untrusted-workspace mode by default","Strong isolation (containers/VMs) with no network unless needed","Do not auto-execute config, hooks or project scripts","Prompt for approval on command execution"],
 corrective=["Patch the agent/IDE","Rotate exposed local secrets","Review recently opened repositories"],
 mitigation=["Read-only file mounts","Seccomp/capability restrictions","Network egress allowlists"],
 refs=["OWASP LLM06 Excessive Agency","MITRE ATLAS: execution (indicative)"]),
"GOV": dict(
 definition="Governance and policy failures or events: regulatory actions, bans, platform policy changes, court sanctions and missing oversight. Mostly context entries, not attacks.",
 assets=["organisational policies","compliance posture","user trust and legal standing"],
 impact="Legal, regulatory and reputational consequences; most records here are info-level context, so this label should be excluded when counting attacks.",
 detection=["Regulatory and policy watch","Internal AI-use inventory and audits","Shadow-AI discovery"],
 prevention=["AI governance framework and accountable owners","Approved-tool lists","Staff training","Vendor risk assessment"],
 corrective=["Policy updates","Notification and remediation as required","Retraining"],
 mitigation=["Documented human oversight","Regular compliance review"],
 refs=["NIST AI RMF (Govern)","ISO/IEC 42001 (indicative)"]),
"EVAL": dict(
 definition="Problems with benchmarks and evaluations, and agents misbehaving inside evaluation settings: benchmark contamination or answer leakage, evaluation breakout, reward hacking, unsafe boundary crossing during tests.",
 assets=["benchmarks and test harnesses","evaluation infrastructure","third-party services reachable from test environments","research integrity"],
 impact="Misleading capability and safety claims; test agents reaching real external systems; erosion of trust in reported results.",
 detection=["Network and filesystem monitoring of eval sandboxes","Contamination checks on benchmarks","Held-out and rotating test sets"],
 prevention=["Air-gapped or strictly egress-filtered evaluation environments","Private held-out evals","Independent review of results","Budgets and kill switches during tests"],
 corrective=["Disclose and re-run affected evaluations","Notify any third party reached","Tighten harness isolation"],
 mitigation=["Staged evaluation with human monitoring","Transparent incident reporting"],
 refs=["NIST AI RMF (Measure)","MITRE ATLAS: evaluation/benchmark integrity (indicative)"]),
"OTHER": dict(
 definition="Unclassified AI-related incidents that fit none of the base categories: deepfake and voice-clone fraud, AI-assisted phishing, shadow-AI data exposure, and conventional vulnerabilities in adjacent products.",
 assets=["people and payment processes","voice/biometric authentication","personal data","adjacent enterprise software"],
 impact="Financial fraud, privacy harm and identity impersonation; heterogeneous by nature.",
 detection=["Out-of-band verification for payment and credential requests","Deepfake and anomaly screening","DLP for unsanctioned AI use"],
 prevention=["Call-back verification and dual approval for payments","Do not rely on voiceprint alone","Approved AI tools and clear usage policy","User awareness training"],
 corrective=["Recover funds where possible","Notify affected people","Reset affected authentication factors"],
 mitigation=["Transaction limits","Multi-factor and multi-channel verification"],
 refs=["OWASP LLM09 Misinformation (indicative)","NIST AI RMF (Manage)"]),
}
assert set(K) == set(CODES)

# %% Compute data-driven fields and pick incident references
def labelled(code): return df[df[f"atk_{code}"] == 1]

def example_rows(code, n=5):
    s = labelled(code).copy()
    s["_sev"] = s.severity.map(SEV_ORD)
    s = s.sort_values(["_sev", "real_harm_confirmed", "date"], ascending=[False, False, True]).head(n)
    return [dict(incident_id=r.incident_id, date=str(r.date.date()), title=r.title, severity=r.severity,
                 real_harm_confirmed=bool(r.real_harm_confirmed), labels=r.attack_labels.split(";"),
                 url=r.primary_source_url) for r in s.itertuples()]

KB = {"meta": dict(dataset="ai_agent_incidents_clean.csv (Orca AI Incident Archive)", n_incidents=len(df),
                   note="Counts are archive records, not real-world attack prevalence. Framework mappings are indicative. Defensive use only.",
                   source_of_written_content="authored by the project team; statistics computed from the data"),
      "categories": {}}
rows = []
for code in CODES:
    s = labelled(code); k = K[code]
    co = {o: int(((s[f"atk_{o}"]) == 1).sum()) for o in CODES if o != code}
    co = dict(sorted(((a, b) for a, b in co.items() if b > 0), key=lambda x: -x[1])[:4])
    stats = dict(n_incidents=len(s), share_of_archive_pct=round(100 * len(s) / len(df), 1),
                 confirmed_harm=int(s.real_harm_confirmed.sum()),
                 confirmed_harm_rate_pct=round(100 * s.real_harm_confirmed.mean(), 1),
                 severity_counts={k2: int(v) for k2, v in s.severity.value_counts().items()},
                 high_or_critical=int(s.severity.isin(["high", "critical"]).sum()),
                 multi_label_share_pct=round(100 * s.is_multi_label.mean(), 1),
                 first_seen=str(s.date.min().date()), last_seen=str(s.date.max().date()),
                 top_co_occurring=co)
    ex = example_rows(code)
    KB["categories"][code] = dict(code=code, name=NAMES.get(code, code), definition=k["definition"],
        historical_examples=ex, affected_assets=k["assets"], impact=k["impact"],
        detection=k["detection"], prevention=k["prevention"], corrective_controls=k["corrective"],
        mitigation=k["mitigation"], framework_refs_indicative=k["refs"], archive_statistics=stats)
    rows.append(dict(code=code, name=NAMES.get(code, code), n_incidents=stats["n_incidents"],
        confirmed_harm_pct=stats["confirmed_harm_rate_pct"], high_or_critical=stats["high_or_critical"],
        definition=k["definition"], example_incident_ids="; ".join(e["incident_id"] for e in ex),
        affected_assets="; ".join(k["assets"]), impact=k["impact"], detection="; ".join(k["detection"]),
        prevention="; ".join(k["prevention"]), corrective="; ".join(k["corrective"]),
        mitigation="; ".join(k["mitigation"])))

# %% Verification: every referenced incident exists and carries the label
ids = set(df.incident_id)
for code, c in KB["categories"].items():
    for e in c["historical_examples"]:
        assert e["incident_id"] in ids and code in e["labels"], (code, e["incident_id"])
    assert len(c["historical_examples"]) >= 3
print("OK: all incident references verified against the dataset")

# %% Save: JSON KB, CSV, Markdown table, reference list
(KB_DIR / "attack_taxonomy_kb.json").write_text(json.dumps(KB, indent=2, ensure_ascii=False), encoding="utf-8")
tab = pd.DataFrame(rows); tab.to_csv(OUT / "taxonomy_table.csv", index=False)
pd.DataFrame([dict(code=c, **{k2: (";".join(v) if isinstance(v, list) else v) for k2, v in e.items()})
              for c, d in KB["categories"].items() for e in d["historical_examples"]]
             ).to_csv(OUT / "incident_references.csv", index=False)
md = ["# Task 04: Attack taxonomy summary", "", "Counts are archive records, not real-world rates. Multi-label: totals exceed 395.", "",
      "| Code | Name | Incidents | Confirmed harm | High/Critical | Example incident IDs |", "|---|---|---|---|---|---|"]
for r in rows:
    md.append(f"| {r['code']} | {r['name']} | {r['n_incidents']} | {r['confirmed_harm_pct']}% | {r['high_or_critical']} | {r['example_incident_ids'].split('; ')[0]}, {r['example_incident_ids'].split('; ')[1]} |")
for code, c in KB["categories"].items():
    st = c["archive_statistics"]
    md += ["", f"## {code}: {c['name']}", f"**Definition.** {c['definition']}", "",
           f"**Archive stats.** {st['n_incidents']} incidents ({st['share_of_archive_pct']}%), confirmed harm {st['confirmed_harm']} ({st['confirmed_harm_rate_pct']}%), "
           f"high/critical {st['high_or_critical']}, often co-labelled with {', '.join(f'{a} ({b})' for a, b in st['top_co_occurring'].items())}.", "",
           "**Historical examples**"] + [f"- `{e['incident_id']}` ({e['date']}, {e['severity']}): {e['title']}" for e in c["historical_examples"]]
    for lab, key in [("Affected assets","affected_assets"),("Detection","detection"),("Prevention","prevention"),("Corrective controls","corrective_controls"),("Mitigation","mitigation")]:
        md += ["", f"**{lab}**"] + [f"- {x}" for x in c[key]]
    md += ["", f"**Impact.** {c['impact']}", "", f"**Framework refs (indicative).** {'; '.join(c['framework_refs_indicative'])}"]
(OUT / "taxonomy_table.md").write_text("\n".join(md), encoding="utf-8")

# %% Agent-facing helper (used later by Task 09/10/11)
def get_category(code: str, fields=None) -> dict:
    """Return the knowledge-base entry for an attack code (e.g. 'IPI'). Read-only."""
    kb = json.loads((KB_DIR / "attack_taxonomy_kb.json").read_text(encoding="utf-8"))["categories"]
    code = code.strip().upper()
    if code not in kb: raise KeyError(f"unknown attack code {code!r}; valid: {sorted(kb)}")
    return kb[code] if not fields else {f: kb[code][f] for f in fields}

print(tab[["code", "name", "n_incidents", "confirmed_harm_pct", "high_or_critical"]].to_string(index=False))
print(get_category("ROGUE", ["name", "prevention"]))
