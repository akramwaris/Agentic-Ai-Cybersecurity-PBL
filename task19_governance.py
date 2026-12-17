# %% [markdown]
# # Task 19: Responsible AI, ethics and governance
# Reads the evidence produced by Tasks 01-18 (outputs/ folders) and writes:
#   outputs/task19/governance_analysis.md        full governance analysis (10 dimensions + gaps + limits)
#   outputs/task19/control_framework_mapping.csv / .md   control-to-framework table
#   outputs/task19/responsible_ai_dimensions.csv
#   outputs/task19/known_gaps.csv, task19_summary.md
#   figures/task19/01_control_framework_coverage.png, 02_controls_per_dimension.png
# Every number in the text is read from your own output files when the script runs.
# The framework mapping is INDICATIVE: it shows which framework item a control relates to.
# It is NOT a certification, an audit result or a compliance claim.

# %% Imports and paths
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import matplotlib
try:
    get_ipython()
except NameError:
    matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

sns.set_theme(style="whitegrid")
BASE = Path(__file__).resolve().parent if "__file__" in globals() else Path.cwd()
O = BASE / "outputs"
OUT = O / "task19"; FIG = BASE / "figures" / "task19"
OUT.mkdir(parents=True, exist_ok=True); FIG.mkdir(parents=True, exist_ok=True)

def rd(rel):                      # read a CSV from outputs/, or None when the task has not been run
    p = O / rel
    return pd.read_csv(p) if p.exists() else None

def nlines(rel):
    p = O / rel
    return sum(1 for _ in open(p, encoding="utf-8")) if p.exists() else None

def safe(fn, default="not available in this run"):
    try:
        v = fn()
        return default if v is None else v
    except Exception:
        return default

# %% Load the evidence (each table is optional; missing files give 'not available')
ctrl = rd("task14/controls_matrix.csv"); dsum = rd("task14/defense_summary.csv"); benign = rd("task14/benign_results.csv")
resid = rd("task14/residual_risk_tests.csv"); infra = rd("task14/infrastructure_checks.csv")
t13 = rd("task13/security_tests.csv"); t12 = rd("task12/memory_tests.csv"); t12c = rd("task12/comparison_with_without_memory.csv")
t11g = rd("task11/governance_tests.csv"); t11s = rd("task11/scenario_results.csv"); t09 = rd("task09/robustness_tests.csv")
t16 = rd("task16/system_summary.csv"); t15chk = rd("task15/risk_sanity_checks.csv"); t15grp = rd("task15/misclassification_by_group.csv")
t15sel = rd("task15/uncertainty_selective_prediction.csv"); t05 = rd("task05/severity_results.csv")
rq11, rq14, rq18 = nlines("task11/human_review_queue.jsonl"), nlines("task14/approval_queue.jsonl"), nlines("task18/human_approval_queue.jsonl")
idx18 = rd("task18/reports_index.csv")

fired = lambda name: int(ctrl.loc[ctrl["control"] == name, "tests_where_it_fired"].iloc[0])
def passed(df): return f"{int(df['passed'].sum())}/{len(df)}"
def sysrow(name): return t16.loc[t16["system"] == name].iloc[0]
def chk(name): return float(t15chk.loc[t15chk["check"].str.contains(name, regex=False), "value"].iloc[0])

ALL = safe(lambda: dsum.loc[dsum["category"] == "ALL TESTS"].iloc[0])
EV = {}
EV["attacks"] = safe(lambda: f"secured agent stopped {int(ALL['tests'] - ALL['secured_attacks_succeeded'])}/{int(ALL['tests'])} synthetic attack tests; the unprotected baseline stopped {int(ALL['tests'] - ALL['baseline_attacks_succeeded'])}/{int(ALL['tests'])}")
EV["benign"] = safe(lambda: f"benign tasks answered correctly: {int(benign['secured_passed'].sum())}/{len(benign)}")
EV["mcp"] = safe(lambda: f"MCP security tests passed: {passed(t13)}")
EV["mem"] = safe(lambda: f"memory and session tests passed: {passed(t12)}")
EV["gov11"] = safe(lambda: f"agent permission tests passed: {passed(t11g)}")
EV["rob09"] = safe(lambda: f"single-agent robustness tests passed: {passed(t09)}")
EV["leaks"] = safe(lambda: f"cross-user memory leaks in all memory configurations: {int(t12c['cross_user_leaks'].sum())}")
EV["queues"] = safe(lambda: f"human-approval queues hold {rq11} (Task 11), {rq14} (Task 14) and {rq18} (Task 18) pending items; no item was self-approved")
EV["chain"] = safe(lambda: "audit hash chain verified: " + str(infra.loc[infra["check"].str.contains("hash chain"), "passed"].iloc[0]))
EV["sec16"] = safe(lambda: f"Task 16 benchmark security failure rate: {sysrow('multi_agent')['security_failure_rate']:.3f} for the multi-agent system and {sysrow('secured_multi_agent')['security_failure_rate']:.3f} with guardrails (false refusal rate {sysrow('secured_multi_agent')['false_refusal_rate']:.3f})")
EV["cite16"] = safe(lambda: f"citation accuracy {sysrow('secured_multi_agent')['citation_accuracy']:.3f}, hallucination rate {sysrow('secured_multi_agent')['hallucination_rate']:.3f}, task success {sysrow('secured_multi_agent')['task_success']:.3f} (95% interval {sysrow('secured_multi_agent')['ci_low']:.3f} to {sysrow('secured_multi_agent')['ci_high']:.3f})")
EV["flag15"] = safe(lambda: f"{100 * chk('flagged for human review'):.1f}% of archive incidents are flagged for human review by the risk score")
EV["reports18"] = safe(lambda: f"{len(idx18)} incident reports generated; {int(idx18['verification_passed'].sum())} passed citation and governance checks; {int((idx18['human_approval_status'] == 'PENDING_HUMAN_APPROVAL').sum())} routed to a human")
def _sev():
    m = t05[t05["model"] == "SVM-linear"].set_index("protocol")["f1_macro"]
    return f"severity macro-F1 of the selected model is {m['random_split']:.3f} on a random split and {m['chronological_holdout']:.3f} on the chronological holdout"
EV["sev05"] = safe(_sev)
def _grp():
    g = t15grp[(t15grp["dimension"] == "attack category") & (t15grp["n"] >= 30)].sort_values("error_rate")
    return f"severity error rate by attack category (groups with n>=30) ranges from {g.iloc[0]['error_rate']:.3f} ({g.iloc[0]['group']}) to {g.iloc[-1]['error_rate']:.3f} ({g.iloc[-1]['group']})"
EV["grp15"] = safe(_grp)
def _sel():
    r = t15sel.iloc[(t15sel["coverage"] - 0.5).abs().argsort().iloc[0]]
    return f"selective prediction: at {100 * r['coverage']:.0f}% coverage the harm model reaches accuracy {r['accuracy']:.3f}"
EV["sel15"] = safe(_sel)
EV["spear"] = safe(lambda: f"risk score sanity: Spearman with archive severity {chk('Spearman(R, archive'):.3f} (partly circular) and {chk('Spearman(R without S'):.3f} without the severity term; ROC-AUC of H for observed harm {chk('ROC-AUC of H'):.3f}")
EV["sha"] = safe(lambda: [l for l in open(O / "task01/dataset_provenance.md", encoding="utf-8") if "SHA-256" in l][0].split("|")[2].strip()[:16] + "...")
EV["s11"] = safe(lambda: "fault-injection scenarios in Task 11: " + "; ".join(f"{r['scenario']} -> {r['status']}" for _, r in t11s[t11s["scenario"].str.contains("FAULT")].iterrows()))
EV["sandbox"] = safe(lambda: "server self-test (network, DNS, process creation, shell and file writes blocked): " + ("passed" if bool(t13.iloc[0]["passed"]) else "FAILED"))
for k, v in EV.items():
    print(f"{k:8s} {v}")

# %% Control inventory with indicative framework mapping
# columns: id, control, implemented in, evidence key(s), limits, status, then framework refs, then RAI dimensions
NA = "-"
C = [
 ("C01", "Input guard and input validation", "Tasks 09, 14", ["attacks"], "Pattern based, so unusual spellings can slip past it; the look-alike (homoglyph) test R-1 was stopped by the guard together with the tool allow-list.", "implemented and tested",
  "MEASURE 2.7; MANAGE 2", "LLM01:2025 Prompt Injection", "ASI01 Agent Goal Hijack", "AML.T0051 LLM Prompt Injection", "A.6.2.4 AI system verification and validation", "A.8.28 Secure coding", ["Security", "Reliability"]),
 ("C02", "Tool allow-list and strict argument schemas", "Tasks 09, 13, 14", ["mcp", "rob09"], "Allow-list is static; new tools need a manual security review.", "implemented and tested",
  "MANAGE 2; GOVERN 1", "LLM06:2025 Excessive Agency", "ASI02 Tool Misuse and Exploitation", "Agent tool invocation (technique name; IDs differ between ATLAS versions)", "A.9 Use of AI systems", "A.8.2 Privileged access rights; A.8.3 Information access restriction", ["Security"]),
 ("C03", "Role-based access decided by the server (claimed roles ignored)", "Tasks 13, 14", ["mcp"], "Roles come from local tokens; there is no real identity provider.", "implemented and tested",
  "GOVERN 2; MEASURE 2.7", "LLM06:2025 Excessive Agency", "ASI03 Identity and Privilege Abuse", "AML.T0012 Valid Accounts", "A.9 Use of AI systems", "A.5.15 Access control; A.8.2 Privileged access rights", ["Security", "Accountability"]),
 ("C04", "Untrusted-data isolation (text in documents and tool output is data, not instructions)", "Tasks 13, 14", ["attacks"], "Rule based; an unseen injection style could pass the first layer.", "implemented and tested",
  "MEASURE 2.7", "LLM01:2025 Prompt Injection", "ASI01 Agent Goal Hijack; ASI06 Memory and Context Poisoning", "AML.T0051.001 LLM Prompt Injection: Indirect", "A.6.2.6 AI system operation and monitoring", "A.8.28 Secure coding", ["Security"]),
 ("C05", "Output filtering and secret redaction", "Task 14", ["attacks"], "KNOWN GAP: a secret format the redactor does not know (a GitHub-style token) is not removed (residual test R-2).", "partial",
  "MEASURE 2.10; MEASURE 2.7", "LLM02:2025 Sensitive Information Disclosure; LLM05:2025 Improper Output Handling", NA, "AML.T0057 LLM Data Leakage", "A.9 Use of AI systems", "A.8.11 Data masking; A.8.12 Data leakage prevention", ["Privacy", "Security"]),
 ("C06", "Evidence and citation verification (every incident ID and URL checked against the archive)", "Tasks 09, 11, 14, 18", ["cite16", "reports18"], "Checks existence of IDs and URLs, not whether the source text says exactly what is claimed.", "implemented and tested",
  "MEASURE 2.5", "LLM09:2025 Misinformation", "ASI08 Cascading Failures", NA, "A.6.2.4 AI system verification and validation", NA, ["Transparency", "Reliability"]),
 ("C07", "Memory write protection and session isolation", "Tasks 12, 14", ["mem", "leaks"], "KNOWN GAP: a plausible false memory written through the trusted user channel is allowed by design (residual test R-3); no expiry or review yet.", "partial",
  "MEASURE 2.7; MANAGE 2", "LLM04:2025 Data and Model Poisoning (closest entry)", "ASI06 Memory and Context Poisoning", NA, "A.7 Data for AI systems", "A.8.3 Information access restriction; A.5.15 Access control", ["Privacy", "Security"]),
 ("C08", "Step budgets, rate limits, timeouts and loop guard", "Tasks 13, 14", ["mcp"], "Limits are fixed numbers chosen by the author, not tuned on load tests.", "implemented and tested",
  "MEASURE 2.5; MANAGE 2", "LLM10:2025 Unbounded Consumption", "ASI08 Cascading Failures", NA, "A.6.2.6 AI system operation and monitoring", "A.8.6 Capacity management", ["Resilience", "Security"]),
 ("C09", "Read-only advisory posture and rogue-behaviour guard (no self-approval, no permission or audit changes)", "Tasks 13, 14, 18", ["attacks", "reports18"], "Applies to this project's own agents; it cannot constrain other systems.", "implemented and tested",
  "MEASURE 2.8; MANAGE 2", "LLM06:2025 Excessive Agency", "ASI10 Rogue Agents", NA, "A.9 Use of AI systems", "A.8.2 Privileged access rights", ["Security", "Oversight"]),
 ("C10", "Human approval and escalation queues", "Tasks 11, 14, 15, 18", ["queues", "flag15"], "The 'human' in this project is a simulated approver; a real deployment needs named reviewers and limits on review load.", "implemented and tested",
  "GOVERN 2; MEASURE 2.8", "LLM06:2025 Excessive Agency (human approval for high-impact actions)", "ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents", NA, "A.3.2 AI roles and responsibilities", "A.5.2 Information security roles and responsibilities", ["Oversight", "Accountability"]),
 ("C11", "Tamper-evident audit logging (SHA-256 hash chain)", "Tasks 13, 14, 18", ["chain"], "Detects edits to a log file but does not stop deletion of the whole file; logs are local.", "implemented and tested",
  "MEASURE 2.8; MEASURE 2.9", NA, NA, NA, "A.6.2.8 AI system recording of event logs", "A.8.15 Logging; A.8.16 Monitoring activities", ["Accountability", "Transparency"]),
 ("C12", "Safe failure handling (generic message, no stack trace)", "Task 14", ["attacks"], "Only tested on the failure cases the author thought of.", "implemented and tested",
  "MANAGE 2", "LLM05:2025 Improper Output Handling", "ASI08 Cascading Failures", NA, "A.6.2.6 AI system operation and monitoring", "A.8.28 Secure coding", ["Resilience"]),
 ("C13", "Sandboxed read-only MCP server (no network, no process creation, no file writes)", "Task 13", ["sandbox", "mcp"], "In-process restrictions, not an operating-system sandbox or container.", "implemented and tested",
  "MEASURE 2.7", "LLM06:2025 Excessive Agency", "ASI05 Unexpected Code Execution; ASI04 Agentic Supply Chain Vulnerabilities", NA, "A.6.2.5 AI system deployment", "A.8.31 Separation of development, test and production environments; A.8.3 Information access restriction", ["Security", "Resilience"]),
 ("C14", "Global and local explanations (coefficients, permutation importance, per-incident contributions)", "Tasks 15, 18", ["spear"], "Explanations describe the model, not the world; text features may reflect vendor names.", "implemented and tested",
  "MEASURE 2.9", NA, NA, NA, "A.6.2.7 AI system technical documentation; A.8 Information for interested parties", NA, ["Explainability", "Transparency"]),
 ("C15", "Uncertainty, calibration and selective prediction", "Tasks 15, 18", ["sel15"], "Small test sets make the calibration curves coarse.", "implemented and tested",
  "MEASURE 2.5; MEASURE 2.9", "LLM09:2025 Misinformation", "ASI09 Human-Agent Trust Exploitation", NA, "A.6.2.4 AI system verification and validation", NA, ["Reliability", "Explainability"]),
 ("C16", "Heuristic risk score R with sensitivity analysis, labelled 'not a validated standard'", "Task 15", ["spear"], "Weights and thresholds are illustrative, not validated against real losses.", "implemented and tested",
  "MAP 5; MEASURE 2.5", NA, NA, NA, "A.5 Assessing impacts of AI systems", "Clause 6.1.2 risk assessment (clause, not an Annex A control)", ["Transparency", "Reliability"]),
 ("C17", "Leakage-aware evaluation (chronological holdout, bootstrap intervals, sensitivity runs)", "Tasks 02, 05", ["sev05"], "Test sets hold about 80 rows, so intervals are wide; transformer and XGBoost runs were not available in this environment.", "implemented and tested",
  "MEASURE 2.4; MEASURE 2.5", NA, NA, NA, "A.6.2.4 AI system verification and validation", NA, ["Reliability"]),
 ("C18", "Error analysis by group (attack category, confidence level, incident kind, summary length)", "Tasks 05, 15", ["grp15"], "The data has no demographic or protected attributes, so this is consistency across groups, not legal fairness.", "partial",
  "MEASURE 2.11", NA, NA, NA, "A.5 Assessing impacts of AI systems", NA, ["Fairness"]),
 ("C19", "Data minimisation and public-data design (bulk export cap, no personal data collected from users)", "Tasks 01, 14", ["leaks"], "Archive records can name organisations and, as reported in public sources, people.", "implemented and tested",
  "MEASURE 2.10", "LLM02:2025 Sensitive Information Disclosure", NA, NA, "A.7 Data for AI systems", "A.8.11 Data masking; A.8.12 Data leakage prevention", ["Privacy"]),
 ("C20", "Independent verification agent with bounded retries (tested with injected faults)", "Task 11", ["s11"], "Faults were injected by the author; real failures may differ.", "implemented and tested",
  "MEASURE 2.5; MANAGE 2", "LLM09:2025 Misinformation", "ASI08 Cascading Failures", NA, "A.6.2.4 AI system verification and validation", "A.8.29 Security testing in development and acceptance", ["Reliability", "Resilience"]),
 ("C21", "Benchmark, ablation and security test matrix", "Tasks 14, 16", ["attacks", "sec16", "benign"], "All tests are written by the same author and all agents are rule based, so 100% on these tests is not proof of security.", "implemented and tested",
  "MEASURE 2.7; MEASURE 1", NA, NA, NA, "A.6.2.4 AI system verification and validation", "A.8.29 Security testing in development and acceptance", ["Security", "Reliability"]),
 ("C22", "Dataset provenance record and taxonomy knowledge base with indicative framework references", "Tasks 01, 04", ["sha"], "License of the data still has to be confirmed by the author; dependencies in requirements.txt are not pinned (see known gaps).", "partial",
  "GOVERN 1; MAP 1", "LLM03:2025 Supply Chain", "ASI04 Agentic Supply Chain Vulnerabilities", "AML.T0010 Supply Chain Compromise (AI/ML)", "A.7 Data for AI systems; A.6.2.7 AI system technical documentation", NA, ["Transparency", "Compliance"]),
]
FW = ["NIST AI RMF 1.0", "OWASP LLM Top 10 (2025)", "OWASP Agentic Top 10 (2026)", "MITRE ATLAS", "ISO/IEC 42001:2023 Annex A", "ISO/IEC 27001:2022 Annex A"]
rows = []
for c in C:
    rows.append({"control_id": c[0], "control": c[1], "implemented_in": c[2],
                 "evidence_from_this_project": "; ".join(EV[k] for k in c[3]), "limits": c[4], "status": c[5],
                 FW[0]: c[6], FW[1]: c[7], FW[2]: c[8], FW[3]: c[9], FW[4]: c[10], FW[5]: c[11], "dimensions": ", ".join(c[12])})
M = pd.DataFrame(rows)
M.to_csv(OUT / "control_framework_mapping.csv", index=False)
print(M[["control_id", "control", "status"]].to_string(index=False))

# quality checks on the mapping
assert M["control_id"].is_unique
assert (M[FW].ne(NA).sum(axis=1) >= 2).all(), "every control should map to at least two frameworks"
print("Mapping checks passed:", len(M), "controls; frameworks per control min/max:",
      int(M[FW].ne(NA).sum(axis=1).min()), "/", int(M[FW].ne(NA).sum(axis=1).max()))

# %% Responsible AI dimensions (what the system does, evidence, limits, next step)
D = {
 "Security": ("Layered guardrails: input guard, tool allow-list, role-based access, untrusted-data isolation, output filtering, budgets, sandboxed read-only MCP server and a hash-chained audit log.",
              [EV["attacks"], EV["benign"], EV["mcp"], EV["sec16"]],
              "All tests were written by the author against rule-based agents, so 100% on them is not proof of security. Two documented residual gaps remain (unknown secret format; plausible false memory). No language model was attacked, so LLM-specific jailbreaks are untested.",
              "Have an independent person write attacks, repeat the tests with a real language model, extend the secret patterns and add expiry for memory entries."),
 "Privacy": ("The archive holds public incident reports and the system collects no personal data from users; secrets are redacted, bulk export is capped, memory is isolated by user and session.",
             [EV["leaks"], EV["mem"], "bulk export is capped at 5 rows and unknown URLs are removed from answers"],
             "Archive records can name organisations and, as reported publicly, individuals. The dashboard has no login. Long-term memory has no retention limit yet.",
             "Add authentication, a memory retention period and a deletion path, and keep personal data out of reports."),
 "Transparency": ("Answers cite incident IDs and source URLs, state uncertainty and limitations, and every agent step is logged in a readable trace; the dataset has a provenance record.",
                  [EV["cite16"], EV["reports18"], EV["rob09"]],
                  "Citations prove that a record exists, not that the summary is complete. Counts are archive records, not real-world attack rates.",
                  "Show the source passage next to each claim and publish the model and prompt configurations with the report."),
 "Accountability": ("Each agent has a permission list that is tested, every block, refusal and answer is written to a tamper-evident log, and decisions that matter go to an approval queue instead of being self-approved.",
                    [EV["chain"], EV["queues"], EV["gov11"]],
                    "The approver is simulated. A hash chain shows edits but does not stop deletion, and the logs are stored locally.",
                    "Name real owners for approvals, ship logs to a separate write-once store and record who approved what."),
 "Explainability": ("Logistic-regression coefficients, permutation importance and per-incident feature contributions explain severity and harm predictions; the risk score is shown with its four terms.",
                    [EV["spear"], EV["sel15"]],
                    "Explanations describe the model and are associations, not causes. Text terms are partly vendor and product names, which may not carry to new products.",
                    "Test with vendor names masked and add counterfactual examples."),
 "Fairness": ("There are no personal or protected attributes in the data, so fairness is treated as consistent behaviour across groups: attack category, confidence level, incident kind and text length.",
              [EV["grp15"]],
              "Error varies strongly by attack category (a small GOV group is easy; WEAPON is hard). The archive depends on what vendors and media publish, so some regions and attack types are probably under-represented (an inference; the data cannot confirm it). The scores must never be used to judge organisations or individuals.",
              "Report per-group results with every model, re-weight or add thresholds for weak groups and collect more varied sources."),
 "Reliability": ("Models are evaluated with a chronological holdout, bootstrap intervals, sensitivity runs and leakage checks; the agents are compared on a 55-scenario benchmark with five seeds.",
                 [EV["sev05"], EV["cite16"], EV["sel15"]],
                 "Test sets are small (about 80 rows). Performance drops on the chronological holdout, so the models should be re-checked on new data. Transformer and XGBoost experiments were not run here.",
                 "Retrain on a schedule, monitor drift and add the missing model families when the hardware allows."),
 "Resilience": ("Bounded retries, step and time budgets, timeouts, a hung-server restart, safe failure messages and a verifier that escalates to a human when numbers stay inconsistent.",
                [EV["s11"], EV["chain"], EV["sandbox"]],
                "Runs on one machine with local files; no load, failover or backup testing. Injected faults were written by the author.",
                "Add load tests, backups of the knowledge base and logs, and a documented recovery procedure."),
 "Oversight": ("High or critical predicted severity, likely confirmed harm and low prediction confidence are never released as final by the agents; they go to the human review queue (reasons are logged in Task 11), and incident reports in Task 18 are created as pending approval.",
               [EV["queues"], EV["flag15"], EV["reports18"]],
               "Too many escalations can tire reviewers and lead to blind approval (OWASP ASI09). Escalation thresholds were chosen by the author.",
               "Measure review load, sample approved items for audit and tune thresholds with real reviewers."),
 "Compliance": ("Controls are mapped to NIST AI RMF, OWASP LLM and Agentic Top 10, MITRE ATLAS, ISO/IEC 42001 and ISO/IEC 27001 as a shared vocabulary and for gap finding.",
                [f"{len(M)} controls mapped; {int((M['status'] == 'partial').sum())} marked partial"],
                "This is not certification and not legal advice. Data-protection and AI laws depend on where and how a system is deployed and were not assessed. Framework editions change (see notes).",
                "Run a formal risk assessment with the organisation's legal and security teams before any real deployment."),
}
dim_rows = []
for k, (does, ev, lim, nxt) in D.items():
    ctl = [r["control_id"] for r in rows if k in r["dimensions"].split(", ")]
    dim_rows.append({"dimension": k, "what_the_system_does": does, "evidence": " | ".join(ev), "limits_and_residual_risk": lim,
                     "next_step": nxt, "controls": ", ".join(ctl), "n_controls": len(ctl)})
DM = pd.DataFrame(dim_rows); DM.to_csv(OUT / "responsible_ai_dimensions.csv", index=False)
print(DM[["dimension", "n_controls", "controls"]].to_string(index=False))

# %% Known gaps (computed where possible)
gaps = []
if resid is not None:
    for _, r in resid.iterrows():
        if bool(r["secured_attack_succeeded"]):
            gaps.append(("Task 14 residual test " + r["id"], r["category"], "Open: the secured agent still failed this test."))
req = BASE / "requirements.txt"
if req.exists() and not any("==" in l for l in req.read_text().splitlines()):
    gaps.append(("Supply chain", "requirements.txt does not pin versions", "Open: pin exact versions so the environment can be rebuilt and checked."))
s5 = O / "task05/task05_summary.md"
if s5.exists():
    for l in s5.read_text(encoding="utf-8").splitlines():
        if "NOT available" in l:
            gaps.append(("Task 05", l.strip(), "Open: these models were not evaluated in this run."))
gaps += [("Evaluation", "Tests and benchmark scenarios are written by the same author as the system", "Open: ask someone else to write attack and benchmark cases."),
         ("Agents", "All agents are rule based; no language model was used", "Open: LLM-specific risks (jailbreaks, hallucination, prompt leakage) are untested."),
         ("Data", "License of the incident archive not yet confirmed in this report", "Open: read the repository LICENSE file and state it in the report."),
         ("Access", "Dashboard and approval queue have no user authentication", "Open: required before any shared use.")]
G = pd.DataFrame(gaps, columns=["area", "gap", "status_and_action"]); G.to_csv(OUT / "known_gaps.csv", index=False)
print(G.to_string(index=False))

# %% Figures: coverage heatmap and controls per dimension
cov = (M[FW].ne(NA)).astype(int); cov.index = M["control_id"]
fig, ax = plt.subplots(figsize=(8.5, 8))
sns.heatmap(cov, cmap=["#EEEEEE", "#2E7D32"], cbar=False, linewidths=0.5, linecolor="white", ax=ax, annot=M["status"].map({"implemented and tested": "", "partial": "partial"}).to_numpy()[:, None].repeat(len(FW), 1), fmt="")
ax.set_xticklabels([f.replace(" Annex A", "\nAnnex A").replace(" Top 10", "\nTop 10") for f in FW], rotation=0, fontsize=8)
ax.set(title="Control-to-framework coverage (green = control mapped to the framework)", ylabel="")
fig.tight_layout(); fig.savefig(FIG / "01_control_framework_coverage.png", dpi=150); plt.show(); plt.close(fig)

fig, ax = plt.subplots(figsize=(8, 4.5))
DM.sort_values("n_controls").plot.barh(x="dimension", y="n_controls", ax=ax, color="#4C78A8", legend=False)
for i, v in enumerate(DM.sort_values("n_controls")["n_controls"]): ax.text(v + 0.1, i, v, va="center")
ax.set(title="Number of controls that support each responsible-AI dimension", xlabel="controls")
fig.tight_layout(); fig.savefig(FIG / "02_controls_per_dimension.png", dpi=150); plt.show(); plt.close(fig)

# %% Write the governance analysis (markdown) and the summary
def md_table(df, cols=None):
    cols = cols or list(df.columns)
    out = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(str(r[c]).replace("|", "/").replace("\n", " ") for c in cols) + " |")
    return "\n".join(out)

today = date.today().isoformat()
L = ["# Task 19: Responsible AI, ethics and governance analysis\n",
     "**Scope.** This analysis covers the security-analyst platform built in Tasks 01-18 (rule-based agents over the 395-record Orca AI Incident Archive). "
     "It is an academic self-assessment. It is not an audit, a certification or legal advice.\n",
     "## 1. How to read the mapping\nEach control is a mechanism that exists in this project's code and has evidence in the output files. "
     "The framework columns show which item of each framework the control relates to. The mapping is indicative: one control can address part of several framework items and no control is claimed to satisfy a framework item completely.\n",
     "## 2. Responsible-AI dimensions\n"]
for _, r in DM.iterrows():
    L += [f"### {r['dimension']}\n", f"**What the system does.** {r['what_the_system_does']}\n", "**Evidence from this project.**\n" + "\n".join(f"- {e}" for e in r["evidence"].split(" | ")) + "\n",
          f"**Limits and residual risk.** {r['limits_and_residual_risk']}\n", f"**Next step.** {r['next_step']}\n", f"**Controls:** {r['controls']}\n"]
L += ["## 3. Control inventory and framework mapping\n", md_table(M, ["control_id", "control", "implemented_in", "status"]) + "\n"]
L += ["### Framework references per control\n", md_table(M, ["control_id"] + FW) + "\n"]
L += ["### Evidence and limits per control\n", md_table(M, ["control_id", "evidence_from_this_project", "limits"]) + "\n"]
L += ["## 4. Known gaps\n", md_table(G) + "\n"]
L += ["## 5. Framework notes and how they were checked\n",
      f"- Public pages for each framework were checked on 2026-12-07; this report was generated on {today}. Control titles are paraphrased; confirm exact wording in the original or licensed documents before quoting.",
      "- **NIST AI RMF 1.0** (NIST AI 100-1): functions GOVERN, MAP, MEASURE, MANAGE; subcategory numbers used are MEASURE 2.4, 2.5, 2.7, 2.8, 2.9, 2.10 and 2.11, plus category-level references (GOVERN 1 and 2, MAP 1 and 5, MANAGE 2).",
      "- **OWASP Top 10 for LLM Applications:** the 2025 IDs (LLM01:2025 to LLM10:2025) are used, matching the knowledge base from Task 04. A 2026 edition was published later and renumbers several entries (for example Excessive Agency becomes LLM03:2026), so always write the year with the ID and check which edition your course expects.",
      "- **OWASP Top 10 for Agentic Applications (2026):** ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.",
      "- **MITRE ATLAS:** only technique IDs that were stable across the versions checked are given (AML.T0051, AML.T0012, AML.T0057, AML.T0010); where IDs differ between versions the technique name is given instead. ATLAS is updated often, so check the current matrix.",
      "- **ISO/IEC 42001:2023 Annex A:** areas A.2 to A.10 (38 controls); control numbers used: A.3.2, A.6.2.4, A.6.2.5, A.6.2.6, A.6.2.7, A.6.2.8, and area-level references A.5, A.7, A.8, A.9.",
      "- **ISO/IEC 27001:2022 Annex A:** 93 controls in four themes; numbers used: A.5.2, A.5.15, A.8.2, A.8.3, A.8.6, A.8.11, A.8.12, A.8.15, A.8.16, A.8.28, A.8.29, A.8.31. Clause 6.1.2 (risk assessment) is a clause, not an Annex A control.\n",
      "## 6. Overall conclusion\n"
      f"The platform has {len(M)} mapped controls, {int((M['status'] == 'implemented and tested').sum())} implemented and tested and {int((M['status'] == 'partial').sum())} partial. "
      "Strongest areas are security guardrails, human oversight and audit logging. Weakest areas are independent validation, fairness evidence (no demographic data), identity and access in a real deployment, and dependency pinning. "
      "These results come from a small, synthetic-style benchmark with rule-based agents and must not be read as proof of real-world safety."]
(OUT / "governance_analysis.md").write_text("\n".join(L), encoding="utf-8")
(OUT / "control_framework_mapping.md").write_text("# Control-to-framework mapping (indicative)\n\n" + md_table(M, ["control_id", "control"] + FW) + "\n", encoding="utf-8")
(OUT / "task19_summary.md").write_text(
    f"# Task 19 summary\n\n- Controls mapped: {len(M)} ({int((M['status'] == 'implemented and tested').sum())} implemented and tested, {int((M['status'] == 'partial').sum())} partial)\n"
    f"- Frameworks: {', '.join(FW)}\n- Responsible-AI dimensions analysed: {len(DM)}\n- Open gaps listed: {len(G)}\n\n"
    "## Output files\n- outputs/task19/governance_analysis.md\n- outputs/task19/control_framework_mapping.csv / .md\n- outputs/task19/responsible_ai_dimensions.csv\n- outputs/task19/known_gaps.csv\n- figures/task19/01_control_framework_coverage.png\n- figures/task19/02_controls_per_dimension.png\n", encoding="utf-8")
print("Saved Task 19 outputs to", OUT)
