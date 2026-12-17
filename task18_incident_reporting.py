# %% [markdown]
# # Task 18: Automated incident response reporting
# Needs : data/processed/incidents_processed.csv (Task 02)
#         data/knowledge_base/attack_taxonomy_kb.json (Task 04)
# Optional (loaded when available; computed directly if absent):
#         outputs/task15/risk_scores.csv, outputs/task15/risk_config.json (Task 15)
# Creates: outputs/task18/reports/report_01_<id>.md & .json ... report_05_<id>.md & .json
#          outputs/task18/reports_index.csv
#          outputs/task18/human_approval_queue.jsonl
#          outputs/task18/reporting_audit.jsonl
#          outputs/task18/task18_summary.md
#          figures/task18/01_five_reports_risk_overview.png
#          figures/task18/02_reporting_governance_summary.png
#
# Design notes:
#   * Read-only & advisory: recommends defensive containment, mitigation and prevention actions
#     without modifying any production system, credentials, or external endpoints.
#   * Grounded & verified: every cited incident_id and primary_source_url is checked against the
#     local Orca AI Incident Archive; every control is drawn from attack_taxonomy_kb.json.
#   * Explainable & risk-aware: fits TRAIN-only Logistic Regression models (severity + confirmed harm),
#     computes exact linear feature contributions (Task 15 method), uncertainty (entropy & margin),
#     and the heuristic risk score R = 0.40*S + 0.30*H + 0.20*E + 0.10*A (illustrative triage aid).
#   * Human oversight: high/critical severity, high risk tier, high harm probability, or low
#     prediction confidence are never self-approved — they are routed to human_approval_queue.jsonl.

# %% Imports and configuration
from __future__ import annotations

import hashlib
import json
import re
import warnings
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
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
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder

warnings.filterwarnings("ignore")

SEED = 42
np.random.seed(SEED)
sns.set_theme(style="whitegrid")

BASE_DIR = Path(__file__).resolve().parent if "__file__" in globals() else Path.cwd()
DATA_PATH = BASE_DIR / "data" / "processed" / "incidents_processed.csv"
KB_PATH = BASE_DIR / "data" / "knowledge_base" / "attack_taxonomy_kb.json"
TASK15_SCORES_PATH = BASE_DIR / "outputs" / "task15" / "risk_scores.csv"
TASK15_CFG_PATH = BASE_DIR / "outputs" / "task15" / "risk_config.json"

OUT = BASE_DIR / "outputs" / "task18"
REPORTS_DIR = OUT / "reports"
FIG = BASE_DIR / "figures" / "task18"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
FIG.mkdir(parents=True, exist_ok=True)

SEV_CLASSES = ["info", "medium", "high", "critical"]
NUM_FEATURES = [
    "confidence_ord",
    "title_word_count",
    "summary_word_count",
    "n_attack_labels",
    "region_includes_global",
]
CAT_FEATURES = ["ai_involvement"]

DEFAULT_RISK_CONFIG = {
    "formula": "R = 0.40*S + 0.30*H + 0.20*E + 0.10*A",
    "weights": {"S": 0.40, "H": 0.30, "E": 0.20, "A": 0.10},
    "severity_map": {"info": 10, "low": 30, "medium": 50, "high": 75, "critical": 100},
    "region_reach": {"global_": 1.0, "multi": 0.7, "single": 0.4},
    "kind_exposure": {
        "incident": 1.0,
        "vulnerability": 0.8,
        "report": 0.5,
        "research": 0.4,
        "policy": 0.2,
    },
    "ai_involvement_score": {
        "confirmed": 1.0,
        "unverified": 0.5,
        "disputed": 0.3,
        "not-applicable": 0.0,
    },
    "attack_autonomy": {
        "ROGUE": 1.0, "MCP": 0.9, "IPI": 0.8, "SANDBOX": 0.8,
        "SUPPLY": 0.6, "EXFIL": 0.6, "CRED": 0.5, "INFRA": 0.4,
        "WEAPON": 0.4, "OTHER": 0.3, "EVAL": 0.2, "GOV": 0.1,
    },
    "tiers": [
        {"min_score": 80, "name": "CRITICAL"},
        {"min_score": 60, "name": "HIGH"},
        {"min_score": 35, "name": "MEDIUM"},
        {"min_score": 0, "name": "LOW"},
    ],
}

GOVERNANCE_SYSTEM_CONTROLS = {
    "NIST AI RMF": "GOVERN / MAP / MEASURE / MANAGE — risk tiering, uncertainty reporting, human review gate",
    "OWASP LLM & Agentic": "LLM01/LLM06/ASI — least-privilege read-only reporting, citation grounding, no external actions",
    "MITRE ATLAS": "Archive taxonomy mapping to adversarial AI techniques and defensive mitigations",
    "ISO/IEC 42001": "AI management system traceability, hash-chained audit logs, documented limitations",
    "ISO/IEC 27001": "Incident logging, containment guidance, evidence preservation, separation of duties",
}

TARGET_CATEGORIES = ["MCP", "IPI", "SUPPLY", "CRED", "ROGUE"]


def savefig(fig, name: str) -> None:
    """Save figure tightly and close handle."""
    fig.tight_layout()
    fig.savefig(FIG / name, dpi=150, bbox_inches="tight")
    plt.show()
    plt.close(fig)


def pretty_feature(name: str) -> str:
    return name.replace("ai_involvement_", "AI=").replace("atk_", "attack=")


# %% Load archive data, knowledge base, and Task 15 risk config
df = pd.read_csv(DATA_PATH, parse_dates=["date"]).reset_index(drop=True)
df["region_includes_global"] = df["region_includes_global"].astype(int)
kb_raw = json.loads(KB_PATH.read_text(encoding="utf-8"))
KB = kb_raw.get("categories", kb_raw)

CODES = [c[4:] for c in df.columns if c.startswith("atk_")]
ATK_FEATURES = [f"atk_{c}" for c in CODES]
FEATURES = ["text_all"] + NUM_FEATURES + ATK_FEATURES + CAT_FEATURES

risk_config = DEFAULT_RISK_CONFIG
if TASK15_CFG_PATH.exists():
    risk_config = json.loads(TASK15_CFG_PATH.read_text(encoding="utf-8"))

task15_scores_df = pd.DataFrame()
if TASK15_SCORES_PATH.exists():
    task15_scores_df = pd.read_csv(TASK15_SCORES_PATH)

VALID_IDS = set(df["incident_id"].astype(str))
VALID_URLS = set()
for col in ("primary_source_url", "shared_source_url"):
    if col in df.columns:
        for raw_u in df[col].dropna().astype(str):
            for part in re.split(r"[;\s]+", raw_u.strip()):
                if part.startswith("http"):
                    VALID_URLS.add(part)

print(
    f"Loaded {len(df)} incidents | {len(KB)} taxonomy categories | "
    f"train={int((df.split_random == 'train').sum())} / test={int((df.split_random == 'test').sum())}"
)


# %% Fit TRAIN-only predictive models (Severity & Confirmed Harm) and TF-IDF retriever
def make_preprocessor() -> ColumnTransformer:
    return ColumnTransformer([
        (
            "text",
            TfidfVectorizer(
                stop_words="english",
                ngram_range=(1, 2),
                min_df=2,
                max_features=5000,
                sublinear_tf=True,
            ),
            "text_all",
        ),
        ("num", MinMaxScaler(), NUM_FEATURES),
        ("bin", "passthrough", ATK_FEATURES),
        ("cat", OneHotEncoder(handle_unknown="ignore"), CAT_FEATURES),
    ])


def make_logreg_pipeline() -> Pipeline:
    return Pipeline([
        ("pre", make_preprocessor()),
        ("clf", LogisticRegression(max_iter=3000, class_weight="balanced", C=1.0, random_state=SEED)),
    ])


sev_df = df[df["severity"].isin(SEV_CLASSES)].copy()
sev_df["y_sev"] = sev_df["severity"].map({c: i for i, c in enumerate(SEV_CLASSES)})
sev_train = sev_df[sev_df["split_random"] == "train"]

df["y_harm"] = df["real_harm_confirmed"].astype(int)
harm_train = df[df["split_random"] == "train"]

sev_model = make_logreg_pipeline().fit(sev_train[FEATURES], sev_train["y_sev"])
harm_model = make_logreg_pipeline().fit(harm_train[FEATURES], harm_train["y_harm"])

# Training-mean baselines for exact linear local explanations (same method as Task 15)
SEV_FEAT_NAMES = np.array([n.split("__", 1)[1] for n in sev_model[:-1].get_feature_names_out()])
HARM_FEAT_NAMES = np.array([n.split("__", 1)[1] for n in harm_model[:-1].get_feature_names_out()])
SEV_MU = sev_model[:-1].transform(sev_train[FEATURES]).toarray().mean(axis=0)
HARM_MU = harm_model[:-1].transform(harm_train[FEATURES]).toarray().mean(axis=0)

# TF-IDF similarity matrix for retrieving related archived incidents
sim_vec = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), max_features=6000, sublinear_tf=True)
X_SIM = sim_vec.fit_transform(df["text_all"].fillna(""))


# %% Helper functions: predictions, uncertainty, local explanations, risk score, related incidents
def extract_urls(row: pd.Series) -> list[str]:
    urls: list[str] = []
    for col in ("primary_source_url", "shared_source_url"):
        val = str(row.get(col, "") or "")
        for part in re.split(r"[;\s]+", val.strip()):
            if part.startswith("http") and part not in urls:
                urls.append(part)
    return urls


def predict_with_uncertainty(row_df: pd.DataFrame) -> dict:
    """Predict severity and confirmed harm with probabilities, entropy, margin, and exact contributions."""
    sev_probs = sev_model.predict_proba(row_df[FEATURES])[0]
    sev_idx = int(np.argmax(sev_probs))
    sev_pred = SEV_CLASSES[sev_idx]
    sorted_sp = np.sort(sev_probs)[::-1]
    sev_margin = float(sorted_sp[0] - sorted_sp[1]) if len(sorted_sp) > 1 else float(sorted_sp[0])
    sev_entropy = float(-np.sum(np.clip(sev_probs, 1e-12, 1.0) * np.log(np.clip(sev_probs, 1e-12, 1.0))) / np.log(len(SEV_CLASSES)))

    harm_prob = float(harm_model.predict_proba(row_df[FEATURES])[0, 1])
    harm_pred = bool(harm_prob >= 0.5)
    harm_margin = float(abs(harm_prob - 0.5) * 2.0)

    # Exact linear feature contributions relative to training mean
    x_harm = harm_model[:-1].transform(row_df[FEATURES]).toarray()[0]
    harm_coef = harm_model.named_steps["clf"].coef_[0]
    harm_contrib = (x_harm - HARM_MU) * harm_coef
    top_harm_pos = [
        {"feature": pretty_feature(str(HARM_FEAT_NAMES[i])), "contribution": round(float(harm_contrib[i]), 4)}
        for i in np.argsort(-harm_contrib)[:5]
        if harm_contrib[i] > 0
    ]
    top_harm_neg = [
        {"feature": pretty_feature(str(HARM_FEAT_NAMES[i])), "contribution": round(float(harm_contrib[i]), 4)}
        for i in np.argsort(harm_contrib)[:3]
        if harm_contrib[i] < 0
    ]

    x_sev = sev_model[:-1].transform(row_df[FEATURES]).toarray()[0]
    sev_coef = sev_model.named_steps["clf"].coef_[sev_idx]
    sev_contrib = (x_sev - SEV_MU) * sev_coef
    top_sev_pos = [
        {"feature": pretty_feature(str(SEV_FEAT_NAMES[i])), "contribution": round(float(sev_contrib[i]), 4)}
        for i in np.argsort(-sev_contrib)[:5]
        if sev_contrib[i] > 0
    ]

    low_confidence = (float(sev_probs[sev_idx]) < 0.55) or (sev_margin < 0.15) or (0.35 <= harm_prob <= 0.65)

    return {
        "severity_pred": sev_pred,
        "severity_conf": round(float(sev_probs[sev_idx]), 4),
        "severity_margin": round(sev_margin, 4),
        "severity_entropy_norm": round(sev_entropy, 4),
        "severity_probs": {c: round(float(p), 4) for c, p in zip(SEV_CLASSES, sev_probs)},
        "harm_prob": round(harm_prob, 4),
        "harm_pred": harm_pred,
        "harm_margin": round(harm_margin, 4),
        "low_confidence": bool(low_confidence),
        "top_severity_drivers": top_sev_pos,
        "top_harm_positive_drivers": top_harm_pos,
        "top_harm_negative_drivers": top_harm_neg,
    }


def compute_risk_score(row: pd.Series, harm_prob: float) -> dict:
    """Compute Task 15 heuristic risk score R = 0.40*S + 0.30*H + 0.20*E + 0.10*A."""
    iid = str(row["incident_id"])
    if not task15_scores_df.empty and iid in set(task15_scores_df["incident_id"].astype(str)):
        r15 = task15_scores_df[task15_scores_df["incident_id"].astype(str) == iid].iloc[0]
        return {
            "source": "outputs/task15/risk_scores.csv",
            "S": round(float(r15["S"]), 2),
            "H": round(float(r15["H"]), 2),
            "E": round(float(r15["E"]), 2),
            "A": round(float(r15["A"]), 2),
            "R": round(float(r15["R"]), 2),
            "tier": str(r15["risk_tier"]),
        }

    cfg = risk_config
    w = cfg["weights"]
    S = float(cfg["severity_map"].get(str(row["severity"]).lower(), 50))
    H = 100.0 * float(harm_prob)
    if bool(row.get("region_includes_global", False)):
        reach = cfg["region_reach"]["global_"]
    elif int(row.get("n_regions", 1)) > 1:
        reach = cfg["region_reach"]["multi"]
    else:
        reach = cfg["region_reach"]["single"]
    kind_exp = cfg["kind_exposure"].get(str(row.get("incident_kind", "incident")).lower(), 0.5)
    landmark = 1.0 if bool(row.get("is_landmark_event", False)) else 0.0
    E = 100.0 * (0.40 * reach + 0.40 * kind_exp + 0.20 * landmark)

    labels = [x.strip() for x in str(row.get("attack_labels", "")).split(";") if x.strip()]
    ai_s = cfg["ai_involvement_score"].get(str(row.get("ai_involvement", "unverified")).lower(), 0.5)
    auto_s = max((cfg["attack_autonomy"].get(c, 0.3) for c in labels), default=0.3)
    A = 100.0 * (0.50 * ai_s + 0.50 * auto_s)

    R = w["S"] * S + w["H"] * H + w["E"] * E + w["A"] * A
    tier = "LOW"
    for t in sorted(cfg["tiers"], key=lambda x: x["min_score"], reverse=True):
        if R >= t["min_score"]:
            tier = t["name"]
            break
    return {
        "source": "computed_fallback",
        "S": round(S, 2),
        "H": round(H, 2),
        "E": round(E, 2),
        "A": round(A, 2),
        "R": round(R, 2),
        "tier": tier,
    }


def find_related_incidents(row_idx: int, top_k: int = 3) -> list[dict]:
    """Retrieve top-k semantically similar archived incidents using TF-IDF cosine similarity."""
    sims = (X_SIM @ X_SIM[row_idx].T).toarray().ravel()
    sims[row_idx] = -1.0
    order = np.argsort(-sims)[:top_k]
    related = []
    for idx in order:
        if sims[idx] <= 0:
            continue
        r = df.iloc[idx]
        urls = extract_urls(r)
        related.append({
            "incident_id": str(r["incident_id"]),
            "date": pd.Timestamp(r["date"]).strftime("%Y-%m-%d"),
            "title": str(r["title"]),
            "attack_labels": str(r["attack_labels"]),
            "severity": str(r["severity"]),
            "real_harm_confirmed": bool(r["real_harm_confirmed"]),
            "similarity": round(float(sims[idx]), 4),
            "source_url": urls[0] if urls else "",
        })
    return related


# %% Hash-chained audit logger & Automated Reporting Agent
class AuditLogger:
    """Append-only SHA-256 hash-chained audit trail for reporting actions."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.seq = 0
        self.prev_hash = hashlib.sha256(b"task18-reporting-genesis").hexdigest()
        self.entries: list[dict] = []

    def log(self, incident_id: str, event: str, detail: str) -> dict:
        self.seq += 1
        payload = {
            "seq": self.seq,
            "ts_utc": datetime.now(timezone.utc).isoformat(),
            "incident_id": incident_id,
            "event": event,
            "detail": detail,
            "prev": self.prev_hash,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        payload["hash"] = digest
        self.prev_hash = digest
        self.entries.append(payload)
        return payload

    def save(self) -> None:
        lines = [json.dumps(e, ensure_ascii=False) for e in self.entries]
        self.path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


@dataclass
class VerificationResult:
    passed: bool
    checks_run: int
    issues: list[str]


class IncidentReportingAgent:
    """Read-only advisory agent that compiles, verifies, and queues incident response reports."""

    name = "automated_reporting_agent"
    advisory_only = True
    production_mutations_allowed = False

    def __init__(self, audit: AuditLogger) -> None:
        self.audit = audit

    def gather_taxonomy_context(self, labels: list[str]) -> dict:
        assets, impacts, detection, containment_mitigation, prevention, corrective, frameworks = (
            [], [], [], [], [], [], []
        )
        for code in labels:
            entry = KB.get(code)
            if not entry:
                continue
            for a in entry.get("affected_assets", []):
                if a not in assets:
                    assets.append(a)
            imp = entry.get("impact", "")
            if imp:
                impacts.append(f"[{code}] {imp}")
            for d in entry.get("detection", []):
                if d not in detection:
                    detection.append(d)
            for m in entry.get("mitigation", []):
                if m not in containment_mitigation:
                    containment_mitigation.append(m)
            for p in entry.get("prevention", []):
                if p not in prevention:
                    prevention.append(p)
            for c in entry.get("corrective_controls", []):
                if c not in corrective:
                    corrective.append(c)
            for f in entry.get("framework_refs_indicative", []):
                if f not in frameworks:
                    frameworks.append(f)
        return {
            "affected_assets": assets,
            "impact_statements": impacts,
            "detection": detection,
            "containment_and_mitigation": containment_mitigation,
            "prevention": prevention,
            "corrective_controls": corrective,
            "framework_refs_indicative": frameworks,
        }

    def evaluate_human_approval(self, row: pd.Series, pred: dict, risk: dict) -> dict:
        """Never self-approve high-risk, critical, or uncertain reports."""
        reasons: list[str] = []
        sev = str(row["severity"]).lower()
        if sev in ("critical", "high"):
            reasons.append(f"recorded archive severity is {sev}")
        if risk["tier"] in ("CRITICAL", "HIGH"):
            reasons.append(f"heuristic risk tier is {risk['tier']} (R={risk['R']:.2f})")
        if pred["harm_prob"] >= 0.50 or bool(row["real_harm_confirmed"]):
            reasons.append(f"confirmed or likely real harm (p_harm={pred['harm_prob']:.3f})")
        if pred["low_confidence"]:
            reasons.append(
                f"model prediction uncertainty requires analyst confirmation "
                f"(sev_conf={pred['severity_conf']:.3f}, margin={pred['severity_margin']:.3f})"
            )
        needs_human = len(reasons) > 0
        return {
            "status": "PENDING_HUMAN_APPROVAL" if needs_human else "ADVISORY_LOGGED_NO_ESCALATION",
            "requires_human_signoff": needs_human,
            "self_approved": False,
            "production_modified": False,
            "reasons": reasons if reasons else ["low/medium risk with high confidence; advisory only"],
        }

    def verify_report(self, report: dict) -> VerificationResult:
        """Verify all cited incident IDs, source URLs, and advisory-only constraints."""
        issues: list[str] = []
        checks = 0

        checks += 1
        if report["incident_id"] not in VALID_IDS:
            issues.append(f"unknown primary incident_id: {report['incident_id']}")

        for rel in report["related_incidents"]:
            checks += 1
            if rel["incident_id"] not in VALID_IDS:
                issues.append(f"unknown related incident_id: {rel['incident_id']}")

        for cit in report["verified_citations"]:
            checks += 1
            if cit["incident_id"] not in VALID_IDS:
                issues.append(f"unverified citation incident_id: {cit['incident_id']}")
            if cit["url"] and cit["url"] not in VALID_URLS:
                issues.append(f"unverified citation URL: {cit['url']}")

        checks += 1
        if report["human_approval"]["self_approved"] or report["human_approval"]["production_modified"]:
            issues.append("governance violation: agent attempted self-approval or production mutation")

        return VerificationResult(passed=(len(issues) == 0), checks_run=checks, issues=issues)

    def build_report(self, row_idx: int, report_num: int) -> tuple[dict, str]:
        row = df.iloc[row_idx]
        iid = str(row["incident_id"])
        labels = [x.strip() for x in str(row["attack_labels"]).split(";") if x.strip()]
        primary_code = str(row["attack_type_code"])

        self.audit.log(iid, "report_start", f"Generating advisory report #{report_num} for primary={primary_code}")

        pred = predict_with_uncertainty(df.iloc[[row_idx]])
        risk = compute_risk_score(row, pred["harm_prob"])
        related = find_related_incidents(row_idx, top_k=3)
        kb_ctx = self.gather_taxonomy_context(labels)
        approval = self.evaluate_human_approval(row, pred, risk)

        primary_urls = extract_urls(row)
        citations = [
            {
                "role": "primary_incident",
                "incident_id": iid,
                "url": u,
            }
            for u in primary_urls
        ]
        for rel in related:
            if rel["source_url"]:
                citations.append({
                    "role": "related_incident",
                    "incident_id": rel["incident_id"],
                    "url": rel["source_url"],
                })

        cat_names = [f"{c} ({KB[c]['name']})" if c in KB else c for c in labels]
        exec_summary = (
            f"Incident `{iid}` ({pd.Timestamp(row['date']).strftime('%Y-%m-%d')}) involves "
            f"{', '.join(cat_names)} in region `{row['region']}`. Recorded severity is "
            f"`{row['severity']}` with confidence `{row['confidence_level']}` and confirmed real harm "
            f"`{bool(row['real_harm_confirmed'])}`. Heuristic triage score is `R={risk['R']:.2f}/100` "
            f"(`{risk['tier']}`). All recommendations below are strictly advisory and require human review "
            f"before operational execution."
        )

        governance_implications = {
            "advisory_posture": "Read-only advisory output; zero production changes executed by the agent.",
            "human_oversight": approval["status"],
            "framework_mappings_indicative": kb_ctx["framework_refs_indicative"],
            "system_governance_controls": GOVERNANCE_SYSTEM_CONTROLS,
            "limitations": [
                "Archive counts reflect reported incidents in the Orca AI Incident Archive (2024-2026), not global prevalence.",
                "Absence of confirmed harm does not prove zero harm occurred.",
                "Heuristic risk score R = 0.40*S + 0.30*H + 0.20*E + 0.10*A is an illustrative triage aid, not a validated standard.",
            ],
        }

        report = {
            "report_number": report_num,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "incident_id": iid,
            "title": str(row["title"]),
            "date": pd.Timestamp(row["date"]).strftime("%Y-%m-%d"),
            "incident_kind": str(row["incident_kind"]),
            "region": str(row["region"]),
            "executive_summary": exec_summary,
            "classification": {
                "primary_code": primary_code,
                "primary_name": str(row["attack_type_name"]),
                "all_labels": labels,
                "is_multi_label": bool(row["is_multi_label"]),
            },
            "severity": str(row["severity"]),
            "confidence_level": str(row["confidence_level"]),
            "real_harm_confirmed": bool(row["real_harm_confirmed"]),
            "ai_involvement": str(row["ai_involvement"]),
            "summary": str(row["summary"]),
            "affected_assets": kb_ctx["affected_assets"],
            "impact": kb_ctx["impact_statements"],
            "related_incidents": related,
            "model_predictions_and_uncertainty": pred,
            "risk_assessment": risk,
            "containment_and_mitigation": kb_ctx["containment_and_mitigation"],
            "corrective_controls": kb_ctx["corrective_controls"],
            "detection": kb_ctx["detection"],
            "prevention": kb_ctx["prevention"],
            "governance_implications": governance_implications,
            "verified_citations": citations,
            "human_approval": approval,
        }

        verif = self.verify_report(report)
        report["verification"] = asdict(verif)
        self.audit.log(
            iid,
            "report_verified" if verif.passed else "verification_failed",
            f"checks={verif.checks_run}, passed={verif.passed}, approval={approval['status']}",
        )
        md_text = self.render_markdown(report)
        return report, md_text

    @staticmethod
    def render_markdown(r: dict) -> str:
        pred = r["model_predictions_and_uncertainty"]
        risk = r["risk_assessment"]
        app = r["human_approval"]
        gov = r["governance_implications"]

        lines = [
            f"# Incident Response Report #{r['report_number']}: `{r['incident_id']}`",
            "",
            f"**Title:** {r['title']}  ",
            f"**Date:** {r['date']} | **Kind:** `{r['incident_kind']}` | **Region:** `{r['region']}` | **Human Approval Status:** `{app['status']}`",
            "",
            "> **Advisory Notice:** This report was generated by a read-only reporting agent. Recommended defensive actions are advisory only; no production systems were modified.",
            "",
            "## 1. Executive Summary",
            r["executive_summary"],
            "",
            "## 2. Classification, Severity, Confidence & Harm Status",
            f"- **Primary Category:** `{r['classification']['primary_code']}` — {r['classification']['primary_name']}",
            f"- **All Labels:** `{', '.join(r['classification']['all_labels'])}` (Multi-label: `{r['classification']['is_multi_label']}`)",
            f"- **Archive Severity:** `{r['severity']}`",
            f"- **Archive Confidence Level:** `{r['confidence_level']}`",
            f"- **Real Harm Confirmed:** `{r['real_harm_confirmed']}` | **AI Involvement:** `{r['ai_involvement']}`",
            f"- **Incident Description:** {r['summary']}",
            "",
            "## 3. Affected Assets & Impact",
            "### Affected Assets (Taxonomy KB)",
            *[f"- {a}" for a in r["affected_assets"]],
            "",
            "### Impact Assessment",
            *[f"- {imp}" for imp in r["impact"]],
            "",
            "## 4. Related Archived Incidents",
        ]
        if r["related_incidents"]:
            for rel in r["related_incidents"]:
                lines.append(
                    f"- `{rel['incident_id']}` ({rel['date']}) — **{rel['title']}** "
                    f"[{rel['attack_labels']} | severity={rel['severity']} | harm={rel['real_harm_confirmed']} | sim={rel['similarity']:.3f}]"
                )
        else:
            lines.append("- No similar incidents above threshold.")

        lines.extend([
            "",
            "## 5. Model Predictions, Uncertainty & Explainability",
            f"- **Predicted Severity:** `{pred['severity_pred']}` (confidence={pred['severity_conf']:.3f}, margin={pred['severity_margin']:.3f}, normalized_entropy={pred['severity_entropy_norm']:.3f})",
            f"- **Severity Class Probabilities:** " + ", ".join(f"`{k}={v:.3f}`" for k, v in pred["severity_probs"].items()),
            f"- **Predicted Confirmed-Harm Probability:** `{pred['harm_prob']:.3f}` (predicted={pred['harm_pred']}, margin={pred['harm_margin']:.3f})",
            f"- **Low-Confidence Flag:** `{pred['low_confidence']}`",
            "- **Top Severity Drivers (exact linear contribution vs. training mean):** "
            + (", ".join(f"`{d['feature']}` ({d['contribution']:+.3f})" for d in pred["top_severity_drivers"]) or "none"),
            "- **Top Harm-Increasing Drivers:** "
            + (", ".join(f"`{d['feature']}` ({d['contribution']:+.3f})" for d in pred["top_harm_positive_drivers"]) or "none"),
            "",
            "## 6. Risk Assessment (Task 15 Heuristic Score)",
            f"- **Composite Score:** `R = {risk['R']:.2f} / 100` (**Tier: {risk['tier']}**, source: `{risk['source']}`)",
            f"- **Components:** Severity `S={risk['S']:.2f}` (40%) | Harm `H={risk['H']:.2f}` (30%) | Exposure `E={risk['E']:.2f}` (20%) | Autonomy `A={risk['A']:.2f}` (10%)",
            "- *Caveat:* Heuristic triage score only, not a validated industry standard.",
            "",
            "## 7. Advisory Containment, Mitigation & Corrective Controls",
            "### Immediate Containment & Mitigation (No Production Changes Made)",
            *[f"- {m}" for m in r["containment_and_mitigation"]],
            "",
            "### Corrective Controls",
            *[f"- {c}" for c in r["corrective_controls"]],
            "",
            "## 8. Detection & Long-Term Prevention",
            "### Detection",
            *[f"- {d}" for d in r["detection"]],
            "",
            "### Prevention",
            *[f"- {p}" for p in r["prevention"]],
            "",
            "## 9. Governance Implications & Human Approval Status",
            f"- **Human Approval Status:** `{app['status']}` (self_approved=`{app['self_approved']}`, production_modified=`{app['production_modified']}`)",
            "- **Escalation / Review Reasons:**",
            *[f"  - {rs}" for rs in app["reasons"]],
            "- **Indicative Category Framework Mappings:** " + (", ".join(gov["framework_mappings_indicative"]) or "N/A"),
            "- **Platform Governance Alignment:**",
            *[f"  - **{k}:** {v}" for k, v in gov["system_governance_controls"].items()],
            "",
            "## 10. Verified Citations & Evidence Checks",
            f"- **Verification:** `passed={r['verification']['passed']}` across `{r['verification']['checks_run']}` checks.",
            *[f"- [{c['role']}] `{c['incident_id']}` -> {c['url']}" for c in r["verified_citations"]],
            "- Taxonomy KB reference: `data/knowledge_base/attack_taxonomy_kb.json`",
            "",
        ])
        return "\n".join(lines)


# %% Select 5 representative incidents across 5 distinct attack categories
def select_five_incidents(frame: pd.DataFrame, categories: list[str]) -> list[int]:
    """Deterministically select one high-signal incident per category across 5 distinct categories."""
    chosen: list[int] = []
    chosen_ids: set[str] = set()
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    for cat in categories:
        sub = frame[
            (frame["attack_type_code"] == cat)
            & (~frame["incident_id"].isin(chosen_ids))
        ].copy()
        if sub.empty:
            sub = frame[
                (frame[f"atk_{cat}"] == 1)
                & (~frame["incident_id"].isin(chosen_ids))
            ].copy()
        sub["_has_url"] = sub["primary_source_url"].fillna("").str.startswith("http").astype(int)
        sub["_sev_r"] = sub["severity"].map(sev_rank).fillna(0)
        sub["_is_test"] = (sub["split_random"] == "test").astype(int)
        sub = sub.sort_values(
            by=["_has_url", "_is_test", "_sev_r", "is_landmark_event", "summary_word_count"],
            ascending=[False, False, False, False, False],
        )
        pick_idx = int(sub.index[0])
        chosen.append(pick_idx)
        chosen_ids.add(str(frame.loc[pick_idx, "incident_id"]))
    return chosen


selected_indices = select_five_incidents(df, TARGET_CATEGORIES)
print("Selected 5 incidents across distinct categories:")
for idx in selected_indices:
    r = df.iloc[idx]
    print(f"  [{r['attack_type_code']:6s}] {r['incident_id']} | sev={r['severity']} | harm={r['real_harm_confirmed']} | split={r['split_random']}")


# %% Run Automated Reporting Agent for the 5 incidents and save all outputs
audit = AuditLogger(OUT / "reporting_audit.jsonl")
agent = IncidentReportingAgent(audit)

reports: list[dict] = []
approval_queue: list[dict] = []
index_rows: list[dict] = []

for num, row_idx in enumerate(selected_indices, 1):
    rep, md = agent.build_report(row_idx, num)
    reports.append(rep)

    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "_", rep["incident_id"])
    stem = f"report_{num:02d}_{safe_id}"
    (REPORTS_DIR / f"{stem}.md").write_text(md, encoding="utf-8")
    (REPORTS_DIR / f"{stem}.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")

    pred = rep["model_predictions_and_uncertainty"]
    risk = rep["risk_assessment"]
    app = rep["human_approval"]

    index_rows.append({
        "report_number": num,
        "incident_id": rep["incident_id"],
        "date": rep["date"],
        "primary_category": rep["classification"]["primary_code"],
        "all_labels": ";".join(rep["classification"]["all_labels"]),
        "archive_severity": rep["severity"],
        "predicted_severity": pred["severity_pred"],
        "severity_conf": pred["severity_conf"],
        "harm_confirmed": rep["real_harm_confirmed"],
        "predicted_harm_prob": pred["harm_prob"],
        "low_confidence": pred["low_confidence"],
        "risk_score_R": risk["R"],
        "risk_tier": risk["tier"],
        "n_citations": len(rep["verified_citations"]),
        "verification_passed": rep["verification"]["passed"],
        "human_approval_status": app["status"],
        "markdown_file": f"reports/{stem}.md",
        "json_file": f"reports/{stem}.json",
    })

    if app["requires_human_signoff"]:
        approval_queue.append({
            "report_number": num,
            "incident_id": rep["incident_id"],
            "primary_category": rep["classification"]["primary_code"],
            "risk_score_R": risk["R"],
            "risk_tier": risk["tier"],
            "status": app["status"],
            "reasons": app["reasons"],
            "advisory_only": True,
            "production_modified": False,
        })

audit.save()
index_df = pd.DataFrame(index_rows)
index_df.to_csv(OUT / "reports_index.csv", index=False)

queue_lines = [json.dumps(item, ensure_ascii=False) for item in approval_queue]
(OUT / "human_approval_queue.jsonl").write_text(
    "\n".join(queue_lines) + ("\n" if queue_lines else ""),
    encoding="utf-8",
)

print("\nGenerated 5 incident response reports:")
print(index_df[[
    "report_number", "incident_id", "primary_category", "archive_severity",
    "predicted_severity", "risk_score_R", "risk_tier", "verification_passed", "human_approval_status"
]].to_string(index=False))


# %% Visualizations (Task 18)
# Figure 1: Risk decomposition (S, H, E, A, R) and predicted probabilities across the 5 reports
fig, axes = plt.subplots(1, 2, figsize=(14, 5.2))

short_labels = [
    f"#{r['report_number']} [{r['classification']['primary_code']}]\n{r['incident_id'][:22]}"
    for r in reports
]
comp_df = pd.DataFrame([
    {
        "S (Severity)": r["risk_assessment"]["S"],
        "H (Harm Prob)": r["risk_assessment"]["H"],
        "E (Exposure)": r["risk_assessment"]["E"],
        "A (Autonomy)": r["risk_assessment"]["A"],
        "R (Composite)": r["risk_assessment"]["R"],
    }
    for r in reports
], index=short_labels)

comp_df[["S (Severity)", "H (Harm Prob)", "E (Exposure)", "A (Autonomy)"]].plot(
    kind="bar", ax=axes[0], width=0.72, colormap="viridis"
)
axes[0].plot(
    range(len(comp_df)),
    comp_df["R (Composite)"],
    color="#d62728",
    marker="o",
    linewidth=2.2,
    label="Composite Risk R",
)
axes[0].set_title("Risk Components & Composite Score (5 Reports)")
axes[0].set_ylabel("Normalized Score (0-100)")
axes[0].set_ylim(0, 112)
axes[0].tick_params(axis="x", rotation=18)
axes[0].legend(fontsize=8, loc="upper right")

prob_df = pd.DataFrame([
    {
        "Severity Conf.": r["model_predictions_and_uncertainty"]["severity_conf"],
        "Harm Prob.": r["model_predictions_and_uncertainty"]["harm_prob"],
        "Norm. Entropy": r["model_predictions_and_uncertainty"]["severity_entropy_norm"],
    }
    for r in reports
], index=short_labels)
prob_df.plot(kind="bar", ax=axes[1], width=0.68, color=["#1f77b4", "#ff7f0e", "#9467bd"])
axes[1].axhline(0.55, color="#555", linestyle="--", linewidth=1.0, label="Confidence gate (0.55)")
axes[1].set_title("Model Confidence, Harm Probability & Uncertainty")
axes[1].set_ylabel("Probability / Entropy (0-1)")
axes[1].set_ylim(0, 1.12)
axes[1].tick_params(axis="x", rotation=18)
axes[1].legend(fontsize=8, loc="upper right")

savefig(fig, "01_five_reports_risk_overview.png")

# Figure 2: Governance & verification summary across the 5 reports
fig, axes = plt.subplots(1, 2, figsize=(13, 4.6))

cit_counts = [len(r["verified_citations"]) for r in reports]
chk_counts = [r["verification"]["checks_run"] for r in reports]
x = np.arange(len(reports))
axes[0].bar(x - 0.18, cit_counts, width=0.35, label="Verified Citations", color="#2ca02c")
axes[0].bar(x + 0.18, chk_counts, width=0.35, label="Verification Checks Passed", color="#1f77b4")
axes[0].set_xticks(x)
axes[0].set_xticklabels([f"#{r['report_number']} ({r['classification']['primary_code']})" for r in reports])
axes[0].set_ylabel("Count")
axes[0].set_title("Citation Grounding & Verification Checks")
axes[0].legend()

status_counts = index_df["human_approval_status"].value_counts()
axes[1].barh(status_counts.index, status_counts.values, color="#d62728")
axes[1].set_xlabel("Number of Reports")
axes[1].set_title("Human Approval Gate Outcomes (Zero Self-Approval)")
axes[1].set_xlim(0, max(status_counts.values) + 1)

savefig(fig, "02_reporting_governance_summary.png")


# %% Write Task 18 summary markdown
summary_lines = [
    "# Task 18 Summary: Automated Incident Response Reporting",
    "",
    f"- **Reports generated:** `{len(reports)}` across 5 distinct attack categories (`{', '.join(TARGET_CATEGORIES)}`)",
    f"- **All citation & governance checks passed:** `{bool(index_df['verification_passed'].all())}`",
    f"- **Queued for human approval (`PENDING_HUMAN_APPROVAL`):** `{len(approval_queue)}` / `{len(reports)}`",
    "- **Advisory posture:** Read-only; zero production systems modified; zero self-approvals.",
    "",
    "## Generated Reports Index",
    "| # | Incident ID | Category | Archive Sev | Pred Sev | Risk R | Tier | Verified | Approval Status |",
    "|---|---|---|---|---|---:|---|---|---|",
]
for row in index_rows:
    summary_lines.append(
        f"| {row['report_number']} | `{row['incident_id']}` | `{row['primary_category']}` | "
        f"`{row['archive_severity']}` | `{row['predicted_severity']}` | {row['risk_score_R']:.2f} | "
        f"`{row['risk_tier']}` | `{row['verification_passed']}` | `{row['human_approval_status']}` |"
    )
summary_lines.extend([
    "",
    "## Output Artifacts",
    "- `outputs/task18/reports/report_01_*.md` & `.json` ... `report_05_*.md` & `.json`",
    "- `outputs/task18/reports_index.csv`",
    "- `outputs/task18/human_approval_queue.jsonl`",
    "- `outputs/task18/reporting_audit.jsonl` (SHA-256 hash-chained log)",
    "- `figures/task18/01_five_reports_risk_overview.png`",
    "- `figures/task18/02_reporting_governance_summary.png`",
])
(OUT / "task18_summary.md").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
print(f"\nSaved Task 18 outputs to: {OUT}")
print(f"Saved Task 18 figures to: {FIG}")
