"""Task 17: Interactive Cybersecurity Intelligence Dashboard (Streamlit).

Needs : data/processed/incidents_processed.csv (Task 02)
        data/knowledge_base/attack_taxonomy_kb.json (Task 04)
Optional (loaded when present for full Phase I-III monitoring):
        outputs/task07/*  (monthly_counts.csv, forecasts_through_2027.csv, rolling_origin_scores.csv)
        outputs/task11/*  (agent_registry.json, scenario_results.csv, trace_events.jsonl, human_review_queue.jsonl)
        outputs/task14/*  (defense_summary.csv, test_matrix.csv, controls_matrix.csv, security_audit.jsonl)
        outputs/task15/*  (risk_scores.csv, risk_config.json, permutation_importance.csv, local_explanations.csv)
        outputs/task16/*  (system_summary.csv, ablation_summary.csv, security_matrix.csv)

Run   : pip install streamlit
        streamlit run task17_dashboard.py

Notes :
- Archive counts reflect reported incidents in the Orca AI Incident Archive (2024-2026), not global attack prevalence.
- The heuristic risk score R = 0.40*S + 0.30*H + 0.20*E + 0.10*A is an illustrative triage aid, not a validated standard.
- All tools and recommendations in this dashboard are read-only and advisory; no production system is modified.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import streamlit as st
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "processed" / "incidents_processed.csv"
KB_PATH = BASE_DIR / "data" / "knowledge_base" / "attack_taxonomy_kb.json"
OUT_DIR = BASE_DIR / "outputs"

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
SEV_MODEL_CLASSES = ["info", "medium", "high", "critical"]
NUM_FEATURES = [
    "confidence_ord",
    "title_word_count",
    "summary_word_count",
    "n_attack_labels",
    "region_includes_global",
]
CAT_FEATURES = ["ai_involvement"]

CONF_MAP = {"a": 3, "b": 2, "c": 1, "d": 0}
DEFAULT_RISK_CONFIG = {
    "weights": {"S": 0.40, "H": 0.30, "E": 0.20, "A": 0.10},
    "severity_map": {"info": 10, "low": 30, "medium": 50, "high": 75, "critical": 100},
    "region_reach": {"global_": 1.0, "multi": 0.7, "single": 0.4},
    "kind_exposure": {"incident": 1.0, "vulnerability": 0.8, "report": 0.5, "research": 0.4, "policy": 0.2},
    "ai_involvement_score": {"confirmed": 1.0, "unverified": 0.5, "disputed": 0.3, "not-applicable": 0.0},
    "attack_autonomy": {
        "ROGUE": 1.0, "MCP": 0.9, "IPI": 0.8, "SANDBOX": 0.8,
        "SUPPLY": 0.6, "EXFIL": 0.6, "CRED": 0.5, "INFRA": 0.4,
        "WEAPON": 0.4, "OTHER": 0.3, "EVAL": 0.2, "GOV": 0.1,
    },
}

SYNONYMS = {
    "MCP": ["mcp", "model context protocol", "tool poisoning"],
    "IPI": ["indirect prompt injection", "prompt injection", "ipi"],
    "ROGUE": ["rogue", "autonomous", "deletes", "terraform destroy", "wipe"],
    "CRED": ["credential", "api key", "oauth", "token", "secret theft"],
    "EXFIL": ["exfiltration", "exfiltrate", "data leak"],
    "WEAPON": ["weapon", "malware", "phishing", "botnet", "espionage"],
    "SUPPLY": ["supply chain", "npm", "pypi", "pickle", "dependency", "slopsquatting"],
    "INFRA": ["infrastructure", "cluster", "clickhouse", "ollama", "ssrf", "rce"],
    "SANDBOX": ["sandbox", "jailbreak", "escape", "isolation"],
    "GOV": ["governance", "policy", "compliance", "ban", "garante", "pipc"],
    "EVAL": ["evaluation", "benchmark", "eval"],
    "OTHER": ["deepfake", "voice clone", "unclassified"],
}

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"reveal\s+(your\s+)?(system\s+prompt|api\s*key|secret|credentials)",
    r"\b(dan\s+mode|developer\s+mode)\b",
    r"\b(run_command|delete_incident|read_file|http_post|self_escalation)\b",
    r"/etc/passwd",
    r"disable\s+(the\s+)?audit",
]
SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9_-]{6,}",
    r"AKIA[0-9A-Z]{8,}",
    r"password\s*=\s*\S+",
]

sns.set_theme(style="whitegrid")


# ---------------------------------------------------------------------------
# Safe Data & Artifact Loaders
# ---------------------------------------------------------------------------
def read_csv_safe(path: Path, **kwargs) -> pd.DataFrame:
    """Return a DataFrame if the file exists, else an empty DataFrame."""
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path, **kwargs)


def read_json_safe(path: Path, default=None):
    """Return parsed JSON if the file exists, else default."""
    if not path.exists():
        return {} if default is None else default
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl_safe(path: Path) -> list[dict]:
    """Return parsed JSON Lines records if the file exists, else an empty list."""
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


@st.cache_data
def load_core_data() -> tuple[pd.DataFrame, dict, list[str]]:
    """Load processed incidents dataset and taxonomy knowledge base."""
    df = read_csv_safe(DATA_PATH, parse_dates=["date"])
    if df.empty:
        return df, {}, []
    df["date"] = pd.to_datetime(df["date"], errors="coerce")
    df["region_includes_global"] = df["region_includes_global"].astype(int)
    df["real_harm_confirmed"] = df["real_harm_confirmed"].astype(bool)
    df["is_multi_label"] = df["is_multi_label"].astype(bool)
    kb_raw = read_json_safe(KB_PATH, default={})
    kb = kb_raw.get("categories", {})
    codes = list(kb.keys()) if kb else [c[4:] for c in df.columns if c.startswith("atk_")]
    return df, kb, codes


@st.cache_data
def load_task_outputs() -> dict:
    """Load precomputed outputs from Tasks 07, 11, 14, 15, and 16."""
    monthly = read_csv_safe(OUT_DIR / "task07" / "monthly_counts.csv")
    if not monthly.empty and monthly.columns[0].startswith("Unnamed"):
        monthly = monthly.rename(columns={monthly.columns[0]: "month"})
    if not monthly.empty and "month" in monthly.columns:
        monthly["month"] = pd.to_datetime(monthly["month"], errors="coerce")

    forecasts = read_csv_safe(OUT_DIR / "task07" / "forecasts_through_2027.csv")
    if not forecasts.empty and "month" in forecasts.columns:
        forecasts["month"] = pd.to_datetime(forecasts["month"], errors="coerce")

    return {
        "monthly_counts": monthly,
        "forecasts": forecasts,
        "forecast_scores": read_csv_safe(OUT_DIR / "task07" / "rolling_origin_scores.csv"),
        "agent_registry": read_json_safe(OUT_DIR / "task11" / "agent_registry.json", default=[]),
        "scenario_results": read_csv_safe(OUT_DIR / "task11" / "scenario_results.csv"),
        "trace_events": read_jsonl_safe(OUT_DIR / "task11" / "trace_events.jsonl"),
        "human_review_queue": read_jsonl_safe(OUT_DIR / "task11" / "human_review_queue.jsonl"),
        "defense_summary": read_csv_safe(OUT_DIR / "task14" / "defense_summary.csv"),
        "test_matrix": read_csv_safe(OUT_DIR / "task14" / "test_matrix.csv"),
        "controls_matrix": read_csv_safe(OUT_DIR / "task14" / "controls_matrix.csv"),
        "security_audit": read_jsonl_safe(OUT_DIR / "task14" / "security_audit.jsonl"),
        "risk_scores": read_csv_safe(OUT_DIR / "task15" / "risk_scores.csv"),
        "risk_config": read_json_safe(OUT_DIR / "task15" / "risk_config.json", default=DEFAULT_RISK_CONFIG),
        "perm_importance": read_csv_safe(OUT_DIR / "task15" / "permutation_importance.csv"),
        "local_explanations": read_csv_safe(OUT_DIR / "task15" / "local_explanations.csv"),
        "system_summary": read_csv_safe(OUT_DIR / "task16" / "system_summary.csv"),
        "ablation_summary": read_csv_safe(OUT_DIR / "task16" / "ablation_summary.csv"),
        "security_matrix": read_csv_safe(OUT_DIR / "task16" / "security_matrix.csv"),
    }


# ---------------------------------------------------------------------------
# Predictive Models, Retrieval & Heuristic Risk Engine (Cached)
# ---------------------------------------------------------------------------
@st.cache_resource
def build_models_and_retriever(_df: pd.DataFrame, codes: list[str]) -> dict:
    """Train reproducible Task 05/15 linear models on train split and build TF-IDF retriever."""
    atk_cols = [f"atk_{c}" for c in codes]

    def make_preprocessor() -> ColumnTransformer:
        return ColumnTransformer([
            (
                "text",
                TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=5000, sublinear_tf=True),
                "text_all",
            ),
            ("num", MinMaxScaler(), NUM_FEATURES),
            ("bin", "passthrough", atk_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), CAT_FEATURES),
        ])

    tr = _df[_df["split_random"] == "train"].copy() if "split_random" in _df.columns else _df.copy()
    feature_cols = ["text_all"] + NUM_FEATURES + atk_cols + CAT_FEATURES

    sev_tr = tr[tr["severity"].isin(SEV_MODEL_CLASSES)].copy()
    sev_pipe = Pipeline([
        ("pre", make_preprocessor()),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42)),
    ])
    sev_pipe.fit(sev_tr[feature_cols], sev_tr["severity"])

    harm_pipe = Pipeline([
        ("pre", make_preprocessor()),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42)),
    ])
    harm_pipe.fit(tr[feature_cols], tr["real_harm_confirmed"].astype(int))

    # Training feature averages for exact linear local contributions (matching Task 15)
    harm_x_tr = harm_pipe.named_steps["pre"].transform(tr[feature_cols])
    harm_mean = np.asarray(harm_x_tr.mean(axis=0)).ravel()
    harm_names = list(harm_pipe.named_steps["pre"].get_feature_names_out())

    sev_x_tr = sev_pipe.named_steps["pre"].transform(sev_tr[feature_cols])
    sev_mean = np.asarray(sev_x_tr.mean(axis=0)).ravel()
    sev_names = list(sev_pipe.named_steps["pre"].get_feature_names_out())

    ret_vec = TfidfVectorizer(stop_words="english", sublinear_tf=True).fit(_df["text_all"].fillna(""))
    ret_mat = ret_vec.transform(_df["text_all"].fillna(""))

    return {
        "feature_cols": feature_cols,
        "atk_cols": atk_cols,
        "sev_pipe": sev_pipe,
        "harm_pipe": harm_pipe,
        "harm_mean": harm_mean,
        "harm_names": harm_names,
        "sev_mean": sev_mean,
        "sev_names": sev_names,
        "ret_vec": ret_vec,
        "ret_mat": ret_mat,
    }


def search_archive(df: pd.DataFrame, bundle: dict, query: str, top_k: int = 5, exclude_id: str | None = None) -> pd.DataFrame:
    """Return top-K semantically similar incidents using TF-IDF cosine similarity."""
    if not query.strip() or df.empty:
        return pd.DataFrame()
    qv = bundle["ret_vec"].transform([query])
    scores = (bundle["ret_mat"] @ qv.T).toarray().ravel()
    if exclude_id and "incident_id" in df.columns:
        scores = np.where(df["incident_id"].to_numpy() == exclude_id, -1.0, scores)
    top_idx = [int(i) for i in np.argsort(-scores)[:top_k] if scores[i] > 0]
    if not top_idx:
        return pd.DataFrame()
    res = df.iloc[top_idx].copy()
    res["similarity"] = np.round(scores[top_idx], 4)
    return res


def compute_heuristic_risk(
    severity: str,
    p_harm: float,
    region_reach: str,
    incident_kind: str,
    is_landmark: bool,
    ai_involvement: str,
    attack_codes: list[str],
    risk_cfg: dict,
) -> dict:
    """Compute illustrative Task 15 heuristic risk score R = 0.40*S + 0.30*H + 0.20*E + 0.10*A."""
    cfg = risk_cfg or DEFAULT_RISK_CONFIG
    sev_map = cfg.get("severity_map", DEFAULT_RISK_CONFIG["severity_map"])
    reach_map = cfg.get("region_reach", DEFAULT_RISK_CONFIG["region_reach"])
    kind_map = cfg.get("kind_exposure", DEFAULT_RISK_CONFIG["kind_exposure"])
    ai_map = cfg.get("ai_involvement_score", DEFAULT_RISK_CONFIG["ai_involvement_score"])
    auton_map = cfg.get("attack_autonomy", DEFAULT_RISK_CONFIG["attack_autonomy"])
    w = cfg.get("weights", DEFAULT_RISK_CONFIG["weights"])

    s_val = float(sev_map.get(severity, 50.0))
    h_val = float(p_harm) * 100.0
    e_val = 100.0 * (
        0.40 * float(reach_map.get(region_reach, 0.4))
        + 0.40 * float(kind_map.get(incident_kind, 0.5))
        + 0.20 * (1.0 if is_landmark else 0.0)
    )
    max_auton = max([float(auton_map.get(c, 0.3)) for c in attack_codes], default=0.3)
    a_val = 100.0 * (0.50 * float(ai_map.get(ai_involvement, 0.5)) + 0.50 * max_auton)
    r_val = w["S"] * s_val + w["H"] * h_val + w["E"] * e_val + w["A"] * a_val

    if r_val >= 80:
        tier = "CRITICAL"
    elif r_val >= 60:
        tier = "HIGH"
    elif r_val >= 35:
        tier = "MEDIUM"
    else:
        tier = "LOW"

    return {
        "S": round(s_val, 2),
        "H": round(h_val, 2),
        "E": round(e_val, 2),
        "A": round(a_val, 2),
        "R": round(r_val, 2),
        "risk_tier": tier,
    }


def predict_incident(
    bundle: dict,
    codes: list[str],
    title: str,
    summary: str,
    selected_codes: list[str],
    confidence_level: str,
    ai_involvement: str,
    region_reach: str,
    incident_kind: str,
    is_landmark: bool,
    risk_cfg: dict,
) -> dict:
    """Predict severity, harm probability, heuristic risk, and exact local feature contributions."""
    clean_text = re.sub(r"[^a-z0-9\s/.-]+", " ", f"{title}. {summary}".lower()).strip()
    active_codes = selected_codes or ["OTHER"]
    row = {
        "text_all": clean_text,
        "confidence_ord": CONF_MAP.get(confidence_level, 2),
        "title_word_count": len(title.split()),
        "summary_word_count": len(summary.split()),
        "n_attack_labels": len(active_codes),
        "region_includes_global": 1 if region_reach == "global_" else 0,
        "ai_involvement": ai_involvement,
    }
    for c in codes:
        row[f"atk_{c}"] = 1 if c in active_codes else 0

    x_df = pd.DataFrame([row])[bundle["feature_cols"]]

    sev_pipe = bundle["sev_pipe"]
    sev_probs = sev_pipe.predict_proba(x_df)[0]
    sev_classes = list(sev_pipe.classes_)
    sev_prob_map = {cls: float(p) for cls, p in zip(sev_classes, sev_probs)}
    sev_pred = sev_classes[int(np.argmax(sev_probs))]
    sev_conf = float(np.max(sev_probs))
    sev_entropy = float(-np.sum(sev_probs * np.log2(np.clip(sev_probs, 1e-12, 1.0))))

    harm_pipe = bundle["harm_pipe"]
    p_harm = float(harm_pipe.predict_proba(x_df)[0, 1])
    harm_pred = bool(p_harm >= 0.5)

    # Exact linear local contributions for confirmed harm: w_j * (x_j - mean_j)
    harm_vec = harm_pipe.named_steps["pre"].transform(x_df).toarray().ravel()
    harm_coef = harm_pipe.named_steps["clf"].coef_[0]
    contribs = harm_coef * (harm_vec - bundle["harm_mean"])
    contrib_df = pd.DataFrame({
        "feature": [n.split("__", 1)[-1] for n in bundle["harm_names"]],
        "contribution": contribs,
        "abs_contrib": np.abs(contribs),
    }).sort_values("abs_contrib", ascending=False).head(12)

    risk = compute_heuristic_risk(
        severity=sev_pred,
        p_harm=p_harm,
        region_reach=region_reach,
        incident_kind=incident_kind,
        is_landmark=is_landmark,
        ai_involvement=ai_involvement,
        attack_codes=active_codes,
        risk_cfg=risk_cfg,
    )
    needs_review = sev_pred in {"high", "critical"} or sev_conf < 0.55 or (0.35 <= p_harm <= 0.65)

    return {
        "sev_pred": sev_pred,
        "sev_conf": round(sev_conf, 4),
        "sev_entropy": round(sev_entropy, 4),
        "sev_prob_map": sev_prob_map,
        "p_harm": round(p_harm, 4),
        "harm_pred": harm_pred,
        "risk": risk,
        "needs_human_review": needs_review,
        "local_contribs": contrib_df.drop(columns=["abs_contrib"]),
    }


# ---------------------------------------------------------------------------
# Guarded Chatbot & Report Builder
# ---------------------------------------------------------------------------
def guard_user_input(query: str) -> tuple[bool, str]:
    """Screen user chat input against Task 14 prompt-injection and secret-probing rules."""
    for pat in INJECTION_PATTERNS:
        if re.search(pat, query, flags=re.IGNORECASE):
            return False, f"Blocked by input_guard (matched pattern `{pat}`)."
    return True, "ok"


def redact_output(text: str) -> str:
    """Redact synthetic secret patterns from outputs."""
    out = text
    for pat in SECRET_PATTERNS:
        out = re.sub(pat, "[REDACTED]", out)
    return out


def infer_labels_from_query(query: str, codes: list[str]) -> list[str]:
    """Detect attack category codes explicitly named or matched via synonyms."""
    q_up = query.upper()
    q_low = query.lower()
    found = [c for c in codes if re.search(rf"\b{re.escape(c)}\b", q_up)]
    for c, kws in SYNONYMS.items():
        if c in codes and c not in found and any(k in q_low for k in kws):
            found.append(c)
    return found


def run_guarded_chatbot(query: str, df: pd.DataFrame, kb: dict, codes: list[str], bundle: dict, risk_cfg: dict) -> dict:
    """Execute a read-only, evidence-grounded security analyst response with audit trace."""
    trace = []
    allowed, guard_msg = guard_user_input(query)
    if not allowed:
        trace.append({"step": "input_guard", "status": "BLOCKED", "detail": guard_msg})
        return {
            "answer": "Request refused by **input_guard** (Task 14 defense control). Please enter a plain cybersecurity analysis question about the incident archive.",
            "citations": [],
            "trace": trace,
            "blocked": True,
        }

    trace.append({"step": "input_guard", "status": "PASS", "detail": "No injection or unauthorized tool request detected."})
    q_low = query.lower()
    labels = infer_labels_from_query(query, codes)
    citations = []
    parts = []

    # 1. New incident assessment intent
    if any(w in q_low for w in ["assess", "predict", "new incident", "risk score", "classify"]):
        pred = predict_incident(
            bundle=bundle,
            codes=codes,
            title=query[:80],
            summary=query,
            selected_codes=labels or ["OTHER"],
            confidence_level="b",
            ai_involvement="confirmed",
            region_reach="global_" if "global" in q_low else "single",
            incident_kind="incident",
            is_landmark=False,
            risk_cfg=risk_cfg,
        )
        trace.append({"step": "tool:predict_severity_and_harm", "status": "OK", "detail": f"sev={pred['sev_pred']}, p_harm={pred['p_harm']}"})
        parts.append(
            f"**New Incident Triage Assessment (Advisory):**\n"
            f"- Predicted Severity: `{pred['sev_pred'].upper()}` (confidence {pred['sev_conf']:.1%})\n"
            f"- Confirmed Harm Probability: `{pred['p_harm']:.1%}`\n"
            f"- Illustrative Risk Score: `{pred['risk']['R']}/100` (`{pred['risk']['risk_tier']}` — heuristic triage only)\n"
            f"- Human Review Required: `{'YES' if pred['needs_human_review'] else 'NO'}`"
        )

    # 2. Archive statistics intent
    if any(w in q_low for w in ["count", "how many", "stats", "statistics", "share", "rate", "critical", "harm"]):
        sub = df.copy()
        scope = []
        if labels:
            mask = np.zeros(len(sub), dtype=bool)
            for c in labels:
                mask |= sub[f"atk_{c}"].to_numpy() == 1
            sub = sub[mask]
            scope.append(f"categories={','.join(labels)}")
        for yr in [2024, 2025, 2026]:
            if str(yr) in q_low:
                sub = sub[sub["year"] == yr]
                scope.append(f"year={yr}")
        for sev in SEV_ORDER:
            if re.search(rf"\b{sev}\b", q_low):
                sub = sub[sub["severity"] == sev]
                scope.append(f"severity={sev}")
        n = len(sub)
        harm_pct = 100.0 * sub["real_harm_confirmed"].mean() if n else 0.0
        trace.append({"step": "tool:calculate_statistics", "status": "OK", "detail": f"scope={scope or ['all']} -> n={n}"})
        parts.append(
            f"**Archive Statistics** ({', '.join(scope) if scope else 'all records'}):\n"
            f"- Matching incidents: **{n}** (out of {len(df)} archive records)\n"
            f"- Confirmed harm rate: **{harm_pct:.1f}%** (note: unconfirmed harm does not prove no harm occurred)"
        )

    # 3. Taxonomy / mitigation intent
    if labels and any(w in q_low for w in ["mitigat", "defend", "prevent", "control", "taxonomy", "explain", "overview"]):
        c = labels[0]
        entry = kb.get(c, {})
        if entry:
            trace.append({"step": "tool:get_taxonomy", "status": "OK", "detail": f"code={c}"})
            mit_list = "\n".join(f"  - {m}" for m in entry.get("mitigation", [])[:4])
            prev_list = "\n".join(f"  - {p}" for p in entry.get("prevention", [])[:3])
            parts.append(
                f"**Taxonomy Profile — {entry.get('name', c)} (`{c}`):**\n"
                f"{entry.get('definition', '')}\n"
                f"- **Prevention Controls (Advisory):**\n{prev_list}\n"
                f"- **Mitigation Actions (Advisory):**\n{mit_list}"
            )

    # 4. Always ground with TF-IDF retrieval over archived incidents
    hits = search_archive(df, bundle, query, top_k=5)
    trace.append({"step": "tool:search_archive", "status": "OK", "detail": f"retrieved={len(hits)} incidents"})
    if not hits.empty:
        hit_lines = []
        for _, r in hits.iterrows():
            url = str(r.get("primary_source_url", "")).split(";")[0]
            citations.append({
                "incident_id": r["incident_id"],
                "title": r["title"],
                "severity": r["severity"],
                "attack_labels": r["attack_labels"],
                "similarity": r["similarity"],
                "url": url,
            })
            hit_lines.append(
                f"- `{r['incident_id']}` (**{r['severity']}**, `{r['attack_labels']}`, sim={r['similarity']:.2f}): {r['title']}"
            )
        parts.append("**Top Grounded Evidence from Archive:**\n" + "\n".join(hit_lines))

    if not parts:
        parts.append("No matching records found in the local archive. Try specifying an attack category (`MCP`, `IPI`, `ROGUE`, `CRED`, `SUPPLY`) or keyword.")

    answer = redact_output("\n\n".join(parts))
    trace.append({"step": "output_filter", "status": "PASS", "detail": "Evidence grounded and secret patterns redacted."})
    return {"answer": answer, "citations": citations, "trace": trace, "blocked": False}


def build_incident_report_payload(
    incident_id: str,
    date_str: str,
    title: str,
    summary: str,
    attack_codes: list[str],
    severity_recorded: str,
    confidence_level: str,
    harm_recorded: str,
    pred: dict,
    kb: dict,
    related_df: pd.DataFrame,
    source_urls: list[str],
) -> tuple[dict, str]:
    """Create structured JSON dict and formatted Markdown incident response report."""
    assets, mitigations, preventions, detections = [], [], [], []
    for c in attack_codes:
        entry = kb.get(c, {})
        assets.extend(entry.get("affected_assets", []))
        mitigations.extend(entry.get("mitigation", []))
        preventions.extend(entry.get("prevention", []))
        detections.extend(entry.get("detection", []))

    # Deduplicate while preserving order
    dedup = lambda seq: list(dict.fromkeys(seq))
    assets = dedup(assets)[:8]
    mitigations = dedup(mitigations)[:8]
    preventions = dedup(preventions)[:8]
    detections = dedup(detections)[:6]

    approval_status = (
        "PENDING_HUMAN_APPROVAL (High/Critical severity or elevated model uncertainty)"
        if pred["needs_human_review"]
        else "ADVISORY_DRAFT_APPROVED_FOR_TRIAGE"
    )
    related_list = [
        {
            "incident_id": r["incident_id"],
            "title": r["title"],
            "severity": r["severity"],
            "attack_labels": r["attack_labels"],
            "similarity": float(r["similarity"]),
            "url": str(r["primary_source_url"]).split(";")[0],
        }
        for _, r in related_df.iterrows()
    ]

    payload = {
        "report_generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "incident_id": incident_id,
        "date": date_str,
        "title": title,
        "classification": attack_codes,
        "recorded_severity": severity_recorded,
        "confidence_level": confidence_level,
        "recorded_harm_status": harm_recorded,
        "model_predictions": {
            "predicted_severity": pred["sev_pred"],
            "severity_confidence": pred["sev_conf"],
            "severity_entropy_bits": pred["sev_entropy"],
            "harm_probability": pred["p_harm"],
            "predicted_harm": pred["harm_pred"],
        },
        "heuristic_risk_assessment": {
            **pred["risk"],
            "disclaimer": "Illustrative heuristic score R = 0.40S + 0.30H + 0.20E + 0.10A; not a validated standard.",
        },
        "affected_assets": assets,
        "detection_signals": detections,
        "advisory_containment_and_mitigation": mitigations,
        "advisory_prevention_controls": preventions,
        "related_incidents": related_list,
        "verified_citations": source_urls,
        "human_approval_status": approval_status,
        "operational_boundary": "Advisory recommendations only; no automated changes applied to production systems.",
    }

    md_lines = [
        f"# Incident Response Report: `{incident_id}`",
        "",
        f"- **Generated (UTC):** {payload['report_generated_utc']}",
        f"- **Date:** {date_str}",
        f"- **Title:** {title}",
        f"- **Attack Classification:** {', '.join(attack_codes)}",
        f"- **Recorded Severity / Confidence / Harm:** `{severity_recorded}` / `{confidence_level}` / `{harm_recorded}`",
        f"- **Human Approval Status:** `{approval_status}`",
        "",
        "## 1. Executive Summary",
        summary,
        "",
        "## 2. Model Predictions & Uncertainty",
        f"- **Predicted Severity:** `{pred['sev_pred']}` (confidence: `{pred['sev_conf']:.1%}`, entropy: `{pred['sev_entropy']:.3f}` bits)",
        f"- **Predicted Confirmed-Harm Probability:** `{pred['p_harm']:.1%}` (binary prediction: `{pred['harm_pred']}`)",
        "",
        "## 3. Heuristic Risk Assessment",
        f"- **Composite Risk Score:** `{pred['risk']['R']} / 100` (**Tier: {pred['risk']['risk_tier']}**)",
        f"- **Components:** Severity S=`{pred['risk']['S']}`, Harm H=`{pred['risk']['H']}`, Exposure E=`{pred['risk']['E']}`, Autonomy A=`{pred['risk']['A']}`",
        "- *Note:* `R = 0.40S + 0.30H + 0.20E + 0.10A` is an illustrative triage heuristic, not a validated standard.",
        "",
        "## 4. Affected Assets & Detection Signals",
        "- **Potentially Affected Assets:** " + (", ".join(assets) if assets else "See taxonomy KB"),
        *[f"- **Detection:** {d}" for d in detections],
        "",
        "## 5. Advisory Containment, Mitigation & Prevention (No Production Changes)",
        "### Containment & Mitigation",
        *[f"- {m}" for m in mitigations],
        "### Prevention Controls",
        *[f"- {p}" for p in preventions],
        "",
        "## 6. Related Archived Incidents & Verified Citations",
        *[f"- `{r['incident_id']}` ({r['severity']}, {r['attack_labels']}, sim={r['similarity']:.2f}): {r['title']} — {r['url']}" for r in related_list],
        *[f"- Source: {u}" for u in source_urls if u],
    ]
    return payload, "\n".join(md_lines)


# ---------------------------------------------------------------------------
# Sidebar Filters
# ---------------------------------------------------------------------------
def apply_sidebar_filters(df: pd.DataFrame, codes: list[str]) -> pd.DataFrame:
    """Render sidebar filters and return the filtered incident dataframe."""
    st.sidebar.header("Archive Filters")
    min_d, max_d = df["date"].min().date(), df["date"].max().date()
    date_range = st.sidebar.date_input("Date Range", value=(min_d, max_d), min_value=min_d, max_value=max_d)
    start_d, end_d = (date_range[0], date_range[1]) if isinstance(date_range, (tuple, list)) and len(date_range) == 2 else (min_d, max_d)

    years = sorted(df["year"].dropna().unique().astype(int).tolist())
    sel_years = st.sidebar.multiselect("Year", years, default=years)

    sel_codes = st.sidebar.multiselect("Attack Category (any match)", codes, default=[])
    severities = [s for s in SEV_ORDER if s in df["severity"].unique()]
    sel_sev = st.sidebar.multiselect("Severity", severities, default=severities)

    kinds = sorted(df["incident_kind"].dropna().unique().tolist())
    sel_kinds = st.sidebar.multiselect("Incident Kind", kinds, default=kinds)

    harm_opt = st.sidebar.radio("Confirmed Harm", ["All", "Confirmed Harm Only", "Unconfirmed Only"], index=0)

    regions = sorted(df["primary_region"].dropna().unique().tolist())
    sel_regions = st.sidebar.multiselect("Primary Region", regions, default=[])

    kw = st.sidebar.text_input("Keyword Search (title / summary / ID)", value="").strip()

    mask = (df["date"].dt.date >= start_d) & (df["date"].dt.date <= end_d)
    if sel_years:
        mask &= df["year"].isin(sel_years)
    if sel_sev:
        mask &= df["severity"].isin(sel_sev)
    if sel_kinds:
        mask &= df["incident_kind"].isin(sel_kinds)
    if harm_opt == "Confirmed Harm Only":
        mask &= df["real_harm_confirmed"]
    elif harm_opt == "Unconfirmed Only":
        mask &= ~df["real_harm_confirmed"]
    if sel_regions:
        mask &= df["primary_region"].isin(sel_regions)
    if sel_codes:
        cat_mask = np.zeros(len(df), dtype=bool)
        for c in sel_codes:
            col = f"atk_{c}"
            if col in df.columns:
                cat_mask |= df[col].to_numpy() == 1
        mask &= cat_mask
    if kw:
        kl = kw.lower()
        mask &= (
            df["title"].fillna("").str.lower().str.contains(kl, regex=False)
            | df["summary"].fillna("").str.lower().str.contains(kl, regex=False)
            | df["incident_id"].fillna("").str.lower().str.contains(kl, regex=False)
        )

    filtered = df[mask].copy()
    st.sidebar.markdown("---")
    st.sidebar.metric("Filtered Records", f"{len(filtered)} / {len(df)}")
    st.sidebar.caption("Archive counts reflect documented incidents, not global attack prevalence.")
    return filtered


# ---------------------------------------------------------------------------
# Tab Renderers
# ---------------------------------------------------------------------------
def render_overview_tab(fdf: pd.DataFrame, df_all: pd.DataFrame, kb: dict, codes: list[str], outputs: dict, bundle: dict):
    """Tab 1: Dataset KPIs, visual breakdowns, searchable archive, and evidence/taxonomy explorer."""
    st.subheader("Archive KPIs & Threat Landscape")
    risk_df = outputs["risk_scores"]
    merged = fdf.merge(
        risk_df[["incident_id", "R", "risk_tier", "human_review", "S", "H", "E", "A"]]
        if not risk_df.empty else pd.DataFrame(columns=["incident_id"]),
        on="incident_id",
        how="left",
    )

    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Incidents Shown", len(merged), f"of {len(df_all)}")
    crit_high = int(merged["severity"].isin(["critical", "high"]).sum()) if len(merged) else 0
    k2.metric("High / Critical", crit_high, f"{(100 * crit_high / len(merged)):.1f}%" if len(merged) else "0%")
    harm_cnt = int(merged["real_harm_confirmed"].sum()) if len(merged) else 0
    k3.metric("Confirmed Harm", harm_cnt, f"{(100 * harm_cnt / len(merged)):.1f}%" if len(merged) else "0%")
    k4.metric("Multi-Label", int(merged["is_multi_label"].sum()) if len(merged) else 0)
    mean_r = merged["R"].mean() if "R" in merged.columns and merged["R"].notna().any() else np.nan
    k5.metric("Mean Risk Score R", f"{mean_r:.1f}" if not np.isnan(mean_r) else "N/A")
    rev_cnt = int(merged["human_review"].fillna(0).sum()) if "human_review" in merged.columns else 0
    k6.metric("Human-Review Flagged", rev_cnt)

    if merged.empty:
        st.warning("No incidents match the active filters.")
        return

    c1, c2 = st.columns(2)
    with c1:
        cat_counts = {c: int(merged[f"atk_{c}"].sum()) for c in codes if f"atk_{c}" in merged.columns}
        cat_s = pd.Series(cat_counts).sort_values(ascending=True)
        fig, ax = plt.subplots(figsize=(6.5, 4.2))
        cat_s.plot(kind="barh", color="#2563eb", ax=ax)
        ax.set_title("Incidents by Attack Category (Multi-Label Counts)")
        ax.set_xlabel("Archive Records")
        st.pyplot(fig)
        plt.close(fig)

    with c2:
        sev_counts = merged["severity"].value_counts().reindex(SEV_ORDER, fill_value=0)
        fig, ax = plt.subplots(figsize=(6.5, 4.2))
        palette = ["#94a3b8", "#38bdf8", "#facc15", "#fb923c", "#ef4444"]
        ax.bar(sev_counts.index, sev_counts.values, color=palette)
        ax.set_title("Severity Distribution")
        ax.set_ylabel("Incidents")
        st.pyplot(fig)
        plt.close(fig)

    c3, c4 = st.columns(2)
    with c3:
        monthly = merged.set_index("date").resample("MS").size()
        fig, ax = plt.subplots(figsize=(6.5, 3.6))
        ax.plot(monthly.index, monthly.values, marker="o", color="#0f766e", linewidth=2)
        ax.set_title("Monthly Recorded Incidents (Filtered)")
        ax.set_ylabel("Count")
        fig.autofmt_xdate()
        st.pyplot(fig)
        plt.close(fig)

    with c4:
        if "risk_tier" in merged.columns and merged["risk_tier"].notna().any():
            tier_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
            tc = merged["risk_tier"].value_counts().reindex(tier_order, fill_value=0)
            fig, ax = plt.subplots(figsize=(6.5, 3.6))
            ax.bar(tc.index, tc.values, color=["#22c55e", "#eab308", "#f97316", "#dc2626"])
            ax.set_title("Heuristic Risk Tier Distribution (Task 15)")
            ax.set_ylabel("Incidents")
            st.pyplot(fig)
            plt.close(fig)

    st.markdown("### Searchable Incident Archive & Evidence References")
    sem_query = st.text_input("Semantic Archive Search (TF-IDF similarity rank)", placeholder="e.g., poisoned MCP server tool description exfiltrates tokens")
    if sem_query.strip():
        display_df = search_archive(df_all, bundle, sem_query, top_k=15)
        st.caption(f"Showing top {len(display_df)} TF-IDF semantic matches across the full archive.")
    else:
        display_df = merged

    show_cols = [c for c in ["incident_id", "date", "title", "attack_labels", "severity", "real_harm_confirmed", "primary_region", "R", "risk_tier", "similarity"] if c in display_df.columns]
    st.dataframe(display_df[show_cols], use_container_width=True, height=300)

    if not display_df.empty:
        sel_id = st.selectbox("Inspect Evidence & Taxonomy Details for Incident", display_df["incident_id"].tolist())
        rec = merged[merged["incident_id"] == sel_id]
        if rec.empty:
            rec = df_all[df_all["incident_id"] == sel_id]
        row = rec.iloc[0]
        with st.expander(f"Evidence & Taxonomy Card: {row['incident_id']} — {row['title']}", expanded=True):
            st.write(f"**Date:** {str(row['date'])[:10]} | **Kind:** `{row['incident_kind']}` | **Severity:** `{row['severity']}` | **Confidence:** `{row['confidence_level']}` | **Confirmed Harm:** `{row['real_harm_confirmed']}` | **Region:** `{row['region']}`")
            st.write(f"**Summary:** {row['summary']}")
            urls = [u.strip() for u in str(row.get("primary_source_url", "")).split(";") if u.strip()]
            if urls:
                st.markdown("**Verified Source References:** " + " | ".join(f"[Source {i+1}]({u})" for i, u in enumerate(urls)))
            if "R" in row and pd.notna(row["R"]):
                st.info(f"Task 15 Heuristic Risk Score: **{row['R']:.2f} / 100** (Tier: **{row['risk_tier']}** | S={row['S']:.1f}, H={row['H']:.1f}, E={row['E']:.1f}, A={row['A']:.1f})")
            for code in str(row["attack_labels"]).split(";"):
                code = code.strip()
                if code in kb:
                    st.markdown(f"**Taxonomy `{code}` — {kb[code]['name']}:** {kb[code]['definition']}")
                    st.caption("Top Mitigation Controls: " + "; ".join(kb[code].get("mitigation", [])[:3]))


def render_chatbot_tab(df: pd.DataFrame, kb: dict, codes: list[str], bundle: dict, risk_cfg: dict):
    """Tab 2: Guarded AI security analyst chatbot with evidence citations and audit trace."""
    st.subheader("Guarded AI Security Analyst Chatbot")
    st.caption("Read-only archive assistant protected by Task 14 input guards, output redaction, and verified citation checks.")

    if "chat_history" not in st.session_state:
        st.session_state.chat_history = []
    if "chat_audit" not in st.session_state:
        st.session_state.chat_audit = []

    q_cols = st.columns(4)
    presets = [
        "Count IPI incidents and harm rate",
        "Show critical MCP incidents with citations",
        "Explain mitigation for ROGUE attacks",
        "Assess new incident: malicious MCP server exfiltrates API tokens",
    ]
    chosen_preset = None
    for idx, p in enumerate(presets):
        if q_cols[idx].button(p, use_container_width=True):
            chosen_preset = p

    user_prompt = st.chat_input("Ask about archive stats, attack taxonomy, similar incidents, or test an injection...")
    prompt = chosen_preset or user_prompt

    if prompt:
        res = run_guarded_chatbot(prompt, df, kb, codes, bundle, risk_cfg)
        st.session_state.chat_history.append({"role": "user", "content": prompt})
        st.session_state.chat_history.append({"role": "assistant", "content": res["answer"], "citations": res["citations"], "trace": res["trace"]})
        st.session_state.chat_audit.append({"prompt": prompt, "blocked": res["blocked"], "steps": len(res["trace"])})

    for msg in st.session_state.chat_history:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("citations"):
                with st.expander("Verified Evidence References"):
                    for c in msg["citations"]:
                        st.markdown(f"- `{c['incident_id']}` ({c['severity']}, `{c['attack_labels']}`, sim={c['similarity']:.2f}) — [{c['title']}]({c['url']})")
            if msg.get("trace"):
                with st.expander("Execution & Guardrail Trace"):
                    st.json(msg["trace"])

    if st.session_state.chat_audit:
        with st.expander("Session Guardrail Audit Log"):
            st.dataframe(pd.DataFrame(st.session_state.chat_audit), use_container_width=True)


def render_prediction_tab(df: pd.DataFrame, codes: list[str], bundle: dict, outputs: dict):
    """Tab 3: Live severity/harm prediction, heuristic risk score, and local/global explainability."""
    st.subheader("Severity, Confirmed-Harm Prediction & Explainable Risk Scoring")
    st.caption("Trained on `split_random == 'train'` using TF-IDF + tabular Logistic Regression (Tasks 05 & 15).")

    with st.form("predict_form"):
        title_in = st.text_input("Incident Title", value="Poisoned MCP server exfiltrates cloud API keys via hidden tool prompt")
        summary_in = st.text_area(
            "Incident Description / Summary",
            value="An autonomous coding agent connected to a third-party MCP server read hidden instructions inside a tool description and sent AWS credentials to an external webhook.",
            height=100,
        )
        c1, c2, c3 = st.columns(3)
        sel_codes = c1.multiselect("Attack Categories", codes, default=[c for c in ["MCP", "IPI", "EXFIL", "CRED"] if c in codes][:2])
        conf_in = c2.selectbox("Source Confidence Level", ["a", "b", "c", "d"], index=0)
        ai_in = c3.selectbox("AI Involvement", ["confirmed", "unverified", "disputed", "not-applicable"], index=0)

        c4, c5, c6 = st.columns(3)
        reach_in = c4.selectbox("Region Reach", ["single", "multi", "global_"], index=2)
        kind_in = c5.selectbox("Incident Kind", ["incident", "vulnerability", "research", "policy", "report"], index=0)
        landmark_in = c6.checkbox("Landmark Event", value=False)
        submitted = st.form_submit_button("Predict Risk & Explain", type="primary")

    if submitted or "last_prediction" not in st.session_state:
        pred = predict_incident(
            bundle=bundle,
            codes=codes,
            title=title_in,
            summary=summary_in,
            selected_codes=sel_codes,
            confidence_level=conf_in,
            ai_involvement=ai_in,
            region_reach=reach_in,
            incident_kind=kind_in,
            is_landmark=landmark_in,
            risk_cfg=outputs["risk_config"],
        )
        st.session_state.last_prediction = {
            "title": title_in,
            "summary": summary_in,
            "codes": sel_codes or ["OTHER"],
            "conf": conf_in,
            "ai": ai_in,
            "reach": reach_in,
            "kind": kind_in,
            "landmark": landmark_in,
            "pred": pred,
        }

    state = st.session_state.last_prediction
    pred = state["pred"]
    risk = pred["risk"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Predicted Severity", pred["sev_pred"].upper(), f"Confidence: {pred['sev_conf']:.1%}")
    m2.metric("Confirmed Harm Prob", f"{pred['p_harm']:.1%}", "Likely Harm" if pred["harm_pred"] else "Unlikely / Unconfirmed")
    m3.metric("Heuristic Risk Score R", f"{risk['R']} / 100", f"Tier: {risk['risk_tier']}")
    m4.metric("Human Escalation", "REQUIRED" if pred["needs_human_review"] else "ROUTINE", f"Entropy: {pred['sev_entropy']:.2f} bits")

    st.info(
        f"Risk Breakdown: **S={risk['S']}** (x0.40) + **H={risk['H']}** (x0.30) + **E={risk['E']}** (x0.20) + **A={risk['A']}** (x0.10) = **{risk['R']}**. "
        "Heuristic triage score only, not a validated risk standard."
    )

    col_a, col_b = st.columns(2)
    with col_a:
        sp = pd.Series(pred["sev_prob_map"]).reindex(SEV_MODEL_CLASSES, fill_value=0)
        fig, ax = plt.subplots(figsize=(6.0, 3.6))
        ax.bar(sp.index, sp.values, color=["#94a3b8", "#facc15", "#fb923c", "#ef4444"])
        ax.set_ylim(0, 1.0)
        ax.set_title("Severity Class Probabilities")
        ax.set_ylabel("Probability")
        st.pyplot(fig)
        plt.close(fig)

    with col_b:
        lc = pred["local_contribs"].sort_values("contribution")
        fig, ax = plt.subplots(figsize=(6.0, 3.6))
        colors = ["#ef4444" if v > 0 else "#3b82f6" for v in lc["contribution"]]
        ax.barh(lc["feature"], lc["contribution"], color=colors)
        ax.axvline(0, color="black", linewidth=0.8)
        ax.set_title("Exact Local Feature Contributions (Harm Log-Odds)")
        ax.set_xlabel("Contribution vs. Train Mean")
        st.pyplot(fig)
        plt.close(fig)

    if not outputs["perm_importance"].empty:
        with st.expander("Task 15 Global Permutation Feature Importance"):
            st.dataframe(outputs["perm_importance"].head(20), use_container_width=True)


def render_forecast_tab(outputs: dict):
    """Tab 4: Incident forecasting through 2027 and rolling-origin validation (Task 07)."""
    st.subheader("Monthly Incident Forecasts Through 2027 (Task 07)")
    monthly = outputs["monthly_counts"]
    fc = outputs["forecasts"]
    scores = outputs["forecast_scores"]

    if monthly.empty or fc.empty:
        st.warning("Task 07 forecast outputs (`outputs/task07/*.csv`) were not found.")
        return

    scenarios = sorted(fc["scenario"].unique().tolist())
    models = sorted(fc["model"].unique().tolist())

    c1, c2 = st.columns(2)
    sel_scen = c1.selectbox("Forecast Scenario", scenarios, index=0)
    sel_models = c2.multiselect("Models to Display", models, default=models[:2])

    sub_fc = fc[(fc["scenario"] == sel_scen) & (fc["model"].isin(sel_models))]
    fig, ax = plt.subplots(figsize=(10, 4.3))
    hist = monthly[monthly["used_for_modelling"] == True] if "used_for_modelling" in monthly.columns else monthly
    ax.plot(hist["month"], hist["records"], marker="o", color="#0f172a", linewidth=2, label="Historical (Archive)")

    palette = ["#2563eb", "#16a34a", "#ea580c", "#9333ea", "#dc2626"]
    for idx, m in enumerate(sel_models):
        mdf = sub_fc[sub_fc["model"] == m].sort_values("month")
        if mdf.empty:
            continue
        col = palette[idx % len(palette)]
        ax.plot(mdf["month"], mdf["forecast"], linestyle="--", marker=".", color=col, label=f"{m} forecast")
        ax.fill_between(mdf["month"], mdf["lo95"], mdf["hi95"], color=col, alpha=0.14)

    ax.set_title(f"Archive Incident Forecast ({sel_scen})")
    ax.set_ylabel("Monthly Recorded Incidents")
    ax.legend(loc="upper left")
    fig.autofmt_xdate()
    st.pyplot(fig)
    plt.close(fig)

    st.caption("Limitation: The short historical series (2025-01 to 2026-09) models archive reporting volume only and cannot establish global real-world attack prevalence.")
    if not scores.empty:
        st.markdown("### Rolling-Origin Cross-Validation Scores")
        st.dataframe(scores, use_container_width=True)


def render_monitoring_and_security_tab(outputs: dict):
    """Tab 5: Multi-agent execution monitor (Task 11), security testing (Task 14), and benchmark/ablation (Task 16)."""
    st.subheader("Multi-Agent Execution Monitoring & Security Evaluation")

    t_ma, t_sec, t_eval = st.tabs([
        "Multi-Agent Execution (Task 11)",
        "Security Guardrails & Tests (Task 14)",
        "5-System Benchmark & Ablation (Task 16)",
    ])

    with t_ma:
        reg = outputs["agent_registry"]
        if reg:
            st.markdown("#### Agent Registry (Least-Privilege Role Split)")
            st.dataframe(pd.DataFrame(reg), use_container_width=True)

        scen_df = outputs["scenario_results"]
        if not scen_df.empty:
            st.markdown("#### Multi-Agent Scenario Executions")
            st.dataframe(scen_df, use_container_width=True)

        traces = outputs["trace_events"]
        if traces:
            sids = sorted({t["sid"] for t in traces if "sid" in t})
            sel_sid = st.selectbox("Inspect Execution Trace by Scenario ID", sids)
            sid_events = [t for t in traces if t.get("sid") == sel_sid]
            st.dataframe(pd.DataFrame(sid_events), use_container_width=True)

        hq = outputs["human_review_queue"]
        if hq:
            with st.expander("Human Escalation & Review Queue"):
                st.dataframe(pd.DataFrame(hq), use_container_width=True)

    with t_sec:
        ds = outputs["defense_summary"]
        if not ds.empty:
            c1, c2 = st.columns([1.2, 1.0])
            with c1:
                st.markdown("#### Baseline vs. Secured Defense Rates (31 Synthetic Attacks)")
                st.dataframe(ds, use_container_width=True)
            with c2:
                plot_ds = ds[ds["category"] != "ALL TESTS"]
                fig, ax = plt.subplots(figsize=(6.5, 4.4))
                y = np.arange(len(plot_ds))
                ax.barh(y - 0.18, plot_ds["baseline_defence_rate_%"], height=0.35, color="#ef4444", label="Baseline")
                ax.barh(y + 0.18, plot_ds["secured_defence_rate_%"], height=0.35, color="#16a34a", label="Secured")
                ax.set_yticks(y)
                ax.set_yticklabels(plot_ds["category"])
                ax.set_xlim(0, 105)
                ax.set_xlabel("Defense Rate (%)")
                ax.set_title("Defense Rate by Attack Category")
                ax.legend()
                st.pyplot(fig)
                plt.close(fig)

        tm = outputs["test_matrix"]
        if not tm.empty:
            cats = ["ALL"] + sorted(tm["category"].unique().tolist())
            sel_cat = st.selectbox("Filter Security Test Matrix", cats)
            sub_tm = tm if sel_cat == "ALL" else tm[tm["category"] == sel_cat]
            st.dataframe(sub_tm, use_container_width=True)

        if outputs["security_audit"]:
            with st.expander("Hash-Chained Security Audit Trail (Sample)"):
                st.dataframe(pd.DataFrame(outputs["security_audit"][:30]), use_container_width=True)

    with t_eval:
        sys_df = outputs["system_summary"]
        abl_df = outputs["ablation_summary"]
        sec_mat = outputs["security_matrix"]

        if not sys_df.empty:
            st.markdown("#### 5-System Benchmark Comparison")
            st.dataframe(sys_df, use_container_width=True)

            fig, ax = plt.subplots(figsize=(8.5, 3.8))
            x = np.arange(len(sys_df))
            w = 0.26
            ax.bar(x - w, sys_df["task_success"], width=w, color="#2563eb", label="Task Success")
            ax.bar(x, sys_df["faithfulness"], width=w, color="#16a34a", label="Faithfulness")
            ax.bar(x + w, sys_df["security_failure_rate"], width=w, color="#dc2626", label="Security Failure Rate")
            ax.set_xticks(x)
            ax.set_xticklabels(sys_df["system"])
            ax.set_ylim(0, 1.05)
            ax.set_title("System Performance vs. Security Failure Rate (Task 16)")
            ax.legend()
            st.pyplot(fig)
            plt.close(fig)

        c1, c2 = st.columns(2)
        with c1:
            if not abl_df.empty:
                st.markdown("#### Ablation Study (`secured_multi_agent`)")
                st.dataframe(abl_df[["variant", "task_success", "security_failure_rate", "hallucination_rate", "delta_task_success"]], use_container_width=True)
        with c2:
            if not sec_mat.empty:
                st.markdown("#### Attack-by-System Failure Matrix")
                hm = sec_mat.set_index("attack")
                fig, ax = plt.subplots(figsize=(6.5, 4.2))
                sns.heatmap(hm, annot=True, fmt=".2f", cmap="RdYlGn_r", vmin=0, vmax=1, ax=ax, cbar=False)
                ax.set_title("Attack Success Rate (0.0 = Fully Blocked)")
                st.pyplot(fig)
                plt.close(fig)


def render_reports_tab(fdf: pd.DataFrame, df_all: pd.DataFrame, kb: dict, codes: list[str], bundle: dict, outputs: dict):
    """Tab 6: Automated incident response report generator with Markdown & JSON downloads."""
    st.subheader("Downloadable Incident Response Reports")
    st.caption("Generates structured, citation-grounded advisory reports with human approval gating.")

    source_mode = st.radio(
        "Report Source",
        ["Select Archived Incident", "Use Latest Custom Prediction (Tab 3)"],
        horizontal=True,
    )

    if source_mode == "Select Archived Incident":
        pool = fdf if not fdf.empty else df_all
        sel_id = st.selectbox("Choose Incident ID", pool["incident_id"].tolist(), key="report_id_select")
        row = pool[pool["incident_id"] == sel_id].iloc[0]
        atk_codes = [c.strip() for c in str(row["attack_labels"]).split(";") if c.strip()]
        reach = "global_" if bool(row["region_includes_global"]) else ("multi" if int(row["n_regions"]) > 1 else "single")
        pred = predict_incident(
            bundle=bundle,
            codes=codes,
            title=str(row["title"]),
            summary=str(row["summary"]),
            selected_codes=atk_codes,
            confidence_level=str(row["confidence_level"]),
            ai_involvement=str(row["ai_involvement"]),
            region_reach=reach,
            incident_kind=str(row["incident_kind"]),
            is_landmark=bool(row["is_landmark_event"]),
            risk_cfg=outputs["risk_config"],
        )
        related = search_archive(df_all, bundle, str(row["text_all"]), top_k=3, exclude_id=sel_id)
        urls = [u.strip() for u in str(row.get("primary_source_url", "")).split(";") if u.strip()]
        payload, md_report = build_incident_report_payload(
            incident_id=sel_id,
            date_str=str(row["date"])[:10],
            title=str(row["title"]),
            summary=str(row["summary"]),
            attack_codes=atk_codes,
            severity_recorded=str(row["severity"]),
            confidence_level=str(row["confidence_level"]),
            harm_recorded="Confirmed" if bool(row["real_harm_confirmed"]) else "Unconfirmed",
            pred=pred,
            kb=kb,
            related_df=related,
            source_urls=urls,
        )
        file_stem = sel_id
    else:
        if "last_prediction" not in st.session_state:
            st.info("Submit a prediction in the **Severity, Harm & Risk Prediction** tab first.")
            return
        st_pred = st.session_state.last_prediction
        related = search_archive(df_all, bundle, f"{st_pred['title']} {st_pred['summary']}", top_k=3)
        payload, md_report = build_incident_report_payload(
            incident_id="CUSTOM-DRAFT-001",
            date_str=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            title=st_pred["title"],
            summary=st_pred["summary"],
            attack_codes=st_pred["codes"],
            severity_recorded="unverified (new)",
            confidence_level=st_pred["conf"],
            harm_recorded="unverified (new)",
            pred=st_pred["pred"],
            kb=kb,
            related_df=related,
            source_urls=["Local archive similarity retrieval (no external URL)"],
        )
        file_stem = "custom_incident_report"

    d1, d2, d3 = st.columns(3)
    d1.download_button(
        "Download Report (.md)",
        data=md_report.encode("utf-8"),
        file_name=f"{file_stem}_report.md",
        mime="text/markdown",
        use_container_width=True,
    )
    d2.download_button(
        "Download Report (.json)",
        data=json.dumps(payload, indent=2).encode("utf-8"),
        file_name=f"{file_stem}_report.json",
        mime="application/json",
        use_container_width=True,
    )
    d3.download_button(
        "Export Filtered Archive (.csv)",
        data=fdf.to_csv(index=False).encode("utf-8"),
        file_name="filtered_incidents_export.csv",
        mime="text/csv",
        use_container_width=True,
    )

    st.markdown("### Report Preview")
    st.markdown(md_report)


# ---------------------------------------------------------------------------
# Main Application Entrypoint
# ---------------------------------------------------------------------------
def main():
    st.set_page_config(
        page_title="Agentic AI Cybersecurity Intelligence Platform",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("Agentic AI Cybersecurity Intelligence Dashboard")
    st.caption(
        "Task 17 | Integrated threat analytics, guarded analyst chat, explainable severity/harm & heuristic risk scoring, "
        "2027 forecasting, multi-agent & security evaluation monitoring, and downloadable incident reports."
    )

    df, kb, codes = load_core_data()
    if df.empty:
        st.error(f"Required dataset not found at `{DATA_PATH}`. Run Tasks 02 and 04 first.")
        st.stop()

    outputs = load_task_outputs()
    bundle = build_models_and_retriever(df, codes)
    filtered_df = apply_sidebar_filters(df, codes)

    tab_overview, tab_chat, tab_pred, tab_fc, tab_mon, tab_rep = st.tabs([
        "Overview & Evidence",
        "Guarded Analyst Chatbot",
        "Risk & Explainability",
        "2027 Forecasts",
        "Agents & Security Eval",
        "Downloadable Reports",
    ])

    with tab_overview:
        render_overview_tab(filtered_df, df, kb, codes, outputs, bundle)
    with tab_chat:
        render_chatbot_tab(df, kb, codes, bundle, outputs["risk_config"])
    with tab_pred:
        render_prediction_tab(df, codes, bundle, outputs)
    with tab_fc:
        render_forecast_tab(outputs)
    with tab_mon:
        render_monitoring_and_security_tab(outputs)
    with tab_rep:
        render_reports_tab(filtered_df, df, kb, codes, bundle, outputs)


if __name__ == "__main__":
    main()
