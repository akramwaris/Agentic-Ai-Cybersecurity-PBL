# %% [markdown]
# # Task 02: Data cleaning and feature engineering
# Input : data/raw/ai_agent_incidents_clean.csv  (never modified)
# Output: data/processed/incidents_processed.csv, models/preprocessing/*, outputs/task02/*
# Rule  : anything that LEARNS from data (TF-IDF vocabulary, resampling, scalers) is fitted on the
#         TRAINING rows only. Fixed lookup tables (orders, label lists) are allowed before the split.

# %% Imports, paths, constants
import json
import re
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import scipy.sparse as sp
from scipy.stats import chi2_contingency
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split

try:
    from IPython.display import display
except ImportError:
    display = print

SEED = 42
RAW_PATH = Path("data/raw/ai_agent_incidents_clean.csv")
PROC_DIR, OUT, MODEL_DIR = Path("data/processed"), Path("outputs/task02"), Path("models/preprocessing")
for p in (PROC_DIR, OUT, MODEL_DIR):
    p.mkdir(parents=True, exist_ok=True)
pd.set_option("display.width", 220)
pd.set_option("display.max_columns", 40)
pd.set_option("display.max_colwidth", 50)

ATTACK_CODES = ["MCP", "IPI", "ROGUE", "CRED", "EXFIL", "WEAPON", "SUPPLY", "INFRA", "SANDBOX", "GOV", "EVAL", "OTHER"]
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
CONFIDENCE_ORDER = ["d", "c", "b", "a"]          # ASSUMPTION: 'a' = strongest evidence (verify in archive docs)
KIND_VALUES = ["incident", "research", "policy", "vulnerability", "report"]

df_raw = pd.read_csv(RAW_PATH)
df = df_raw.copy()
print("Raw shape:", df_raw.shape)

# %% 1. Missing values and duplicates
missing = df.isna().sum()
print("Missing values per column (non-zero only):", missing[missing > 0].to_dict() or "none")
n_full_dup = int(df.duplicated().sum())
n_id_dup = int(df["incident_id"].duplicated().sum())
url_counts = df["primary_source_url"].map(df["primary_source_url"].value_counts())
print("Full-row duplicates:", n_full_dup, "| duplicate incident_id:", n_id_dup)
print("Rows sharing a source URL with another row:", int((url_counts > 1).sum()))
# Decision: nothing is missing and nothing is a true duplicate, so no row is dropped.
# Shared URLs are FLAGGED (one article can describe several incidents), not removed.
df["shared_source_url"] = url_counts > 1
df = df.drop_duplicates().reset_index(drop=True)

# %% 2. Standardise labels, Booleans and dates
for col in ["severity", "confidence_level", "incident_kind", "ai_involvement"]:
    df[col] = df[col].astype(str).str.strip().str.lower()
for col in ["attack_type_code", "region"]:
    df[col] = df[col].astype(str).str.replace(r"\s*;\s*", ";", regex=True).str.strip().str.upper()

def to_bool(s):
    m = {"true": True, "false": False, "1": True, "0": False, "yes": True, "no": False}
    return s.map(lambda v: v if isinstance(v, (bool, np.bool_)) else m[str(v).strip().lower()]).astype(bool)

for col in ["real_harm_confirmed", "is_landmark_event"]:
    df[col] = to_bool(df[col])

df["date"] = pd.to_datetime(df["date"], errors="coerce")
assert df["date"].notna().all(), "unparseable dates found"
# consistency between date and the year / month columns
bad_year = int((df["date"].dt.year != df["year"]).sum())
bad_month = int((df["date"].dt.strftime("%Y-%m") != df["month"]).sum())
print("Rows where year/month disagree with date:", bad_year, "/", bad_month)

# derived calendar features
df["month_num"] = df["date"].dt.month
df["quarter"] = df["date"].dt.quarter
df["year_quarter"] = df["date"].dt.year.astype(str) + "Q" + df["quarter"].astype(str)
df["year_month"] = df["date"].dt.strftime("%Y-%m")
df["days_since_start"] = (df["date"] - df["date"].min()).dt.days

# unexpected category values would be a data error
assert set(df["severity"]) <= set(SEVERITY_ORDER), set(df["severity"])
assert set(df["confidence_level"]) <= set(CONFIDENCE_ORDER), set(df["confidence_level"])
assert set(df["incident_kind"]) <= set(KIND_VALUES), set(df["incident_kind"])

# %% 3. Split the semicolon-separated attack labels and encode them (multi-label)
df["attack_labels"] = df["attack_type_code"].str.split(";")
unknown = sorted({c for row in df["attack_labels"] for c in row} - set(ATTACK_CODES))
print("Unknown attack codes:", unknown or "none")
assert not unknown
df["n_attack_labels"] = df["attack_labels"].str.len()
df["is_multi_label"] = df["n_attack_labels"] > 1
for code in ATTACK_CODES:                     # one binary column per code (fixed order)
    df[f"atk_{code}"] = df["attack_labels"].map(lambda labs, c=code: int(c in labs))
print("Label frequency:", df[[f'atk_{c}' for c in ATTACK_CODES]].sum().to_dict())
print("Labels per incident:", df["n_attack_labels"].value_counts().sort_index().to_dict())

# attack_type_name is a copy of the code: verify it, then treat it as redundant
name_map = df[~df["is_multi_label"]].groupby("attack_type_code")["attack_type_name"].agg(lambda s: s.mode().iat[0])
print("Code -> name map built from single-label rows:", len(name_map), "codes")

# same idea for the multi-valued region column
df["region_list"] = df["region"].str.split(";")
df["n_regions"] = df["region_list"].str.len()
df["primary_region"] = df["region_list"].str[0]
df["region_includes_global"] = df["region_list"].map(lambda r: "GLOBAL" in r)

# %% 4. Text cleaning, counts and simple numeric text features
def clean_text(t: str) -> str:
    t = re.sub(r"https?://\S+", " ", t)                 # remove URLs
    t = re.sub(r"[*_`#>\[\]()]", " ", t)                # markdown symbols
    t = t.lower()
    t = re.sub(r"[^a-z0-9\s\-/]", " ", t)               # keep letters, digits, - and /
    return re.sub(r"\s+", " ", t).strip()

df["title_clean"] = df["title"].map(clean_text)
df["summary_clean"] = df["summary"].map(clean_text)
df["text_all"] = df["title_clean"] + ". " + df["summary_clean"]
df["title_word_count"] = df["title"].str.split().str.len()
df["summary_word_count"] = df["summary"].str.split().str.len()
df["summary_char_count"] = df["summary"].str.len()
df["summary_has_url"] = df["summary"].str.contains(r"https?://", regex=True)
print(df[["title_word_count", "summary_word_count"]].describe().round(1))

# %% 5. Categorical encodings with FIXED orders (no learning from data)
df["severity_ord"] = df["severity"].map({v: i for i, v in enumerate(SEVERITY_ORDER)})
df["confidence_ord"] = df["confidence_level"].map({v: i for i, v in enumerate(CONFIDENCE_ORDER)})
df["harm_int"] = df["real_harm_confirmed"].astype(int)
df["landmark_int"] = df["is_landmark_event"].astype(int)
kind_dummies = pd.get_dummies(df["incident_kind"].astype(pd.CategoricalDtype(KIND_VALUES)), prefix="kind").astype(int)
ai_values = sorted(df["ai_involvement"].unique())
ai_dummies = pd.get_dummies(df["ai_involvement"].astype(pd.CategoricalDtype(ai_values)), prefix="ai").astype(int)
df = pd.concat([df, kind_dummies, ai_dummies], axis=1)

# %% 6. Train/test splits (done BEFORE any fitted preprocessing)
idx = np.arange(len(df))
train_idx, test_idx = train_test_split(idx, test_size=0.2, random_state=SEED, stratify=df["severity"])
df["split_random"] = "train"
df.loc[test_idx, "split_random"] = "test"

# chronological holdout: the newest ~20% of days become the test set
cutoff = df["date"].sort_values().iloc[int(len(df) * 0.8) - 1]
df["split_time"] = np.where(df["date"] <= cutoff, "train", "test")
print("Random split :", df["split_random"].value_counts().to_dict())
print("Time split   :", df["split_time"].value_counts().to_dict(), "| cutoff date:", cutoff.date())
print("Severity in random test set:", df.loc[test_idx, "severity"].value_counts().to_dict())
print("Severity in time test set  :", df.loc[df["split_time"] == "test", "severity"].value_counts().to_dict())

# %% 7. TF-IDF vectorisation: FIT ON TRAIN ONLY, then transform both
def fit_tfidf(train_text):
    vec = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=5000, sublinear_tf=True)
    vec.fit(train_text)
    return vec

train_mask = (df["split_random"] == "train").to_numpy()
vec = fit_tfidf(df.loc[train_mask, "text_all"])
X_train = vec.transform(df.loc[train_mask, "text_all"])
X_test = vec.transform(df.loc[~train_mask, "text_all"])
print("TF-IDF shapes -> train:", X_train.shape, "test:", X_test.shape)
joblib.dump(vec, MODEL_DIR / "tfidf_random_split.joblib")
sp.save_npz(MODEL_DIR / "tfidf_train.npz", X_train)
sp.save_npz(MODEL_DIR / "tfidf_test.npz", X_test)

# the vocabulary comes from training text only: show that a test-only word is NOT in it
vocab = set(vec.get_feature_names_out())
test_only = set(TfidfVectorizer(stop_words="english", min_df=1).fit(df.loc[~train_mask, "text_all"]).get_feature_names_out()) - vocab
print("Words that occur in test text but are unknown to the training vocabulary:", len(test_only))
top_terms = pd.Series(np.asarray(X_train.mean(axis=0)).ravel(), index=vec.get_feature_names_out()).sort_values(ascending=False).head(20)
display(top_terms.round(4).to_frame("mean_tfidf"))
top_terms.to_csv(OUT / "top_tfidf_terms_train.csv")

# %% 8. Class imbalance analysis (with figures)
sev = df["severity"].value_counts().reindex(SEVERITY_ORDER)
harm = df["real_harm_confirmed"].value_counts()
lab = df[[f"atk_{c}" for c in ATTACK_CODES]].sum().rename(lambda s: s[4:]).sort_values(ascending=False)
imb = pd.DataFrame({
    "target": ["severity", "real_harm_confirmed", "attack labels (multi-label)"],
    "majority_class": [sev.idxmax(), str(harm.idxmax()), lab.idxmax()],
    "majority_count": [int(sev.max()), int(harm.max()), int(lab.max())],
    "minority_class": [sev.idxmin(), str(harm.idxmin()), lab.idxmin()],
    "minority_count": [int(sev.min()), int(harm.min()), int(lab.min())],
})
imb["imbalance_ratio"] = (imb["majority_count"] / imb["minority_count"]).round(1)
display(imb)
imb.to_csv(OUT / "imbalance_summary.csv", index=False)

fig, ax = plt.subplots(1, 3, figsize=(15, 4))
sev.plot.bar(ax=ax[0], color="#4C78A8"); ax[0].set(title="Severity (note: 'low' is tiny)", ylabel="incidents")
harm.rename({True: "harm confirmed", False: "not confirmed"}).plot.bar(ax=ax[1], color="#F58518"); ax[1].set(title="Confirmed harm")
lab.plot.bar(ax=ax[2], color="#54A24B"); ax[2].set(title="Attack label frequency (12 codes)")
for a in ax:
    a.tick_params(axis="x", rotation=45)
fig.tight_layout(); fig.savefig(OUT / "imbalance.png", dpi=150); plt.show()
print("Severity class 'low' has", int(sev["low"]), "rows: it cannot be learned or evaluated reliably (decide in Task 05).")
print("Resampling rule: if SMOTE / class weights are used, they are applied INSIDE the training folds only.")

# %% 9. Target-leakage analysis
def cramers_v(a, b):
    table = pd.crosstab(a, b)
    chi2 = chi2_contingency(table, correction=False)[0]
    n = table.to_numpy().sum()
    k = min(table.shape) - 1
    return float(np.sqrt(chi2 / (n * k))) if k > 0 else np.nan

print("Harm rate by severity:")
display(pd.crosstab(df["severity"], df["real_harm_confirmed"]).reindex(SEVERITY_ORDER))
pairs = [("severity", "real_harm_confirmed"), ("incident_kind", "real_harm_confirmed"), ("incident_kind", "severity"),
         ("is_landmark_event", "severity"), ("is_landmark_event", "real_harm_confirmed"),
         ("ai_involvement", "real_harm_confirmed"), ("confidence_level", "severity"), ("confidence_level", "real_harm_confirmed")]
assoc = pd.DataFrame([(a, b, round(cramers_v(df[a], df[b]), 3)) for a, b in pairs], columns=["feature", "target", "cramers_v"])
display(assoc)
assoc.to_csv(OUT / "association_strengths.csv", index=False)

# numbers used in the written decisions below (computed, not typed)
n_info = int((df["severity"] == "info").sum())
n_info_pr = int(((df["severity"] == "info") & df["incident_kind"].isin(["policy", "report"])).sum())
n_pr = int(df["incident_kind"].isin(["policy", "report"]).sum())
n_pr_info = int((df["incident_kind"].isin(["policy", "report"]) & (df["severity"] == "info")).sum())
n_harm = int(df["real_harm_confirmed"].sum())
n_harm_inc = int((df["real_harm_confirmed"] & (df["incident_kind"] == "incident")).sum())
n_crit = int((df["severity"] == "critical").sum())
n_crit_lm = int(((df["severity"] == "critical") & df["is_landmark_event"]).sum())

LEAKAGE = pd.DataFrame([
    ("incident_id", "all targets", "EXCLUDE", "Contains the date and title words; it identifies the record."),
    ("attack_type_name", "attack labels", "EXCLUDE", "Text copy of attack_type_code, so it IS the label."),
    ("attack_type_code / atk_* columns", "severity, harm", "ALLOWED (with care)", "Known when the incident is classified; not an outcome."),
    ("real_harm_confirmed", "severity", "EXCLUDE from main model", "Severity 'info' never has confirmed harm; editors probably used harm when setting severity."),
    ("severity", "harm", "EXCLUDE from main model", "Predicts harm almost trivially (info -> never harm). Report a sensitivity run with it."),
    ("is_landmark_event", "severity, harm", "TEST both ways", f"{n_crit_lm} of {n_crit} critical incidents are landmark events; compare results with and without it."),
    ("incident_kind", "severity", "TEST both ways", f"{n_info_pr} of {n_info} 'info' rows are policy or report items, and {n_pr_info} of {n_pr} policy/report items are 'info': kind alone nearly decides whether severity is 'info'."),
    ("incident_kind", "harm", "TEST both ways / restrict", f"{n_harm_inc} of {n_harm} confirmed-harm rows are kind 'incident'; policy and report items never have confirmed harm. Consider also training the harm model on kind == 'incident' only."),
    ("source_count", "all targets", "EXCLUDE", "Constant (1) in every row, no information."),
    ("primary_source_url / shared_source_url", "all targets", "EXCLUDE as features", "Identifier-like; kept only for citations and reports."),
    ("date, year, month, year_month", "all targets", "ALLOWED for time split only", "Used for chronological holdout and forecasting; avoid as plain features to prevent time shortcuts."),
    ("summary, title (text)", "attack labels", "ALLOWED", "Text may name the attack type directly; report this as a limit on how hard the task really is."),
], columns=["feature", "target", "decision", "reason"])
display(LEAKAGE)
LEAKAGE.to_csv(OUT / "leakage_decisions.csv", index=False)

# %% 10. Before / after comparison and saving
before = pd.DataFrame({"dtype": df_raw.dtypes.astype(str), "n_unique": df_raw.nunique(), "n_missing": df_raw.isna().sum()})
summary = pd.DataFrame([
    ("columns", df_raw.shape[1], df.shape[1]),
    ("rows", df_raw.shape[0], df.shape[0]),
    ("missing cells", int(df_raw.isna().sum().sum()), int(df.drop(columns=["attack_labels", "region_list"]).isna().sum().sum())),
    ("duplicate rows", int(df_raw.duplicated().sum()), int(df.duplicated(subset=df_raw.columns).sum())),
    ("date column dtype", str(df_raw["date"].dtype), str(df["date"].dtype)),
    ("real_harm_confirmed dtype", str(df_raw["real_harm_confirmed"].dtype), str(df["real_harm_confirmed"].dtype)),
    ("attack label columns", "1 text column", f"{len(ATTACK_CODES)} binary columns + count"),
    ("text columns", "title, summary (raw)", "title_clean, summary_clean, text_all, word counts"),
], columns=["item", "before", "after"])
display(summary)
summary.to_csv(OUT / "before_after_comparison.csv", index=False)
before.to_csv(OUT / "before_schema.csv")

# list-valued columns are stored as ';' strings so the CSV stays readable
to_save = df.copy()
for col in ["attack_labels", "region_list"]:
    to_save[col] = to_save[col].map(";".join)
to_save.to_csv(PROC_DIR / "incidents_processed.csv", index=False)

config = {
    "seed": SEED, "attack_codes": ATTACK_CODES, "severity_order": SEVERITY_ORDER,
    "confidence_order_assumed_a_is_strongest": CONFIDENCE_ORDER, "time_split_cutoff_date": str(cutoff.date()),
    "tfidf": {"stop_words": "english", "ngram_range": [1, 2], "min_df": 2, "max_features": 5000, "sublinear_tf": True,
              "fitted_on": "train rows of split_random only", "vocabulary_size": len(vocab)},
    "split_sizes_random": df["split_random"].value_counts().to_dict(),
    "split_sizes_time": df["split_time"].value_counts().to_dict(),
}
(OUT / "preprocessing_config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
print("Saved:", PROC_DIR / "incidents_processed.csv", "|", to_save.shape)
