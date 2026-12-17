# %% [markdown]
# # Task 15: Explainable AI and risk assessment
# Needs : data/processed/incidents_processed.csv (Task 02: split_random column, features, labels)
# Optional: pip install shap   (adds a SHAP summary plot; the script runs without it)
# Creates: outputs/task15/*  (global_importance_*.csv, permutation_importance.csv, local_explanations.csv, individual_incident_analysis.md,
#          uncertainty_*.csv, misclassification_*.csv, risk_scores.csv, risk_config.json, sensitivity_*.csv, task15_summary.md)
#          figures/task15/*.png
#
# Part A  Explainability (model-specific, no external explainer needed)
#   * Models: Logistic Regression for (1) severity (info / medium / high / critical; 'low' has 9 rows and is excluded, as in Task 05) and (2) confirmed harm (binary).
#     A linear model on TF-IDF + tabular features is chosen on purpose: its logit is an EXACT sum of  coefficient x feature value,
#     so local explanations are exact decompositions (relative to the training average), not approximations (unlike LIME) and need no sampling.
#   * Global : signed coefficients, permutation importance on the held-out test rows, agreement with a Random-Forest importance ranking.
#   * Local  : per-incident contribution = coefficient x (feature value - training mean), the same baseline as SHAP's LinearExplainer (TP / TN / FP / FN, borderline).
#   * Uncertainty: out-of-fold probabilities, calibration (Brier, reliability curve), entropy and margin, selective prediction (accuracy vs coverage).
#   * Misclassification analysis: confusion matrix, off-by-one vs far errors, error rate by attack category / confidence level / incident kind / text length.
#   * SHAP is used only if installed; LIME is NOT used (a linear model's own contributions are exact, LIME would only approximate them).
# Part B  Illustrative risk score  R = 0.40*S + 0.30*H + 0.20*E + 0.10*A   (each component 0-100)
#   S severity, H harm probability, E exposure, A autonomy risk. Mappings, weights and thresholds are JUSTIFIED below, then stress-tested
#   (random weight perturbation, one-at-a-time weights, alternative mappings, threshold shifts).
#   R is a HEURISTIC for triage and teaching. It is NOT a validated standard, has no ground-truth outcome to calibrate against,
#   and the archive counts incidents that were reported, not real-world attack rates.

# %% Imports and configuration
import json
import sys
import warnings
from pathlib import Path

import matplotlib
try:
    get_ipython()                                   # inside Jupyter / Colab: keep inline plots
except NameError:
    matplotlib.use("Agg")                           # plain script: write PNGs, no window
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from scipy.stats import spearmanr
from sklearn.calibration import CalibratedClassifierCV, calibration_curve
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder

warnings.filterwarnings("ignore")
SEED = 42
np.random.seed(SEED)
sns.set_theme(style="whitegrid")
OUT, FIG = Path("outputs/task15"), Path("figures/task15")
OUT.mkdir(parents=True, exist_ok=True); FIG.mkdir(parents=True, exist_ok=True)

def savefig(fig, name):
    fig.tight_layout(); fig.savefig(FIG / name, dpi=150); plt.show(); plt.close(fig)

def md_table(d, floatfmt=3):
    d = d.copy()
    for c in d.columns:
        if pd.api.types.is_float_dtype(d[c]): d[c] = d[c].map(lambda v: "" if pd.isna(v) else f"{v:.{floatfmt}f}")
    head = "| " + " | ".join(map(str, d.columns)) + " |\n|" + "---|" * len(d.columns) + "\n"
    return head + "\n".join("| " + " | ".join(str(x).replace("|", "/").replace("\n", " ") for x in r) + " |" for r in d.itertuples(index=False))

df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"]).reset_index(drop=True)
df["region_includes_global"] = df["region_includes_global"].astype(int)
CODES = [c[4:] for c in df.columns if c.startswith("atk_")]
ATK = [f"atk_{c}" for c in CODES]
NUM = ["confidence_ord", "title_word_count", "summary_word_count", "n_attack_labels", "region_includes_global"]   # same 'main' feature set as Task 05
CAT = ["ai_involvement"]
FEATURES = ["text_all"] + NUM + ATK + CAT
SEV_CLASSES = ["info", "medium", "high", "critical"]
print("rows:", len(df), "| random split:", df.split_random.value_counts().to_dict())

# %% Models (same preprocessing as Task 05 'main'; everything learned sits inside the Pipeline)
def make_pre():
    return ColumnTransformer([("text", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=5000, sublinear_tf=True), "text_all"),
                              ("num", MinMaxScaler(), NUM), ("bin", "passthrough", ATK), ("cat", OneHotEncoder(handle_unknown="ignore"), CAT)])

def make_lr():
    from sklearn.pipeline import Pipeline
    return Pipeline([("pre", make_pre()), ("clf", LogisticRegression(max_iter=3000, class_weight="balanced", C=1.0))])

def make_rf():
    from sklearn.pipeline import Pipeline
    return Pipeline([("pre", make_pre()), ("clf", RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample", n_jobs=-1, random_state=SEED))])

# severity task (4 classes) and harm task (binary)
sev = df[df.severity.isin(SEV_CLASSES)].copy()
sev["y"] = sev.severity.map({c: i for i, c in enumerate(SEV_CLASSES)})
sev_tr, sev_te = sev[sev.split_random == "train"], sev[sev.split_random == "test"]
df["y_harm"] = df.real_harm_confirmed.astype(int)
h_tr, h_te = df[df.split_random == "train"], df[df.split_random == "test"]

sev_lr = make_lr().fit(sev_tr[FEATURES], sev_tr.y)
harm_lr = make_lr().fit(h_tr[FEATURES], h_tr.y_harm)
sev_rf = make_rf().fit(sev_tr[FEATURES], sev_tr.y)
harm_rf = make_rf().fit(h_tr[FEATURES], h_tr.y_harm)

perf = pd.DataFrame([
    dict(task="severity", model="LogReg", n_test=len(sev_te), accuracy=accuracy_score(sev_te.y, sev_lr.predict(sev_te[FEATURES])),
         f1_macro=f1_score(sev_te.y, sev_lr.predict(sev_te[FEATURES]), average="macro"), auc=np.nan),
    dict(task="severity", model="RandomForest", n_test=len(sev_te), accuracy=accuracy_score(sev_te.y, sev_rf.predict(sev_te[FEATURES])),
         f1_macro=f1_score(sev_te.y, sev_rf.predict(sev_te[FEATURES]), average="macro"), auc=np.nan),
    dict(task="harm", model="LogReg", n_test=len(h_te), accuracy=accuracy_score(h_te.y_harm, harm_lr.predict(h_te[FEATURES])),
         f1_macro=f1_score(h_te.y_harm, harm_lr.predict(h_te[FEATURES]), average="macro"), auc=roc_auc_score(h_te.y_harm, harm_lr.predict_proba(h_te[FEATURES])[:, 1])),
    dict(task="harm", model="RandomForest", n_test=len(h_te), accuracy=accuracy_score(h_te.y_harm, harm_rf.predict(h_te[FEATURES])),
         f1_macro=f1_score(h_te.y_harm, harm_rf.predict(h_te[FEATURES]), average="macro"), auc=roc_auc_score(h_te.y_harm, harm_rf.predict_proba(h_te[FEATURES])[:, 1]))])
perf.to_csv(OUT / "explained_model_performance.csv", index=False)
print(perf.round(3).to_string(index=False))

def names_of(model):                      # each model has its own TF-IDF vocabulary (fitted on its own training rows)
    full = model[:-1].get_feature_names_out(); return np.array([n.split("__", 1)[1] for n in full]), np.array([n.split("__", 1)[0] for n in full])
FEAT_NAMES, FEAT_KIND = names_of(harm_lr)           # harm model
SEV_NAMES, SEV_KIND = names_of(sev_lr)              # severity model
MU = {id(harm_lr): harm_lr[:-1].transform(h_tr[FEATURES]).toarray().mean(0), id(sev_lr): sev_lr[:-1].transform(sev_tr[FEATURES]).toarray().mean(0)}   # training-mean baseline
def pretty(n): return n.replace("ai_involvement_", "AI=").replace("atk_", "attack=")

# %% A1. Global explanation: signed coefficients
def top_coef(coefs, k=15):
    s = pd.Series(coefs, index=FEAT_NAMES).sort_values()
    return pd.concat([s.head(k), s.tail(k)])

coef_h = harm_lr[-1].coef_[0]
pd.DataFrame({"feature": FEAT_NAMES, "kind": FEAT_KIND, "coef_harm": coef_h}).sort_values("coef_harm").to_csv(OUT / "global_importance_harm_coefficients.csv", index=False)
sev_coef = pd.DataFrame(sev_lr[-1].coef_.T, index=SEV_NAMES, columns=SEV_CLASSES); sev_coef.insert(0, "kind", SEV_KIND)
sev_coef.to_csv(OUT / "global_importance_severity_coefficients.csv")

fig, ax = plt.subplots(figsize=(8, 7)); s = top_coef(coef_h)
ax.barh([pretty(i) for i in s.index], s.values, color=np.where(s.values > 0, "#c0392b", "#2c7fb8"))
ax.set_title("Confirmed harm: strongest coefficients (red = pushes towards harm)"); ax.set_xlabel("logistic-regression coefficient (features scaled; text = TF-IDF)")
savefig(fig, "01_harm_global_coefficients.png")

fig, axes = plt.subplots(2, 2, figsize=(13, 9))
for ax, c in zip(axes.ravel(), SEV_CLASSES):
    s = sev_coef[c].sort_values(); s = pd.concat([s.head(7), s.tail(7)])
    ax.barh([pretty(i) for i in s.index], s.values, color=np.where(s.values > 0, "#c0392b", "#2c7fb8")); ax.set_title(f"Severity = {c}")
fig.suptitle("Severity model: top positive / negative coefficients per class"); savefig(fig, "02_severity_global_coefficients.png")

# %% A2. Global explanation: permutation importance (held-out test rows, model-agnostic check) + agreement with Random Forest
def perm_table(model, X, y, scoring, name):
    r = permutation_importance(model, X[FEATURES], y, scoring=scoring, n_repeats=30, random_state=SEED, n_jobs=1)
    return pd.DataFrame(dict(model_task=name, feature=FEATURES, importance_mean=r.importances_mean, importance_std=r.importances_std))

perm = pd.concat([perm_table(sev_lr, sev_te, sev_te.y, "f1_macro", "severity (drop in macro-F1)"),
                  perm_table(harm_lr, h_te, h_te.y_harm, "roc_auc", "harm (drop in ROC-AUC)")])
perm.to_csv(OUT / "permutation_importance.csv", index=False)
GROUP = {"text_all": "text (TF-IDF)", **{c: "attack-category flags" for c in ATK}, **{c: "tabular counts / confidence / region" for c in NUM}, "ai_involvement": "AI involvement"}

def group_perm(model, X, y, scoring, reps=30):
    """Permute a whole feature GROUP at once (all attack flags together) -> importance of a concept, not of one column."""
    rng = np.random.default_rng(SEED); base = {"f1_macro": lambda m, d: f1_score(y, m.predict(d), average="macro"),
                                              "roc_auc": lambda m, d: roc_auc_score(y, m.predict_proba(d)[:, 1])}[scoring](model, X[FEATURES]); rows = []
    groups = {}
    for f, g in GROUP.items(): groups.setdefault(g, []).append(f)
    for g, cols in groups.items():
        drops = []
        for _ in range(reps):
            Xp = X[FEATURES].copy(); idx = rng.permutation(len(Xp)); Xp[cols] = Xp[cols].iloc[idx].to_numpy()
            drops.append(base - {"f1_macro": lambda m, d: f1_score(y, m.predict(d), average="macro"), "roc_auc": lambda m, d: roc_auc_score(y, m.predict_proba(d)[:, 1])}[scoring](model, Xp))
        rows.append(dict(group=g, drop_mean=np.mean(drops), drop_std=np.std(drops)))
    return pd.DataFrame(rows).sort_values("drop_mean", ascending=False)

gp_sev = group_perm(sev_lr, sev_te, sev_te.y.to_numpy(), "f1_macro"); gp_harm = group_perm(harm_lr, h_te, h_te.y_harm.to_numpy(), "roc_auc")
gp_sev.assign(task="severity").to_csv(OUT / "permutation_importance_grouped.csv", index=False)
gp_harm.assign(task="harm").to_csv(OUT / "permutation_importance_grouped.csv", mode="a", header=False, index=False)

fig, axes = plt.subplots(1, 2, figsize=(13, 4.5))
for ax, g, t in zip(axes, [gp_sev, gp_harm], ["Severity (drop in macro-F1)", "Harm (drop in ROC-AUC)"]):
    ax.barh(g.group, g.drop_mean, xerr=g.drop_std, color="#7f8c8d"); ax.set_title(t); ax.invert_yaxis(); ax.axvline(0, color="k", lw=.6)
fig.suptitle("Permutation importance by feature group (30 repeats, test rows, error bar = std)"); savefig(fig, "03_permutation_importance_groups.png")

# agreement between two explanation methods (does the story depend on the method?)
rf_imp = pd.Series(harm_rf[-1].feature_importances_, index=FEAT_NAMES)
agree = pd.DataFrame(dict(lr_abs_coef=np.abs(coef_h), rf_importance=rf_imp.values), index=FEAT_NAMES)
rho, _ = spearmanr(agree.lr_abs_coef, agree.rf_importance)
top_lr, top_rf = set(agree.lr_abs_coef.nlargest(30).index), set(agree.rf_importance.nlargest(30).index)
agree_row = dict(spearman_rank=rho, top30_overlap=len(top_lr & top_rf), top30_shared=", ".join(sorted(top_lr & top_rf)[:15]))
pd.DataFrame([agree_row]).to_csv(OUT / "method_agreement_harm.csv", index=False)
print("LogReg vs RandomForest importance: Spearman =", round(rho, 3), "| top-30 overlap =", len(top_lr & top_rf))

# optional SHAP (only if installed)
HAS_SHAP = False
try:
    import shap
    Xtr = harm_lr[:-1].transform(h_tr[FEATURES]); Xte = harm_lr[:-1].transform(h_te[FEATURES])
    expl = shap.LinearExplainer(harm_lr[-1], Xtr.toarray()); sv = expl.shap_values(Xte.toarray())
    shap.summary_plot(sv, Xte.toarray(), feature_names=[pretty(n) for n in FEAT_NAMES], max_display=15, show=False)
    plt.title("SHAP summary: confirmed-harm model (test rows)"); plt.tight_layout(); plt.savefig(FIG / "04_shap_summary_harm.png", dpi=150); plt.close(); HAS_SHAP = True
except Exception as e:
    print("SHAP skipped:", type(e).__name__, str(e)[:100])

# %% A3. Out-of-fold predictions for ALL incidents (honest probabilities: no row is scored by a model that saw it)
skf = StratifiedKFold(5, shuffle=True, random_state=SEED)
sev_oof = cross_val_predict(make_lr(), sev[FEATURES], sev.y, cv=skf, method="predict_proba")
sev_all_model = make_lr().fit(sev[FEATURES], sev.y)                         # used only to score the 9 'low' rows, which the 4-class model never trains on
harm_raw_oof = cross_val_predict(make_lr(), df[FEATURES], df.y_harm, cv=skf, method="predict_proba")[:, 1]
harm_cal_oof = cross_val_predict(CalibratedClassifierCV(make_lr(), method="sigmoid", cv=3), df[FEATURES], df.y_harm, cv=skf, method="predict_proba")[:, 1]

P_SEV = np.full((len(df), 4), np.nan)
P_SEV[sev.index.to_numpy()] = sev_oof
low_idx = df.index[~df.severity.isin(SEV_CLASSES)]
P_SEV[low_idx.to_numpy()] = sev_all_model.predict_proba(df.loc[low_idx, FEATURES])
df["sev_pred"] = [SEV_CLASSES[i] for i in P_SEV.argmax(1)]
df["sev_pred_conf"] = P_SEV.max(1)
for i, c in enumerate(SEV_CLASSES): df[f"p_sev_{c}"] = P_SEV[:, i]
srt = np.sort(P_SEV, axis=1)
df["sev_margin"] = srt[:, -1] - srt[:, -2]
df["sev_entropy_norm"] = -(P_SEV * np.log(P_SEV + 1e-12)).sum(1) / np.log(4)
df["p_harm_raw"], df["p_harm"] = harm_raw_oof, harm_cal_oof
df["harm_pred"] = (df.p_harm >= 0.5).astype(int)

brier = pd.DataFrame([dict(model="harm LogReg, class_weight=balanced (raw)", brier=brier_score_loss(df.y_harm, df.p_harm_raw), auc=roc_auc_score(df.y_harm, df.p_harm_raw), mean_predicted=df.p_harm_raw.mean()),
                      dict(model="harm LogReg + sigmoid calibration (used for H)", brier=brier_score_loss(df.y_harm, df.p_harm), auc=roc_auc_score(df.y_harm, df.p_harm), mean_predicted=df.p_harm.mean()),
                      dict(model="constant base-rate predictor", brier=brier_score_loss(df.y_harm, np.full(len(df), df.y_harm.mean())), auc=0.5, mean_predicted=df.y_harm.mean())])
brier.to_csv(OUT / "uncertainty_calibration_harm.csv", index=False)

fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
for lab, p, col in [("raw (balanced weights)", df.p_harm_raw, "#c0392b"), ("calibrated (used)", df.p_harm, "#2c7fb8")]:
    fr, mp = calibration_curve(df.y_harm, p, n_bins=8, strategy="quantile"); axes[0].plot(mp, fr, "o-", label=lab, color=col)
axes[0].plot([0, 1], [0, 1], "k--", lw=.8, label="perfect"); axes[0].set(xlabel="predicted P(harm)", ylabel="observed share with confirmed harm", title="Reliability curve (out-of-fold)"); axes[0].legend()
axes[1].hist([df.p_harm[df.y_harm == 0], df.p_harm[df.y_harm == 1]], bins=15, label=["no confirmed harm", "confirmed harm"], color=["#7f8c8d", "#c0392b"], stacked=True)
axes[1].set(xlabel="calibrated P(harm)", ylabel="incidents", title="Where the harm model is unsure (mid-range bars)"); axes[1].legend()
savefig(fig, "05_harm_calibration_uncertainty.png")

# %% A4. Severity uncertainty and selective prediction
sv = df.loc[sev.index].copy(); sv["correct"] = (sv.sev_pred == sv.severity)
unc = pd.DataFrame([dict(group="all", n=len(sv), accuracy=sv.correct.mean(), mean_conf=sv.sev_pred_conf.mean(), mean_entropy=sv.sev_entropy_norm.mean()),
                    dict(group="correct", n=int(sv.correct.sum()), accuracy=1.0, mean_conf=sv[sv.correct].sev_pred_conf.mean(), mean_entropy=sv[sv.correct].sev_entropy_norm.mean()),
                    dict(group="wrong", n=int((~sv.correct).sum()), accuracy=0.0, mean_conf=sv[~sv.correct].sev_pred_conf.mean(), mean_entropy=sv[~sv.correct].sev_entropy_norm.mean())])
unc.to_csv(OUT / "uncertainty_severity.csv", index=False)
order = sv.sev_pred_conf.sort_values(ascending=False).index
sel = pd.DataFrame([dict(coverage=k / len(sv), accuracy=sv.loc[order[:k], "correct"].mean(), threshold=sv.loc[order[k - 1], "sev_pred_conf"]) for k in range(20, len(sv) + 1, 10)])
sel.to_csv(OUT / "uncertainty_selective_prediction.csv", index=False)

fig, axes = plt.subplots(1, 3, figsize=(16, 4.5))
axes[0].hist([sv[sv.correct].sev_pred_conf, sv[~sv.correct].sev_pred_conf], bins=12, stacked=True, label=["correct", "wrong"], color=["#2c7fb8", "#c0392b"])
axes[0].set(xlabel="top-class probability", ylabel="incidents", title="Severity confidence: correct vs wrong"); axes[0].legend()
axes[1].plot(sel.coverage, sel.accuracy, "o-", color="#2c7fb8"); axes[1].axhline(sv.correct.mean(), color="k", ls="--", lw=.8, label="accuracy on everything")
axes[1].set(xlabel="coverage (share answered, most confident first)", ylabel="accuracy", title="Selective prediction: abstain when unsure"); axes[1].legend()
sns.boxplot(data=sv, x="severity", y="sev_entropy_norm", order=SEV_CLASSES, ax=axes[2], color="#bdc3c7"); axes[2].set(title="Predictive entropy by true severity", ylabel="normalised entropy (0 sure, 1 uniform)")
savefig(fig, "06_severity_uncertainty.png")

# %% A5. Misclassification analysis
cm = confusion_matrix(sv.severity, sv.sev_pred, labels=SEV_CLASSES)
ordn = {c: i for i, c in enumerate(SEV_CLASSES)}
sv["dist"] = (sv.severity.map(ordn) - sv.sev_pred.map(ordn)).abs()
sv["error_type"] = np.where(sv.dist == 0, "correct", np.where(sv.dist == 1, "off-by-one", "far (>=2 levels)"))
err_sum = sv.error_type.value_counts().rename_axis("error_type").reset_index(name="n"); err_sum["share_%"] = 100 * err_sum.n / len(sv); err_sum.to_csv(OUT / "misclassification_severity_summary.csv", index=False)
sv[sv.dist > 0].sort_values(["dist", "sev_pred_conf"], ascending=False)[["incident_id", "title", "attack_labels", "severity", "sev_pred", "sev_pred_conf", "error_type"]].to_csv(OUT / "misclassification_severity_cases.csv", index=False)
fn = df[(df.y_harm == 1) & (df.harm_pred == 0)][["incident_id", "title", "attack_labels", "p_harm"]]; fp = df[(df.y_harm == 0) & (df.harm_pred == 1)][["incident_id", "title", "attack_labels", "p_harm"]]
fn.sort_values("p_harm").to_csv(OUT / "misclassification_harm_false_negatives.csv", index=False); fp.sort_values("p_harm", ascending=False).to_csv(OUT / "misclassification_harm_false_positives.csv", index=False)

def err_by(col_series, name):
    d = pd.DataFrame(dict(g=col_series.values, wrong=(~sv.correct).values)).groupby("g").wrong.agg(["size", "mean"]).reset_index()
    d.columns = [name, "n", "error_rate"]; return d
rows = []
for c in CODES:
    m = sv[f"atk_{c}"] == 1
    if m.sum() >= 5: rows.append(dict(attack_category=c, n=int(m.sum()), error_rate=1 - sv[m].correct.mean()))
e_attack = pd.DataFrame(rows).sort_values("error_rate", ascending=False)
e_conf = err_by(sv.confidence_level, "confidence_level"); e_kind = err_by(sv.incident_kind, "incident_kind")
e_len = err_by(pd.qcut(sv.summary_word_count, 4, duplicates="drop").astype(str), "summary_length_quartile")
mis_tables = pd.concat([e_attack.assign(dimension="attack category").rename(columns={"attack_category": "group"}), e_conf.assign(dimension="confidence level").rename(columns={"confidence_level": "group"}),
                        e_kind.assign(dimension="incident kind").rename(columns={"incident_kind": "group"}), e_len.assign(dimension="summary length").rename(columns={"summary_length_quartile": "group"})])
mis_tables[["dimension", "group", "n", "error_rate"]].to_csv(OUT / "misclassification_by_group.csv", index=False)

fig, axes = plt.subplots(1, 3, figsize=(17, 4.8))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=SEV_CLASSES, yticklabels=SEV_CLASSES, ax=axes[0], cbar=False); axes[0].set(xlabel="predicted", ylabel="archive label", title="Severity confusion matrix (out-of-fold)")
axes[1].barh(e_attack.attack_category, e_attack.error_rate, color="#e67e22"); axes[1].invert_yaxis(); axes[1].axvline(1 - sv.correct.mean(), color="k", ls="--", lw=.8)
axes[1].set(xlabel="severity error rate", title="Error rate by attack category (n>=5; dashed = overall)")
axes[2].bar(["correct", "off-by-one", "far (>=2)"], [err_sum.set_index("error_type").n.get(k, 0) for k in ["correct", "off-by-one", "far (>=2 levels)"]], color=["#2c7fb8", "#f1c40f", "#c0392b"])
axes[2].set(ylabel="incidents", title="Most severity errors are neighbouring classes?"); savefig(fig, "07_severity_misclassification.png")

# %% A6. Local (individual) explanations: exact contribution = coefficient x (value - training mean)
def contributions(model, row, class_idx=None):
    """coef x (x - training mean): same baseline as SHAP's LinearExplainer. Without the baseline, features that are 'on' for almost every row
    (global region, confidence a) would show a large constant push that the intercept cancels, which misleads. Sum = logit - mean training logit."""
    x = model[:-1].transform(row[FEATURES]).toarray().ravel(); coef = model[-1].coef_[0 if class_idx is None else class_idx]
    return pd.Series(coef * (x - MU[id(model)]), index=names_of(model)[0])[lambda s: s.abs() > 1e-9].sort_values()

def top_k(s, k=5): return pd.concat([s.head(k), s.tail(k)]).drop_duplicates()
def pick(mask, sort_col, asc=False):
    d = df[mask].sort_values(sort_col, ascending=asc); return d.index[0] if len(d) else None
cases = {"true positive (harm found, confident)": pick((df.y_harm == 1) & (df.harm_pred == 1), "p_harm"),
         "true negative (no harm, confident)": pick((df.y_harm == 0) & (df.harm_pred == 0), "p_harm", True),
         "false negative (harm missed)": pick((df.y_harm == 1) & (df.harm_pred == 0), "p_harm", True),
         "false positive (harm predicted, not confirmed)": pick((df.y_harm == 0) & (df.harm_pred == 1), "p_harm"),
         "borderline (P(harm) closest to 0.5)": (df.p_harm - 0.5).abs().idxmin()}
cases = {k: v for k, v in cases.items() if v is not None}
loc_rows = []
fig, axes = plt.subplots(1, len(cases), figsize=(5.2 * len(cases), 5.2))
axes = np.atleast_1d(axes)
for ax, (label, i) in zip(axes, cases.items()):
    c = top_k(contributions(harm_lr, df.loc[[i]])); ax.barh([pretty(n) for n in c.index], c.values, color=np.where(c.values > 0, "#c0392b", "#2c7fb8"))
    ax.set_title(f"{label}\n{df.incident_id[i][:38]}\nP(harm)={df.p_harm[i]:.2f}  truth={'harm' if df.y_harm[i] else 'none'}", fontsize=8.5)
    for n, v in c.items(): loc_rows.append(dict(case=label, incident_id=df.incident_id[i], feature=pretty(n), contribution=v))
fig.suptitle("Local explanations for harm (red raises the harm logit, blue lowers it)"); savefig(fig, "08_local_explanations_harm.png")
pd.DataFrame(loc_rows).to_csv(OUT / "local_explanations.csv", index=False)

# severity local explanation for two incidents (one correct, one wrong)
sev_cases = {"severity: correct, confident": sv[sv.correct].sev_pred_conf.idxmax(), "severity: wrong, confident": sv[~sv.correct].sev_pred_conf.idxmax()}
fig, axes = plt.subplots(1, 2, figsize=(13, 5))
for ax, (label, i) in zip(axes, sev_cases.items()):
    k = ordn[df.sev_pred[i]]; c = top_k(contributions(sev_lr, df.loc[[i]], k)); ax.barh([pretty(n) for n in c.index], c.values, color=np.where(c.values > 0, "#c0392b", "#2c7fb8"))
    ax.set_title(f"{label}\n{df.incident_id[i][:40]}\narchive={df.severity[i]}  predicted={df.sev_pred[i]} ({df.sev_pred_conf[i]:.2f})", fontsize=9)
fig.suptitle("Local explanation of the PREDICTED severity class"); savefig(fig, "09_local_explanations_severity.png")

# %% B1. Risk score components  R = 0.40*S + 0.30*H + 0.20*E + 0.10*A  (all components 0-100)
W = dict(S=0.40, H=0.30, E=0.20, A=0.10)
# S: archive severity (editorial label) mapped to 0-100. Ordinal labels, so the numbers are anchors, not measurements. 'info' = no direct security impact, 'critical' = maximum.
S_MAP = dict(info=10, low=30, medium=50, high=75, critical=100)
# H: calibrated out-of-fold P(confirmed harm) x 100 (model estimate, so the same formula works for a NEW incident that has no archive label yet).
# E: how widely the issue can reach. 0.40 region reach + 0.40 incident kind (deployed incident > vulnerability > report > research > policy) + 0.20 landmark flag. source_count is constant (=1) in this archive, so it carries no signal.
REGION_REACH = dict(global_=1.0, multi=0.7, single=0.4)
KIND_EXPOSURE = dict(incident=1.0, vulnerability=0.8, report=0.5, research=0.4, policy=0.2)
# A: autonomy risk = how much an agent can act without a human step. 0.5 x AI-involvement + 0.5 x the most autonomy-relevant attack label present.
AI_SCORE = {"confirmed": 1.0, "unverified": 0.5, "disputed": 0.3, "not-applicable": 0.0}
ATTACK_AUTONOMY = dict(ROGUE=1.0, MCP=0.9, IPI=0.8, SANDBOX=0.8, SUPPLY=0.6, EXFIL=0.6, CRED=0.5, INFRA=0.4, WEAPON=0.4, OTHER=0.3, EVAL=0.2, GOV=0.1)
TIERS = [(80, "CRITICAL"), (60, "HIGH"), (35, "MEDIUM"), (0, "LOW")]       # justified below with reference profiles

def tier(r): return next(name for lim, name in TIERS if r >= lim)
def comp_S(sev_label): return S_MAP[sev_label]
def comp_E(row):
    reach = REGION_REACH["global_"] if row.region_includes_global else (REGION_REACH["multi"] if row.n_regions > 1 else REGION_REACH["single"])
    return 100 * (0.40 * reach + 0.40 * KIND_EXPOSURE[row.incident_kind] + 0.20 * int(row.is_landmark_event))
def comp_A(row):
    atk = max([ATTACK_AUTONOMY[c] for c in CODES if row[f"atk_{c}"] == 1] or [0.3]); return 100 * (0.5 * AI_SCORE[row.ai_involvement] + 0.5 * atk)

df["S"] = df.severity.map(comp_S).astype(float)
df["H"] = 100 * df.p_harm
df["E"] = df.apply(comp_E, axis=1)
df["A"] = df.apply(comp_A, axis=1)
df["R"] = W["S"] * df.S + W["H"] * df.H + W["E"] * df.E + W["A"] * df.A
df["risk_tier"] = df.R.map(tier)
# expected severity score when only the model is available (new incident without an archive label)
df["S_model"] = P_SEV @ np.array([S_MAP[c] for c in SEV_CLASSES])
df["R_model_only"] = W["S"] * df.S_model + W["H"] * df.H + W["E"] * df.E + W["A"] * df.A
df["human_review"] = ((df.sev_pred_conf < 0.40) | ((df.p_harm - 0.5).abs() < 0.10) | ((df.severity.map(S_MAP) - df.sev_pred.map(S_MAP)).abs() >= 45)).astype(int)

# reference profiles used to justify the thresholds (scores computed with the same weights)
prof = pd.DataFrame([dict(profile="research note, no harm, global, low autonomy", S=30, H=10, E=40, A=30),
                     dict(profile="vulnerability disclosed, harm unlikely, medium autonomy", S=50, H=25, E=60, A=60),
                     dict(profile="real incident, high severity, harm likely, agent involved", S=75, H=70, E=80, A=80),
                     dict(profile="critical incident, confirmed harm, global, autonomous agent", S=100, H=95, E=95, A=95),
                     dict(profile="critical severity, 50% harm, mid exposure/autonomy (stays HIGH: needs likely harm to be CRITICAL)", S=100, H=50, E=50, A=50),
                     dict(profile="critical severity, 70% harm, E=A=65 (just reaches CRITICAL)", S=100, H=70, E=65, A=65)])
prof["R"] = W["S"] * prof.S + W["H"] * prof.H + W["E"] * prof.E + W["A"] * prof.A; prof["tier"] = prof.R.map(tier)
prof.to_csv(OUT / "risk_threshold_reference_profiles.csv", index=False)

risk_cols = ["incident_id", "date", "title", "attack_labels", "severity", "sev_pred", "sev_pred_conf", "p_harm", "real_harm_confirmed", "harm_pred", "S", "H", "E", "A", "R", "risk_tier", "S_model", "R_model_only", "human_review"]
df[risk_cols].sort_values("R", ascending=False).to_csv(OUT / "risk_scores.csv", index=False)
json.dump(dict(formula="R = 0.40*S + 0.30*H + 0.20*E + 0.10*A", weights=W, severity_map=S_MAP, region_reach=REGION_REACH, kind_exposure=KIND_EXPOSURE, ai_involvement_score=AI_SCORE,
               attack_autonomy=ATTACK_AUTONOMY, exposure_formula="E = 100*(0.40*region_reach + 0.40*kind_exposure + 0.20*landmark)", autonomy_formula="A = 100*(0.5*ai_involvement + 0.5*max attack autonomy)",
               tiers=[dict(min_score=a, name=b) for a, b in TIERS], seed=SEED, status="heuristic, not a validated standard"), open(OUT / "risk_config.json", "w"), indent=2)

tier_counts = df.risk_tier.value_counts().reindex(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).fillna(0).astype(int)
cross = pd.crosstab(df.severity, df.risk_tier).reindex(index=["critical", "high", "medium", "low", "info"], columns=["CRITICAL", "HIGH", "MEDIUM", "LOW"]).fillna(0).astype(int)
cross.to_csv(OUT / "risk_tier_vs_archive_severity.csv")
print(tier_counts.to_dict()); print(prof[["profile", "R", "tier"]].round(1).to_string(index=False))

# sanity checks that are NOT circular: R without S (H, E, A rescaled) vs the archive severity, and H vs observed harm
r_noS = (W["H"] * df.H + W["E"] * df.E + W["A"] * df.A) / (1 - W["S"])
sanity = pd.DataFrame([dict(check="Spearman(R, archive severity)  [partly circular: S is inside R]", value=spearmanr(df.R, df.severity.map(S_MAP))[0]),
                       dict(check="Spearman(R without S, archive severity)  [not circular]", value=spearmanr(r_noS, df.severity.map(S_MAP))[0]),
                       dict(check="ROC-AUC of H for observed confirmed harm (out-of-fold)", value=roc_auc_score(df.y_harm, df.H)),
                       dict(check="mean R of incidents with confirmed harm", value=df[df.y_harm == 1].R.mean()), dict(check="mean R of incidents without confirmed harm", value=df[df.y_harm == 0].R.mean()),
                       dict(check="share of incidents flagged for human review", value=df.human_review.mean())])
sanity.to_csv(OUT / "risk_sanity_checks.csv", index=False)

fig, axes = plt.subplots(1, 3, figsize=(17, 4.8))
axes[0].hist(df.R, bins=25, color="#34495e"); [axes[0].axvline(l, color="r", ls="--", lw=.9) for l, _ in TIERS[:-1]]; axes[0].set(xlabel="risk score R", ylabel="incidents", title="Distribution of R (dashed = tier thresholds 35 / 60 / 80)")
sns.boxplot(data=df, x="severity", y="R", order=["info", "low", "medium", "high", "critical"], ax=axes[1], color="#bdc3c7"); axes[1].set(title="R by archive severity")
sns.heatmap(cross, annot=True, fmt="d", cmap="OrRd", ax=axes[2], cbar=False); axes[2].set(title="Archive severity vs risk tier", xlabel="risk tier", ylabel="archive severity")
savefig(fig, "10_risk_score_distribution.png")

top = df.nlargest(12, "R").iloc[::-1]
fig, ax = plt.subplots(figsize=(11, 6)); left = np.zeros(len(top))
for k, col in zip("SHEA", ["#c0392b", "#e67e22", "#2c7fb8", "#27ae60"]):
    v = W[k] * top[k].to_numpy(); ax.barh(top.incident_id.str[:48], v, left=left, label=f"{k} x {W[k]:.2f}", color=col); left += v
ax.set(xlabel="points contributed to R", title="Top-12 incidents by risk score: what drives each score"); ax.legend(); savefig(fig, "11_risk_top_incidents_breakdown.png")

# %% B2. Sensitivity analysis
base_w = np.array([W["S"], W["H"], W["E"], W["A"]]); comp = df[["S", "H", "E", "A"]].to_numpy()
R0 = comp @ base_w; TIER0 = np.array([tier(r) for r in R0]); TOP20 = set(np.argsort(-R0)[:20])
def tiers_of(r): return np.select([r >= TIERS[0][0], r >= TIERS[1][0], r >= TIERS[2][0]], ["CRITICAL", "HIGH", "MEDIUM"], "LOW")
def compare(R1, label, **extra):
    return dict(scenario=label, spearman_vs_base=spearmanr(R0, R1)[0], top20_overlap=len(TOP20 & set(np.argsort(-R1)[:20])), tier_change_pct=100 * np.mean(tiers_of(R1) != TIER0), mean_abs_shift=np.mean(np.abs(R1 - R0)), **extra)

# (1) random weights around the base weights (Dirichlet, mean = base, concentration 50)
rng = np.random.default_rng(SEED); draws = rng.dirichlet(base_w * 50, size=2000)
rand = pd.DataFrame([compare(comp @ w, "random weights", wS=w[0], wH=w[1], wE=w[2], wA=w[3]) for w in draws]); rand.to_csv(OUT / "sensitivity_random_weights.csv", index=False)
# (2) one-at-a-time: change one weight by +/-0.10 and rescale the others so the sum stays 1
oat = []
for i, k in enumerate("SHEA"):
    for d in (-0.10, 0.10):
        w = base_w.copy(); w[i] = max(w[i] + d, 0); others = [j for j in range(4) if j != i]; w[others] *= (1 - w[i]) / w[others].sum()
        oat.append(compare(comp @ w, f"{k} weight {d:+.2f}", changed=k, delta=d))
oat = pd.DataFrame(oat); oat.to_csv(OUT / "sensitivity_one_at_a_time.csv", index=False)
# (3) alternative mappings and definitions
def alt(name, fn): return compare(fn(), name)
S_alt = {"S linear 0/25/50/75/100": dict(info=0, low=25, medium=50, high=75, critical=100), "S convex 0/10/30/60/100": dict(info=0, low=10, medium=30, high=60, critical=100),
         "S flat-bottom 20/40/60/80/100": dict(info=20, low=40, medium=60, high=80, critical=100)}
rows = [alt(n, lambda m=m: comp[:, 0] * 0 + base_w[0] * df.severity.map(m).to_numpy() + comp[:, 1:] @ base_w[1:]) for n, m in S_alt.items()]
rows.append(alt("S from MODEL expected severity (no archive label)", lambda: df.R_model_only.to_numpy()))
rows.append(alt("H = observed confirmed harm (100 / 0) instead of model", lambda: base_w[0] * comp[:, 0] + base_w[1] * 100 * df.y_harm.to_numpy() + base_w[2] * comp[:, 2] + base_w[3] * comp[:, 3]))
rows.append(alt("H = raw (uncalibrated) probability", lambda: base_w[0] * comp[:, 0] + base_w[1] * 100 * df.p_harm_raw.to_numpy() + base_w[2] * comp[:, 2] + base_w[3] * comp[:, 3]))
rows.append(alt("A = attack-label autonomy only", lambda: base_w[0] * comp[:, 0] + base_w[1] * comp[:, 1] + base_w[2] * comp[:, 2] + base_w[3] * 100 * df[ATK].apply(lambda r: max([ATTACK_AUTONOMY[c] for c in CODES if r[f"atk_{c}"] == 1] or [0.3]), axis=1).to_numpy()))
rows.append(alt("E = kind only", lambda: base_w[0] * comp[:, 0] + base_w[1] * comp[:, 1] + base_w[2] * 100 * df.incident_kind.map(KIND_EXPOSURE).to_numpy() + base_w[3] * comp[:, 3]))
rows.append(alt("equal weights 0.25 each", lambda: comp @ np.full(4, .25)))
rows.append(alt("severity-heavy 0.60 / 0.20 / 0.10 / 0.10", lambda: comp @ np.array([.6, .2, .1, .1])))
alt_df = pd.DataFrame(rows); alt_df.to_csv(OUT / "sensitivity_alternative_definitions.csv", index=False)
# (4) threshold shifts
(tc, th, tm) = (TIERS[0][0], TIERS[1][0], TIERS[2][0])
thr = pd.DataFrame([dict(shift=f"{d:+d} on every threshold", **{t: int(((R0 >= a + d) & (R0 < (b + d if b else 999))).sum()) for t, a, b in [("CRITICAL", tc, None), ("HIGH", th, tc), ("MEDIUM", tm, th)]},
                         LOW=int((R0 < tm + d).sum())) for d in (-10, -5, 0, 5, 10)]); thr.to_csv(OUT / "sensitivity_thresholds.csv", index=False)

fig, axes = plt.subplots(1, 3, figsize=(18, 5))
axes[0].hist(rand.spearman_vs_base, bins=25, color="#2c7fb8"); axes[0].set(xlabel="Spearman rank correlation with base ranking", title="2000 random weight vectors around 0.40/0.30/0.20/0.10")
axes[1].hist(rand.tier_change_pct, bins=25, color="#e67e22"); axes[1].set(xlabel="% of incidents whose tier changes", title="Tier stability under random weights")
tor = oat.copy(); tor["label"] = tor.scenario; axes[2].barh(tor.label, tor.tier_change_pct, color=np.where(tor.delta > 0, "#c0392b", "#2c7fb8")); axes[2].set(xlabel="% tier changes", title="One weight at a time (+/-0.10, others rescaled)")
savefig(fig, "12_risk_sensitivity_weights.png")
fig, ax = plt.subplots(figsize=(11, 5.5)); a = alt_df.sort_values("spearman_vs_base")
ax.barh(a.scenario, a.spearman_vs_base, color="#34495e"); ax.set_xlim(max(0, a.spearman_vs_base.min() - .05), 1)
for y, (s, t) in enumerate(zip(a.spearman_vs_base, a.top20_overlap)): ax.text(s, y, f"  top-20 overlap {t}/20", va="center", fontsize=8)
ax.set(xlabel="Spearman correlation with base ranking", title="Alternative mappings / definitions: how much does the ranking move?"); savefig(fig, "13_risk_sensitivity_definitions.png")

# %% C. Individual incident analysis (one incident from each of 5 attack categories)
def incident_card(i):
    r = df.loc[i]; ch = contributions(harm_lr, df.loc[[i]]); ck = ordn[r.sev_pred]; cs = contributions(sev_lr, df.loc[[i]], ck)
    ph = ", ".join(f"`{pretty(n)}` ({v:+.2f})" for n, v in ch.tail(4)[::-1].items()); nh = ", ".join(f"`{pretty(n)}` ({v:+.2f})" for n, v in ch.head(3).items())
    ps = ", ".join(f"`{pretty(n)}` ({v:+.2f})" for n, v in cs.tail(4)[::-1].items())
    return (f"### {r.incident_id}\n- Title: {r.title}\n- Attack labels: {r.attack_labels} | archive severity: **{r.severity}** | confirmed harm in archive: **{bool(r.real_harm_confirmed)}**\n"
            f"- Model severity: **{r.sev_pred}** (confidence {r.sev_pred_conf:.2f}, margin {r.sev_margin:.2f}, entropy {r.sev_entropy_norm:.2f}); drivers: {ps}\n"
            f"- Model P(harm) = **{r.p_harm:.2f}**; pushes towards harm: {ph}; pushes against: {nh}\n"
            f"- Risk: S={r.S:.0f}, H={r.H:.0f}, E={r.E:.0f}, A={r.A:.0f}  ->  **R = {r.R:.1f} ({r.risk_tier})**; human review flag: {'YES' if r.human_review else 'no'}\n")
chosen = []
for code in ["IPI", "MCP", "CRED", "ROGUE", "SUPPLY"]:
    d = df[(df[f"atk_{code}"] == 1) & (df.n_attack_labels == 1) & (~df.index.isin(chosen))].sort_values("R", ascending=False)
    if len(d): chosen.append(d.index[len(d) // 4])                 # a typical high-risk case, not the extreme maximum
(OUT / "individual_incident_analysis.md").write_text("# Individual incident analysis (Task 15)\n\nContributions are exact logit terms relative to the training average (coefficient x (feature value - training mean)) of the logistic-regression models; probabilities are out-of-fold. "
                                                      "These are associations learned from 395 archive records, not causes.\n\n" + "\n".join(incident_card(i) for i in chosen), encoding="utf-8")

# %% Summary
sens_rand = dict(spearman_median=rand.spearman_vs_base.median(), spearman_p5=rand.spearman_vs_base.quantile(.05), tier_change_median=rand.tier_change_pct.median(), tier_change_p95=rand.tier_change_pct.quantile(.95))
top_text = pd.Series(coef_h, index=FEAT_NAMES)[FEAT_KIND == "text"].sort_values()
md = f"""# Task 15: Explainable AI and risk assessment

## What was explained
Logistic regression (TF-IDF text + attack flags + AI involvement + confidence + counts, same features as Task 05) for **severity** (4 classes) and **confirmed harm**. A linear model was chosen so that every local explanation is an exact sum of coefficient x (feature value - training mean); red = raises the logit above the average incident. SHAP: {'used' if HAS_SHAP else 'not installed, skipped'}; LIME: not used (exact contributions make it unnecessary).

{md_table(perf)}

## Global explanation
- Strongest text terms towards harm: {', '.join(f'`{n}`' for n in top_text.tail(6)[::-1].index)}; against harm: {', '.join(f'`{n}`' for n in top_text.head(6).index)}.
- Permutation importance by group (test rows):

{md_table(gp_sev.assign(task='severity').rename(columns={'drop_mean': 'drop'}).drop(columns='drop_std'))}

{md_table(gp_harm.assign(task='harm').rename(columns={'drop_mean': 'drop'}).drop(columns='drop_std'))}

- Method agreement (harm): Spearman between |LogReg coefficient| and Random-Forest importance = {rho:.2f}; {len(top_lr & top_rf)}/30 top features shared. Partial agreement means the ranking depends on the model; read global importances as model behaviour, not as facts about attacks.

## Uncertainty
{md_table(brier)}

{md_table(unc)}

Severity accuracy rises when the model abstains on low-confidence rows (selective prediction, `uncertainty_selective_prediction.csv`): at 50% coverage accuracy is {sel.iloc[(sel.coverage - .5).abs().argmin()].accuracy:.2f} versus {sv.correct.mean():.2f} on everything.
{int(df.human_review.sum())} of {len(df)} incidents ({100 * df.human_review.mean():.0f}%) are flagged for human review (severity confidence below 0.40, harm probability within 0.10 of 0.5, or severity prediction >= 2 levels away from the archive label; the last test only exists for archived incidents).

## Misclassification
{md_table(err_sum)}

- Harm: {len(fn)} false negatives and {len(fp)} false positives at threshold 0.5 (lists in `misclassification_harm_*.csv`). A 'false positive' may be a real harm the archive never confirmed.
- Highest severity error rate among attack categories (n>=5): {', '.join(f'{r.attack_category} ({r.error_rate:.0%}, n={r.n})' for r in e_attack.head(3).itertuples())}.

## Risk score  R = 0.40 S + 0.30 H + 0.20 E + 0.10 A
| component | definition (0-100) | why |
|---|---|---|
| S severity | archive label mapped info 10, low 30, medium 50, high 75, critical 100 | labels are ordinal, so numbers are anchors; widening steps at the top reflect that critical incidents matter disproportionately |
| H harm probability | calibrated out-of-fold P(confirmed harm) x 100 | works for a new incident with no archive label; sigmoid calibration moves the mean predicted probability from the inflated value caused by balanced class weights back towards the base rate (Brier is essentially unchanged, see table) |
| E exposure | 100 x (0.40 region reach + 0.40 incident kind + 0.20 landmark) | global reach and real deployed incidents expose more people than a regional research note; source_count is constant in this archive and is not used |
| A autonomy risk | 100 x (0.5 AI-involvement + 0.5 strongest attack-label autonomy) | the more an agent acts without a human step (rogue behaviour, MCP, injection), the less time to intervene |

Weights: severity 0.40 and harm 0.30 carry impact, exposure 0.20 and autonomy 0.10 modify it; autonomy is lowest because its inputs are the coarsest. These are judgement calls, tested below, not estimated from data.
Thresholds (CRITICAL >= 80, HIGH >= 60, MEDIUM >= 35) are anchored on reference profiles (CRITICAL needs critical-level severity AND likely harm; a high-severity incident with unlikely harm stays HIGH or MEDIUM):

{md_table(prof.round(1))}

Result: {tier_counts.to_dict()}.

{md_table(cross.reset_index())}

Sanity checks:

{md_table(sanity)}

## Sensitivity analysis
- Random weights around the base (2000 draws): median rank correlation with base {sens_rand['spearman_median']:.3f} (5th percentile {sens_rand['spearman_p5']:.3f}); median {sens_rand['tier_change_median']:.1f}% of incidents change tier (95th percentile {sens_rand['tier_change_p95']:.1f}%).
- Alternative mappings and definitions:

{md_table(alt_df)}

- Threshold shifts:

{md_table(thr)}

## Limits (read before using R)
- R is an illustrative heuristic. Weights, mappings and thresholds are justified judgement, not fitted to any ground-truth risk outcome, and no validated standard exists to compare with.
- S uses the archive's editorial severity label; the archive counts reported incidents, not real-world attack rates.
- H comes from a model trained on 395 rows: wide uncertainty, and 'no confirmed harm' does not mean 'no harm'. Test sets are small, so differences of a few points are not significant.
- Ranking is more stable than tiers: borderline incidents near 35 / 60 / 80 move tiers easily. Use R to order a human review queue, never to trigger an automatic action.
"""
(OUT / "task15_summary.md").write_text(md, encoding="utf-8")
print(md[:3500])
print("\nTask 15 finished. Outputs in", OUT, "and figures in", FIG)
