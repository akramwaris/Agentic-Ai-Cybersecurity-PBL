# %% [markdown]
# # Task 05: Machine-learning-based security prediction
# Needs : data/processed/incidents_processed.csv (Task 02: split_random / split_time columns).
# Install: pip install xgboost sentence-transformers   (both optional, the script skips what is missing)
# Creates: outputs/task05/*.csv, outputs/task05/task05_summary.md, outputs/task05/error_analysis.md,
#          figures/task05/*.png
#
# Three problems
#   A. Severity classification (info / medium / high / critical)    -> 'low' (9 rows) excluded, see below
#   B. Confirmed-harm prediction (binary)   -> 'no confirmed harm' does NOT prove that no harm occurred
#   C. Multi-label attack classification (12 labels) from the text
#
# Protocol (small data, 395 rows, so we are careful):
#   * Every preprocessing step (TF-IDF, scaling, SVD) sits INSIDE the sklearn Pipeline, so it is
#     re-fitted on training rows only, also inside every CV fold.  No leakage from test rows.
#   * Two held-out test sets from Task 02:  split_random (stratified 80/20)  and  split_time
#     (train <= 2026-09-04, test after it = chronological holdout).
#   * Model selection uses 5-fold CV on the TRAINING rows only (macro-F1); the test sets are only reported.
#   * Fixed, sensible hyper-parameters, NO tuning on test data.
#   * Leakage decisions follow outputs/task02/leakage_decisions.csv:
#       main feature set  = text + attack labels + AI involvement + confidence + region flag + counts
#       sensitivity runs  = + incident_kind, + is_landmark_event, + severity (for harm only, leaky on purpose)
# Counts and scores describe THIS archive; they are not real-world attack rates.

# %% Imports and setup
import time
import warnings
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.base import clone
from sklearn.compose import ColumnTransformer
from sklearn.decomposition import TruncatedSVD
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, balanced_accuracy_score,
                             confusion_matrix, f1_score, hamming_loss, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import KFold, StratifiedKFold
from sklearn.multiclass import OneVsRestClassifier
from sklearn.multioutput import ClassifierChain
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, MinMaxScaler, Normalizer, OneHotEncoder
from sklearn.svm import SVC, LinearSVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.utils.class_weight import compute_sample_weight

warnings.filterwarnings("ignore")
try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except Exception as e:                      # keep the script runnable without xgboost
    HAS_XGB = False
    print("xgboost not available -> XGBoost rows will be skipped:", e)

SEED = 42
sns.set_theme(style="whitegrid")
FIG = Path("figures/task05"); OUT = Path("outputs/task05")
FIG.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)

df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"]).reset_index(drop=True)
df["row"] = np.arange(len(df))               # used to look up pre-computed embeddings
CODES = [c[4:] for c in df.columns if c.startswith("atk_")]
ATK = [f"atk_{c}" for c in CODES]
print("rows:", len(df), "| random split:", df.split_random.value_counts().to_dict(),
      "| time split:", df.split_time.value_counts().to_dict())

def savefig(fig, name):
    fig.tight_layout(); fig.savefig(FIG / name, dpi=150); plt.show(); plt.close(fig)

def md_table(d, floatfmt=3):
    d = d.copy()
    for c in d.columns:
        if pd.api.types.is_float_dtype(d[c]): d[c] = d[c].map(lambda v: "" if pd.isna(v) else f"{v:.{floatfmt}f}")
    head = "| " + " | ".join(map(str, d.columns)) + " |\n|" + "---|" * len(d.columns) + "\n"
    return head + "\n".join("| " + " | ".join(map(str, r)) + " |" for r in d.itertuples(index=False))

# %% Optional transformer embeddings (pre-trained, nothing is fitted on our data -> no leakage)
def try_embeddings(texts):
    try:
        from sentence_transformers import SentenceTransformer
        m = SentenceTransformer("all-MiniLM-L6-v2")
        return m.encode(list(texts), normalize_embeddings=True, show_progress_bar=False)
    except Exception as e:
        print("Transformer embeddings NOT available ->", type(e).__name__, str(e)[:120])
        return None

EMB = try_embeddings(df["text_all"])
HAS_EMB = EMB is not None
print("sentence-transformer embeddings:", "ready, shape " + str(EMB.shape) if HAS_EMB else "skipped")

def emb_lookup(X):
    return EMB[np.asarray(X).ravel().astype(int)]

# %% Feature sets (leakage decisions from Task 02)
NUM_MAIN = ["confidence_ord", "title_word_count", "summary_word_count", "n_attack_labels", "region_includes_global"]
BIN_MAIN = ATK
CAT_MAIN = ["ai_involvement"]
VARIANTS = {
    "main":       dict(num=NUM_MAIN, cat=CAT_MAIN),
    "+kind":      dict(num=NUM_MAIN, cat=CAT_MAIN + ["incident_kind"]),
    "+landmark":  dict(num=NUM_MAIN + ["landmark_int"], cat=CAT_MAIN),
    "+severity":  dict(num=NUM_MAIN + ["severity_ord"], cat=CAT_MAIN),     # harm only, leaky on purpose
}
df["region_includes_global"] = df["region_includes_global"].astype(int)

def tfidf():
    return TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=5000, sublinear_tf=True)

def tabular_pre(variant):
    v = VARIANTS[variant]
    return ColumnTransformer([("text", tfidf(), "text_all"),
                              ("num", MinMaxScaler(), v["num"]),
                              ("bin", "passthrough", BIN_MAIN),
                              ("cat", OneHotEncoder(handle_unknown="ignore"), v["cat"])])

# %% Model factories
def base_estimator(name, n_classes):
    if name == "Dummy":        return DummyClassifier(strategy="most_frequent")
    if name == "LogReg":       return LogisticRegression(max_iter=3000, class_weight="balanced", C=1.0)
    if name == "NaiveBayes":   return MultinomialNB(alpha=0.5)
    if name == "DecisionTree": return DecisionTreeClassifier(max_depth=8, min_samples_leaf=2, class_weight="balanced", random_state=SEED)
    if name == "RandomForest": return RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample", n_jobs=-1, random_state=SEED)
    if name == "SVM-linear":   return SVC(kernel="linear", C=1.0, class_weight="balanced", random_state=SEED)
    if name == "XGBoost":
        return XGBClassifier(n_estimators=200, max_depth=4, learning_rate=0.1, subsample=0.8, colsample_bytree=0.5,
                             tree_method="hist", n_jobs=1, random_state=SEED,
                             eval_metric="logloss" if n_classes == 2 else "mlogloss", verbosity=0)
    raise ValueError(name)

def build_pipe(name, variant, n_classes):
    if name.startswith("LSA"):          # dense semantic vectors from TF-IDF + SVD, NOT a transformer
        pre = ColumnTransformer([("t", tfidf(), "text_all")])
        return Pipeline([("pre", pre), ("svd", TruncatedSVD(100, random_state=SEED)), ("norm", Normalizer()),
                         ("clf", LogisticRegression(max_iter=3000, class_weight="balanced"))])
    if name.startswith("SBERT"):        # pre-computed transformer sentence embeddings + linear classifier
        pre = ColumnTransformer([("e", FunctionTransformer(emb_lookup), ["row"])])
        return Pipeline([("pre", pre), ("clf", LogisticRegression(max_iter=3000, class_weight="balanced"))])
    return Pipeline([("pre", tabular_pre(variant)), ("clf", base_estimator(name, n_classes))])

def fit_pipe(pipe, X, y, name):
    if name == "XGBoost":               # XGBoost has no class_weight option -> balanced sample weights
        pipe.fit(X, y, clf__sample_weight=compute_sample_weight("balanced", y))
    else:
        pipe.fit(X, y)
    return pipe

def get_score(pipe, X):
    clf = pipe[-1]
    if hasattr(clf, "predict_proba"): return pipe.predict_proba(X)
    return pipe.decision_function(X)

CLF_NAMES = ["Dummy", "LogReg", "NaiveBayes", "DecisionTree", "RandomForest", "SVM-linear"] + (["XGBoost"] if HAS_XGB else [])
EXTRA_NAMES = ["LSA+LogReg (non-transformer)"] + (["SBERT+LogReg (transformer embeddings)"] if HAS_EMB else [])
ALL_NAMES = CLF_NAMES + EXTRA_NAMES

# %% Metric helpers
def auc_ovr(y, score, classes_idx, fn):
    vals = []
    for k in classes_idx:
        b = (y == k).astype(int)
        if 0 < b.sum() < len(b): vals.append(fn(b, score[:, k]))
    return float(np.mean(vals)) if vals else np.nan

def mc_metrics(y, pred, score, K):
    d = dict(accuracy=accuracy_score(y, pred), balanced_accuracy=balanced_accuracy_score(y, pred),
             precision_macro=precision_score(y, pred, average="macro", zero_division=0),
             recall_macro=recall_score(y, pred, average="macro", zero_division=0),
             f1_macro=f1_score(y, pred, average="macro", zero_division=0),
             f1_weighted=f1_score(y, pred, average="weighted", zero_division=0))
    d["roc_auc_ovr"] = auc_ovr(y, score, range(K), roc_auc_score) if score is not None else np.nan
    d["pr_auc_ovr"] = auc_ovr(y, score, range(K), average_precision_score) if score is not None else np.nan
    return d

def bin_metrics(y, pred, score):
    d = dict(accuracy=accuracy_score(y, pred), balanced_accuracy=balanced_accuracy_score(y, pred),
             precision=precision_score(y, pred, zero_division=0), recall=recall_score(y, pred, zero_division=0),
             f1=f1_score(y, pred, zero_division=0), f1_macro=f1_score(y, pred, average="macro", zero_division=0))
    ok = 0 < y.sum() < len(y)
    d["roc_auc"] = roc_auc_score(y, score) if (ok and score is not None) else np.nan
    d["pr_auc"] = average_precision_score(y, score) if (ok and score is not None) else np.nan
    return d

def bootstrap_ci(y, pred, fn, n=500, seed=SEED):
    rng = np.random.default_rng(seed); vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y)); vals.append(fn(y[i], pred[i]))
    return np.percentile(vals, [2.5, 97.5])

def cv_f1(name, variant, X, y, K, n_splits=5):
    skf = StratifiedKFold(n_splits, shuffle=True, random_state=SEED); sc = []
    for tr, va in skf.split(X, y):
        p = fit_pipe(build_pipe(name, variant, K), X.iloc[tr], y[tr], name)
        sc.append(f1_score(y[va], p.predict(X.iloc[va]), average="macro", zero_division=0))
    return float(np.mean(sc)), float(np.std(sc))

# %% Generic runner for the two supervised problems (severity, harm)
def run_problem(data, target_col, classes, task, variant="main", names=ALL_NAMES, do_cv=True, tag=""):
    """Fits every model on each protocol's TRAIN rows and reports on the matching TEST rows."""
    K = len(classes); rows, store = [], {}
    y_all = data[target_col].to_numpy()
    for protocol, split_col in [("random_split", "split_random"), ("chronological_holdout", "split_time")]:
        tr = (data[split_col] == "train").to_numpy(); te = ~tr
        Xtr, Xte, ytr, yte = data[tr], data[te], y_all[tr], y_all[te]
        for name in names:
            pipe = build_pipe(name, variant, K)
            t0 = time.perf_counter(); fit_pipe(pipe, Xtr, ytr, name); t_fit = time.perf_counter() - t0
            t0 = time.perf_counter(); pred = pipe.predict(Xte); t_inf = time.perf_counter() - t0
            try: score = get_score(pipe, Xte)
            except Exception: score = None
            if K == 2 and score is not None: score = score[:, 1] if score.ndim == 2 else score
            m = mc_metrics(yte, pred, score, K) if K > 2 else bin_metrics(yte, pred, score)
            m.update(task=task, variant=variant, protocol=protocol, model=name, n_train=int(tr.sum()), n_test=int(te.sum()),
                     train_time_s=t_fit, inference_ms_per_row=1000 * t_inf / len(yte))
            if do_cv and protocol == "random_split":
                m["cv5_f1_macro_mean"], m["cv5_f1_macro_std"] = cv_f1(name, variant, Xtr, ytr, K)
            rows.append(m); store[(protocol, name)] = dict(pipe=pipe, pred=pred, score=score, y=yte, idx=data.index[te])
            print(f"  [{task}|{variant}|{protocol}] {name:38s} macroF1={m['f1_macro']:.3f}  bal.acc={m['balanced_accuracy']:.3f}")
    res = pd.DataFrame(rows)
    cvmap = res[res.protocol == "random_split"].set_index("model")["cv5_f1_macro_mean"] if do_cv else None
    res["cv5_f1_macro_mean"] = res["model"].map(cvmap) if do_cv else np.nan
    return res, store

def pick_best(res):
    r = res[(res.model != "Dummy") & (res.protocol == "random_split")].dropna(subset=["cv5_f1_macro_mean"])
    return r.sort_values("cv5_f1_macro_mean", ascending=False).iloc[0]["model"]

# %% A. SEVERITY ---------------------------------------------------------------------------
print("\n=== A. Severity classification ===")
SEV_ALL = ["info", "low", "medium", "high", "critical"]
print("severity counts:", df.severity.value_counts().reindex(SEV_ALL).to_dict())
# Justification for excluding 'low': 9 rows (2.3%) -> about 7 train / 2 test rows (1 in the chronological test).
# A class that small cannot be learnt or evaluated reliably, and one missed row would swing its F1 by 50 points.
# Merging low into medium would hide a real ordinal distinction, so we exclude it and report this decision.
SEV = ["info", "medium", "high", "critical"]
sev_df = df[df.severity.isin(SEV)].reset_index(drop=True)
sev_df["y"] = sev_df.severity.map({s: i for i, s in enumerate(SEV)})
print(f"kept {len(sev_df)} of {len(df)} rows; excluded {len(df) - len(sev_df)} 'low' rows")
sev_res, sev_store = run_problem(sev_df, "y", SEV, "severity", "main")
sev_best = pick_best(sev_res)
print("best severity model by 5-fold CV macro-F1 on train:", sev_best)

# sensitivity: does incident_kind / landmark flag change the picture?  (LogReg, RandomForest, XGBoost only)
sens_models = ["LogReg", "RandomForest"] + (["XGBoost"] if HAS_XGB else [])
sens = []
for var in ["+kind", "+landmark"]:
    r, _ = run_problem(sev_df, "y", SEV, "severity", var, names=sens_models, do_cv=False)
    sens.append(r)
sens.append(sev_res[sev_res.model.isin(sens_models)])
sev_sens = pd.concat(sens)

# %% B. CONFIRMED HARM ---------------------------------------------------------------------
print("\n=== B. Confirmed-harm prediction ===")
df["harm"] = df["harm_int"].astype(int)
print("confirmed harm:", df.harm.value_counts().to_dict())
harm_res, harm_store = run_problem(df, "harm", [0, 1], "harm", "main")
harm_best = pick_best(harm_res)
print("best harm model by 5-fold CV macro-F1 on train:", harm_best)

harm_sens = [harm_res[harm_res.model.isin(sens_models)]]
for var in ["+kind", "+landmark", "+severity"]:
    r, _ = run_problem(df, "harm", [0, 1], "harm", var, names=sens_models, do_cv=False)
    harm_sens.append(r)
inc = df[df.incident_kind == "incident"].reset_index(drop=True)      # restricted population (policy/report items never have harm)
r, _ = run_problem(inc, "harm", [0, 1], "harm", "main", names=sens_models, do_cv=False)
r["variant"] = "main, kind=='incident' only"; harm_sens.append(r)
harm_sens = pd.concat(harm_sens)

# %% C. MULTI-LABEL ATTACK CLASSIFICATION -------------------------------------------------
print("\n=== C. Multi-label attack classification (text only) ===")
Y = df[ATK].to_numpy().astype(int)
print("labels per incident:", df.n_attack_labels.value_counts().sort_index().to_dict())

def ml_pipe(name):
    text_pre = lambda: ColumnTransformer([("t", tfidf(), "text_all")])
    if name == "TFIDF + OvR LogReg":
        return Pipeline([("pre", text_pre()), ("clf", OneVsRestClassifier(LogisticRegression(max_iter=3000, class_weight="balanced")))])
    if name == "TFIDF + OvR LinearSVC":
        return Pipeline([("pre", text_pre()), ("clf", OneVsRestClassifier(LinearSVC(class_weight="balanced")))])
    if name == "TFIDF + ClassifierChain LogReg":      # multi-label LR that also models label dependence
        return Pipeline([("pre", text_pre()), ("clf", ClassifierChain(LogisticRegression(max_iter=3000, class_weight="balanced"), order="random", random_state=SEED))])
    if name == "SBERT embeddings + OvR LogReg":
        pre = ColumnTransformer([("e", FunctionTransformer(emb_lookup), ["row"])])
        return Pipeline([("pre", pre), ("clf", OneVsRestClassifier(LogisticRegression(max_iter=3000, class_weight="balanced")))])
    raise ValueError(name)

ML_NAMES = ["TFIDF + OvR LogReg", "TFIDF + OvR LinearSVC", "TFIDF + ClassifierChain LogReg"] + (["SBERT embeddings + OvR LogReg"] if HAS_EMB else [])

def ml_scores(pipe, X):
    clf = pipe[-1]
    if hasattr(clf, "predict_proba"): return pipe.predict_proba(X)
    return pipe.decision_function(X)

def ml_metrics(Yt, P, S):
    d = dict(hamming_loss=hamming_loss(Yt, P), subset_accuracy=accuracy_score(Yt, P),
             f1_micro=f1_score(Yt, P, average="micro", zero_division=0), f1_macro=f1_score(Yt, P, average="macro", zero_division=0),
             f1_weighted=f1_score(Yt, P, average="weighted", zero_division=0), f1_samples=f1_score(Yt, P, average="samples", zero_division=0),
             precision_macro=precision_score(Yt, P, average="macro", zero_division=0), recall_macro=recall_score(Yt, P, average="macro", zero_division=0))
    keep = [k for k in range(Yt.shape[1]) if 0 < Yt[:, k].sum() < len(Yt)]
    d["roc_auc_macro"] = float(np.mean([roc_auc_score(Yt[:, k], S[:, k]) for k in keep])) if keep else np.nan
    d["pr_auc_macro"] = float(np.mean([average_precision_score(Yt[:, k], S[:, k]) for k in keep])) if keep else np.nan
    return d

# baselines: predict nothing, or always predict the single most frequent label of the training rows
ml_rows, ml_store = [], {}
for protocol, split_col in [("random_split", "split_random"), ("chronological_holdout", "split_time")]:
    tr = (df[split_col] == "train").to_numpy(); te = ~tr
    Ytr, Yte = Y[tr], Y[te]
    top = Ytr.sum(0).argmax()
    base = {"Baseline: predict no label": np.zeros_like(Yte),
            f"Baseline: always {CODES[top]}": np.tile(np.eye(Y.shape[1], dtype=int)[top], (te.sum(), 1))}
    for bn, P in base.items():
        m = ml_metrics(Yte, P, P.astype(float)); m.update(protocol=protocol, model=bn, train_time_s=0.0, inference_ms_per_row=0.0, n_test=int(te.sum()))
        ml_rows.append(m)
    for name in ML_NAMES:
        pipe = ml_pipe(name)
        t0 = time.perf_counter(); pipe.fit(df[tr], Ytr); t_fit = time.perf_counter() - t0
        t0 = time.perf_counter(); P = pipe.predict(df[te]); t_inf = time.perf_counter() - t0
        S = ml_scores(pipe, df[te])
        m = ml_metrics(Yte, P, S); m.update(protocol=protocol, model=name, train_time_s=t_fit, inference_ms_per_row=1000 * t_inf / te.sum(), n_test=int(te.sum()))
        ml_rows.append(m); ml_store[(protocol, name)] = dict(P=P, S=S, Y=Yte, idx=df.index[te])
        print(f"  [multilabel|{protocol}] {name:34s} microF1={m['f1_micro']:.3f} macroF1={m['f1_macro']:.3f} hamming={m['hamming_loss']:.3f}")
ml_res = pd.DataFrame(ml_rows)

# 5-fold CV (random KFold on the random-split TRAIN rows) -> macro-F1 used to pick the best multi-label model
tr = (df.split_random == "train").to_numpy(); Xtr_ml, Ytr_ml = df[tr].reset_index(drop=True), Y[tr]
cv_ml = {}
for name in ML_NAMES:
    sc = []
    for a, b in KFold(5, shuffle=True, random_state=SEED).split(Xtr_ml):
        p = ml_pipe(name).fit(Xtr_ml.iloc[a], Ytr_ml[a])
        sc.append(f1_score(Ytr_ml[b], p.predict(Xtr_ml.iloc[b]), average="macro", zero_division=0))
    cv_ml[name] = float(np.mean(sc))
ml_res["cv5_f1_macro_mean"] = ml_res["model"].map(cv_ml)
ml_best = max(cv_ml, key=cv_ml.get)
print("best multi-label model by CV macro-F1:", ml_best)

# per-label F1 of every model on both protocols
pl = []
for (protocol, name), s in ml_store.items():
    f = f1_score(s["Y"], s["P"], average=None, zero_division=0)
    for k, c in enumerate(CODES):
        pl.append(dict(protocol=protocol, model=name, label=c, support_test=int(s["Y"][:, k].sum()), f1=f[k]))
pl = pd.DataFrame(pl)

# %% Save result tables
sev_res.to_csv(OUT / "severity_results.csv", index=False)
sev_sens.to_csv(OUT / "severity_sensitivity.csv", index=False)
harm_res.to_csv(OUT / "harm_results.csv", index=False)
harm_sens.to_csv(OUT / "harm_sensitivity.csv", index=False)
ml_res.to_csv(OUT / "multilabel_results.csv", index=False)
pl.to_csv(OUT / "multilabel_per_label_f1.csv", index=False)

# %% Plots
def barcmp(res, metric, title, fname, models=None):
    r = res[res.model.isin(models)] if models else res
    fig, ax = plt.subplots(figsize=(10, 4.8))
    sns.barplot(data=r, x="model", y=metric, hue="protocol", ax=ax, palette=["#4C78A8", "#F58518"])
    ax.set(title=title, xlabel="", ylabel=metric); ax.tick_params(axis="x", rotation=30)
    for t in ax.get_xticklabels(): t.set_ha("right")
    savefig(fig, fname)

barcmp(sev_res, "f1_macro", "Severity (4 classes): macro-F1 on the held-out test sets", "01_severity_model_comparison.png")
barcmp(sev_res, "balanced_accuracy", "Severity (4 classes): balanced accuracy", "02_severity_balanced_accuracy.png")

def conf_plot(store, best, labels, title, fname, key="pred"):
    fig, axs = plt.subplots(1, 2, figsize=(11, 4.6))
    for ax, protocol in zip(axs, ["random_split", "chronological_holdout"]):
        s = store[(protocol, best)]
        cm = confusion_matrix(s["y"], s[key], labels=range(len(labels)))
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", cbar=False, ax=ax, xticklabels=labels, yticklabels=labels)
        ax.set(title=f"{protocol}", xlabel="predicted", ylabel="true")
    fig.suptitle(f"{title} - {best}"); savefig(fig, fname)

conf_plot(sev_store, sev_best, SEV, "Severity confusion matrices", "03_severity_confusion_best.png")

fig, ax = plt.subplots(figsize=(8, 4.5))
sv = sev_sens[sev_sens.protocol == "random_split"]
sns.barplot(data=sv, x="variant", y="f1_macro", hue="model", ax=ax)
ax.set(title="Severity sensitivity to leaky-looking features (random split, macro-F1)", xlabel="feature set", ylabel="macro-F1")
savefig(fig, "04_severity_sensitivity.png")

barcmp(harm_res, "f1", "Confirmed harm: F1 of the positive class", "05_harm_model_comparison_f1.png")
barcmp(harm_res, "pr_auc", "Confirmed harm: PR-AUC", "06_harm_model_comparison_prauc.png")

from sklearn.metrics import precision_recall_curve, roc_curve
fig, axs = plt.subplots(1, 2, figsize=(11, 4.5))
for name in ["LogReg", "RandomForest", "SVM-linear"] + (["XGBoost"] if HAS_XGB else []):
    s = harm_store[("random_split", name)]
    fpr, tpr, _ = roc_curve(s["y"], s["score"]); axs[0].plot(fpr, tpr, label=name)
    p, r, _ = precision_recall_curve(s["y"], s["score"]); axs[1].plot(r, p, label=name)
axs[0].plot([0, 1], [0, 1], "k--", lw=0.8); axs[0].set(title="ROC (random split test)", xlabel="FPR", ylabel="TPR")
axs[1].axhline(harm_store[("random_split", "LogReg")]["y"].mean(), color="k", ls="--", lw=0.8)
axs[1].set(title="Precision-recall (dashed = positive rate)", xlabel="recall", ylabel="precision"); axs[0].legend(); savefig(fig, "07_harm_roc_pr.png")

conf_plot(harm_store, harm_best, ["no confirmed harm", "confirmed harm"], "Harm confusion matrices", "08_harm_confusion_best.png")

fig, ax = plt.subplots(figsize=(8, 4.5))
hv = harm_sens[(harm_sens.protocol == "random_split")]
sns.barplot(data=hv, x="variant", y="pr_auc", hue="model", ax=ax); ax.tick_params(axis="x", rotation=20)
ax.set(title="Harm sensitivity: PR-AUC (random split). '+severity' is leaky on purpose", xlabel="feature set / population")
savefig(fig, "09_harm_sensitivity.png")

mlr = ml_res[~ml_res.model.str.startswith("Baseline")]
fig, axs = plt.subplots(1, 2, figsize=(12, 4.5))
sns.barplot(data=ml_res, x="model", y="f1_macro", hue="protocol", ax=axs[0], palette=["#4C78A8", "#F58518"]); axs[0].set_title("Multi-label macro-F1")
sns.barplot(data=ml_res, x="model", y="hamming_loss", hue="protocol", ax=axs[1], palette=["#4C78A8", "#F58518"]); axs[1].set_title("Multi-label Hamming loss (lower is better)")
for ax in axs:
    ax.tick_params(axis="x", rotation=35); ax.set_xlabel("")
    for t in ax.get_xticklabels(): t.set_ha("right")
savefig(fig, "10_multilabel_comparison.png")

fig, ax = plt.subplots(figsize=(10, 4.5))
sns.barplot(data=pl[(pl.model == ml_best)], x="label", y="f1", hue="protocol", ax=ax, palette=["#4C78A8", "#F58518"])
ax.set(title=f"Per-label F1 - {ml_best}", ylim=(0, 1))
savefig(fig, "11_multilabel_per_label_f1.png")

# %% Error analysis
lines = ["# Task 05: error analysis", "", "Generated by task05_ml_prediction.py. Numbers are computed from the held-out test rows.", ""]
SEVN = np.array(SEV)

# severity
s = sev_store[("random_split", sev_best)]; ytrue, ypred = s["y"], s["pred"]
err = sev_df.loc[s["idx"]].assign(true=SEVN[ytrue], predicted=SEVN[ypred])
err = err[err.true != err.predicted][["incident_id", "title", "attack_labels", "incident_kind", "true", "predicted"]]
adj = (np.abs(ytrue - ypred) == 1)[ytrue != ypred].mean() if (ytrue != ypred).any() else np.nan
rec = pd.Series(confusion_matrix(ytrue, ypred, labels=range(len(SEV))).diagonal() / np.maximum(np.bincount(ytrue, minlength=len(SEV)), 1), index=SEV)
err.to_csv(OUT / "error_analysis_severity.csv", index=False)
lines += [f"## Severity ({sev_best}, random-split test, n={len(ytrue)})", f"- errors: {len(err)} of {len(ytrue)}; share of errors that are only one ordinal step away: {adj:.0%}",
          "- recall by class: " + ", ".join(f"{k}={v:.2f}" for k, v in rec.items()),
          "- most common confusions: " + "; ".join(f"{a}->{b} ({n})" for (a, b), n in err.groupby(["true", "predicted"]).size().sort_values(ascending=False).head(4).items()), "",
          md_table(err.head(12).assign(title=lambda d: d.title.str.slice(0, 60))), ""]

# harm
s = harm_store[("random_split", harm_best)]
e = df.loc[s["idx"]].assign(true=s["y"], predicted=s["pred"], score=s["score"])
fn = e[(e.true == 1) & (e.predicted == 0)]; fp = e[(e.true == 0) & (e.predicted == 1)]
fn[["incident_id", "title", "incident_kind", "score"]].to_csv(OUT / "error_analysis_harm_false_negatives.csv", index=False)
fp[["incident_id", "title", "incident_kind", "score"]].to_csv(OUT / "error_analysis_harm_false_positives.csv", index=False)
lines += [f"## Confirmed harm ({harm_best}, random-split test, n={len(e)})",
          f"- missed harm (false negatives): {len(fn)} of {int((e.true == 1).sum())}; predicted harm without a record (false positives): {len(fp)} of {int((e.true == 0).sum())}",
          "- IMPORTANT: a false positive is not necessarily a model error. 'No confirmed harm' only means harm was not confirmed in the archive; the incident may have caused unrecorded harm.", "",
          "False negatives (harm confirmed but not predicted):", md_table(fn[["incident_id", "incident_kind", "score"]].head(10)), "",
          "False positives (kept for manual review):", md_table(fp[["incident_id", "incident_kind", "score"]].head(10)), ""]

# multilabel
s = ml_store[("random_split", ml_best)]
P, Yt = s["P"], s["Y"]; miss = ((Yt == 1) & (P == 0)).sum(0); extra = ((Yt == 0) & (P == 1)).sum(0)
lines += [f"## Multi-label ({ml_best}, random-split test, n={len(Yt)})",
          "- missed labels per code: " + ", ".join(f"{c}={m}" for c, m in zip(CODES, miss)),
          "- extra (wrong) labels per code: " + ", ".join(f"{c}={m}" for c, m in zip(CODES, extra)),
          f"- incidents with at least one wrong label: {int((P != Yt).any(1).sum())} of {len(Yt)}", ""]
ml_err = df.loc[s["idx"]].assign(true=[";".join(np.array(CODES)[r == 1]) for r in Yt], predicted=[";".join(np.array(CODES)[r == 1]) for r in P])
ml_err = ml_err[ml_err.true != ml_err.predicted][["incident_id", "title", "true", "predicted"]]
ml_err.to_csv(OUT / "error_analysis_multilabel.csv", index=False)
lines += [md_table(ml_err.head(12).assign(title=lambda d: d.title.str.slice(0, 55))), ""]
(OUT / "error_analysis.md").write_text("\n".join(lines), encoding="utf-8")

# %% Summary file (all numbers computed)
def ci_line(store, best, labels_n, protocol):
    s = store[(protocol, best)]
    lo, hi = bootstrap_ci(s["y"], s["pred"] if "pred" in s else None, lambda a, b: f1_score(a, b, average="macro", zero_division=0))
    return lo, hi

lo_r, hi_r = ci_line(sev_store, sev_best, 4, "random_split"); lo_t, hi_t = ci_line(sev_store, sev_best, 4, "chronological_holdout")
cols_sev = ["protocol", "model", "accuracy", "balanced_accuracy", "precision_macro", "recall_macro", "f1_macro", "f1_weighted", "roc_auc_ovr", "pr_auc_ovr", "cv5_f1_macro_mean", "train_time_s", "inference_ms_per_row"]
cols_h = ["protocol", "model", "accuracy", "balanced_accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "cv5_f1_macro_mean", "train_time_s", "inference_ms_per_row"]
cols_m = ["protocol", "model", "hamming_loss", "subset_accuracy", "f1_micro", "f1_macro", "f1_weighted", "f1_samples", "roc_auc_macro", "pr_auc_macro", "cv5_f1_macro_mean", "train_time_s", "inference_ms_per_row"]
sm = ["# Task 05: model comparison summary", "",
      f"Dataset: {len(df)} incidents. Severity uses {len(sev_df)} rows (class 'low' excluded: {int((df.severity == 'low').sum())} rows, too few to learn or test).",
      f"Transformer embeddings: {'used (all-MiniLM-L6-v2)' if HAS_EMB else 'NOT available in this run - SBERT rows are missing; the LSA row is a non-transformer stand-in'}.",
      f"XGBoost: {'used' if HAS_XGB else 'NOT available in this run'}.", "",
      f"## A. Severity (best by CV macro-F1: {sev_best})",
      f"Bootstrap 95% CI of its macro-F1: random split [{lo_r:.2f}, {hi_r:.2f}], chronological [{lo_t:.2f}, {hi_t:.2f}] (wide because the test sets are small).", "",
      md_table(sev_res[cols_sev]), "", "Sensitivity (leakage-related features):", md_table(sev_sens[["variant", "protocol", "model", "f1_macro", "balanced_accuracy"]]), "",
      f"## B. Confirmed harm (best by CV macro-F1: {harm_best})", "Positive rate: " + f"{df.harm.mean():.1%}. 'No confirmed harm' does not prove that no harm occurred.", "",
      md_table(harm_res[cols_h]), "", "Sensitivity:", md_table(harm_sens[["variant", "protocol", "model", "f1", "pr_auc", "roc_auc"]]), "",
      f"## C. Multi-label attack classification (best by CV macro-F1: {ml_best})", "", md_table(ml_res[cols_m]), "",
      "## Limits to state in the report",
      "- Small sample (395 rows; test sets of 78-79): scores move by several points with a few rows. Use the CI and the CV columns, not one number.",
      "- Imbalance: severity classes and several attack labels have few rows; macro metrics and balanced accuracy are reported next to accuracy.",
      "- Text leakage: titles and summaries often name the attack directly, so the multi-label task is easier than real triage.",
      "- Label noise: severity and harm are editorial decisions of the archive, not measured quantities.",
      "- Chronological holdout covers only about one month of incidents, so it tests drift weakly.",
      "- incident_kind is excluded from the main models because Task 02 found that policy/report items are always 'info' and never have confirmed harm; the sensitivity tables show how much scores change when it is added."]
(OUT / "task05_summary.md").write_text("\n".join(sm), encoding="utf-8")
print("\nDone. Tables in outputs/task05, figures in figures/task05")
print(sev_res[sev_res.protocol == "random_split"][["model", "f1_macro", "balanced_accuracy", "cv5_f1_macro_mean"]].round(3).to_string(index=False))
