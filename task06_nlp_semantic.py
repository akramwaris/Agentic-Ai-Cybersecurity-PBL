# %% [markdown]
# # Task 06: NLP and semantic intelligence
# Needs  : data/processed/incidents_processed.csv (Task 02).
# Optional: pip install wordcloud sentence-transformers spacy umap-learn
#           (python -m spacy download en_core_web_sm). Every optional piece has a fallback and the
#           summary file states which path was used.
# Creates: outputs/task06/*.csv, outputs/task06/nlp_summary.md, figures/task06/*.png
#
# What is done
#   1 normalisation, tokenisation, stop-word handling (before/after statistics)
#   2 TF-IDF and keyword extraction (TF-IDF terms and RAKE-style phrases)
#   3 named entity recognition (rule-based + gazetteer, spaCy when installed)
#   4 extractive summarisation (TextRank-style) compared with a lead-sentence baseline
#   5 embeddings (sentence-transformers if installed, else LSA = TF-IDF + SVD)
#   6 LDA topics (k chosen by UMass coherence) and K-Means clusters (k chosen by silhouette)
#   7 similar-incident retrieval, near-duplicate pairs, similarity heatmaps, PCA (and UMAP) maps
#   8 multilingual check
# All of this is UNSUPERVISED on text, so no labels are used and no train/test split is needed for the
# analysis itself.  If cluster/topic labels are later used as FEATURES for a supervised model, fit them
# on training rows only.  Topic/cluster names below are automatic DRAFTS that a human must confirm.

# %% Imports and setup
import re
import time
import unicodedata
from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA, LatentDirichletAllocation, TruncatedSVD
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS, CountVectorizer, TfidfVectorizer
from sklearn.metrics import adjusted_rand_score, normalized_mutual_info_score, silhouette_score
from sklearn.preprocessing import Normalizer

SEED = 42
sns.set_theme(style="whitegrid")
FIG = Path("figures/task06"); OUT = Path("outputs/task06")
FIG.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)
rng = np.random.default_rng(SEED)

df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"]).reset_index(drop=True)
CODES = [c[4:] for c in df.columns if c.startswith("atk_")]
ATK = df[[f"atk_{c}" for c in CODES]].to_numpy().astype(int)
df["primary_label"] = df["attack_type_code"].str.split(";").str[0]
N = len(df)
df["raw_text"] = df["title"].fillna("") + ". " + df["summary"].fillna("")
NOTES = []                                           # lines for the summary file

def savefig(fig, name):
    fig.tight_layout(); fig.savefig(FIG / name, dpi=150); plt.show(); plt.close(fig)

def md_table(d, floatfmt=3):
    d = d.copy()
    for c in d.columns:
        if pd.api.types.is_float_dtype(d[c]): d[c] = d[c].map(lambda v: "" if pd.isna(v) else f"{v:.{floatfmt}f}")
    head = "| " + " | ".join(map(str, d.columns)) + " |\n|" + "---|" * len(d.columns) + "\n"
    return head + "\n".join("| " + " | ".join(map(str, r)) + " |" for r in d.itertuples(index=False))

# %% 1. Normalisation, tokenisation, stop words
PUNCT_MAP = {"\u2014": " - ", "\u2013": "-", "\u2192": " to ", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2026": "..."}
URL_RE = re.compile(r"https?://\S+|www\.\S+")
TOKEN_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
DOMAIN_STOP = {"also", "used", "using", "via", "new", "one", "two", "first", "including", "according", "said", "says",
               "reported", "per", "may", "could", "would", "within", "across", "since", "year", "years", "month", "months"}
STOP = set(ENGLISH_STOP_WORDS) | DOMAIN_STOP

def normalise(s):
    s = unicodedata.normalize("NFKC", str(s))
    for k, v in PUNCT_MAP.items(): s = s.replace(k, v)
    s = re.sub(r"[^\x00-\x7f]", " ", s)              # emoji, circled digits and other symbols
    s = URL_RE.sub(" ", s).replace("**", " ").replace("`", " ")
    s = re.sub(r"CVE-\d{4}-\d{4,7}", " cveid ", s)  # CVE numbers are identifiers, kept as one token for NLP
    return re.sub(r"\s+", " ", s.lower()).strip()

def tokenise(s, drop_stop=True):
    toks = [t for t in TOKEN_RE.findall(normalise(s)) if len(t) >= 3]
    return [t for t in toks if t not in STOP] if drop_stop else toks

df["tokens_all"] = df["raw_text"].map(lambda s: tokenise(s, drop_stop=False))
df["tokens"] = df["raw_text"].map(tokenise)
df["text_nlp"] = df["tokens"].map(" ".join)
before = df["raw_text"].str.split().str.len(); after_all = df["tokens_all"].str.len(); after = df["tokens"].str.len()
voc_all = len(set(t for ts in df.tokens_all for t in ts)); voc = len(set(t for ts in df.tokens for t in ts))
print(f"words/doc raw {before.mean():.1f} -> tokens {after_all.mean():.1f} -> without stop words {after.mean():.1f}")
print(f"vocabulary {voc_all} -> {voc} after stop-word removal")
for i in [0, 100, 250]:
    print(f"\nRAW : {df.raw_text[i][:200]}\nNORM: {df.text_nlp[i][:200]}")
NOTES += ["## 1. Normalisation and tokenisation",
          f"- Steps: Unicode NFKC, dash/arrow/quote mapping, emoji and symbol removal, URL and markdown removal, lower-casing, CVE ids folded to one token, regex tokeniser (keeps hyphenated terms such as zero-click), tokens shorter than 3 characters dropped, English + {len(DOMAIN_STOP)} domain stop words removed.",
          f"- Words per incident: raw {before.mean():.1f}, tokens {after_all.mean():.1f}, after stop-word removal {after.mean():.1f}. Vocabulary {voc_all} -> {voc}.",
          "- No stemming or lemmatisation was applied (keeps terms such as 'agents' and 'agent' separate; a limitation, acceptable for 395 short texts)."]

# %% 2. TF-IDF and keywords
tfv = TfidfVectorizer(tokenizer=str.split, preprocessor=None, lowercase=False, token_pattern=None, ngram_range=(1, 2), min_df=2, max_df=0.6, sublinear_tf=True)
X_tfidf = tfv.fit_transform(df["text_nlp"])
terms = np.array(tfv.get_feature_names_out())
print("TF-IDF matrix:", X_tfidf.shape)
glob = pd.Series(np.asarray(X_tfidf.mean(0)).ravel(), index=terms).sort_values(ascending=False)
df["keywords_tfidf"] = [", ".join(terms[X_tfidf[i].toarray().ravel().argsort()[::-1][:5]]) for i in range(N)]

def rake(text, top=5):
    """RAKE-style phrase scoring: candidate phrases are runs of non-stop words; score = sum(degree/frequency)."""
    words = re.findall(r"[a-z][a-z0-9\-]*|[.,;:!?()]", normalise(text)); phrases, cur = [], []
    for w in words:
        if w in STOP or len(w) < 3 or w in ".,;:!?()":
            if cur: phrases.append(cur); cur = []
        else: cur.append(w)
    if cur: phrases.append(cur)
    freq, deg = Counter(), Counter()
    for p in phrases:
        for w in p: freq[w] += 1; deg[w] += len(p)
    sc = {" ".join(p): sum(deg[w] / freq[w] for w in p) for p in phrases if len(p) <= 4}
    return [k for k, _ in sorted(sc.items(), key=lambda kv: -kv[1])[:top]]

df["keywords_rake"] = df["raw_text"].map(lambda s: "; ".join(rake(s)))
df[["incident_id", "title", "keywords_tfidf", "keywords_rake"]].to_csv(OUT / "incident_keywords.csv", index=False)

# top TF-IDF terms per attack category
rows = []
for k, c in enumerate(CODES):
    m = ATK[:, k] == 1
    mean = pd.Series(np.asarray(X_tfidf[m].mean(0)).ravel(), index=terms)
    rows.append(dict(category=c, n_incidents=int(m.sum()), top_terms=", ".join(mean.sort_values(ascending=False).index[:10])))
cat_terms = pd.DataFrame(rows); cat_terms.to_csv(OUT / "top_terms_by_category.csv", index=False)

fig, ax = plt.subplots(figsize=(8, 6))
glob.head(25)[::-1].plot.barh(ax=ax, color="#4C78A8"); ax.set(title="Top 25 TF-IDF terms (mean over all incidents)", xlabel="mean TF-IDF")
savefig(fig, "01_top_tfidf_terms.png")

freq = Counter(t for ts in df.tokens for t in ts)
try:
    from wordcloud import WordCloud
    HAS_WC = True
    fig, ax = plt.subplots(figsize=(11, 5.5))
    ax.imshow(WordCloud(width=1400, height=700, background_color="white", colormap="viridis", max_words=120).generate_from_frequencies(dict(freq)))
    ax.axis("off"); ax.set_title("Word cloud: all incidents (after normalisation and stop-word removal)")
    savefig(fig, "02_wordcloud_overall.png")
    pick = ["CRED", "IPI", "ROGUE", "SUPPLY"]
    fig, axs = plt.subplots(2, 2, figsize=(12, 7))
    for ax, c in zip(axs.ravel(), pick):
        f = Counter(t for i in np.where(ATK[:, CODES.index(c)] == 1)[0] for t in df.tokens[i])
        ax.imshow(WordCloud(width=700, height=400, background_color="white", colormap="plasma", max_words=60).generate_from_frequencies(dict(f)))
        ax.axis("off"); ax.set_title(f"{c} ({int(ATK[:, CODES.index(c)].sum())} incidents)")
    savefig(fig, "03_wordclouds_by_category.png")
except ImportError:
    HAS_WC = False
    print("wordcloud not installed -> frequency bars instead (pip install wordcloud)")
    fig, ax = plt.subplots(figsize=(8, 6)); pd.Series(freq).sort_values().tail(30).plot.barh(ax=ax); savefig(fig, "02_wordcloud_overall.png")
NOTES += ["## 2. TF-IDF and keywords",
          f"- TF-IDF: unigrams+bigrams, min_df=2, max_df=0.6, sublinear tf, matrix {X_tfidf.shape[0]}x{X_tfidf.shape[1]}. Top overall terms: {', '.join(glob.index[:10])}.",
          f"- Per-incident keywords: TF-IDF top-5 and RAKE-style phrases saved in incident_keywords.csv. Word clouds: {'drawn with wordcloud' if HAS_WC else 'wordcloud not installed, bar chart used'}.",
          "", md_table(cat_terms), ""]

# %% 3. Named entity recognition (rule-based + gazetteer, spaCy optional)
GAZ = {  # curated vendors / products / platforms; counts in the output show which entries really occur
 "ORG": ["Microsoft", "OpenAI", "Anthropic", "Google", "GitHub", "GitLab", "Amazon", "AWS", "Meta", "Nvidia", "NVIDIA", "DeepSeek", "Salesforce",
         "Atlassian", "Slack", "Notion", "Perplexity", "Replit", "Hugging Face", "Cloudflare", "Palo Alto", "Check Point", "Trail of Bits",
         "Mozilla", "Apple", "Samsung", "Alibaba", "Tencent", "Baidu", "IBM", "Oracle", "Cisco", "CISA", "NIST", "OWASP", "MITRE", "CERT", "Snyk", "Zscaler"],
 "PRODUCT": ["ChatGPT", "Claude Code", "Claude", "Gemini", "Copilot", "Cursor", "Windsurf", "Codex", "Azure", "Bedrock", "LiteLLM", "Langflow", "Ollama",
             "npm", "PyPI", "Docker", "Kubernetes", "Jira", "Operator", "Grok", "Llama", "Kimi", "MCP", "Model Context Protocol", "OpenClaw", "Moltbook", "n8n", "Ray"],
}
PATTERNS = {"CVE": r"\bCVE-\d{4}-\d{4,7}\b",
            "DATE": r"\b20\d{2}-\d{2}(?:-\d{2})?\b|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? (?:\d{1,2}, )?20\d{2}\b",
            "MONEY": r"[$\u20ac\u00a3\u00a5]\s?\d[\d,\.]*\s?(?:million|billion|trillion|bn|[mkMB])?\b|\b\d[\d,\.]*\s?(?:million|billion)\s(?:dollars|USD|yen|euros)\b",
            "QUANTITY": r"\b\d[\d,]*\+?\s(?:devices|users|records|repositories|organi[sz]ations|accounts|servers|companies|agencies|banks|victims|packages|instances|people|customers|tokens|keys)\b"}
GAZ_RE = {(lab, name): re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])") for lab, names in GAZ.items() for name in names}
ents = []
for i, txt in enumerate(df.raw_text):
    txt = unicodedata.normalize("NFKC", txt)
    for lab, rx in PATTERNS.items():
        for m in re.finditer(rx, txt): ents.append((df.incident_id[i], lab, m.group(0).strip(), "rule"))
    for (lab, name), rx in GAZ_RE.items():
        if rx.search(txt): ents.append((df.incident_id[i], lab, name, "gazetteer"))
try:                                                   # optional statistical NER
    import spacy
    nlp = spacy.load("en_core_web_sm"); HAS_SPACY = True
    for i, doc in enumerate(nlp.pipe(df.raw_text.tolist(), batch_size=64)):
        for e in doc.ents:
            if e.label_ in {"ORG", "PERSON", "GPE", "PRODUCT", "LAW"}: ents.append((df.incident_id[i], e.label_, e.text, "spacy"))
except Exception as e:
    HAS_SPACY = False; print("spaCy model not available -> rule-based NER only:", type(e).__name__)
ent_df = pd.DataFrame(ents, columns=["incident_id", "label", "text", "source"]).drop_duplicates()
ent_df.to_csv(OUT / "named_entities.csv", index=False)
ent_cnt = ent_df.groupby(["label", "text"]).size().reset_index(name="n_incidents").sort_values(["label", "n_incidents"], ascending=[True, False])
ent_cnt.to_csv(OUT / "entity_counts.csv", index=False)
cov = ent_df[ent_df.label.isin(["ORG", "PRODUCT"])].incident_id.nunique() / N
# capitalised terms that occur in several incidents but are NOT in the gazetteer -> candidates for extending it
known = {n.lower() for v in GAZ.values() for n in v}
cap = Counter(t for s in df.raw_text for t in set(re.findall(r"(?<![.!?]\s)(?<!^)\b[A-Z][A-Za-z0-9]{2,}\b", unicodedata.normalize("NFKC", s))))
cand = pd.DataFrame([(t, n) for t, n in cap.items() if n >= 4 and t.lower() not in known and t.lower() not in STOP], columns=["term", "n_incidents"]).sort_values("n_incidents", ascending=False)
cand.head(40).to_csv(OUT / "ner_gazetteer_candidates.csv", index=False)
print(ent_cnt.groupby("label").size().to_dict(), f"| ORG/PRODUCT coverage {cov:.0%}")
fig, axs = plt.subplots(1, 2, figsize=(12, 5))
for ax, labs, ttl in [(axs[0], ["ORG"], "Organisations"), (axs[1], ["PRODUCT"], "Products / platforms")]:
    t = ent_cnt[ent_cnt.label.isin(labs)].head(15)[::-1]; ax.barh(t.text, t.n_incidents, color="#59A14F"); ax.set(title=f"{ttl} mentioned (incidents)", xlabel="incidents")
savefig(fig, "04_entities.png")
NOTES += ["## 3. Named entity recognition",
          f"- Method: regex rules (CVE, dates, money, quantities) + a curated vendor/product gazetteer{' + spaCy en_core_web_sm' if HAS_SPACY else ' (spaCy model not installed in this run)'}. Entities found: {', '.join(f'{k}={v}' for k, v in ent_cnt.groupby('label').size().items())}.",
          f"- {cov:.0%} of incidents mention at least one gazetteer organisation or product. The gazetteer is hand-made, so recall is limited; ner_gazetteer_candidates.csv lists frequent capitalised terms that are not covered yet (extend the list from it).",
          "- NER was not evaluated against manual annotation; treat it as a retrieval aid, not as ground truth.", "",
          "Most frequent entities: " + "; ".join(f"{r.text} ({r.label}, {r.n_incidents})" for r in ent_cnt.sort_values("n_incidents", ascending=False).head(12).itertuples()), ""]

# %% 4. Extractive summarisation (TextRank-style) vs lead baseline
SENT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")
def sentences(t): return [s.strip() for s in SENT_RE.split(unicodedata.normalize("NFKC", t)) if len(s.strip()) > 15]
all_sents = [s for t in df.summary.fillna("") for s in sentences(t)]
sent_vec = TfidfVectorizer(tokenizer=tokenise, lowercase=False, token_pattern=None, sublinear_tf=True).fit(all_sents)

def summarise(text, n=2):
    ss = sentences(text)
    if len(ss) <= n: return " ".join(ss) if ss else text
    V = sent_vec.transform(ss); S = (V @ V.T).toarray(); np.fill_diagonal(S, 0)
    S = S / np.maximum(S.sum(1, keepdims=True), 1e-9); r = np.ones(len(ss)) / len(ss)
    for _ in range(50): r = 0.15 / len(ss) + 0.85 * S.T @ r          # PageRank power iteration
    keep = sorted(np.argsort(-r)[:n]); return " ".join(ss[i] for i in keep)

long_idx = [i for i in range(N) if len(sentences(df.summary[i])) >= 4]
def kw_retained(i, summ):
    kws = [k for k in df.keywords_tfidf[i].split(", ") if k]; toks = set(tokenise(summ))
    return np.mean([any(w in toks for w in k.split()) for k in kws]) if kws else np.nan
rows = []
for i in long_idx:
    ext = summarise(df.summary[i], 2); lead = " ".join(sentences(df.summary[i])[:2])
    full = len(df.summary[i].split())
    rows.append(dict(incident_id=df.incident_id[i], original_words=full, extractive_words=len(ext.split()), compression=len(ext.split()) / full,
                     keyword_retention_extractive=kw_retained(i, ext), keyword_retention_lead2=kw_retained(i, lead), summary=ext))
sm = pd.DataFrame(rows); sm.to_csv(OUT / "extractive_summaries.csv", index=False)
print(f"summaries for {len(sm)} incidents with >=4 sentences | compression {sm.compression.mean():.2f} | "
      f"keyword retention extractive {sm.keyword_retention_extractive.mean():.2f} vs lead-2 {sm.keyword_retention_lead2.mean():.2f}")
NOTES += ["## 4. Summarisation",
          f"- Extractive TextRank-style summary (2 sentences) for the {len(sm)} incidents with at least 4 sentences; the others are already short.",
          f"- Mean compression {sm.compression.mean():.0%} of the original length. Share of the incident's own top-5 TF-IDF keywords retained: extractive {sm.keyword_retention_extractive.mean():.2f} vs lead-2 baseline {sm.keyword_retention_lead2.mean():.2f}.",
          ("- Verdict: the extractive summary does not retain more keywords than simply taking the first two sentences, so on this metric it adds no value over the lead baseline." if sm.keyword_retention_extractive.mean() <= sm.keyword_retention_lead2.mean() + 0.01 else "- Verdict: the extractive summary retains more keywords than the lead-2 baseline."),
          "- This metric only measures keyword coverage, not factual correctness or fluency. No abstractive LLM summary is claimed here (see Task 08/10 for LLM use).", "",
          "Example:", f"> {sm.sort_values('original_words').iloc[-1]['incident_id']}: {sm.sort_values('original_words').iloc[-1]['summary']}", ""]

# %% 5. Embeddings (transformer if available, else LSA)
def try_sbert():
    try:
        from sentence_transformers import SentenceTransformer
        return SentenceTransformer("all-MiniLM-L6-v2").encode(df.raw_text.tolist(), normalize_embeddings=True, show_progress_bar=False)
    except Exception as e:
        print("sentence-transformers not available ->", type(e).__name__); return None
EMB = try_sbert(); EMB_NAME = "sentence-transformers all-MiniLM-L6-v2"
if EMB is None:
    EMB_NAME = "LSA (TF-IDF + 100-d SVD), NOT a transformer"
    EMB = Normalizer().fit_transform(TruncatedSVD(100, random_state=SEED).fit_transform(X_tfidf))
print("embedding:", EMB_NAME, EMB.shape)
SIM = EMB @ EMB.T
NOTES += ["## 5. Embeddings", f"- Embedding used for clustering and similarity: {EMB_NAME}, shape {EMB.shape}.", ""]

# %% 6a. LDA topics (k chosen by UMass coherence)
cv = CountVectorizer(tokenizer=str.split, lowercase=False, token_pattern=None, min_df=3, max_df=0.5)
Xc = cv.fit_transform(df["text_nlp"]); vocab = np.array(cv.get_feature_names_out()); D = (Xc.toarray() > 0).astype(int)
def umass(top_idx):
    s, n = 0.0, 0
    for a in range(1, len(top_idx)):
        for b in range(a):
            co = (D[:, top_idx[a]] & D[:, top_idx[b]]).sum(); s += np.log((co + 1) / max(D[:, top_idx[b]].sum(), 1)); n += 1
    return s / n
coh = {}
for k in range(4, 11):
    lda_k = LatentDirichletAllocation(n_components=k, learning_method="batch", max_iter=60, random_state=SEED).fit(Xc)
    coh[k] = float(np.mean([umass(t.argsort()[::-1][:10]) for t in lda_k.components_]))
K_LDA = max(coh, key=coh.get)
lda = LatentDirichletAllocation(n_components=K_LDA, learning_method="batch", max_iter=100, random_state=SEED).fit(Xc)
theta = lda.transform(Xc); df["topic"] = theta.argmax(1); df["topic_strength"] = theta.max(1)
print("UMass coherence by k:", {k: round(v, 2) for k, v in coh.items()}, "-> k =", K_LDA)
fig, ax = plt.subplots(figsize=(6, 3.6)); ax.plot(list(coh), list(coh.values()), "o-"); ax.axvline(K_LDA, color="r", ls="--")
ax.set(title="LDA: UMass coherence by number of topics (higher is better)", xlabel="k", ylabel="coherence"); savefig(fig, "05_lda_coherence.png")

trows = []
for t in range(K_LDA):
    top = vocab[lda.components_[t].argsort()[::-1][:10]]; m = (df.topic == t).to_numpy()
    share = pd.Series(ATK[m].sum(0) / max(m.sum(), 1), index=CODES).sort_values(ascending=False)
    trows.append(dict(topic=t, n_incidents=int(m.sum()), top_words=", ".join(top), top_attack_labels=", ".join(f"{c} {v:.0%}" for c, v in share.head(2).items()),
                      draft_name=f"T{t}: " + " / ".join(top[:3]), mean_strength=df.topic_strength[m].mean()))
topics = pd.DataFrame(trows); topics.to_csv(OUT / "lda_topics.csv", index=False)
df[["incident_id", "title", "topic", "topic_strength"]].to_csv(OUT / "incident_topics.csv", index=False)

fig, axs = plt.subplots(1, 2, figsize=(14, 5), gridspec_kw={"width_ratios": [1, 1.4]})
axs[0].barh([f"T{t}" for t in topics.topic][::-1], topics.n_incidents[::-1], color="#4C78A8"); axs[0].set(title="Incidents per dominant topic", xlabel="incidents")
H = np.array([ATK[(df.topic == t).to_numpy()].mean(0) if (df.topic == t).any() else np.zeros(len(CODES)) for t in range(K_LDA)])
sns.heatmap(H, annot=True, fmt=".2f", cmap="YlOrRd", xticklabels=CODES, yticklabels=[f"T{t}" for t in range(K_LDA)], ax=axs[1], cbar_kws={"label": "share of topic's incidents"})
axs[1].set(title="Topic vs attack label (share of incidents carrying the label)")
savefig(fig, "06_topic_distribution_vs_attacks.png")
fig, axs = plt.subplots(int(np.ceil(K_LDA / 3)), 3, figsize=(14, 3.2 * np.ceil(K_LDA / 3)))
for t, ax in zip(range(K_LDA), axs.ravel()):
    idx = lda.components_[t].argsort()[::-1][:8][::-1]; ax.barh(vocab[idx], lda.components_[t][idx], color="#F58518"); ax.set_title(f"Topic {t}", fontsize=10)
for ax in axs.ravel()[K_LDA:]: ax.axis("off")
savefig(fig, "07_topic_top_words.png")
NOTES += ["## 6a. LDA topics", f"- Number of topics chosen by UMass coherence over k=4..10: k={K_LDA} (coherence {coh[K_LDA]:.2f}). Coherence differences between k are small on 395 short texts, so treat k as a reasonable choice, not a proven optimum.",
          "- Names are automatic drafts (top words + most associated attack labels); confirm them manually before using them in the report.", "", md_table(topics), ""]

# %% 6b. K-Means clusters (k chosen by silhouette)
sil = {}
for k in range(4, 13):
    sil[k] = silhouette_score(EMB, KMeans(k, n_init=10, random_state=SEED).fit_predict(EMB))
K_KM = max(sil, key=sil.get)
km = KMeans(K_KM, n_init=10, random_state=SEED).fit(EMB); df["cluster"] = km.labels_
nmi = normalized_mutual_info_score(df.primary_label, df.cluster); ari = adjusted_rand_score(df.primary_label, df.cluster)
print("silhouette by k:", {k: round(v, 3) for k, v in sil.items()}, "-> k =", K_KM, f"| NMI vs primary attack label {nmi:.2f}, ARI {ari:.2f}")
fig, ax = plt.subplots(figsize=(6, 3.6)); ax.plot(list(sil), list(sil.values()), "o-"); ax.axvline(K_KM, color="r", ls="--")
ax.set(title="K-Means: silhouette by k", xlabel="k", ylabel="silhouette"); savefig(fig, "08_kmeans_silhouette.png")

crow = []
for c in range(K_KM):
    m = (df.cluster == c).to_numpy(); cen = np.asarray(X_tfidf[m].mean(0)).ravel(); top = terms[cen.argsort()[::-1][:8]]
    lab = pd.Series(ATK[m].sum(0), index=CODES).sort_values(ascending=False)
    crow.append(dict(cluster=c, n_incidents=int(m.sum()), top_terms=", ".join(top), dominant_label=lab.index[0], label_purity=lab.iloc[0] / m.sum(),
                     mean_severity_ord=df.severity_ord[m].mean(), confirmed_harm_rate=df.real_harm_confirmed[m].mean(),
                     first_date=str(df.date[m].min().date()), last_date=str(df.date[m].max().date()), mean_intra_similarity=SIM[np.ix_(m, m)].mean()))
clusters = pd.DataFrame(crow); clusters.to_csv(OUT / "cluster_statistics.csv", index=False)
df[["incident_id", "title", "cluster"]].to_csv(OUT / "incident_clusters.csv", index=False)

# %% 7. Maps: PCA (and UMAP if installed)
pca = PCA(2, random_state=SEED); P2 = pca.fit_transform(EMB)
fig, axs = plt.subplots(1, 2, figsize=(14, 5.5))
sns.scatterplot(x=P2[:, 0], y=P2[:, 1], hue=df.cluster, palette="tab10", s=35, ax=axs[0], legend="brief"); axs[0].set_title(f"PCA of embeddings coloured by K-Means cluster (k={K_KM})")
top_lab = df.primary_label.where(df.primary_label.isin(df.primary_label.value_counts().index[:7]), "other")
sns.scatterplot(x=P2[:, 0], y=P2[:, 1], hue=top_lab, palette="tab10", s=35, ax=axs[1]); axs[1].set_title("Same map coloured by primary attack label")
for ax in axs: ax.set(xlabel=f"PC1 ({pca.explained_variance_ratio_[0]:.0%})", ylabel=f"PC2 ({pca.explained_variance_ratio_[1]:.0%})")
savefig(fig, "09_pca_clusters.png")
try:
    import umap
    U = umap.UMAP(n_components=2, n_neighbors=15, min_dist=0.1, random_state=SEED, metric="cosine").fit_transform(EMB); HAS_UMAP = True
    fig, ax = plt.subplots(figsize=(7.5, 6)); sns.scatterplot(x=U[:, 0], y=U[:, 1], hue=df.cluster, palette="tab10", s=35, ax=ax); ax.set_title("UMAP of embeddings (K-Means clusters)")
    savefig(fig, "10_umap_clusters.png")
except Exception as e:
    HAS_UMAP = False; print("umap-learn not available -> PCA only (pip install umap-learn)")
fig, axs = plt.subplots(1, 3, figsize=(15, 4.2))
axs[0].bar(clusters.cluster.astype(str), clusters.n_incidents, color="#4C78A8"); axs[0].set(title="Cluster sizes", xlabel="cluster")
axs[1].bar(clusters.cluster.astype(str), clusters.label_purity, color="#59A14F"); axs[1].set(title="Share carrying the dominant attack label", xlabel="cluster", ylim=(0, 1))
axs[2].bar(clusters.cluster.astype(str), clusters.mean_severity_ord, color="#E15759"); axs[2].set(title="Mean severity (0=info ... 4=critical)", xlabel="cluster")
savefig(fig, "11_cluster_statistics.png")
NOTES += ["## 6b. K-Means clusters", f"- k chosen by silhouette over 4..12: k={K_KM} (silhouette {sil[K_KM]:.3f}). Silhouette range across k is only {min(sil.values()):.3f}-{max(sil.values()):.3f}: values this close to 0 mean the groups overlap and no k is clearly better" + (" (the best k sits at the edge of the tested range)." if K_KM in (4, 12) else "."),
          f"- Agreement with the primary attack label: NMI {nmi:.2f}, ARI {ari:.2f}. Clusters follow the language of the incidents, which only partly matches the archive's attack labels.",
          f"- Maps: PCA ({pca.explained_variance_ratio_.sum():.0%} of variance in 2 components){', UMAP' if HAS_UMAP else '; UMAP not installed in this run'}.", "", md_table(clusters), ""]

# %% 8. Similarity: heatmaps, retrieval, near duplicates
cent = np.array([EMB[ATK[:, k] == 1].mean(0) for k in range(len(CODES))]); cent /= np.linalg.norm(cent, axis=1, keepdims=True)
fig, ax = plt.subplots(figsize=(8, 6.5)); sns.heatmap(cent @ cent.T, annot=True, fmt=".2f", cmap="viridis", xticklabels=CODES, yticklabels=CODES, ax=ax)
ax.set_title("Cosine similarity between attack-category centroids"); savefig(fig, "12_category_similarity_heatmap.png")

big = df.cluster.value_counts().index[:6]; pick = np.concatenate([np.where(df.cluster == c)[0][:6] for c in big])
fig, ax = plt.subplots(figsize=(8.5, 7.5)); sns.heatmap(SIM[np.ix_(pick, pick)], cmap="magma", ax=ax, xticklabels=False, yticklabels=False, cbar_kws={"label": "cosine"})
b = np.cumsum([min(6, (df.cluster == c).sum()) for c in big]); [ax.axhline(v, color="w", lw=1) or ax.axvline(v, color="w", lw=1) for v in b[:-1]]
ax.set_title("Incident-to-incident similarity (6 incidents from each of the 6 largest clusters)"); savefig(fig, "13_incident_similarity_heatmap.png")

def topk(S, i, k=5):
    o = np.argsort(-S[i]); return [j for j in o if j != i][:k]
S_tfidf = (X_tfidf @ X_tfidf.T).toarray()
share = lambda i, j: bool((ATK[i] & ATK[j]).any())
def p_at_k(S, k=5): return float(np.mean([np.mean([share(i, j) for j in topk(S, i, k)]) for i in range(N)]))
rand_p = float(np.mean([np.mean([share(i, j) for j in rng.choice([x for x in range(N) if x != i], 5, replace=False)]) for i in range(N)]))
P5 = {"random neighbours": rand_p, "TF-IDF cosine": p_at_k(S_tfidf), f"embedding cosine ({EMB_NAME.split(' (')[0]})": p_at_k(SIM)}
print("Precision@5 (neighbour shares >=1 attack label):", {k: round(v, 3) for k, v in P5.items()})
fig, ax = plt.subplots(figsize=(7, 3.8)); ax.barh(list(P5), list(P5.values()), color=["#BAB0AC", "#4C78A8", "#F58518"]); ax.set(xlim=(0, 1), title="Similar-incident retrieval: Precision@5 (shared attack label)")
for i, v in enumerate(P5.values()): ax.text(v + 0.01, i, f"{v:.2f}", va="center")
savefig(fig, "14_retrieval_precision.png")

QUERIES = {}
for c in ["IPI", "ROGUE", "CRED", "SUPPLY", "SANDBOX", "EVAL"]:                  # first matching high-severity incident per category
    s = df[(ATK[:, CODES.index(c)] == 1)].sort_values(["severity_ord", "date"], ascending=[False, True]); QUERIES[c] = s.index[0]
ex = []
for c, i in QUERIES.items():
    for rank, j in enumerate(topk(SIM, i, 5), 1):
        ex.append(dict(query_category=c, query_id=df.incident_id[i], rank=rank, similar_id=df.incident_id[j], similar_title=df.title[j][:70],
                       similarity=SIM[i, j], shared_labels=";".join(np.array(CODES)[(ATK[i] & ATK[j]) == 1]) or "none"))
ex = pd.DataFrame(ex); ex.to_csv(OUT / "similar_incident_examples.csv", index=False)

iu = np.triu_indices(N, 1); order = np.argsort(-S_tfidf[iu])[:15]
dup = pd.DataFrame([dict(id_a=df.incident_id[iu[0][o]], id_b=df.incident_id[iu[1][o]], tfidf_cosine=S_tfidf[iu[0][o], iu[1][o]], embedding_cosine=SIM[iu[0][o], iu[1][o]],
                         same_attack_label=share(iu[0][o], iu[1][o])) for o in order]); dup.to_csv(OUT / "near_duplicate_candidates.csv", index=False)
n_hi = {t: int((S_tfidf[iu] > t).sum()) for t in (0.5, 0.7, 0.9)}
NOTES += ["## 7. Similarity and retrieval",
          "- Precision@5 = share of the 5 nearest incidents that carry at least one of the query's attack labels (a weak relevance proxy, not manual relevance labels; Task 10 uses manual labels).",
          "- " + "; ".join(f"{k}: {v:.2f}" for k, v in P5.items()) + ".",
          f"- Text often names the attack type, so this is easier than real triage. Incident pairs with TF-IDF cosine above 0.5/0.7/0.9: {n_hi[0.5]}/{n_hi[0.7]}/{n_hi[0.9]}. Top candidates are in near_duplicate_candidates.csv and should be reviewed by hand (follow-up reports of one event are legitimate, not errors).",
          "", "Example retrieval (top-3 per query):", md_table(ex[ex["rank"] <= 3][["query_id", "rank", "similar_id", "similarity", "shared_labels"]]), ""]

# %% 9. Multilingual check
nonascii_raw = df.raw_text.map(lambda s: bool(re.search(r"[^\x00-\x7f]", s))).sum()
letters = df.raw_text.map(lambda s: bool(re.search(r"[^\x00-\x7f]", re.sub(r"[\u2014\u2013\u2192\u2018\u2019\u201c\u201d\u2026\u2264\u2248\ufe0f\u26a0\u2460-\u2473\U0001F300-\U0001FAFF]", "", s)) and
                                      re.search(r"[\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff\u0600-\u06ff\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]", s))).sum()
NOTES += ["## 8. Multilingual check",
          f"- {nonascii_raw} of {N} texts contain non-ASCII characters, but only {letters} contain letters of non-English scripts or accented letters; the rest are dashes, arrows, quotes and emoji. The supplied CSV is effectively English-only, so no multilingual model was needed.",
          "- The optional full multilingual archive was not supplied. If it is added, use a multilingual sentence-transformer (for example paraphrase-multilingual-MiniLM-L12-v2) and rerun section 5 onward unchanged.", ""]

# %% 10. Save summary
head = ["# Task 06: NLP and semantic intelligence - summary", "", f"{N} incidents. All numbers are computed by task06_nlp_semantic.py.",
        f"Run configuration: embeddings = {EMB_NAME}; wordcloud = {'yes' if HAS_WC else 'no'}; spaCy = {'yes' if HAS_SPACY else 'no'}; UMAP = {'yes' if HAS_UMAP else 'no'}.", ""]
tail = ["## Limits", "- 395 short texts: topics and clusters are unstable to small changes; coherence and silhouette differences between neighbouring k are small.",
        "- Topic and cluster names are drafts. Cluster and topic structure reflects wording (vendors, products, verbs) as much as attack mechanism.",
        "- The retrieval proxy reuses the archive's attack labels, which were derived from similar text, so it is optimistic.",
        "- Counts describe records in the archive, not real-world attack prevalence."]
(OUT / "nlp_summary.md").write_text("\n".join(head + NOTES + tail), encoding="utf-8")
df[["incident_id", "title", "topic", "topic_strength", "cluster", "keywords_tfidf", "keywords_rake"]].to_csv(OUT / "incident_nlp_features.csv", index=False)
print("\nDone. Outputs in outputs/task06, figures in figures/task06")
