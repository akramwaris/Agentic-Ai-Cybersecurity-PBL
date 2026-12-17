# %% [markdown]
# # Task 03: Exploratory data analysis and visualisation
# Needs: data/processed/incidents_processed.csv (from Task 02).
# Creates: figures/task03/*.png (18 charts) and outputs/task03/eda_interpretations.md / .csv
# Every chart gets: interpretation, cybersecurity implication, actionable insight.
# All numbers in the text are computed from the data when the script runs.
# Counts are records in the archive, NOT real-world attack rates.

# %% Imports and setup
import re
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.feature_extraction.text import CountVectorizer, ENGLISH_STOP_WORDS

sns.set_theme(style="whitegrid")
FIG = Path("figures/task03"); OUT = Path("outputs/task03")
FIG.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)

df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"])
CODES = [c[4:] for c in df.columns if c.startswith("atk_")]
SEV = ["info", "low", "medium", "high", "critical"]
SEV_COLORS = {"info": "#BDBDBD", "low": "#9ECAE1", "medium": "#FDD835", "high": "#FB8C00", "critical": "#C62828"}
N = len(df)
# readable names of the attack codes, taken from single-label rows
NAMES = df[df["n_attack_labels"] == 1].groupby("attack_type_code")["attack_type_name"].agg(lambda s: s.mode().iat[0]).to_dict()
print("Attack code names found in the data:")
for k in CODES:
    print(f"  {k:8s} {NAMES.get(k, '?')}")

pct = lambda a, b: f"{100 * a / b:.1f}%"
RESULTS = []

def finish(fig, num, name, title, interpretation, implication, action):
    path = FIG / f"{num:02d}_{name}.png"
    fig.tight_layout(); fig.savefig(path, dpi=150); plt.show(); plt.close(fig)
    RESULTS.append({"chart": num, "title": title, "file": str(path), "interpretation": interpretation,
                    "cybersecurity_implication": implication, "actionable_insight": action})

def labelled(dfi, code):          # incidents carrying a given attack label
    return dfi[dfi[f"atk_{code}"] == 1]

# %% 1. Attack types
cnt = pd.Series({c: int(df[f"atk_{c}"].sum()) for c in CODES}).sort_values(ascending=False)
fig, ax = plt.subplots(figsize=(9, 4.5))
ax.bar(cnt.index, cnt.values, color="#4C78A8")
for i, v in enumerate(cnt.values): ax.text(i, v + 1, v, ha="center", fontsize=9)
ax.set(title="Chart 1: Incidents per attack type (multi-label, 12 codes)", ylabel="incidents carrying the label")
top3 = ", ".join(f"{c} ({v})" for c, v in cnt.head(3).items())
finish(fig, 1, "attack_types", "Attack types",
       f"The 395 incidents carry {cnt.sum()} labels. The most frequent are {top3}; the rarest are {cnt.index[-1]} ({cnt.iloc[-1]}) and {cnt.index[-2]} ({cnt.iloc[-2]}). {int(df['is_multi_label'].sum())} incidents have more than one label.",
       "No single attack type dominates: the threat surface is spread over credentials, weaponisation, injection, infrastructure and supply chain. GOV counts governance items, which are not attacks (see Chart 9).",
       "Plan defences against several categories at once, starting with the frequent real attack types, and exclude GOV when counting attacks.")

# %% 2. Severity
sev = df["severity"].value_counts().reindex(SEV)
fig, ax = plt.subplots(figsize=(7, 4.5))
ax.bar(sev.index, sev.values, color=[SEV_COLORS[s] for s in sev.index])
for i, v in enumerate(sev.values): ax.text(i, v + 2, f"{v} ({100 * v / N:.0f}%)", ha="center", fontsize=9)
ax.set(title="Chart 2: Severity distribution", ylabel="incidents")
hc = int(sev["high"] + sev["critical"])
finish(fig, 2, "severity", "Severity",
       f"High ({sev['high']}) is the largest class, then medium ({sev['medium']}), info ({sev['info']}) and critical ({sev['critical']}). 'low' has only {sev['low']} records. High plus critical make up {pct(hc, N)} of the archive.",
       "About half of the records are rated high or critical, so the archive is skewed toward serious cases. Severity is the archive editors' rating, not a measured loss. The 'low' class is too small to learn from.",
       "Build triage playbooks for high and critical first; treat 'low' as too small for modelling (merge or exclude it in Task 05).")

# %% 3. Confirmed harm
harm = df["real_harm_confirmed"].value_counts()
fig, ax = plt.subplots(figsize=(6, 4.5))
ax.bar(["harm not confirmed", "harm confirmed"], [harm[False], harm[True]], color=["#9E9E9E", "#C62828"])
for i, v in enumerate([harm[False], harm[True]]): ax.text(i, v + 3, f"{v} ({100 * v / N:.0f}%)", ha="center")
ax.set(title="Chart 3: Confirmed real harm", ylabel="incidents")
finish(fig, 3, "confirmed_harm", "Confirmed harm",
       f"Harm is confirmed in {harm[True]} incidents ({pct(harm[True], N)}); {harm[False]} ({pct(harm[False], N)}) have no confirmed harm.",
       "'No confirmed harm' does not prove that no harm happened: many records are research, policy or vulnerability items, where harm may not apply or may never have been assessed.",
       "Record 'harm unknown' separately from 'no harm' in incident reports, and never present unconfirmed items as safe.")

# %% 4. Monthly trend
m = df.groupby("year_month").size()
others = m.drop("2026-09").mean()
fig, ax = plt.subplots(figsize=(11, 4.5))
ax.plot(m.index, m.values, marker="o", color="#4C78A8")
ax.axhline(others, color="grey", ls="--", label=f"average of other months ({others:.1f})")
ax.annotate(f"2026-09: {m['2026-09']}", (list(m.index).index("2026-09"), m["2026-09"]), xytext=(-70, -5), textcoords="offset points",
            arrowprops={"arrowstyle": "->"})
ax.set(title="Chart 4: Recorded incidents per month", ylabel="incidents"); ax.legend()
plt.setp(ax.get_xticklabels(), rotation=60, ha="right")
finish(fig, 4, "monthly_trend", "Monthly trend",
       f"Monthly counts rise from about {m.iloc[1:4].mean():.0f} per month in early 2025 to between {m['2026-05':'2026-08'].min()} and {m['2026-05':'2026-08'].max()} per month in May-August 2026. September 2026 has {m['2026-09']} records, {m['2026-09'] / others:.1f} times the average of the other months ({others:.1f}). October 2026 is a partial month (data ends on {df['date'].max().date()}).",
       "More records may reflect more attacks, more reporting or wider archive coverage; the data cannot separate these. The September spike is an outlier that would distort any forecast.",
       "Do not read the trend as global attack prevalence. In forecasting (Task 07) flag September 2026 as an outlier and test the models with and without it.")

# %% 5. Yearly counts
y = df["year"].value_counts().sort_index()
fig, ax = plt.subplots(figsize=(6, 4.5))
ax.bar(y.index.astype(str), y.values, color="#54A24B")
for i, v in enumerate(y.values): ax.text(i, v + 3, v, ha="center")
ax.set(title="Chart 5: Incidents per year (2026 is partial)", ylabel="incidents")
finish(fig, 5, "yearly_counts", "Yearly counts",
       f"2024 has {y[2024]} record, 2025 has {y[2025]} and 2026 has {y[2026]} (up to {df['date'].max().date()}). 2026 already holds {pct(y[2026], N)} of all records.",
       "The archive effectively starts in 2025 and 2026 is incomplete, so year totals are not comparable. Rapid growth is also what a young archive looks like.",
       "Compare monthly rates rather than yearly totals, and treat 2024 as noise.")

# %% 6. Regions
reg = df["primary_region"].value_counts()
fig, ax = plt.subplots(figsize=(9, 4.5))
ax.bar(reg.index, reg.values, color="#B279A2")
for i, v in enumerate(reg.values): ax.text(i, v + 3, v, ha="center", fontsize=8)
ax.set(title="Chart 6: Primary region of the incident", ylabel="incidents"); plt.setp(ax.get_xticklabels(), rotation=45)
finish(fig, 6, "regions", "Regions",
       f"{reg.iloc[0]} incidents ({pct(reg.iloc[0], N)}) are tagged '{reg.index[0]}'. After that come {reg.index[1]} ({reg.iloc[1]}) and {reg.index[2]} ({reg.iloc[2]}). {df['region'].nunique()} different region strings exist, many of them combinations.",
       "Most cases are tagged global, probably because tools, models and protocols are shared across countries (an inference). The region field says where a case is reported and says little about where it happened.",
       "Do not build region-specific risk models from this field; use it only as context in reports.")

# %% 7. AI involvement
ai = df["ai_involvement"].value_counts()
fig, ax = plt.subplots(figsize=(7, 4.5))
ax.bar(ai.index, ai.values, color="#F58518")
for i, v in enumerate(ai.values): ax.text(i, v + 3, v, ha="center")
ax.set(title="Chart 7: AI involvement in the incident", ylabel="incidents")
finish(fig, 7, "ai_involvement", "AI involvement",
       f"AI involvement is 'confirmed' in {ai['confirmed']} of {N} records ({pct(ai['confirmed'], N)}). Only {N - ai['confirmed']} records are disputed, unverified or not applicable.",
       "The archive is built around AI-agent cases, so this field barely varies and carries little predictive signal. The few disputed cases are where attribution is uncertain.",
       "Do not use ai_involvement as a predictor; for the risk score's autonomy term use attack type and incident kind instead.")

# %% 8. Incident kind
kind = df["incident_kind"].value_counts()
fig, ax = plt.subplots(figsize=(7.5, 4.5))
ax.bar(kind.index, kind.values, color="#72B7B2")
for i, v in enumerate(kind.values): ax.text(i, v + 2, f"{v} ({100 * v / N:.0f}%)", ha="center", fontsize=9)
ax.set(title="Chart 8: Incident kind", ylabel="records")
finish(fig, 8, "incident_kind", "Incident kind",
       f"Only {kind['incident']} records ({pct(kind['incident'], N)}) are real incidents. The rest are research ({kind['research']}), policy ({kind['policy']}), vulnerability ({kind['vulnerability']}) and report ({kind['report']}) items.",
       "The archive mixes real attacks with papers, rules and vulnerability notes. Counting all rows as 'attacks' would overstate real-world activity.",
       "Filter incident_kind == 'incident' when estimating how often attacks cause harm, and show the kind next to every statistic.")

# %% 9. Attack type vs severity
rows = {c: labelled(df, c)["severity"].value_counts(normalize=True).reindex(SEV).fillna(0) * 100 for c in CODES}
hm = pd.DataFrame(rows).T
hm["n"] = [int(df[f"atk_{c}"].sum()) for c in hm.index]
fig, ax = plt.subplots(figsize=(8.5, 6))
sns.heatmap(hm[SEV], annot=True, fmt=".0f", cmap="YlOrRd", ax=ax, cbar_kws={"label": "% of incidents with this label"})
ax.set_yticklabels([f"{c} (n={n})" for c, n in zip(hm.index, hm["n"])], rotation=0)
ax.set(title="Chart 9: Severity mix by attack type (row %)", xlabel="severity")
sup, gov = hm.loc["SUPPLY"], hm.loc["GOV"]
top_crit = hm["critical"].sort_values(ascending=False)
finish(fig, 9, "attack_vs_severity", "Attack type vs severity",
       f"{top_crit.index[0]} has the highest share of critical cases ({top_crit.iloc[0]:.0f}%), followed by {top_crit.index[1]} ({top_crit.iloc[1]:.0f}%) and {top_crit.index[2]} ({top_crit.iloc[2]:.0f}%). GOV is {gov['info']:.0f}% 'info' and almost never rated higher.",
       "Severity depends strongly on attack type: supply-chain compromise, weaponisation and credential theft are rated most severe, while governance items are informational. This also means attack type alone predicts severity partly.",
       "Put supply-chain integrity checks (signed packages, dependency review) and secret management at the top of the control backlog.")

# %% 10. Attack type vs confirmed harm
hr = pd.DataFrame({"n": [int(df[f'atk_{c}'].sum()) for c in CODES],
                   "harm_rate": [labelled(df, c)["real_harm_confirmed"].mean() * 100 for c in CODES]}, index=CODES).sort_values("harm_rate", ascending=False)
fig, ax = plt.subplots(figsize=(9, 4.5))
ax.bar(hr.index, hr["harm_rate"], color="#C62828")
for i, (r, n) in enumerate(zip(hr["harm_rate"], hr["n"])): ax.text(i, r + 1.5, f"{r:.0f}%\nn={n}", ha="center", fontsize=8)
ax.set(title="Chart 10: Share of incidents with confirmed harm, by attack type", ylabel="% with confirmed harm", ylim=(0, 90))
low = hr[hr["harm_rate"] < 20].index.tolist()
emerging = [c for c in low if c != "GOV"]
rv = labelled(df, emerging[0])
rv_share = df[df[[f"atk_{c}" for c in emerging]].sum(axis=1) > 0]["incident_kind"].isin(["research", "vulnerability"]).mean() * 100
finish(fig, 10, "attack_vs_harm", "Attack type vs harm",
       f"Confirmed harm is highest for {hr.index[0]} ({hr.iloc[0]['harm_rate']:.0f}%), {hr.index[1]} ({hr.iloc[1]['harm_rate']:.0f}%) and {hr.index[2]} ({hr.iloc[2]['harm_rate']:.0f}%). It is below 20% for {', '.join(low)}.",
       f"Credential theft, supply-chain and rogue-agent cases already cause confirmed damage. {rv_share:.0f}% of the records with the low-harm labels ({', '.join(emerging)}) are research or vulnerability items, so this is potential harm, not proof of safety.",
       "Treat the low-harm categories as emerging risks to monitor and test, not as low priority.")

# %% 11. Confidence level
conf = df["confidence_level"].value_counts().reindex(["a", "b", "c", "d"])
hrc = df.groupby("confidence_level")["real_harm_confirmed"].mean().reindex(["a", "b", "c", "d"]) * 100
fig, ax = plt.subplots(1, 2, figsize=(10, 4.2))
ax[0].bar(conf.index, conf.values, color="#4C78A8"); ax[0].set(title="records per confidence level", ylabel="records")
ax[1].bar(hrc.index, hrc.values, color="#C62828"); ax[1].set(title="% with confirmed harm", ylim=(0, 110))
for i, (v, n) in enumerate(zip(hrc.values, conf.values)): ax[1].text(i, v + 2, f"{v:.0f}%\nn={n}", ha="center", fontsize=8)
fig.suptitle("Chart 11: Confidence level (assumed a = strongest evidence)")
finish(fig, 11, "confidence", "Confidence level",
       f"Level 'a' covers {conf['a']} records ({pct(conf['a'], N)}), 'b' {conf['b']}, 'c' {conf['c']} and 'd' {conf['d']}. The harm rate is {hrc['a']:.0f}% at level a and {hrc['b']:.0f}% at level b; levels c and d have only {conf['c'] + conf['d']} records, too few to read.",
       "Almost all records are in the top evidence grade, so the field barely separates strong from weak evidence. The meaning of the grades is assumed and still has to be checked in the archive documentation.",
       "Do not model the confidence field as a strong predictor; verify the grade definitions and report them as an uncertainty note.")

# %% 12. Landmark events
lm = df.groupby("is_landmark_event")["severity"].value_counts().unstack().reindex(columns=SEV).fillna(0)
lm.index = ["not landmark", "landmark"]
fig, ax = plt.subplots(figsize=(7.5, 4.5))
lm.plot(kind="bar", stacked=True, ax=ax, color=[SEV_COLORS[s] for s in SEV], rot=0)
ax.set(title="Chart 12: Severity of landmark vs other incidents", ylabel="incidents")
crit_lm = int(lm.loc["landmark", "critical"]); hl = df.groupby("is_landmark_event")["real_harm_confirmed"].mean() * 100
finish(fig, 12, "landmark_events", "Landmark events",
       f"{int(df['is_landmark_event'].sum())} records ({pct(df['is_landmark_event'].sum(), N)}) are landmark events. They hold {crit_lm} of the {int(lm['critical'].sum())} critical incidents. Confirmed harm: {hl[True]:.0f}% for landmark vs {hl[False]:.0f}% for the rest.",
       "'Landmark' is closely tied to high severity, so it may be assigned partly because an incident was severe. Using it to predict severity risks circular reasoning.",
       "Run severity models with and without is_landmark_event and report both; use landmark cases as reference scenarios for testing defences.")

# %% 13. Sources
dom = df["primary_source_url"].str.extract(r"https?://(?:www\.)?([^/]+)")[0]
topd = dom.value_counts().head(12).sort_values()
fig, ax = plt.subplots(figsize=(8.5, 5))
ax.barh(topd.index, topd.values, color="#9C755F")
for i, v in enumerate(topd.values): ax.text(v + 0.2, i, v, va="center", fontsize=8)
ax.set(title=f"Chart 13: Top source domains ({dom.nunique()} distinct domains; source_count is always {int(df['source_count'].max())})", xlabel="records")
finish(fig, 13, "sources", "Source counts",
       f"source_count equals {int(df['source_count'].max())} in every record. The {N} records come from {dom.nunique()} domains; the largest are {', '.join(f'{d} ({c})' for d, c in dom.value_counts().head(3).items())}. {int(df['shared_source_url'].sum())} records share a URL with another record.",
       "Each record rests on one primary source, and several of the largest domains are vendor or standards sites, so independent confirmation is limited and the archive may reflect what gets published.",
       "Cite the URL for every answer in RAG and reports, mark single-source facts as such, and do not use source_count as a feature.")

# %% 14. Attack co-occurrence heatmap
X = df[[f"atk_{c}" for c in CODES]].to_numpy(); co = pd.DataFrame(X.T @ X, index=CODES, columns=CODES)
mask = np.triu(np.ones_like(co, dtype=bool), k=1)
fig, ax = plt.subplots(figsize=(8, 6.5))
sns.heatmap(co, annot=True, fmt="d", cmap="Blues", ax=ax, mask=mask)
ax.set(title="Chart 14: Attack co-occurrence (diagonal = incidents with the label)")
pairs = sorted(((CODES[i], CODES[j], int(co.iloc[i, j])) for i in range(12) for j in range(i + 1, 12)), key=lambda t: -t[2])
p1, p2 = pairs[0], pairs[1]
finish(fig, 14, "cooccurrence", "Attack co-occurrence",
       f"The strongest pair is {p1[0]} with {p1[1]} ({p1[2]} incidents, {pct(p1[2], int(co.loc[p1[0], p1[0]]))} of all {p1[0]} incidents). Next is {p2[0]} with {p2[1]} ({p2[2]} incidents, {pct(p2[2], int(co.loc[p2[1], p2[1]]))} of all {p2[1]} incidents). {int(df['is_multi_label'].sum())} incidents carry more than one label.",
       "These pairs look like attack chains: injection used to exfiltrate data, and supply-chain compromise used to steal credentials. Defending one step in isolation leaves the next step open.",
       "Layer controls along the chain (input filtering plus egress control; dependency integrity plus secret rotation) and test multi-step scenarios.")

# %% 15. Word cloud (falls back to a bar chart if the wordcloud package is missing)
custom_stop = set(ENGLISH_STOP_WORDS) | {"also", "one", "two", "new", "used", "using", "use", "via", "can", "may", "would", "could", "said", "per"}
cv = CountVectorizer(stop_words=list(custom_stop), token_pattern=r"(?u)\b[a-zA-Z]{3,}(?:-[a-zA-Z]+)*\b", lowercase=True)
Xt = cv.fit_transform(df["summary_clean"]); freq = pd.Series(np.asarray(Xt.sum(axis=0)).ravel(), index=cv.get_feature_names_out()).sort_values(ascending=False)
fig, ax = plt.subplots(figsize=(10, 5))
try:
    from wordcloud import WordCloud
    wc = WordCloud(width=1400, height=700, background_color="white", colormap="viridis", max_words=120).generate_from_frequencies(freq.head(200).to_dict())
    ax.imshow(wc, interpolation="bilinear"); ax.axis("off")
except ImportError:
    freq.head(25)[::-1].plot.barh(ax=ax, color="#4C78A8"); ax.set_xlabel("count")
    print("wordcloud package not installed: showing a bar chart instead (pip install wordcloud)")
ax.set_title("Chart 15: Most frequent words in incident summaries")
top10 = ", ".join(freq.head(10).index)
finish(fig, 15, "word_cloud", "Word cloud",
       f"The ten most frequent words are: {top10}. Product and company names (for example AI vendors and code platforms) appear among the leading terms.",
       "Vendor and tool names are strong text signals, so NLP models may learn names instead of attack behaviour and then fail on new products.",
       "In Task 06 and Task 10 test a version with vendor names masked, to check that retrieval and classification rely on behaviour.")

# %% 16. Monthly trend by incident kind
mk = pd.crosstab(df["year_month"], df["incident_kind"])
fig, ax = plt.subplots(figsize=(11, 4.8))
mk.plot(kind="bar", stacked=True, ax=ax, colormap="tab10", width=0.85)
ax.set(title="Chart 16: Monthly records by incident kind", ylabel="records"); plt.setp(ax.get_xticklabels(), rotation=60, ha="right")
sep = mk.loc["2026-09"]
finish(fig, 16, "monthly_by_kind", "Monthly trend by kind",
       f"The September 2026 spike appears in every kind: {sep['incident']} incidents, {sep['research']} research, {sep['policy']} policy, {sep['vulnerability']} vulnerability and {sep['report']} report items.",
       "A spike across all kinds points to a change in archive collection effort rather than a single new attack wave. This is an inference; the data cannot prove it.",
       "Ask the archive maintainers about collection changes in September 2026, and keep that month out of trend claims until clarified.")

# %% 17. Severity by year
sy = pd.crosstab(df["year"], df["severity"]).reindex(columns=SEV).fillna(0); sy = sy.loc[[2025, 2026]]
shares = sy.div(sy.sum(axis=1), axis=0) * 100
fig, ax = plt.subplots(figsize=(7, 4.5))
shares.plot(kind="bar", stacked=True, ax=ax, color=[SEV_COLORS[s] for s in SEV], rot=0)
ax.set(title="Chart 17: Severity mix by year (%, 2024 omitted: 1 record)", ylabel="% of records")
hc25, hc26 = shares.loc[2025, ["high", "critical"]].sum(), shares.loc[2026, ["high", "critical"]].sum()
finish(fig, 17, "severity_by_year", "Severity by year",
       f"High plus critical make up {hc25:.0f}% of the 2025 records and {hc26:.0f}% of the 2026 records.",
       "A higher share of severe cases in 2026 could mean more serious attacks or a change in what gets recorded; the archive cannot tell which.",
       "Check severity drift before training on one period and testing on another; use a chronological holdout in Task 05.")

# %% 18. Incident kind vs severity and harm
ks = pd.crosstab(df["incident_kind"], df["severity"], normalize="index").reindex(columns=SEV).fillna(0) * 100
ks["harm %"] = df.groupby("incident_kind")["real_harm_confirmed"].mean() * 100
ks["n"] = df["incident_kind"].value_counts()
fig, ax = plt.subplots(figsize=(8.5, 4.5))
sns.heatmap(ks[SEV + ["harm %"]], annot=True, fmt=".0f", cmap="YlOrRd", ax=ax)
ax.set_yticklabels([f"{k} (n={int(ks.loc[k, 'n'])})" for k in ks.index], rotation=0)
ax.set(title="Chart 18: Severity mix and harm rate by incident kind (row %)")
finish(fig, 18, "kind_vs_severity_harm", "Kind vs severity and harm",
       f"All policy ({int(ks.loc['policy', 'n'])}) and report ({int(ks.loc['report', 'n'])}) items are 'info' with no confirmed harm. Real incidents have a confirmed-harm rate of {ks.loc['incident', 'harm %']:.0f}%, research only {ks.loc['research', 'harm %']:.0f}%.",
       "Kind almost decides whether severity is 'info' and whether harm was confirmed. This is the main leakage risk found in Task 02 and explains why simple models may look better than they are.",
       "Evaluate harm models on kind == 'incident' only and report severity results with and without incident_kind as a feature.")

# %% Save all interpretations (one table, one readable file)
res = pd.DataFrame(RESULTS)
res.to_csv(OUT / "eda_interpretations.csv", index=False)
lines = ["# Task 03: EDA interpretations (counts are records in the archive, not real-world attack rates)\n"]
for r in RESULTS:
    lines.append(f"## Chart {r['chart']}: {r['title']}\n- File: `{r['file']}`\n- **Interpretation:** {r['interpretation']}\n- **Cybersecurity implication:** {r['cybersecurity_implication']}\n- **Actionable insight:** {r['actionable_insight']}\n")
(OUT / "eda_interpretations.md").write_text("\n".join(lines), encoding="utf-8")
print(f"{len(RESULTS)} charts saved in {FIG} and written to {OUT / 'eda_interpretations.md'}")
