# %% [markdown]
# # Task 01: Environment setup and dataset understanding
# Folder layout:
#   cyber_pbl/
#     data/raw/ai_agent_incidents_clean.csv     (original file, never edited)
#     task01_dataset_understanding.py           (this file)
# Writes: outputs/task01/*.csv, *.md, *.json
# Run cell by cell in VS Code ("Run Cell" above each `# %%`).

# %% Imports, environment record and paths
import hashlib
import json
import platform
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import scipy
import sklearn

try:
    from IPython.display import display
except ImportError:          # plain `python file.py` run
    display = print

RAW_PATH = Path("data/raw/ai_agent_incidents_clean.csv")
OUT = Path("outputs/task01")
OUT.mkdir(parents=True, exist_ok=True)
pd.set_option("display.width", 220)
pd.set_option("display.max_columns", 30)
pd.set_option("display.max_colwidth", 45)

env = {
    "python": sys.version.split()[0], "platform": platform.platform(),
    "pandas": pd.__version__, "numpy": np.__version__,
    "scikit-learn": sklearn.__version__, "scipy": scipy.__version__,
}
(OUT / "environment.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
print(env)

# %% Load the CSV, show the first and last 10 records
df = pd.read_csv(RAW_PATH)
print("First 10 records:")
display(df.head(10))
print("Last 10 records:")
display(df.tail(10))

# %% Shape, data types, missing values, duplicates
print("Shape (rows, columns):", df.shape)
dtypes = df.dtypes.astype(str).rename("dtype").to_frame()
dtypes["n_unique"] = df.nunique()
dtypes["n_missing"] = df.isna().sum()
dtypes["pct_missing"] = (df.isna().mean() * 100).round(2)
display(dtypes)

dup_report = {
    "full-row duplicates": int(df.duplicated().sum()),
    "duplicate incident_id": int(df["incident_id"].duplicated().sum()),
    "duplicate title (case-insensitive)": int(df["title"].str.lower().str.strip().duplicated().sum()),
    "rows sharing a primary_source_url with another row": int(df["primary_source_url"].duplicated(keep=False).sum()),
    "distinct primary_source_url values": int(df["primary_source_url"].nunique()),
}
print(json.dumps(dup_report, indent=2))
dtypes.to_csv(OUT / "schema_and_missing.csv")
(OUT / "duplicate_report.json").write_text(json.dumps(dup_report, indent=2), encoding="utf-8")

# %% Descriptive statistics
num_desc = df.describe().T
print("Numerical columns:")
display(num_desc)
cat_cols = ["incident_kind", "severity", "confidence_level", "ai_involvement", "real_harm_confirmed", "is_landmark_event"]
for c in cat_cols:
    print(f"\n{c}:", df[c].value_counts(dropna=False).to_dict())
print("\nattack_type_code (all combinations):", df["attack_type_code"].nunique(), "distinct values;",
      int(df["attack_type_code"].str.contains(";").sum()), "rows have more than one label")
print("region values:", df["region"].nunique(), "distinct;", df["region"].value_counts().head(6).to_dict())
print("date range:", df["date"].min(), "to", df["date"].max())
df["summary"].str.split().str.len().describe().round(1).to_frame("summary_word_count")
num_desc.to_csv(OUT / "numeric_descriptive_statistics.csv")

# %% Attribute dictionary: all 17 attributes, their type and why they matter
ATTRIBUTES = [
    ("incident_id", "identifier (text)", "Unique key of the form date-slug; used to cite incidents. Contains the date and title words, so it must NOT be a model feature."),
    ("date", "temporal (ISO date)", "Date attached to the incident in the archive. Basis for monthly trends, forecasting and chronological train/test splits."),
    ("year", "temporal (integer)", "Calendar year, derived from date. Yearly counts and drift checks."),
    ("month", "temporal (text 'YYYY-MM')", "Year-month label, despite its name. Used for the monthly time series."),
    ("title", "text (short)", "One-line incident title. Input for NLP, search and retrieval."),
    ("attack_type_code", "categorical, multi-label (';' separated)", "One to three of 12 attack codes (MCP, IPI, ROGUE, CRED, EXFIL, WEAPON, SUPPLY, INFRA, SANDBOX, GOV, EVAL, OTHER). Target of multi-label classification."),
    ("attack_type_name", "categorical (text)", "Readable name of the attack code(s). Redundant copy of attack_type_code, so it leaks the label if used as a feature."),
    ("incident_kind", "categorical (5 values)", "incident, research, policy, vulnerability or report. Separates real events from papers and rules; changes how severity and harm should be read."),
    ("severity", "ordinal categorical", "info < low < medium < high < critical. Target for severity classification and the S term of the risk score."),
    ("confidence_level", "ordinal categorical", "Evidence grade a, b, c, d. Assumed 'a' is the strongest (to be verified in the archive documentation). Used as an uncertainty indicator."),
    ("real_harm_confirmed", "Boolean", "True when real harm is confirmed. Target for harm prediction. False does NOT prove that no harm occurred."),
    ("ai_involvement", "categorical", "confirmed, disputed, unverified or not-applicable. Shows whether AI really took part; relevant to the autonomy term of the risk score."),
    ("region", "categorical, multi-valued (';' separated)", "Region codes such as GLOBAL, US, CN, EU. It records where the case is reported, not necessarily where the attack happened."),
    ("is_landmark_event", "Boolean", "Marks widely significant events. May be linked to severity (possible leakage, checked in Task 02)."),
    ("summary", "text (long, markdown artefacts)", "Free-text description (mean about 78 words). Main input for NLP, embeddings, RAG and report generation."),
    ("source_count", "numerical (integer)", "Number of sources. Equal to 1 in every row, so it carries no information in this file."),
    ("primary_source_url", "text (URL)", "Link to the primary source. Needed for citations in RAG answers and reports."),
]
attr = pd.DataFrame(ATTRIBUTES, columns=["attribute", "type", "meaning_and_relevance"])
assert list(attr["attribute"]) == list(df.columns), "attribute list must match the CSV columns"
display(attr)
attr.to_csv(OUT / "attribute_dictionary.csv", index=False)

groups = {
    "numerical": ["year", "source_count"],
    "categorical": ["attack_type_code", "attack_type_name", "incident_kind", "severity", "confidence_level", "ai_involvement", "region"],
    "Boolean": ["real_harm_confirmed", "is_landmark_event"],
    "temporal": ["date", "year", "month"],
    "text": ["title", "summary"],
    "identifier / URL": ["incident_id", "primary_source_url"],
}
(OUT / "field_groups.json").write_text(json.dumps(groups, indent=2), encoding="utf-8")
print(json.dumps(groups, indent=2))

# %% Provenance and license record (verify the open items yourself)
sha = hashlib.sha256(RAW_PATH.read_bytes()).hexdigest()
prov = f"""# Dataset provenance (Task 01)

| Item | Value |
|---|---|
| Dataset | AI Agent Security & Real-World Incidents (2024-2026), Orca AI Incident Archive |
| Publisher | Continuum AI Pte. Ltd. (OrcaRouter) |
| Public repository | https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive |
| Public page | https://www.orcarouter.ai/incident-archive |
| File used | {RAW_PATH.name} |
| SHA-256 of the file | {sha} |
| Rows x columns | {df.shape[0]} x {df.shape[1]} |
| Date range in file | {df['date'].min()} to {df['date'].max()} |
| Publisher's stated size | 395 records through 9 October 2026 (press release); matches this file |

## Checks done by the author
- Row count (395) and column count (17) match the assignment text.
- Latest date in the file (9 October 2026) matches the publisher's stated end of collection.
- One record is dated 2024-12-01, earlier than the publisher's stated start of January 2025; kept and reported.

## Items the author must verify and fill in
- License of the DATA: __open the LICENSE file in the repository and write its name here__.
- Whether the archive documentation defines confidence_level a/b/c/d and the severity scale: __write what the documentation says__.
- Citation to use in the report (IEEE or APA): __copy the repository citation or write the URL and access date__.

## Notes
- The archive is a collection of public reports; the severity and harm labels come from the archive's editors, not from this project.
- Counts are records in the archive, not real-world attack rates.
"""
(OUT / "dataset_provenance.md").write_text(prov, encoding="utf-8")
print(prov)
