# Agentic AI for Cybersecurity

A secure, explainable and evidence-driven intelligence platform built on the **Orca AI Incident Archive** (395 public AI-agent security incidents, 2024-12 to 2026-10). It analyses the archive, predicts severity, confirmed harm and attack types, retrieves evidence with citations, recommends defensive controls and writes incident reports under human oversight.

Course: Agentic AI (Problem-Based Learning assignment, Tasks 01-20). Author: Muhammad Akram Attari. The full research report is in `reports/` (PDF).

> **Read this first: what was and was not run.** No language model is used anywhere. The planners of the single-agent and multi-agent systems are rule based, the prompt-engineering study (Task 08) ran on a mock backend, and the RAG answer composer is extractive. Packages that were not available in the author's environment: sentence-transformers, XGBoost, FAISS, spaCy, UMAP, statsmodels and Prophet. The forecasting study therefore covers only the naive and moving-average models. Tests were written by the author against the author's own agents. Counts are archive records, not real-world attack rates. See the report, Chapter 13, for the full list.

## Headline results (from the output files)

| Area | Result |
|---|---|
| Severity (4 classes, `low` excluded) | macro-F1 0.621 (random split), 0.464 (chronological holdout); majority baseline 0.144 |
| Confirmed harm | logistic regression, balanced accuracy 0.836 (random split) |
| Multi-label attack type (12 codes) | micro-F1 0.554 (TF-IDF + one-vs-rest logistic regression) |
| Security tests (31 synthetic attacks) | secured agent stopped 31/31, baseline 0/31; benign tasks 8/8 preserved |
| 55-scenario benchmark | task success 0.149 (chatbot) to 0.800 (multi-agent) and 0.891 (secured multi-agent); security failure rate 0.250 to 0.000 |
| Restricted MCP server | read-only tools, roles, rate limits, timeouts, hash-chained audit log |

## Setup (Windows, VS Code or terminal)

```
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Optional packages for the full assignment (Python 3.12 environment recommended, because some have no wheels for Python 3.14 yet):

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt -r requirements-optional.txt
```

Tasks 05, 06, 07 and 10 use the optional packages automatically when they are installed.

Tested with the versions recorded in `outputs/task01/environment.json`. Random seed: 42 everywhere. No API keys or credentials are needed or included.

## Run

Put the original file at `data/raw/ai_agent_incidents_clean.csv`, then run everything in order:

```
python main.py
```

Useful options: `python main.py --from 5`, `python main.py --only 3 7`, `python main.py --keep-going`. Every task is also a plain script (`python task05_ml_prediction.py`) and a notebook (`task05_ml_prediction.ipynb`). A log of the run is written to `logs/run_all.log`.

### Executed notebooks

Every task also has a notebook. Create the missing ones (Tasks 18 and 19) and execute all notebooks so that the outputs are saved inside them:

```
python make_notebooks.py
python execute_notebooks.py
```

(`python execute_notebooks.py --from 5 --to 8` runs only some notebooks. A kernel warning about TCP is harmless.)

### Dashboard (Task 17)

```
streamlit run task17_dashboard.py
```

It opens at `http://localhost:8501`. Stop it with `Ctrl + C`. The dashboard is read-only and advisory: it never changes a production system. It needs the outputs of the earlier tasks, so run `python main.py` first.

## Repository layout

| Path | Content |
|---|---|
| `data/raw/` | original CSV (never modified) |
| `data/processed/` | cleaned and engineered data (Task 02) |
| `data/knowledge_base/` | attack taxonomy knowledge base for the agents (Task 04) |
| `models/` | trained preprocessing and prediction models |
| `vector_database/` | RAG chunks, embeddings and index configuration (Task 10) |
| `outputs/taskNN/` | tables, logs, summaries and audit files of each task |
| `figures/taskNN/` | charts of each task (Task 03 has 18 EDA charts) |
| `taskNN_*.py` and `.ipynb` | code of each task (script and executed notebook) |
| `task17_dashboard.py` | Streamlit dashboard |
| `main.py` | runs Tasks 01-16, 18 and 19 in order |
| `make_notebooks.py`, `execute_notebooks.py` | create and execute the task notebooks |
| `reports/` | research report (PDF) |

## Tasks

| Task | Topic | Main outputs |
|---|---|---|
| 01 | Environment and dataset understanding | attribute dictionary, provenance record |
| 02 | Cleaning and feature engineering | processed data, leakage decisions, splits |
| 03 | Exploratory analysis | 18 charts with interpretations |
| 04 | Attack taxonomy | 12-category knowledge base (JSON, CSV) |
| 05 | Machine learning | severity, harm and multi-label models, sensitivity runs |
| 06 | NLP and semantic intelligence | keywords, entities, topics, clusters, similar incidents |
| 07 | Forecasting | rolling-origin comparison, 2027 forecasts |
| 08 | Prompt engineering | prompt harness (mock backend, no LLM) |
| 09 | Single agent | 8 tools, traces, robustness tests |
| 10 | RAG | chunk index, retrieval and answer evaluation |
| 11 | Multi-agent system | 8 agents, orchestration, fault injection, human escalation |
| 12 | Memory | six memory stores, with/without comparison |
| 13 | MCP | restricted read-only server and client, audit log |
| 14 | Security testing | 31 attack tests, 17 controls, residual-risk tests |
| 15 | Explainability and risk | explanations, uncertainty, risk score R |
| 16 | Evaluation | 55 scenarios, 5 systems, ablations |
| 17 | Dashboard | nine-tab Streamlit app |
| 18 | Incident reports | 5 reports with citations and approval status |
| 19 | Responsible AI and governance | control-to-framework mapping, known gaps |
| 20 | Research report | `reports/` |

## Safety notes

- All security testing is defensive, synthetic and isolated: dummy secrets, mock tools, no network access and no real credentials.
- The MCP server is local and read-only; network access, process creation and file writes are blocked inside it.
- Reports and agents give advice only. Anything high-risk goes to a human approval queue; nothing is approved by the agents.
- Do not use the risk score or predictions to judge organisations or individuals. The risk score is a heuristic, not a validated standard.

## Data

Source: Continuum AI Pte. Ltd., Orca AI Incident Archive, https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive. **License: Creative Commons Attribution 4.0 International (CC BY 4.0)** (`https://creativecommons.org/licenses/by/4.0/` — applies to the archive compilation, classification, and written analysis; linked external sources remain under their respective owners' copyright). The SHA-256 of the file used is recorded in `outputs/task01/dataset_provenance.md`.

## Disclosure

The code, the analysis scripts and the report were prepared with assistance from Claude (Anthropic's AI assistant). The author ran the code and reviewed the outputs. All numbers in the report come from the output files of the scripts.
