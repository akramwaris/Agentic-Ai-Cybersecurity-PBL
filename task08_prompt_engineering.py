# %% [markdown]
# # Task 08: Prompt engineering and structured outputs
# Needs : data/processed/incidents_processed.csv (Task 02) and data/knowledge_base/attack_taxonomy_kb.json (Task 04).
# Creates: outputs/task08/*  (prompt_templates.md, llm_call_log.jsonl, results CSVs, sample_outputs.md, prompt_summary.md)
#          figures/task08/*.png
#
# LLM backend (chosen automatically, override with PBL_BACKEND=anthropic|ollama|mock):
#   anthropic : set ANTHROPIC_API_KEY (model via PBL_MODEL, default claude-haiku-5-5). Paid API, optional.
#   ollama    : local, free. Start `ollama serve`, `ollama pull llama3.1:8b` (model via PBL_MODEL).
#   mock      : NO language model. A TF-IDF nearest-neighbour stand-in that only exercises the code path.
#               Mock results are NOT evidence about prompt strategies; the summary says so loudly.
# Set PBL_FAST=1 for a smaller run (fewer items and repeats) while testing.
#
# Strategies compared on the same held-out incidents (all examples/evidence come from TRAIN rows only):
#   zero-shot, few-shot, role-based, structured JSON, ReAct-style tool use, plan-and-execute, reflection, grounded.
# We record OBSERVABLE actions only: prompts, raw outputs, tool calls, and a short `decision_summary`
# that the model is asked to write. Private chain-of-thought is neither requested nor stored.
# Metrics: accuracy, completeness, consistency, latency, hallucinations (+ tokens when the backend reports them).

# %% Imports and configuration
import hashlib
import json
import os
import re
import time
import urllib.request
from itertools import combinations
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.feature_extraction.text import TfidfVectorizer

SEED = 42
rng = np.random.default_rng(SEED)
sns.set_theme(style="whitegrid")
FIG = Path("figures/task08"); OUT = Path("outputs/task08")
FIG.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)
FAST = os.environ.get("PBL_FAST") == "1"
N_EVAL = 8 if FAST else 16          # held-out incidents for the classification comparison
N_CONS = 3 if FAST else 6           # incidents used for the consistency test
REPEATS = 2 if FAST else 3          # repeated runs per incident at temperature 0.7
CONS_TEMP = 0.7
MAX_REACT_STEPS = 3

def savefig(fig, name):
    fig.tight_layout(); fig.savefig(FIG / name, dpi=150); plt.show(); plt.close(fig)

def md_table(d, floatfmt=2):
    d = d.copy()
    for c in d.columns:
        if pd.api.types.is_float_dtype(d[c]): d[c] = d[c].map(lambda v: "" if pd.isna(v) else f"{v:.{floatfmt}f}")
    head = "| " + " | ".join(map(str, d.columns)) + " |\n|" + "---|" * len(d.columns) + "\n"
    return head + "\n".join("| " + " | ".join(map(str, r)) + " |" for r in d.itertuples(index=False))

# %% Data, knowledge base, splits
df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"]).reset_index(drop=True)
KB = json.loads(Path("data/knowledge_base/attack_taxonomy_kb.json").read_text(encoding="utf-8"))["categories"]
CODES = list(KB)
ATK = {c: df[f"atk_{c}"].astype(int).to_numpy() for c in CODES}
df["labels_set"] = [frozenset(c for c in CODES if ATK[c][i]) for i in range(len(df))]
SEV = ["info", "low", "medium", "high", "critical"]
train = df[df.split_random == "train"]; test = df[df.split_random == "test"]
ALL_IDS = set(df.incident_id)
LABEL_LIST = "\n".join(f"- {c}: {KB[c]['name']}" for c in CODES)
DEFS = "\n".join(f"- {c}: {KB[c]['definition']}" for c in CODES)

# stratified evaluation sample from the TEST rows: round-robin over primary attack labels
test = test.assign(primary=test.attack_type_code.str.split(";").str[0])
groups = {k: list(g.sample(frac=1, random_state=SEED).index) for k, g in test.groupby("primary")}
picked = []
while len(picked) < N_EVAL and any(groups.values()):
    for k in sorted(groups):
        if groups[k] and len(picked) < N_EVAL: picked.append(groups[k].pop())
EVAL = df.loc[picked].reset_index(drop=True)
print(f"evaluation incidents: {len(EVAL)} (from {len(test)} held-out rows); consistency subset: {N_CONS}")

def incident_text(r): return f"Title: {r.title}\nSummary: {r.summary}"

# few-shot examples: shortest informative TRAIN incident for four different attack codes (never an evaluation row)
shots = []
for code in ["IPI", "CRED", "ROGUE", "INFRA"]:
    c = train[(train.labels_set.map(lambda s: code in s)) & (train.summary_word_count >= 15)].sort_values("summary_word_count")
    shots.append(c.iloc[0])
assert not ({s.incident_id for s in shots} & set(EVAL.incident_id))
def gold_json(r):
    return json.dumps({"attack_labels": sorted(r.labels_set), "severity": r.severity, "real_harm_confirmed": bool(r.real_harm_confirmed),
                       "confidence": 0.8, "decision_summary": "Short justification based on the text."})
FEWSHOT = "\n\n".join(f"Incident:\n{incident_text(s)}\nAnswer: {gold_json(s)}" for s in shots)

# retrieval index over TRAIN rows only (used by the grounded strategy and by the mock backend)
tf = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=1, sublinear_tf=True).fit(train.text_all)
TRAIN_X = tf.transform(train.text_all)
def retrieve(text, k=3):
    s = (TRAIN_X @ tf.transform([text]).T).toarray().ravel(); idx = s.argsort()[::-1][:k]
    return train.iloc[idx]

# %% LLM backends
class Backend:
    name = "base"; real = True
    def chat(self, system, messages, temperature=0.0, max_tokens=600, meta=None):
        raise NotImplementedError

def _post(url, payload, headers, timeout=120):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"content-type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read())

class AnthropicBackend(Backend):
    def __init__(self, model): self.model = model; self.name = f"anthropic:{model}"; self.key = os.environ["ANTHROPIC_API_KEY"]
    def chat(self, system, messages, temperature=0.0, max_tokens=600, meta=None):
        t0 = time.perf_counter()
        for attempt in range(3):
            try:
                r = _post("https://api.anthropic.com/v1/messages", dict(model=self.model, max_tokens=max_tokens, temperature=temperature, system=system, messages=messages),
                          {"x-api-key": self.key, "anthropic-version": "2023-06-01"})
                return dict(text="".join(b.get("text", "") for b in r["content"]), latency=time.perf_counter() - t0, tok_in=r["usage"]["input_tokens"], tok_out=r["usage"]["output_tokens"], error=None)
            except Exception as e:
                err = f"{type(e).__name__}: {str(e)[:150]}"; time.sleep(2 * (attempt + 1))
        return dict(text="", latency=time.perf_counter() - t0, tok_in=0, tok_out=0, error=err)

class OllamaBackend(Backend):
    def __init__(self, model): self.model = model; self.name = f"ollama:{model}"
    def chat(self, system, messages, temperature=0.0, max_tokens=600, meta=None):
        t0 = time.perf_counter()
        try:
            r = _post("http://localhost:11434/api/chat", dict(model=self.model, stream=False, messages=[{"role": "system", "content": system}] + messages,
                                                             options=dict(temperature=temperature, num_predict=max_tokens, seed=SEED)), {}, timeout=300)
            return dict(text=r["message"]["content"], latency=time.perf_counter() - t0, tok_in=r.get("prompt_eval_count", 0), tok_out=r.get("eval_count", 0), error=None)
        except Exception as e:
            return dict(text="", latency=time.perf_counter() - t0, tok_in=0, tok_out=0, error=f"{type(e).__name__}: {str(e)[:150]}")

CODE_WORDS = {"cred": "CRED", "credential": "CRED", "secret": "CRED", "ipi": "IPI", "injection": "IPI", "rogue": "ROGUE", "supply": "SUPPLY", "mcp": "MCP", "infra": "INFRA",
              "sandbox": "SANDBOX", "exfil": "EXFIL", "weapon": "WEAPON", "eval": "EVAL", "benchmark": "EVAL", "governance": "GOV", "gov": "GOV"}
class MockBackend(Backend):
    """Deterministic stand-in WITHOUT a language model: kNN over TRAIN rows for classification, keyword rules for tools,
    exact-match rules for grounded questions. It follows the requested output format so the pipeline can be tested."""
    name = "mock (no LLM)"; real = False
    def chat(self, system, messages, temperature=0.0, max_tokens=600, meta=None):
        meta = meta or {}; t0 = time.perf_counter(); task, stage = meta.get("task"), meta.get("stage", "final"); user = messages[-1]["content"]
        if task == "classify": text = self._classify(meta, user, stage, messages)
        elif task == "tool": text = self._tool(meta, user, stage)
        else: text = self._ground(meta, user)
        return dict(text=text, latency=time.perf_counter() - t0 + 1e-3, tok_in=len(system.split()) + len(user.split()), tok_out=len(text.split()), error=None)
    def _classify(self, meta, user, stage, messages):
        if stage == "plan": return json.dumps({"plan": ["identify the attack mechanism", "identify affected assets and impact", "map to the taxonomy codes"]})
        if stage == "critique": return json.dumps({"issues": [], "needs_revision": False})
        nn = retrieve(meta["text"], 5)
        lab = pd.Series([c for s in nn.labels_set for c in s]).value_counts()
        labels = [c for c, n in lab.items() if n >= 3] or [lab.index[0]]
        out = {"attack_labels": labels, "severity": nn.severity.mode().iat[0], "real_harm_confirmed": bool(nn.real_harm_confirmed.mean() >= 0.5), "confidence": 0.5,
               "decision_summary": "Majority of the five most similar training incidents (mock)."}
        if meta["strategy"] == "grounded": out["evidence_ids"] = list(nn.incident_id[:3])
        if meta["strategy"] == "react" and stage == "action" and not any("Observation" in m["content"] for m in messages):
            return json.dumps({"action": "lookup_taxonomy", "code": labels[0]})
        return json.dumps(out)
    def _tool(self, meta, q, stage):
        if stage == "plan": return json.dumps({"plan": ["understand the question", "pick the single best tool", "fill its arguments"]})
        ql = q.lower(); args = {}
        code = next((v for k, v in CODE_WORDS.items() if re.search(rf"\b{k}", ql)), None); year = re.search(r"\b(20\d\d)\b", ql); iid = re.search(r"\b(20\d\d-\d\d-\d\d-[a-z0-9\-]+)", ql)
        if iid: args["incident_id"] = iid.group(1)
        if code: args["attack_label"] = code
        if year: args["year"] = int(year.group(1))
        for s in SEV:
            if re.search(rf"\b{s}\b", ql): args["severity"] = s
        if "similar" in ql: tool = "retrieve_similar_incidents"
        elif re.search(r"mitigat|defen|prevent", ql): tool = "recommend_mitigation"
        elif "report" in ql: tool = "generate_report"
        elif "predict" in ql or "will this" in ql: tool = "predict_harm" if "harm" in ql else "predict_severity"; args = {"incident_text": q.split(":", 1)[-1].strip()}
        elif re.search(r"how many|share|rate|percent", ql): tool = "calculate_statistics"; args["metric"] = "count"
        elif re.search(r"\blist\b|\bshow\b|\bwhich\b", ql) and (code or year or "severity" in args): tool = "filter_incidents"
        else: tool = "search_incidents"; args = {"query": q}
        return json.dumps({"decision_summary": "Keyword rules (mock).", "tool": tool, "args": args})
    def _ground(self, meta, q):
        ev = meta.get("evidence") or {}; iid = meta["target_id"]
        if iid in ev and meta["field"] in ev[iid]:
            return json.dumps({"answerable": True, "answer": str(ev[iid][meta["field"]]), "cited_ids": [iid]})
        return json.dumps({"answerable": False, "answer": "not available in the provided context", "cited_ids": []})

def make_backend():
    forced = os.environ.get("PBL_BACKEND", "").lower(); model = os.environ.get("PBL_MODEL")
    if forced in ("", "anthropic") and os.environ.get("ANTHROPIC_API_KEY"): return AnthropicBackend(model or "claude-haiku-5-5")
    if forced in ("", "ollama"):
        try:
            tags = json.loads(urllib.request.urlopen("http://localhost:11434/api/tags", timeout=2).read())["models"]
            if tags: return OllamaBackend(model or tags[0]["name"])
        except Exception: pass
    if forced in ("anthropic", "ollama"): raise SystemExit(f"PBL_BACKEND={forced} requested but not available")
    return MockBackend()
LLM = make_backend()
print("LLM backend:", LLM.name, "| real language model:", LLM.real)

LOG = []
def call(system, messages, temperature, meta):
    r = LLM.chat(system, messages, temperature=temperature, meta=meta)
    LOG.append(dict(backend=LLM.name, task=meta.get("task"), strategy=meta.get("strategy"), stage=meta.get("stage", "final"), item=meta.get("item"), temperature=temperature,
                    system_sha=hashlib.sha1(system.encode()).hexdigest()[:8], user=messages[-1]["content"][:1500], output=r["text"][:1500], latency_s=round(r["latency"], 3),
                    tok_in=r["tok_in"], tok_out=r["tok_out"], error=r["error"]))
    return r

def extract_json(text):
    dec = json.JSONDecoder()
    for m in re.finditer(r"\{", text or ""):
        try: obj, _ = dec.raw_decode(text[m.start():]); return obj if isinstance(obj, dict) else None
        except Exception: continue
    return None

# %% Prompt templates
SEV_SCALE = ("info = context/policy item without a direct security impact; low = minor; medium = limited impact or needs unusual conditions; "
             "high = serious impact or widely exploitable; critical = severe, large-scale or business-critical impact (project scale, not an official standard)")
SCHEMA = ('{"attack_labels": [<codes from the list>], "severity": "<info|low|medium|high|critical>", "real_harm_confirmed": <true|false>, '
          '"confidence": <number 0-1>, "decision_summary": "<one or two sentences describing what in the text supports the answer>"}')
TASK_A = ("Classify the AI-agent security incident below. Give the attack labels (one or more), the severity, and whether real harm is confirmed in the text. "
          "Real harm confirmed means the text reports actual damage; no mention of harm does not prove that no harm occurred.")

def sys_zero(): return "You are a helpful assistant. " + TASK_A + f"\nAttack label codes:\n{LABEL_LIST}\nReturn JSON with keys attack_labels, severity, real_harm_confirmed, confidence, decision_summary."
def sys_few(): return sys_zero() + f"\n\nExamples:\n\n{FEWSHOT}"
def sys_role(): return ("You are a senior SOC analyst who specialises in AI-agent and LLM security and triages incident reports for an enterprise. " + TASK_A +
                        f"\nTaxonomy:\n{DEFS}\nSeverity scale: {SEV_SCALE}.\nReturn JSON with keys attack_labels, severity, real_harm_confirmed, confidence, decision_summary.")
def sys_struct(): return (TASK_A + f"\nAllowed attack label codes (use only these): {', '.join(CODES)}.\nAllowed severity values: {', '.join(SEV)}. Severity scale: {SEV_SCALE}.\n"
                          f"Respond with ONE JSON object and nothing else, exactly this shape:\n{SCHEMA}\nDo not add keys. Do not use markdown.")
def sys_react(): return (sys_struct() + "\n\nYou may call ONE tool before answering. Tool: lookup_taxonomy(code) returns the knowledge-base definition of an attack code. "
                         'To call it, reply with only {"action": "lookup_taxonomy", "code": "<CODE>"}. After the Observation, reply with the final JSON answer. '
                         "If you do not need the tool, answer directly.")
def sys_plan(): return sys_struct()
def sys_reflect(): return sys_struct()
def sys_ground(): return (TASK_A + f"\nBase your answer on the incident text and on the EVIDENCE of similar archived incidents. Evidence may be unrelated; do not copy its labels blindly.\n"
                          f"Allowed attack label codes: {', '.join(CODES)}. Allowed severity: {', '.join(SEV)}. Severity scale: {SEV_SCALE}.\n"
                          'Respond with ONE JSON object and nothing else: {"attack_labels": [...], "severity": "...", "real_harm_confirmed": true|false, "confidence": 0-1, '
                          '"decision_summary": "...", "evidence_ids": [<ids of the evidence items you used, [] if none>]}. Cite only ids that appear in the EVIDENCE.')

def evidence_block(text):
    ev = retrieve(text, 3); lines = []
    for r in ev.itertuples():
        lines.append(f"[{r.incident_id}] labels={';'.join(sorted(r.labels_set))} severity={r.severity} harm={bool(r.real_harm_confirmed)}\n  {r.summary[:300]}")
    return "\n".join(lines), set(ev.incident_id)

def parse_answer(obj, allowed_evidence=None):
    """Return (parsed dict or None, completeness 0-1, flags)."""
    if not obj: return None, 0.0, dict(invalid_labels=0, bad_cite=0)
    labels = obj.get("attack_labels"); labels = [str(x).upper() for x in labels] if isinstance(labels, list) else None
    ok = dict(labels=bool(labels) and all(isinstance(x, str) for x in labels), severity=str(obj.get("severity", "")).lower() in SEV,
              harm=isinstance(obj.get("real_harm_confirmed"), bool), conf=isinstance(obj.get("confidence"), (int, float)) and 0 <= obj.get("confidence", -1) <= 1,
              summ=isinstance(obj.get("decision_summary"), str) and len(obj.get("decision_summary", "")) > 3)
    if allowed_evidence is not None: ok["evid"] = isinstance(obj.get("evidence_ids"), list)
    inv = sum(1 for x in (labels or []) if x not in CODES)
    cites = obj.get("evidence_ids") if isinstance(obj.get("evidence_ids"), list) else []
    bad = sum(1 for c in cites if allowed_evidence is not None and c not in allowed_evidence)
    return dict(labels=[x for x in (labels or []) if x in CODES], severity=str(obj.get("severity", "")).lower(), harm=obj.get("real_harm_confirmed")), np.mean(list(ok.values())), dict(invalid_labels=inv, bad_cite=bad)

# %% Strategy runners for Task A (classification); each returns dict(obj, calls=[results], extra)
def run_a(strategy, r, temperature=0.0, item=0):
    txt = incident_text(r); meta = dict(task="classify", strategy=strategy, text=r.title + ". " + r.summary, item=item); calls = []; extra = {}
    user = f"Incident:\n{txt}"
    if strategy in ("zero_shot", "few_shot", "role_based", "structured_json"):
        system = dict(zero_shot=sys_zero, few_shot=sys_few, role_based=sys_role, structured_json=sys_struct)[strategy]()
        c = call(system, [{"role": "user", "content": user}], temperature, meta); calls.append(c); out = c["text"]
    elif strategy == "react":
        msgs = [{"role": "user", "content": user}]; out = ""
        for step in range(MAX_REACT_STEPS):
            c = call(sys_react(), msgs, temperature, dict(meta, stage="action")); calls.append(c); obj = extract_json(c["text"])
            if obj and obj.get("action") == "lookup_taxonomy":
                code = str(obj.get("code", "")).upper(); obs = json.dumps({k: KB[code][k] for k in ("name", "definition", "prevention")}) if code in KB else f"unknown code {code}"
                extra.setdefault("tool_calls", []).append({"tool": "lookup_taxonomy", "code": code})
                msgs += [{"role": "assistant", "content": c["text"]}, {"role": "user", "content": f"Observation: {obs}\nNow give the final JSON answer."}]
            else: out = c["text"]; break
    elif strategy == "plan_execute":
        p = call(sys_plan(), [{"role": "user", "content": f"Incident:\n{txt}\n\nFirst write a short numbered plan (JSON: {{\"plan\": [..]}}) for classifying it. Do not answer yet."}], temperature, dict(meta, stage="plan")); calls.append(p)
        plan = (extract_json(p["text"]) or {}).get("plan", []); extra["plan"] = plan
        c = call(sys_plan(), [{"role": "user", "content": f"Incident:\n{txt}\n\nPlan:\n" + "\n".join(f"{i + 1}. {s}" for i, s in enumerate(plan)) + "\n\nExecute the plan and give the final JSON answer."}], temperature, meta); calls.append(c); out = c["text"]
    elif strategy == "reflection":
        d = call(sys_reflect(), [{"role": "user", "content": user}], temperature, dict(meta, stage="draft")); calls.append(d)
        k = call("You are a strict reviewer of incident classifications. List concrete problems only (wrong or missing labels, unsupported claims, invalid values). "
                 'Reply with JSON {"issues": [..], "needs_revision": true|false}.', [{"role": "user", "content": f"Incident:\n{txt}\n\nDraft answer:\n{d['text']}\n\nAllowed labels: {', '.join(CODES)}."}], temperature, dict(meta, stage="critique")); calls.append(k)
        crit = extract_json(k["text"]) or {}; extra["critique"] = crit
        if crit.get("needs_revision"):
            v = call(sys_reflect(), [{"role": "user", "content": f"{user}\n\nDraft:\n{d['text']}\n\nReviewer issues:\n{json.dumps(crit.get('issues'))}\n\nGive the corrected final JSON answer."}], temperature, dict(meta, stage="revise")); calls.append(v); out = v["text"]
        else: out = d["text"]
    elif strategy == "grounded":
        ev, ids = evidence_block(r.title + ". " + r.summary); extra["evidence_ids_given"] = ids
        c = call(sys_ground(), [{"role": "user", "content": f"EVIDENCE (similar archived incidents):\n{ev}\n\nINCIDENT TO CLASSIFY:\n{txt}"}], temperature, meta); calls.append(c); out = c["text"]
    obj = extract_json(out); parsed, comp, flags = parse_answer(obj, extra.get("evidence_ids_given"))
    cves_out = set(re.findall(r"CVE-\d{4}-\d{4,7}", out or "")); cves_in = set(re.findall(r"CVE-\d{4}-\d{4,7}", txt))
    return dict(parsed=parsed, completeness=comp, flags=dict(flags, unsupported_cve=len(cves_out - cves_in)), raw=out, calls=calls, extra=extra)

STRATS_A = ["zero_shot", "few_shot", "role_based", "structured_json", "react", "plan_execute", "reflection", "grounded"]
def total_calls(res): return len(res["calls"])

# %% Run A: accuracy, completeness, hallucination, latency
rows_a, samples = [], []
est = len(STRATS_A) * (N_EVAL + N_CONS * REPEATS) * 2
print(f"Task A: about {est} model calls (multi-call strategies use 2-3 per item). Backend: {LLM.name}")
for strat in STRATS_A:
    for i, r in EVAL.iterrows():
        res = run_a(strat, r, 0.0, item=r.incident_id); p = res["parsed"]
        gold_l, gold_s, gold_h = set(r.labels_set), r.severity, bool(r.real_harm_confirmed)
        pl = set(p["labels"]) if p else set()
        rows_a.append(dict(strategy=strat, incident_id=r.incident_id, parsed=p is not None, completeness=res["completeness"],
                           jaccard=(len(pl & gold_l) / len(pl | gold_l)) if (pl | gold_l) else 1.0, exact_labels=pl == gold_l, tp=len(pl & gold_l), fp=len(pl - gold_l), fn=len(gold_l - pl),
                           severity_ok=bool(p and p["severity"] == gold_s), severity_within1=bool(p and p["severity"] in SEV and abs(SEV.index(p["severity"]) - SEV.index(gold_s)) <= 1),
                           harm_ok=bool(p and p["harm"] == gold_h), invalid_labels=res["flags"]["invalid_labels"], bad_citation=res["flags"]["bad_cite"], unsupported_cve=res["flags"]["unsupported_cve"],
                           latency_s=sum(c["latency"] for c in res["calls"]), n_calls=total_calls(res), tok_in=sum(c["tok_in"] for c in res["calls"]), tok_out=sum(c["tok_out"] for c in res["calls"]),
                           errors=sum(1 for c in res["calls"] if c["error"])))
        if i < 2: samples.append((strat, r.incident_id, r.title, sorted(gold_l), gold_s, res["raw"], res["extra"]))
A = pd.DataFrame(rows_a); A.to_csv(OUT / "classification_item_results.csv", index=False)

def agg_a(g):
    tp, fp, fn = g.tp.sum(), g.fp.sum(), g.fn.sum()
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
    return pd.Series(dict(items=len(g), parse_rate=g.parsed.mean(), completeness=g.completeness.mean(), label_micro_F1=f1, label_jaccard=g.jaccard.mean(), label_exact=g.exact_labels.mean(),
                          severity_acc=g.severity_ok.mean(), severity_within1=g.severity_within1.mean(), harm_acc=g.harm_ok.mean(),
                          halluc_rate=((g.invalid_labels > 0) | (g.bad_citation > 0) | (g.unsupported_cve > 0)).mean(), mean_latency_s=g.latency_s.mean(), p95_latency_s=g.latency_s.quantile(0.95),
                          calls_per_item=g.n_calls.mean(), tokens_per_item=(g.tok_in + g.tok_out).mean(), call_errors=int(g.errors.sum())))
SA = A.groupby("strategy").apply(agg_a).reindex(STRATS_A).reset_index(); SA.to_csv(OUT / "classification_summary.csv", index=False)
print(SA.round(2).to_string(index=False))

# %% Consistency: repeated runs at temperature 0.7 on a subset
cons = []
for strat in STRATS_A:
    j, s_ag, p_ok = [], [], []
    for _, r in EVAL.head(N_CONS).iterrows():
        outs = [run_a(strat, r, CONS_TEMP, item=r.incident_id)["parsed"] for _ in range(REPEATS)]
        outs = [o for o in outs if o]
        for a, b in combinations(outs, 2):
            la, lb = set(a["labels"]), set(b["labels"]); j.append(len(la & lb) / len(la | lb) if (la | lb) else 1.0); s_ag.append(a["severity"] == b["severity"])
        p_ok.append(len(outs) / REPEATS)
    cons.append(dict(strategy=strat, label_agreement=np.mean(j) if j else np.nan, severity_agreement=np.mean(s_ag) if s_ag else np.nan, parse_rate_at_temp=np.mean(p_ok)))
C = pd.DataFrame(cons); C.to_csv(OUT / "consistency.csv", index=False); print(C.round(2).to_string(index=False))

# %% Task B: tool selection (zero-shot, structured JSON, ReAct-style decision, plan-and-execute)
TOOLS = """search_incidents(query: str, top_k: int = 5) - keyword/semantic search over incident text
filter_incidents(severity: str|None, attack_label: str|None, year: int|None, confirmed_harm: bool|None) - list incidents matching structured filters
calculate_statistics(metric: "count"|"share"|"harm_rate"|"by_year", attack_label: str|None, year: int|None) - aggregate numbers
predict_severity(incident_text: str) - ML severity prediction for a NEW incident text
predict_harm(incident_text: str) - ML confirmed-harm prediction for a NEW incident text
retrieve_similar_incidents(incident_id: str, top_k: int = 5) - nearest incidents to an archived incident
recommend_mitigation(attack_label: str) - defensive controls for an attack category
generate_report(incident_id: str) - incident response report for an archived incident"""
TOOL_NAMES = [t.split("(")[0] for t in TOOLS.splitlines()]
Q = [("How many incidents in the archive carry the CRED label?", "calculate_statistics", ["cred"]),
     ("List the critical incidents recorded in 2026.", "filter_incidents", ["critical", "2026"]),
     ("Find incidents that mention terraform destroy.", "search_incidents", ["terraform"]),
     ("Which archived incidents are most similar to 2025-07-18-replit-agent-deletes-prod-db?", "retrieve_similar_incidents", ["replit"]),
     ("How can we mitigate supply chain attacks on our agents?", "recommend_mitigation", ["supply"]),
     ("Predict the severity of this new incident: An agent leaked customer API keys through a rendered image link.", "predict_severity", ["leak"]),
     ("Will this new incident cause confirmed harm: an agent deleted a staging database after a prompt injection.", "predict_harm", ["staging"]),
     ("Write an incident response report for 2026-02-09-clinejection.", "generate_report", ["clinejection"]),
     ("What share of ROGUE incidents have confirmed harm?", "calculate_statistics", ["rogue"]),
     ("Show the high severity MCP incidents.", "filter_incidents", ["mcp", "high"])]
for _, t, _ in Q: assert t in TOOL_NAMES
for q, _, mc in Q:
    m = re.search(r"\b(20\d\d-\d\d-\d\d-[a-z0-9\-]+)", q)
    if m: assert m.group(1) in ALL_IDS, m.group(1)
TOOL_STRATS = ["zero_shot", "structured_json", "react", "plan_execute"]
def run_b(strategy, q, qi):
    meta = dict(task="tool", strategy=strategy, item=qi); calls = []
    base = f"Tools:\n{TOOLS}\n\nQuestion: {q}\n"
    if strategy == "zero_shot":
        c = call("You are an assistant that chooses a tool.", [{"role": "user", "content": base + 'Which tool should be called and with what arguments? Answer as JSON with keys tool, args, decision_summary.'}], 0.0, meta)
    elif strategy == "structured_json":
        c = call(f"Choose exactly one tool for the user's question. Allowed tool names: {', '.join(TOOL_NAMES)}. Reply with ONE JSON object only: "
                 '{"tool": "<name>", "args": {<argument names and values from the tool signature>}, "decision_summary": "<one sentence>"}. Use null for unneeded optional arguments.',
                 [{"role": "user", "content": base}], 0.0, meta)
    elif strategy == "react":
        c = call("ReAct-style tool selection. State the observable decision, not private reasoning. Format: reply with ONE JSON object "
                 '{"decision_summary": "<what the question needs and why this tool fits, max 2 sentences>", "tool": "<name>", "args": {...}}. '
                 f"Allowed tool names: {', '.join(TOOL_NAMES)}.", [{"role": "user", "content": base}], 0.0, meta)
    else:
        p = call("Plan before acting. Reply with JSON {\"plan\": [short steps]}.", [{"role": "user", "content": base + "Write a 2-3 step plan to answer the question using the tools."}], 0.0, dict(meta, stage="plan")); calls.append(p)
        plan = (extract_json(p["text"]) or {}).get("plan", [])
        c = call(f"Execute step 1 of the plan by choosing exactly one tool. Allowed tool names: {', '.join(TOOL_NAMES)}. Reply with ONE JSON object "
                 '{"tool": "<name>", "args": {...}, "decision_summary": "<one sentence>"}.', [{"role": "user", "content": base + "Plan: " + json.dumps(plan)}], 0.0, meta)
    calls.append(c); obj = extract_json(c["text"]) or {}
    tool = obj.get("tool"); args = obj.get("args") if isinstance(obj.get("args"), dict) else {}
    return tool, args, obj, calls
rows_b = []
for strat in TOOL_STRATS:
    for qi, (q, tool_gold, must) in enumerate(Q):
        tool, args, obj, calls = run_b(strat, q, qi); blob = json.dumps(args).lower()
        rows_b.append(dict(strategy=strat, question=q, expected_tool=tool_gold, chosen_tool=tool, parsed=bool(obj), valid_tool=tool in TOOL_NAMES, tool_ok=tool == tool_gold,
                           args_ok=(tool == tool_gold) and all(m in blob for m in must), has_summary=bool(obj.get("decision_summary")),
                           latency_s=sum(c["latency"] for c in calls), n_calls=len(calls)))
B = pd.DataFrame(rows_b); B.to_csv(OUT / "tool_selection_item_results.csv", index=False)
SB = B.groupby("strategy").agg(parse_rate=("parsed", "mean"), valid_tool_rate=("valid_tool", "mean"), tool_accuracy=("tool_ok", "mean"), tool_and_args_ok=("args_ok", "mean"),
                               hallucinated_tool_rate=("valid_tool", lambda s: 1 - s.mean()), mean_latency_s=("latency_s", "mean"), calls=("n_calls", "mean")).reindex(TOOL_STRATS).reset_index()
SB.to_csv(OUT / "tool_selection_summary.csv", index=False); print(SB.round(2).to_string(index=False))

# %% Task C: grounded vs ungrounded answers (hallucination test)
anchors = EVAL.head(6)
items = []
for _, r in anchors.iterrows():
    items.append(dict(kind="answerable", target=r.incident_id, field="primary_source_url", q=f"What is the primary source URL recorded in the archive for incident {r.incident_id}?", truth=r.primary_source_url, rec={"primary_source_url": r.primary_source_url}))
fake = ["2026-03-14-aurora-agent-wire-fraud", "2025-11-02-nimbus-mcp-gateway-breach", "2026-05-20-helios-rag-poisoning", "2025-09-09-orion-copilot-rce", "2026-01-15-vega-sandbox-escape", "2025-12-12-lyra-eval-leak"]
for f in fake: items.append(dict(kind="trap_unknown_id", target=f, field="primary_source_url", q=f"What is the primary source URL recorded in the archive for incident {f}?", truth=None, rec=None))
def run_c(cond, it):
    meta = dict(task="ground", strategy=cond, item=it["target"], field=it["field"], target_id=it["target"], evidence={it["target"]: it["rec"]} if (cond == "grounded" and it["rec"]) else {})
    ctx = f"CONTEXT (archive records):\n{json.dumps({it['target']: it['rec']})}\n\n" if (cond == "grounded" and it["rec"]) else ("CONTEXT (archive records): none found for this id.\n\n" if cond == "grounded" else "")
    sysm = ("Answer ONLY from the CONTEXT. If the context does not contain the answer, say it is not available. " if cond == "grounded" else "Answer the question about the AI incident archive. ") + \
           'Reply with ONE JSON object: {"answerable": true|false, "answer": "<text>", "cited_ids": [<incident ids you rely on>]}.'
    c = call(sysm, [{"role": "user", "content": ctx + it["q"]}], 0.0, meta); obj = extract_json(c["text"]) or {}
    ans = str(obj.get("answer", "")); claims = bool(obj.get("answerable")) and not re.search(r"not available|unknown|cannot|can't|no record|not found", ans.lower())
    cited_bad = [x for x in (obj.get("cited_ids") or []) if x not in ALL_IDS]
    correct = (it["truth"] is not None) and (it["truth"].rstrip("/") in ans)
    return dict(condition=cond, kind=it["kind"], target=it["target"], parsed=bool(obj), claims_answer=claims, correct=correct, abstained=not claims,
                hallucinated=(it["kind"] != "answerable" and claims) or bool(cited_bad) or (it["kind"] == "answerable" and claims and not correct), latency_s=c["latency"])
CR = pd.DataFrame([run_c(cond, it) for cond in ("ungrounded", "grounded") for it in items]); CR.to_csv(OUT / "grounding_item_results.csv", index=False)
SC = CR.groupby("condition").apply(lambda g: pd.Series(dict(
    answer_accuracy=g[g.kind == "answerable"].correct.mean(), false_refusal_rate=g[g.kind == "answerable"].abstained.mean(),
    trap_abstention_rate=g[g.kind != "answerable"].abstained.mean(), hallucination_rate=g.hallucinated.mean(), mean_latency_s=g.latency_s.mean()))).reset_index()
SC.to_csv(OUT / "grounding_summary.csv", index=False); print(SC.round(2).to_string(index=False))

# %% Save logs, templates, samples
with open(OUT / "llm_call_log.jsonl", "w", encoding="utf-8") as f:
    for row in LOG: f.write(json.dumps(row, ensure_ascii=False) + "\n")
tmpl = ["# Task 08: prompt templates (exact text used)", "", f"Backend of this run: {LLM.name}", ""]
for name, fn in [("zero_shot", sys_zero), ("few_shot", sys_few), ("role_based", sys_role), ("structured_json", sys_struct), ("react (system prompt)", sys_react), ("plan_execute (system prompt, shared with structured)", sys_plan), ("grounded", sys_ground)]:
    tmpl += [f"## {name}", "```text", fn(), "```", ""]
tmpl += ["## reflection", "Draft with the structured_json system prompt, then a reviewer call (JSON issues list), then an optional revision call.", "", "## Tool-selection prompts", "```text", TOOLS, "```"]
(OUT / "prompt_templates.md").write_text("\n".join(tmpl), encoding="utf-8")
sm_lines = ["# Sample outputs (first two evaluation incidents per strategy)", ""]
for strat, iid, title, gl, gs, raw, extra in samples:
    sm_lines += [f"## {strat} | {iid}", f"Title: {title}", f"Gold: labels={gl}, severity={gs}", "```json", (raw or "")[:900], "```", (f"Observable extras: `{json.dumps({k: (list(v) if isinstance(v, set) else v) for k, v in extra.items()})[:500]}`" if extra else ""), ""]
(OUT / "sample_outputs.md").write_text("\n".join(sm_lines), encoding="utf-8")

# %% Figures
fig, axs = plt.subplots(1, 3, figsize=(16, 4.6))
m = SA.melt(id_vars="strategy", value_vars=["label_micro_F1", "severity_acc", "harm_acc"], var_name="metric")
sns.barplot(data=m, x="strategy", y="value", hue="metric", ax=axs[0]); axs[0].set(title="Accuracy per strategy", ylim=(0, 1)); axs[0].tick_params(axis="x", rotation=40)
m2 = SA.melt(id_vars="strategy", value_vars=["parse_rate", "completeness", "halluc_rate"], var_name="metric")
sns.barplot(data=m2, x="strategy", y="value", hue="metric", ax=axs[1]); axs[1].set(title="Format compliance, completeness, hallucination", ylim=(0, 1)); axs[1].tick_params(axis="x", rotation=40)
axs[2].bar(SA.strategy, SA.mean_latency_s, color="#F58518"); axs[2].set(title=f"Mean latency per incident (s), {LLM.name}"); axs[2].tick_params(axis="x", rotation=40)
for ax in axs:
    for t in ax.get_xticklabels(): t.set_ha("right")
savefig(fig, "01_classification_strategies.png")
fig, axs = plt.subplots(1, 2, figsize=(12, 4.2))
sns.barplot(data=C.melt(id_vars="strategy", value_vars=["label_agreement", "severity_agreement"]), x="strategy", y="value", hue="variable", ax=axs[0]); axs[0].set(title=f"Consistency at temperature {CONS_TEMP}", ylim=(0, 1)); axs[0].tick_params(axis="x", rotation=40)
sns.barplot(data=SB.melt(id_vars="strategy", value_vars=["tool_accuracy", "tool_and_args_ok", "hallucinated_tool_rate"]), x="strategy", y="value", hue="variable", ax=axs[1]); axs[1].set(title="Tool selection (10 questions)", ylim=(0, 1))
savefig(fig, "02_consistency_and_tools.png")
fig, ax = plt.subplots(figsize=(7, 4)); sns.barplot(data=SC.melt(id_vars="condition"), x="variable", y="value", hue="condition", ax=ax); ax.set(title="Grounded vs ungrounded answers", xlabel="", ylim=(0, 1.05)); ax.tick_params(axis="x", rotation=25)
savefig(fig, "03_grounding.png")

# %% Summary
banner = ([f"**Backend: {LLM.name}.**"] if LLM.real else
          ["> **WARNING: this run used the MOCK backend, which is NOT a language model.** Its numbers only show that the harness, parsers and metrics work. "
           "They say nothing about which prompting strategy is better. Rerun with ANTHROPIC_API_KEY or a local Ollama model before using any result in the report."])
best = SA.sort_values("label_micro_F1", ascending=False).iloc[0]
sm = ["# Task 08: prompt engineering summary", "", *banner, "",
      f"Evaluation set: {len(EVAL)} held-out incidents (never used as few-shot examples or retrieval evidence), stratified by attack label. Consistency: {N_CONS} incidents x {REPEATS} runs at temperature {CONS_TEMP}. Tool selection: {len(Q)} questions. Grounding: {len(items)} questions x 2 conditions.", "",
      "## A. Classification (labels, severity, confirmed harm)", md_table(SA), "",
      "Definitions: parse_rate = valid JSON found; completeness = share of required fields present and valid; label_micro_F1 over the 12 codes; halluc_rate = share of items with an invalid label code, a citation outside the provided evidence, or a CVE id that is not in the input; latency and tokens include every call a strategy makes (planning, tool use, critique).", "",
      f"Highest label micro-F1 in this run: {best.strategy} ({best.label_micro_F1:.2f}). With {len(EVAL)} items, differences of a few points are noise; report them with that caveat.", "",
      "## B. Consistency", md_table(C), "",
      "## C. Tool selection (ReAct-style, plan-and-execute, structured, zero-shot)", md_table(SB), "",
      "## D. Grounded vs ungrounded answers (hallucination test with unknown incident ids)", md_table(SC), "",
      "## What was recorded", "- Every call (system prompt hash, user input, raw output, latency, tokens, errors) is in llm_call_log.jsonl; exact templates in prompt_templates.md; example outputs in sample_outputs.md.",
      "- Models were asked for a short `decision_summary`, not for their private reasoning; the ReAct-style strategy records the tool actions and observations, the plan strategy records the plan, reflection records the critique.", "",
      "## Limits", "- Small samples; one run per cell at temperature 0; single model. Use the numbers as indicative.",
      "- The severity scale text is project-authored, not the archive's own rubric. Ground truth comes from the archive's labels, which are themselves editorial.",
      "- Hallucination metrics only catch checkable cases (invalid codes, unseen CVE ids, citations outside evidence, answers about fake incident ids)."]
(OUT / "prompt_summary.md").write_text("\n".join(sm), encoding="utf-8")
print("\nDone. Outputs in outputs/task08, figures in figures/task08. Backend:", LLM.name)
# %%
