# %% [markdown]
# # Task 07: Time-series forecasting of monthly recorded incidents
# Needs  : data/processed/incidents_processed.csv (Task 02).
# Install: pip install statsmodels prophet      (Prophet is optional; the script skips it if missing)
# Creates: outputs/task07/*.csv, outputs/task07/forecast_summary.md, figures/task07/*.png
#
# The series is the number of RECORDS ADDED TO THE ARCHIVE per month. It is NOT the number of attacks in the
# world. Only 23 months exist (21 complete), so every result is tentative; see the limits section of the summary.
#
# Models: naive (last value), moving average (3 months), simple exponential smoothing, Holt damped trend (ETS),
#         ARIMA (order chosen by AIC inside every training window) and Prophet (trend only).
# Validation: rolling-origin (expanding window, first window = 12 months), forecast horizons 1, 2 and 3 months.
# Metrics: MAE, RMSE, MAE relative to naive, empirical coverage of the 95% interval.
# The monthly-trends supplementary file was not supplied, so the primary CSV is aggregated and reconciled.

# %% Imports and setup
import logging
import warnings
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

warnings.filterwarnings("ignore")
logging.getLogger("cmdstanpy").setLevel(logging.ERROR); logging.getLogger("prophet").setLevel(logging.ERROR)
try:
    from statsmodels.tsa.arima.model import ARIMA
    from statsmodels.tsa.exponential_smoothing.ets import ETSModel
    from statsmodels.tsa.stattools import adfuller
    HAS_SM = True
except Exception as e:
    HAS_SM = False; print("statsmodels missing -> only naive and moving-average models run (pip install statsmodels):", e)
try:
    from prophet import Prophet
    HAS_PROPHET = True
except Exception as e:
    HAS_PROPHET = False; print("prophet missing -> Prophet skipped (pip install prophet):", type(e).__name__)

warnings.simplefilter("ignore")   # statsmodels re-enables its own warnings at import, so silence them again here
SEED = 42; np.random.seed(SEED)
sns.set_theme(style="whitegrid")
FIG = Path("figures/task07"); OUT = Path("outputs/task07")
FIG.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)

def savefig(fig, name):
    fig.tight_layout(); fig.savefig(FIG / name, dpi=150); plt.show(); plt.close(fig)

def md_table(d, floatfmt=2):
    d = d.copy()
    for c in d.columns:
        if pd.api.types.is_float_dtype(d[c]): d[c] = d[c].map(lambda v: "" if pd.isna(v) else f"{v:.{floatfmt}f}")
    head = "| " + " | ".join(map(str, d.columns)) + " |\n|" + "---|" * len(d.columns) + "\n"
    return head + "\n".join("| " + " | ".join(map(str, r)) + " |" for r in d.itertuples(index=False))

# %% 1. Aggregate to a monthly series and reconcile the totals
df = pd.read_csv("data/processed/incidents_processed.csv", parse_dates=["date"])
N = len(df); last_date = df["date"].max(); first_date = df["date"].min()
month = df["date"].dt.to_period("M").dt.to_timestamp()
full = month.value_counts().sort_index()
full = full.reindex(pd.date_range(full.index.min(), full.index.max(), freq="MS"), fill_value=0).astype(float)
full.index.freq = "MS"

# edge months: the first month holds only the start of the archive, the last month ends on `last_date`
first_m, last_m = full.index[0], full.index[-1]
days_in_last = last_m.days_in_month; days_seen = last_date.day
start_partial = full.iloc[0] <= 2 and first_date.day <= 2           # archive begins right at the start of the first month
y = full.iloc[1:-1].copy(); y.index.freq = "MS"                      # complete months used for modelling
assert abs(full.sum() - N) < 1e-9
rec = pd.DataFrame([
    ("Total records in the CSV", N),
    (f"first month {first_m:%Y-%m} (archive start, not a full month of collection)", int(full.iloc[0])),
    (f"complete months {y.index[0]:%Y-%m} to {y.index[-1]:%Y-%m} ({len(y)} months)", int(y.sum())),
    (f"last month {last_m:%Y-%m} (partial, data end {last_date:%Y-%m-%d}, {days_seen} of {days_in_last} days)", int(full.iloc[-1])),
    ("Check: sum of parts", int(full.iloc[0] + y.sum() + full.iloc[-1]))], columns=["item", "records"])
rec.to_csv(OUT / "reconciliation.csv", index=False)
monthly = full.rename("records").to_frame(); monthly["used_for_modelling"] = monthly.index.isin(y.index); monthly.to_csv(OUT / "monthly_counts.csv")
print(rec.to_string(index=False)); print("\nmodelling series (complete months):", {f"{k:%Y-%m}": int(v) for k, v in y.items()})

# %% 2. Series diagnostics and the September-2026 spike
peak_m = y.idxmax(); peak = y.max(); prev = y.drop(peak_m).iloc[-3:].mean()
sp = df[df["date"].dt.to_period("M").dt.to_timestamp() == peak_m]
sp_days = sp["date"].dt.day.nunique(); sp_kind = sp["incident_kind"].value_counts().to_dict()
half = len(y) // 2; mean_h1, mean_h2 = y.iloc[:half].mean(), y.iloc[half:].mean()
adf_p = adfuller(y, regression="c", autolag="AIC")[1] if HAS_SM else np.nan
lag1 = y.autocorr(1)
print(f"\npeak month {peak_m:%Y-%m}: {peak:.0f} records vs mean of previous 3 months {prev:.1f}; spread over {sp_days} distinct days; kinds {sp_kind}")
fig, ax = plt.subplots(figsize=(11, 4.5))
ax.bar(full.index, full.values, width=20, color=["#BAB0AC"] + ["#4C78A8"] * len(y) + ["#F28E2B"], edgecolor="none")
for x, v in full.items(): ax.text(x, v + 1, int(v), ha="center", fontsize=8)
ax.set(title="Records added to the archive per month (grey = archive start, orange = partial month)", ylabel="records")
savefig(fig, "01_monthly_counts.png")

# %% 3. Forecasting functions (each returns a DataFrame with mean, lo, hi for steps 1..h; 95% intervals)
Z = 1.96
def _frame(mean, lo, hi): return pd.DataFrame({"mean": np.clip(mean, 0, None), "lo": np.clip(lo, 0, None), "hi": np.clip(hi, 0, None)})

def f_naive(tr, h):
    sd = tr.diff().dropna().std(ddof=1); m = np.repeat(tr.iloc[-1], h); w = Z * sd * np.sqrt(np.arange(1, h + 1))     # random-walk interval
    return _frame(m, m - w, m + w)

def f_ma(tr, h, k=3):
    m0 = tr.iloc[-k:].mean(); res = (tr - tr.rolling(k).mean().shift(1)).dropna(); sd = res.std(ddof=1)               # residual of the 1-step MA forecast
    m = np.repeat(m0, h); return _frame(m, m - Z * sd, m + Z * sd)

def f_ets(tr, h, trend):
    kw = dict(error="add", trend="add", damped_trend=True) if trend else dict(error="add", trend=None)
    res = ETSModel(tr, **kw).fit(disp=False)
    sf = res.get_prediction(start=len(tr), end=len(tr) + h - 1).summary_frame(alpha=0.05)
    return _frame(sf["mean"].to_numpy(), sf["pi_lower"].to_numpy(), sf["pi_upper"].to_numpy())

ARIMA_GRID = [(p, d, q) for p in range(3) for d in range(2) for q in range(3)]
def f_arima(tr, h):
    best, best_aic = None, np.inf
    for order in ARIMA_GRID:
        try:
            r = ARIMA(tr, order=order, trend="c" if order[1] == 0 else "n").fit()
            if r.aic < best_aic: best, best_aic = r, r.aic
        except Exception: continue
    fc = best.get_forecast(h); ci = fc.conf_int(alpha=0.05)
    out = _frame(fc.predicted_mean.to_numpy(), ci.iloc[:, 0].to_numpy(), ci.iloc[:, 1].to_numpy()); out.attrs["order"] = best.model.order
    return out

def f_prophet(tr, h):
    d = pd.DataFrame({"ds": tr.index, "y": tr.values})
    m = Prophet(yearly_seasonality=False, weekly_seasonality=False, daily_seasonality=False, n_changepoints=min(5, max(len(tr) // 4, 1)),
                interval_width=0.95, uncertainty_samples=300).fit(d)
    f = m.predict(m.make_future_dataframe(h, freq="MS")).tail(h)
    return _frame(f["yhat"].to_numpy(), f["yhat_lower"].to_numpy(), f["yhat_upper"].to_numpy())

MODELS = {"Naive (last value)": f_naive, "Moving average (3)": f_ma}
if HAS_SM:
    MODELS.update({"Exp. smoothing (simple)": lambda tr, h: f_ets(tr, h, False), "Exp. smoothing (Holt damped)": lambda tr, h: f_ets(tr, h, True), "ARIMA (AIC grid)": f_arima})
if HAS_PROPHET: MODELS["Prophet"] = f_prophet
print("models:", list(MODELS))

# %% 4. Rolling-origin validation (expanding window, first window 12 months, horizons 1-3)
INIT, HMAX = 12, 3
rows = []
for t in range(INIT, len(y)):                                           # train on y[:t], predict y[t], y[t+1], y[t+2]
    tr = y.iloc[:t]; hh = min(HMAX, len(y) - t)
    for name, fn in MODELS.items():
        try: f = fn(tr, hh)
        except Exception as e: print("failed", name, t, type(e).__name__); continue
        for k in range(hh):
            rows.append(dict(model=name, origin=tr.index[-1], target=y.index[t + k], horizon=k + 1, actual=y.iloc[t + k],
                             pred=f["mean"].iloc[k], lo=f["lo"].iloc[k], hi=f["hi"].iloc[k]))
ro = pd.DataFrame(rows); ro["error"] = ro.pred - ro.actual; ro["inside_95"] = (ro.actual >= ro.lo) & (ro.actual <= ro.hi)
ro.to_csv(OUT / "rolling_origin_predictions.csv", index=False)

def score(d):
    return pd.Series(dict(n=len(d), MAE=d.error.abs().mean(), RMSE=np.sqrt((d.error ** 2).mean()), coverage_95=d.inside_95.mean(), mean_interval_width=(d.hi - d.lo).mean()))
sc_all = ro.groupby(["horizon", "model"]).apply(score).reset_index()
nv = sc_all[sc_all.model.str.startswith("Naive")].set_index("horizon")["MAE"]
sc_all["MAE_vs_naive"] = sc_all.apply(lambda r: r.MAE / nv[r.horizon], axis=1)
sc_all["sample"] = "all targets"
ro_ns = ro[ro.target != peak_m]                                         # same models, spike month removed from the targets
sc_ns = ro_ns.groupby(["horizon", "model"]).apply(score).reset_index()
nv2 = sc_ns[sc_ns.model.str.startswith("Naive")].set_index("horizon")["MAE"]
sc_ns["MAE_vs_naive"] = sc_ns.apply(lambda r: r.MAE / nv2[r.horizon], axis=1); sc_ns["sample"] = f"without target {peak_m:%Y-%m}"
scores = pd.concat([sc_all, sc_ns]); scores.to_csv(OUT / "rolling_origin_scores.csv", index=False)
rank = sc_all.groupby("model").MAE.mean().sort_values(); rank_ns = sc_ns.groupby("model").MAE.mean().sort_values()
BEST = rank.index[0]
print("\nmean MAE over horizons 1-3 (all targets):", rank.round(2).to_dict())
print("mean MAE over horizons 1-3 (spike target removed):", rank_ns.round(2).to_dict()); print("selected model:", BEST)

fig, axs = plt.subplots(1, 2, figsize=(13, 4.8), sharey=False)
for ax, sc, ttl in [(axs[0], sc_all, "all targets"), (axs[1], sc_ns, f"without target {peak_m:%Y-%m}")]:
    sns.barplot(data=sc, x="model", y="MAE", hue="horizon", palette="Blues", ax=ax); ax.set(title=f"Rolling-origin MAE ({ttl})", xlabel=""); ax.tick_params(axis="x", rotation=30)
    for t in ax.get_xticklabels(): t.set_ha("right")
savefig(fig, "02_rolling_origin_mae.png")
h1 = ro[ro.horizon == 1]
fig, ax = plt.subplots(figsize=(11, 4.8)); ax.plot(y.index, y.values, "k-o", lw=2, label="actual")
for name in MODELS: s = h1[h1.model == name]; ax.plot(s.target, s.pred, "--", marker=".", label=name)
ax.axvspan(y.index[INIT] - pd.Timedelta(days=15), y.index[-1] + pd.Timedelta(days=15), color="grey", alpha=0.08)
ax.set(title="One-step-ahead rolling-origin predictions (shaded = validation months)", ylabel="records per month"); ax.legend(fontsize=8)
savefig(fig, "03_rolling_origin_h1.png")

# %% 5. Final forecasts through December 2027, two scenarios
H = (pd.Timestamp("2027-12-01").year - y.index[-1].year) * 12 + (12 - y.index[-1].month)          # steps from the last complete month to Dec 2027
fut_idx = pd.date_range(y.index[-1] + pd.offsets.MonthBegin(1), periods=H, freq="MS")
y_b = y.copy(); y_b.loc[peak_m] = y.loc[peak_m - pd.offsets.MonthBegin(1)]                       # scenario B: spike damped to the previous month's level
SCEN = {"A: as recorded": y, f"B: {peak_m:%Y-%m} set to previous month": y_b}
frows, orders = [], {}
for sn, ser in SCEN.items():
    for name, fn in MODELS.items():
        try: f = fn(ser, H)
        except Exception as e: print("final fit failed", name, sn, type(e).__name__); continue
        if name.startswith("ARIMA"): orders[sn] = f.attrs.get("order")
        for k in range(H): frows.append(dict(scenario=sn, model=name, month=fut_idx[k], forecast=f["mean"].iloc[k], lo95=f["lo"].iloc[k], hi95=f["hi"].iloc[k]))
fc = pd.DataFrame(frows); fc.to_csv(OUT / "forecasts_through_2027.csv", index=False)
fc["year"] = fc.month.dt.year
tot27 = fc[fc.year == 2027].groupby(["scenario", "model"]).forecast.sum().round(0).reset_index().rename(columns={"forecast": "forecast_total_2027"})
tot27.to_csv(OUT / "forecast_totals_2027.csv", index=False)
print("\nforecast steps:", H, "| ARIMA orders:", orders); print(tot27.to_string(index=False))

# partial last month as a reality check (pro-rated, clearly an extrapolation)
pr = full.iloc[-1] * days_in_last / days_seen
oct_row = fc[(fc.month == last_m) & (fc.scenario == "A: as recorded")][["model", "forecast", "lo95", "hi95"]]
oct_row = oct_row.assign(partial_actual_so_far=int(full.iloc[-1]), pro_rated_full_month=pr)
oct_row.to_csv(OUT / "partial_month_check.csv", index=False)

# plots
cols = dict(zip(MODELS, sns.color_palette("tab10", len(MODELS))))
fig, axs = plt.subplots(1, 2, figsize=(14, 4.8), sharey=True)
for ax, (sn, ser) in zip(axs, SCEN.items()):
    ax.plot(ser.index, ser.values, "k-o", lw=2, label="history (modelling series)")
    ax.plot([full.index[-1]], [full.iloc[-1]], "s", color="#F28E2B", label=f"{last_m:%Y-%m} partial ({days_seen}/{days_in_last} days)")
    for name in MODELS: s = fc[(fc.scenario == sn) & (fc.model == name)]; ax.plot(s.month, s.forecast, "--", color=cols[name], label=name)
    ax.set(title=f"Scenario {sn}", ylabel="records per month"); ax.axvline(y.index[-1] + pd.Timedelta(days=15), color="grey", lw=0.8)
axs[0].legend(fontsize=7); savefig(fig, "04_forecasts_all_models.png")

n = len(MODELS); cols_n = 3; rows_n = int(np.ceil(n / cols_n))
fig, axs = plt.subplots(rows_n, cols_n, figsize=(15, 3.8 * rows_n), sharey=True)
for ax, name in zip(axs.ravel(), MODELS):
    ax.plot(y.index, y.values, "k-o", ms=3)
    for sn, ls, c in zip(SCEN, ["-", ":"], ["#4C78A8", "#E15759"]):
        s = fc[(fc.scenario == sn) & (fc.model == name)]; ax.plot(s.month, s.forecast, ls, color=c, label=sn[:1]); ax.fill_between(s.month, s.lo95, s.hi95, color=c, alpha=0.15)
    ax.set_title(name, fontsize=10)
for ax in axs.ravel()[n:]: ax.axis("off")
axs.ravel()[0].legend(title="scenario (A recorded, B damped)", fontsize=7); fig.suptitle("Forecasts to Dec 2027 with 95% intervals"); savefig(fig, "05_forecast_intervals_by_model.png")

fig, ax = plt.subplots(figsize=(11, 4.8)); ax.plot(y.index, y.values, "k-o", lw=2, label="history")
for sn, c in zip(SCEN, ["#4C78A8", "#E15759"]):
    s = fc[(fc.scenario == sn) & (fc.model == BEST)]; ax.plot(s.month, s.forecast, "--", color=c, label=f"{BEST}, scenario {sn[:1]}"); ax.fill_between(s.month, s.lo95, s.hi95, color=c, alpha=0.18)
ax.plot([full.index[-1]], [full.iloc[-1]], "s", color="#F28E2B", label=f"{last_m:%Y-%m} partial month")
ax.set(title=f"Selected model ({BEST}): historical vs forecast with 95% interval", ylabel="records per month"); ax.legend(fontsize=8)
savefig(fig, "06_best_model_forecast.png")

# %% 6. Summary file (all numbers computed)
cov = sc_all.groupby("model").coverage_95.mean().round(2).to_dict()
scores["n"] = scores["n"].astype(int)
t_tab = scores[(scores["sample"] == "all targets")][["horizon", "model", "n", "MAE", "RMSE", "MAE_vs_naive", "coverage_95", "mean_interval_width"]]
t_tab2 = scores[(scores["sample"] != "all targets")][["horizon", "model", "n", "MAE", "RMSE", "MAE_vs_naive", "coverage_95"]]
pivot27 = tot27.pivot(index="model", columns="scenario", values="forecast_total_2027").reset_index()
beats = [m for m in rank.index if m != "Naive (last value)" and rank[m] < rank["Naive (last value)"]]
sm = ["# Task 07: forecasting summary", "",
      "The series counts records added to the archive per month. It is not the number of attacks in the world.", "",
      "## Data and reconciliation", md_table(rec), "",
      f"- The monthly-trends supplementary file was not supplied; the primary CSV was aggregated. The {len(y)} complete months are the modelling series.",
      f"- Mean records per complete month: first half {mean_h1:.1f}, second half {mean_h2:.1f}. Lag-1 autocorrelation {lag1:.2f}. ADF p-value {adf_p:.2f} (with {len(y)} points this test has very low power; do not read it as proof of non-stationarity).",
      f"- Largest month: {peak_m:%Y-%m} with {peak:.0f} records, against {prev:.1f} on average in the 3 months before it. Those records fall on {sp_days} different days and mix incident kinds ({sp_kind}), so it is not a single-day bulk upload. Its cause cannot be determined from the data (real surge, wider collection, or back-filling). Because it is the last point, it dominates every model, so a second scenario damps it to the previous month's level.",
      f"- {last_m:%Y-%m} has only {int(full.iloc[-1])} records for {days_seen} of {days_in_last} days (about {pr:.0f} if pro-rated). It is excluded from fitting and shown as an orange point; it is a rough check, not an observation of the full month.", "",
      "## Rolling-origin validation",
      f"Expanding window, first training window {INIT} months, horizons 1-3 months, models refitted at every origin (ARIMA order re-selected by AIC each time). Targets: {y.index[INIT]:%Y-%m} to {y.index[-1]:%Y-%m}.", "",
      md_table(t_tab), "", f"Same evaluation with the {peak_m:%Y-%m} target removed:", md_table(t_tab2), "",
      f"- Ranking by mean MAE over horizons 1-3 (all targets): {', '.join(f'{k} {v:.1f}' for k, v in rank.items())}.",
      f"- Without the spike month: {', '.join(f'{k} {v:.1f}' for k, v in rank_ns.items())}.",
      f"- Models with a lower mean MAE than naive (all targets): {', '.join(beats) if beats else 'none'}. Selected for the headline forecast: {BEST}.",
      (f"- Verdict: the best model improves on naive by only {100 * (1 - rank[BEST] / rank['Naive (last value)']):.0f}% in mean MAE. With 7-9 test points this is within noise, so no model is clearly better than simply repeating the last value." if rank[BEST] > 0.9 * rank["Naive (last value)"] else f"- Verdict: {BEST} improves on naive by {100 * (1 - rank[BEST] / rank['Naive (last value)']):.0f}% in mean MAE, which is a meaningful but still small-sample result."),
      (f"- Interval check: the nominal 95% intervals of the non-naive models contained the actual value in only {min(v for k, v in cov.items() if not k.startswith('Naive')):.0%} to {max(v for k, v in cov.items() if not k.startswith('Naive')):.0%} of validation cases, so they are too narrow and the true uncertainty is larger than shown."),
      f"- Empirical 95% interval coverage (all horizons): {cov}. With 7-9 test points per horizon, coverage is only a rough indicator.", "",
      "## Forecast through December 2027",
      f"{H} months ahead of {y.index[-1]:%Y-%m}. ARIMA orders chosen on the full series: {orders}. Monthly forecasts and 95% intervals for every model and both scenarios are in forecasts_through_2027.csv.", "",
      "Forecast total of records for 2027 (sum of the 12 monthly point forecasts):", md_table(pivot27, 0), "",
      f"- Check against the partial month: forecasts for {last_m:%Y-%m} range from {oct_row.forecast.min():.0f} to {oct_row.forecast.max():.0f}; {int(full.iloc[-1])} records were seen in {days_seen} days (about {pr:.0f} pro-rated).",
      "- Intervals are wide and widen with the horizon; the 2027 totals differ strongly between models and between the two scenarios. Present them as a range, not as a prediction of attack numbers.", "",
      "## Why this series cannot establish global attack prevalence",
      f"- Only {len(full)} months ({len(y)} complete) exist; there is no way to estimate seasonality or a reliable long-run trend, and rolling validation has {int((ro.horizon == 1).sum() / len(MODELS))} one-step test points.",
      "- The archive is a curated collection: a rise in monthly counts can come from more attacks, more reporting, more researchers, or wider collection by the archive's editors. These cannot be separated here.",
      "- There is no denominator (number of deployed agents, organisations monitored), and many records are research findings, vulnerabilities or policy items, not attacks.",
      "- Reporting lag and back-filling mean recent months can still change. The final month is incomplete and the second-to-last month is an outlier.",
      "- Forecasts therefore describe how many records the archive may add, if collection continues as now, not how many attacks will occur."]
(OUT / "forecast_summary.md").write_text("\n".join(sm), encoding="utf-8")
print("\nDone. Outputs in outputs/task07, figures in figures/task07")
