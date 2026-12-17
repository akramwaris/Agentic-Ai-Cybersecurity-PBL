# Task 07: forecasting summary

The series counts records added to the archive per month. It is not the number of attacks in the world.

## Data and reconciliation
| item | records |
|---|---|
| Total records in the CSV | 395 |
| first month 2024-12 (archive start, not a full month of collection) | 1 |
| complete months 2025-01 to 2026-09 (21 months) | 383 |
| last month 2026-10 (partial, data end 2026-10-09, 9 of 31 days) | 11 |
| Check: sum of parts | 395 |

- The monthly-trends supplementary file was not supplied; the primary CSV was aggregated. The 21 complete months are the modelling series.
- Mean records per complete month: first half 9.4, second half 26.3. Lag-1 autocorrelation 0.71. ADF p-value nan (with 21 points this test has very low power; do not read it as proof of non-stationarity).
- Largest month: 2026-09 with 80 records, against 28.7 on average in the 3 months before it. Those records fall on 26 different days and mix incident kinds ({'incident': 32, 'policy': 17, 'research': 13, 'vulnerability': 13, 'report': 5}), so it is not a single-day bulk upload. Its cause cannot be determined from the data (real surge, wider collection, or back-filling). Because it is the last point, it dominates every model, so a second scenario damps it to the previous month's level.
- 2026-10 has only 11 records for 9 of 31 days (about 38 if pro-rated). It is excluded from fitting and shown as an orange point; it is a rough check, not an observation of the full month.

## Rolling-origin validation
Expanding window, first training window 12 months, horizons 1-3 months, models refitted at every origin (ARIMA order re-selected by AIC each time). Targets: 2026-01 to 2026-09.

| horizon | model | n | MAE | RMSE | MAE_vs_naive | coverage_95 | mean_interval_width |
|---|---|---|---|---|---|---|---|
| 1 | Moving average (3) | 9 | 9.37 | 17.80 | 1.03 | 0.44 | 11.46 |
| 1 | Naive (last value) | 9 | 9.11 | 18.08 | 1.00 | 0.78 | 13.16 |
| 2 | Moving average (3) | 8 | 11.92 | 19.48 | 1.08 | 0.25 | 11.24 |
| 2 | Naive (last value) | 8 | 11.00 | 19.20 | 1.00 | 0.75 | 18.53 |
| 3 | Moving average (3) | 7 | 14.95 | 22.07 | 1.18 | 0.29 | 10.98 |
| 3 | Naive (last value) | 7 | 12.71 | 19.99 | 1.00 | 0.71 | 22.52 |

Same evaluation with the 2026-09 target removed:
| horizon | model | n | MAE | RMSE | MAE_vs_naive | coverage_95 |
|---|---|---|---|---|---|---|
| 1 | Moving average (3) | 8 | 4.12 | 5.20 | 1.14 | 0.50 |
| 1 | Naive (last value) | 8 | 3.62 | 4.08 | 1.00 | 0.88 |
| 2 | Moving average (3) | 7 | 6.24 | 7.23 | 1.21 | 0.29 |
| 2 | Naive (last value) | 7 | 5.14 | 5.90 | 1.00 | 0.86 |
| 3 | Moving average (3) | 6 | 8.50 | 9.41 | 1.27 | 0.33 |
| 3 | Naive (last value) | 6 | 6.67 | 8.12 | 1.00 | 0.83 |

- Ranking by mean MAE over horizons 1-3 (all targets): Naive (last value) 10.9, Moving average (3) 12.1.
- Without the spike month: Naive (last value) 5.1, Moving average (3) 6.3.
- Models with a lower mean MAE than naive (all targets): none. Selected for the headline forecast: Naive (last value).
- Verdict: the best model improves on naive by only 0% in mean MAE. With 7-9 test points this is within noise, so no model is clearly better than simply repeating the last value.
- Interval check: the nominal 95% intervals of the non-naive models contained the actual value in only 33% to 33% of validation cases, so they are too narrow and the true uncertainty is larger than shown.
- Empirical 95% interval coverage (all horizons): {'Moving average (3)': 0.33, 'Naive (last value)': 0.75}. With 7-9 test points per horizon, coverage is only a rough indicator.

## Forecast through December 2027
15 months ahead of 2026-09. ARIMA orders chosen on the full series: {}. Monthly forecasts and 95% intervals for every model and both scenarios are in forecasts_through_2027.csv.

Forecast total of records for 2027 (sum of the 12 monthly point forecasts):
| model | A: as recorded | B: 2026-09 set to previous month |
|---|---|---|
| Moving average (3) | 540 | 328 |
| Naive (last value) | 960 | 324 |

- Check against the partial month: forecasts for 2026-10 range from 45 to 80; 11 records were seen in 9 days (about 38 pro-rated).
- Intervals are wide and widen with the horizon; the 2027 totals differ strongly between models and between the two scenarios. Present them as a range, not as a prediction of attack numbers.

## Why this series cannot establish global attack prevalence
- Only 23 months (21 complete) exist; there is no way to estimate seasonality or a reliable long-run trend, and rolling validation has 9 one-step test points.
- The archive is a curated collection: a rise in monthly counts can come from more attacks, more reporting, more researchers, or wider collection by the archive's editors. These cannot be separated here.
- There is no denominator (number of deployed agents, organisations monitored), and many records are research findings, vulnerabilities or policy items, not attacks.
- Reporting lag and back-filling mean recent months can still change. The final month is incomplete and the second-to-last month is an outlier.
- Forecasts therefore describe how many records the archive may add, if collection continues as now, not how many attacks will occur.