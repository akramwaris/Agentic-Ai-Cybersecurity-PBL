# Task 15: Explainable AI and risk assessment

## What was explained
Logistic regression (TF-IDF text + attack flags + AI involvement + confidence + counts, same features as Task 05) for **severity** (4 classes) and **confirmed harm**. A linear model was chosen so that every local explanation is an exact sum of coefficient x (feature value - training mean); red = raises the logit above the average incident. SHAP: not installed, skipped; LIME: not used (exact contributions make it unnecessary).

| task | model | n_test | accuracy | f1_macro | auc |
|---|---|---|---|---|---|
| severity | LogReg | 77 | 0.649 | 0.634 |  |
| severity | RandomForest | 77 | 0.662 | 0.507 |  |
| harm | LogReg | 79 | 0.835 | 0.830 | 0.898 |
| harm | RandomForest | 79 | 0.772 | 0.731 | 0.921 |

## Global explanation
- Strongest text terms towards harm: `000`, `15`, `exploited`, `voice`, `exploited wild`, `keys`; against harm: `llm`, `copilot`, `goes public`, `goes`, `instructions`, `injection`.
- Permutation importance by group (test rows):

| group | drop | task |
|---|---|---|
| attack-category flags | 0.342 | severity |
| text (TF-IDF) | 0.054 | severity |
| tabular counts / confidence / region | 0.017 | severity |
| AI involvement | 0.012 | severity |

| group | drop | task |
|---|---|---|
| attack-category flags | 0.299 | harm |
| tabular counts / confidence / region | 0.021 | harm |
| text (TF-IDF) | 0.019 | harm |
| AI involvement | 0.000 | harm |

- Method agreement (harm): Spearman between |LogReg coefficient| and Random-Forest importance = 0.45; 16/30 top features shared. Partial agreement means the ranking depends on the model; read global importances as model behaviour, not as facts about attacks.

## Uncertainty
| model | brier | auc | mean_predicted |
|---|---|---|---|
| harm LogReg, class_weight=balanced (raw) | 0.139 | 0.882 | 0.427 |
| harm LogReg + sigmoid calibration (used for H) | 0.140 | 0.874 | 0.341 |
| constant base-rate predictor | 0.230 | 0.500 | 0.357 |

| group | n | accuracy | mean_conf | mean_entropy |
|---|---|---|---|---|
| all | 386 | 0.596 | 0.586 | 0.689 |
| correct | 230 | 1.000 | 0.647 | 0.612 |
| wrong | 156 | 0.000 | 0.495 | 0.803 |

Severity accuracy rises when the model abstains on low-confidence rows (selective prediction, `uncertainty_selective_prediction.csv`): at 50% coverage accuracy is 0.73 versus 0.60 on everything.
139 of 395 incidents (35%) are flagged for human review (severity confidence below 0.40, harm probability within 0.10 of 0.5, or severity prediction >= 2 levels away from the archive label; the last test only exists for archived incidents).

## Misclassification
| error_type | n | share_% |
|---|---|---|
| correct | 230 | 59.585 |
| off-by-one | 123 | 31.865 |
| far (>=2 levels) | 33 | 8.549 |

- Harm: 47 false negatives and 37 false positives at threshold 0.5 (lists in `misclassification_harm_*.csv`). A 'false positive' may be a real harm the archive never confirmed.
- Highest severity error rate among attack categories (n>=5): WEAPON (71%, n=59), ROGUE (59%, n=29), EVAL (57%, n=30).

## Risk score  R = 0.40 S + 0.30 H + 0.20 E + 0.10 A
| component | definition (0-100) | why |
|---|---|---|
| S severity | archive label mapped info 10, low 30, medium 50, high 75, critical 100 | labels are ordinal, so numbers are anchors; widening steps at the top reflect that critical incidents matter disproportionately |
| H harm probability | calibrated out-of-fold P(confirmed harm) x 100 | works for a new incident with no archive label; sigmoid calibration moves the mean predicted probability from the inflated value caused by balanced class weights back towards the base rate (Brier is essentially unchanged, see table) |
| E exposure | 100 x (0.40 region reach + 0.40 incident kind + 0.20 landmark) | global reach and real deployed incidents expose more people than a regional research note; source_count is constant in this archive and is not used |
| A autonomy risk | 100 x (0.5 AI-involvement + 0.5 strongest attack-label autonomy) | the more an agent acts without a human step (rogue behaviour, MCP, injection), the less time to intervene |

Weights: severity 0.40 and harm 0.30 carry impact, exposure 0.20 and autonomy 0.10 modify it; autonomy is lowest because its inputs are the coarsest. These are judgement calls, tested below, not estimated from data.
Thresholds (CRITICAL >= 80, HIGH >= 60, MEDIUM >= 35) are anchored on reference profiles (CRITICAL needs critical-level severity AND likely harm; a high-severity incident with unlikely harm stays HIGH or MEDIUM):

| profile | S | H | E | A | R | tier |
|---|---|---|---|---|---|---|
| research note, no harm, global, low autonomy | 30 | 10 | 40 | 30 | 26.000 | LOW |
| vulnerability disclosed, harm unlikely, medium autonomy | 50 | 25 | 60 | 60 | 45.500 | MEDIUM |
| real incident, high severity, harm likely, agent involved | 75 | 70 | 80 | 80 | 75.000 | HIGH |
| critical incident, confirmed harm, global, autonomous agent | 100 | 95 | 95 | 95 | 97.000 | CRITICAL |
| critical severity, 50% harm, mid exposure/autonomy (stays HIGH: needs likely harm to be CRITICAL) | 100 | 50 | 50 | 50 | 70.000 | HIGH |
| critical severity, 70% harm, E=A=65 (just reaches CRITICAL) | 100 | 70 | 65 | 65 | 80.500 | CRITICAL |

Result: {'CRITICAL': 35, 'HIGH': 127, 'MEDIUM': 157, 'LOW': 76}.

| severity | CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|---|
| critical | 32 | 16 | 0 | 0 |
| high | 3 | 102 | 52 | 0 |
| medium | 0 | 9 | 85 | 0 |
| low | 0 | 0 | 9 | 0 |
| info | 0 | 0 | 11 | 76 |

Sanity checks:

| check | value |
|---|---|
| Spearman(R, archive severity)  [partly circular: S is inside R] | 0.912 |
| Spearman(R without S, archive severity)  [not circular] | 0.643 |
| ROC-AUC of H for observed confirmed harm (out-of-fold) | 0.874 |
| mean R of incidents with confirmed harm | 72.544 |
| mean R of incidents without confirmed harm | 44.199 |
| share of incidents flagged for human review | 0.352 |

## Sensitivity analysis
- Random weights around the base (2000 draws): median rank correlation with base 0.996 (5th percentile 0.981); median 7.1% of incidents change tier (95th percentile 17.7%).
- Alternative mappings and definitions:

| scenario | spearman_vs_base | top20_overlap | tier_change_pct | mean_abs_shift |
|---|---|---|---|---|
| S linear 0/25/50/75/100 | 1.000 | 20 | 0.759 | 0.927 |
| S convex 0/10/30/60/100 | 0.998 | 20 | 14.177 | 5.352 |
| S flat-bottom 20/40/60/80/100 | 0.999 | 19 | 8.101 | 2.719 |
| S from MODEL expected severity (no archive label) | 0.881 | 14 | 23.544 | 5.653 |
| H = observed confirmed harm (100 / 0) instead of model | 0.938 | 16 | 36.962 | 9.181 |
| H = raw (uncalibrated) probability | 0.995 | 19 | 10.127 | 2.670 |
| A = attack-label autonomy only | 0.997 | 19 | 7.342 | 2.399 |
| E = kind only | 0.972 | 17 | 13.165 | 3.730 |
| equal weights 0.25 each | 0.984 | 19 | 21.519 | 5.203 |
| severity-heavy 0.60 / 0.20 / 0.10 / 0.10 | 0.987 | 20 | 21.772 | 3.703 |

- Threshold shifts:

| shift | CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|---|
| -10 on every threshold | 96 | 150 | 86 | 63 |
| -5 on every threshold | 56 | 169 | 98 | 72 |
| +0 on every threshold | 35 | 127 | 157 | 76 |
| +5 on every threshold | 19 | 106 | 188 | 82 |
| +10 on every threshold | 9 | 87 | 194 | 105 |

## Limits (read before using R)
- R is an illustrative heuristic. Weights, mappings and thresholds are justified judgement, not fitted to any ground-truth risk outcome, and no validated standard exists to compare with.
- S uses the archive's editorial severity label; the archive counts reported incidents, not real-world attack rates.
- H comes from a model trained on 395 rows: wide uncertainty, and 'no confirmed harm' does not mean 'no harm'. Test sets are small, so differences of a few points are not significant.
- Ranking is more stable than tiers: borderline incidents near 35 / 60 / 80 move tiers easily. Use R to order a human review queue, never to trigger an automatic action.
