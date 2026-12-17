# Task 05: model comparison summary

Dataset: 395 incidents. Severity uses 386 rows (class 'low' excluded: 9 rows, too few to learn or test).
Transformer embeddings: NOT available in this run - SBERT rows are missing; the LSA row is a non-transformer stand-in.
XGBoost: NOT available in this run.

## A. Severity (best by CV macro-F1: SVM-linear)
Bootstrap 95% CI of its macro-F1: random split [0.50, 0.73], chronological [0.37, 0.55] (wide because the test sets are small).

| protocol | model | accuracy | balanced_accuracy | precision_macro | recall_macro | f1_macro | f1_weighted | roc_auc_ovr | pr_auc_ovr | cv5_f1_macro_mean | train_time_s | inference_ms_per_row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| random_split | Dummy | 0.403 | 0.250 | 0.101 | 0.250 | 0.144 | 0.231 | 0.500 | 0.250 | 0.145 | 0.167 | 0.303 |
| random_split | LogReg | 0.649 | 0.632 | 0.655 | 0.632 | 0.634 | 0.653 | 0.845 | 0.681 | 0.590 | 0.258 | 0.282 |
| random_split | NaiveBayes | 0.584 | 0.454 | 0.623 | 0.454 | 0.407 | 0.482 | 0.795 | 0.571 | 0.413 | 0.101 | 0.275 |
| random_split | DecisionTree | 0.623 | 0.624 | 0.674 | 0.624 | 0.626 | 0.628 | 0.781 | 0.566 | 0.505 | 0.212 | 0.280 |
| random_split | RandomForest | 0.662 | 0.541 | 0.525 | 0.541 | 0.507 | 0.593 | 0.864 | 0.752 | 0.522 | 1.264 | 1.792 |
| random_split | SVM-linear | 0.649 | 0.605 | 0.649 | 0.605 | 0.621 | 0.645 | 0.816 | 0.668 | 0.604 | 1.339 | 0.417 |
| random_split | LSA+LogReg (non-transformer) | 0.584 | 0.563 | 0.560 | 0.563 | 0.558 | 0.580 | 0.791 | 0.595 | 0.534 | 0.490 | 0.182 |
| chronological_holdout | Dummy | 0.416 | 0.250 | 0.104 | 0.250 | 0.147 | 0.244 | 0.500 | 0.250 | 0.145 | 0.081 | 0.422 |
| chronological_holdout | LogReg | 0.468 | 0.537 | 0.538 | 0.537 | 0.466 | 0.488 | 0.737 | 0.507 | 0.590 | 0.183 | 0.410 |
| chronological_holdout | NaiveBayes | 0.597 | 0.457 | 0.327 | 0.457 | 0.378 | 0.478 | 0.801 | 0.544 | 0.413 | 0.086 | 0.458 |
| chronological_holdout | DecisionTree | 0.545 | 0.515 | 0.381 | 0.515 | 0.433 | 0.480 | 0.718 | 0.459 | 0.505 | 0.103 | 0.410 |
| chronological_holdout | RandomForest | 0.597 | 0.461 | 0.450 | 0.461 | 0.417 | 0.513 | 0.787 | 0.559 | 0.522 | 1.317 | 2.088 |
| chronological_holdout | SVM-linear | 0.468 | 0.537 | 0.501 | 0.537 | 0.464 | 0.479 | 0.731 | 0.491 | 0.604 | 0.135 | 0.558 |
| chronological_holdout | LSA+LogReg (non-transformer) | 0.403 | 0.423 | 0.291 | 0.423 | 0.322 | 0.344 | 0.762 | 0.529 | 0.534 | 0.235 | 0.311 |

Sensitivity (leakage-related features):
| variant | protocol | model | f1_macro | balanced_accuracy |
|---|---|---|---|---|
| +kind | random_split | LogReg | 0.722 | 0.748 |
| +kind | random_split | RandomForest | 0.601 | 0.622 |
| +kind | chronological_holdout | LogReg | 0.558 | 0.667 |
| +kind | chronological_holdout | RandomForest | 0.464 | 0.491 |
| +landmark | random_split | LogReg | 0.634 | 0.634 |
| +landmark | random_split | RandomForest | 0.517 | 0.545 |
| +landmark | chronological_holdout | LogReg | 0.572 | 0.573 |
| +landmark | chronological_holdout | RandomForest | 0.464 | 0.486 |
| main | random_split | LogReg | 0.634 | 0.632 |
| main | random_split | RandomForest | 0.507 | 0.541 |
| main | chronological_holdout | LogReg | 0.466 | 0.537 |
| main | chronological_holdout | RandomForest | 0.417 | 0.461 |

## B. Confirmed harm (best by CV macro-F1: SVM-linear)
Positive rate: 35.7%. 'No confirmed harm' does not prove that no harm occurred.

| protocol | model | accuracy | balanced_accuracy | precision | recall | f1 | roc_auc | pr_auc | cv5_f1_macro_mean | train_time_s | inference_ms_per_row |
|---|---|---|---|---|---|---|---|---|---|---|---|
| random_split | Dummy | 0.608 | 0.500 | 0.000 | 0.000 | 0.000 | 0.500 | 0.392 | 0.395 | 0.101 | 0.277 |
| random_split | LogReg | 0.835 | 0.836 | 0.765 | 0.839 | 0.800 | 0.898 | 0.849 | 0.780 | 0.158 | 0.312 |
| random_split | NaiveBayes | 0.671 | 0.586 | 0.857 | 0.194 | 0.316 | 0.907 | 0.840 | 0.744 | 0.114 | 0.282 |
| random_split | DecisionTree | 0.696 | 0.716 | 0.581 | 0.806 | 0.676 | 0.702 | 0.537 | 0.770 | 0.126 | 0.275 |
| random_split | RandomForest | 0.772 | 0.721 | 0.882 | 0.484 | 0.625 | 0.921 | 0.878 | 0.750 | 2.524 | 2.638 |
| random_split | SVM-linear | 0.785 | 0.766 | 0.750 | 0.677 | 0.712 | 0.870 | 0.793 | 0.795 | 0.152 | 0.386 |
| random_split | LSA+LogReg (non-transformer) | 0.747 | 0.717 | 0.720 | 0.581 | 0.643 | 0.840 | 0.775 | 0.770 | 0.270 | 0.178 |
| chronological_holdout | Dummy | 0.692 | 0.500 | 0.000 | 0.000 | 0.000 | 0.500 | 0.308 | 0.395 | 0.082 | 0.403 |
| chronological_holdout | LogReg | 0.679 | 0.722 | 0.488 | 0.833 | 0.615 | 0.725 | 0.458 | 0.780 | 0.102 | 0.413 |
| chronological_holdout | NaiveBayes | 0.679 | 0.606 | 0.476 | 0.417 | 0.444 | 0.715 | 0.466 | 0.744 | 0.082 | 0.411 |
| chronological_holdout | DecisionTree | 0.641 | 0.706 | 0.457 | 0.875 | 0.600 | 0.731 | 0.467 | 0.770 | 0.103 | 0.418 |
| chronological_holdout | RandomForest | 0.769 | 0.729 | 0.625 | 0.625 | 0.625 | 0.827 | 0.605 | 0.750 | 1.143 | 1.915 |
| chronological_holdout | SVM-linear | 0.692 | 0.720 | 0.500 | 0.792 | 0.613 | 0.764 | 0.519 | 0.795 | 0.110 | 0.514 |
| chronological_holdout | LSA+LogReg (non-transformer) | 0.756 | 0.778 | 0.571 | 0.833 | 0.678 | 0.826 | 0.624 | 0.770 | 0.227 | 0.345 |

Sensitivity:
| variant | protocol | model | f1 | pr_auc | roc_auc |
|---|---|---|---|---|---|
| main | random_split | LogReg | 0.800 | 0.849 | 0.898 |
| main | random_split | RandomForest | 0.625 | 0.878 | 0.921 |
| main | chronological_holdout | LogReg | 0.615 | 0.458 | 0.725 |
| main | chronological_holdout | RandomForest | 0.625 | 0.605 | 0.827 |
| +kind | random_split | LogReg | 0.875 | 0.897 | 0.948 |
| +kind | random_split | RandomForest | 0.862 | 0.929 | 0.963 |
| +kind | chronological_holdout | LogReg | 0.754 | 0.593 | 0.833 |
| +kind | chronological_holdout | RandomForest | 0.767 | 0.672 | 0.877 |
| +landmark | random_split | LogReg | 0.820 | 0.858 | 0.916 |
| +landmark | random_split | RandomForest | 0.533 | 0.853 | 0.932 |
| +landmark | chronological_holdout | LogReg | 0.462 | 0.539 | 0.752 |
| +landmark | chronological_holdout | RandomForest | 0.596 | 0.646 | 0.826 |
| +severity | random_split | LogReg | 0.833 | 0.933 | 0.955 |
| +severity | random_split | RandomForest | 0.745 | 0.944 | 0.962 |
| +severity | chronological_holdout | LogReg | 0.644 | 0.666 | 0.847 |
| +severity | chronological_holdout | RandomForest | 0.735 | 0.734 | 0.896 |
| main, kind=='incident' only | random_split | LogReg | 0.784 | 0.905 | 0.571 |
| main, kind=='incident' only | random_split | RandomForest | 0.933 | 0.870 | 0.554 |
| main, kind=='incident' only | chronological_holdout | LogReg | 0.793 | 0.558 | 0.304 |
| main, kind=='incident' only | chronological_holdout | RandomForest | 0.793 | 0.709 | 0.504 |

## C. Multi-label attack classification (best by CV macro-F1: TFIDF + OvR LogReg)

| protocol | model | hamming_loss | subset_accuracy | f1_micro | f1_macro | f1_weighted | f1_samples | roc_auc_macro | pr_auc_macro | cv5_f1_macro_mean | train_time_s | inference_ms_per_row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| random_split | Baseline: predict no label | 0.108 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.500 | 0.108 |  | 0.000 | 0.000 |
| random_split | Baseline: always CRED | 0.170 | 0.063 | 0.110 | 0.019 | 0.022 | 0.103 | 0.500 | 0.108 |  | 0.000 | 0.000 |
| random_split | TFIDF + OvR LogReg | 0.078 | 0.304 | 0.554 | 0.469 | 0.520 | 0.449 | 0.927 | 0.699 | 0.555 | 0.226 | 0.276 |
| random_split | TFIDF + OvR LinearSVC | 0.078 | 0.316 | 0.543 | 0.469 | 0.511 | 0.447 | 0.915 | 0.691 | 0.529 | 0.165 | 0.254 |
| random_split | TFIDF + ClassifierChain LogReg | 0.105 | 0.354 | 0.533 | 0.513 | 0.525 | 0.530 | 0.860 | 0.640 | 0.507 | 0.286 | 0.478 |
| chronological_holdout | Baseline: predict no label | 0.125 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.500 | 0.136 |  | 0.000 | 0.000 |
| chronological_holdout | Baseline: always CRED | 0.181 | 0.000 | 0.133 | 0.024 | 0.032 | 0.109 | 0.500 | 0.136 |  | 0.000 | 0.000 |
| chronological_holdout | TFIDF + OvR LogReg | 0.090 | 0.282 | 0.543 | 0.462 | 0.514 | 0.470 | 0.880 | 0.655 | 0.555 | 0.210 | 0.395 |
| chronological_holdout | TFIDF + OvR LinearSVC | 0.085 | 0.295 | 0.540 | 0.409 | 0.503 | 0.455 | 0.872 | 0.637 | 0.529 | 0.122 | 0.394 |
| chronological_holdout | TFIDF + ClassifierChain LogReg | 0.113 | 0.321 | 0.509 | 0.450 | 0.492 | 0.511 | 0.820 | 0.595 | 0.507 | 0.237 | 0.661 |

## Limits to state in the report
- Small sample (395 rows; test sets of 78-79): scores move by several points with a few rows. Use the CI and the CV columns, not one number.
- Imbalance: severity classes and several attack labels have few rows; macro metrics and balanced accuracy are reported next to accuracy.
- Text leakage: titles and summaries often name the attack directly, so the multi-label task is easier than real triage.
- Label noise: severity and harm are editorial decisions of the archive, not measured quantities.
- Chronological holdout covers only about one month of incidents, so it tests drift weakly.
- incident_kind is excluded from the main models because Task 02 found that policy/report items are always 'info' and never have confirmed harm; the sensitivity tables show how much scores change when it is added.