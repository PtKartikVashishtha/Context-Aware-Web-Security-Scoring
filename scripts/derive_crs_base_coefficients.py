"""Derive empirical base CRS coefficients using leakage-aware OOF ML scores.

Inputs (relative to project root):
  data/processed/ml/ml_train.csv
  data/processed/ml/ml_test.csv
  models/final_ml_model.joblib

Outputs:
  data/processed/ml/results/crs_base_coefficients.json
  data/processed/ml/results/crs_base_model_comparison.csv
  data/processed/ml/results/crs_oof_training_scores.csv
  data/processed/ml/results/crs_base_test_ranking.csv
  models/crs_ml_only_calibrator.joblib
  models/crs_ml_cvss_calibrator.joblib

The fitted coefficients are empirical coefficients for the historical
known-exploitation target. They are NOT yet the complete application-context
CRS coefficients. Context weights must be derived separately and validated.
"""

from __future__ import annotations

import csv
import json
import math
import os
from datetime import datetime, timezone
from typing import Any

import joblib
import numpy as np
from sklearn.base import clone
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_predict


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ML_DIR = os.path.join(ROOT, "data", "processed", "ml")
RESULTS_DIR = os.path.join(ML_DIR, "results")
MODELS_DIR = os.path.join(ROOT, "models")

TRAIN_FILE = os.path.join(ML_DIR, "ml_train.csv")
TEST_FILE = os.path.join(ML_DIR, "ml_test.csv")
FINAL_MODEL_FILE = os.path.join(MODELS_DIR, "final_ml_model.joblib")

TARGET = "known_exploitation"
FEATURES = [
    "cvss_base_score",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "primary_cwe",
    "primary_owasp_category",
]

RANDOM_STATE = 42
N_SPLITS = 5
CALIBRATOR_C = 1.0


def read_csv(path: str) -> list[dict[str, str]]:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Required file not found: {path}")
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise ValueError(f"CSV is empty: {path}")
    return rows


def write_csv(path: str, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def as_float(value: Any) -> float:
    try:
        if value is None or str(value).strip() == "":
            return float("nan")
        number = float(value)
        return number if np.isfinite(number) else float("nan")
    except (TypeError, ValueError):
        return float("nan")


def load_data(path: str):
    rows = read_csv(path)
    required = FEATURES + [TARGET]
    missing = [name for name in required if name not in rows[0]]
    if missing:
        raise ValueError(
            f"Missing columns in {path}: {missing}\n"
            f"Found columns: {list(rows[0].keys())}"
        )

    x_values = []
    y_values = []
    metadata = []

    for line_number, row in enumerate(rows, start=2):
        try:
            target = int(float(row[TARGET]))
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid {TARGET} at {path}, CSV line {line_number}: {row[TARGET]!r}"
            ) from exc
        if target not in (0, 1):
            raise ValueError(f"Target must be 0 or 1; got {target} at line {line_number}")

        x_values.append([
            as_float(row["cvss_base_score"]),
            row["attack_vector"].strip() or "Unknown",
            row["attack_complexity"].strip() or "Unknown",
            row["privileges_required"].strip() or "Unknown",
            row["user_interaction"].strip() or "Unknown",
            row["primary_cwe"].strip() or "Unknown",
            row["primary_owasp_category"].strip() or "Unknown",
        ])
        y_values.append(target)
        metadata.append({
            "cve_id": row.get("cve_id", ""),
            "cvss_base_score": as_float(row.get("cvss_base_score")),
        })

    return np.asarray(x_values, dtype=object), np.asarray(y_values, dtype=int), metadata


def ranking_stats(y_true: np.ndarray, scores: np.ndarray) -> dict[str, Any]:
    n = len(y_true)
    positives = int(y_true.sum())
    order = np.argsort(-scores, kind="mergesort")
    result: dict[str, Any] = {
        "samples": int(n),
        "positives": positives,
        "prevalence": float(positives / n) if n else 0.0,
        "roc_auc": float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else None,
        "pr_auc": float(average_precision_score(y_true, scores)) if positives else None,
        "brier_score": float(brier_score_loss(y_true, np.clip(scores, 0.0, 1.0))),
    }
    for pct in (1, 5, 10):
        k = max(1, math.ceil(n * pct / 100.0))
        found = int(y_true[order[:k]].sum())
        result[f"top_{pct}_percent_k"] = int(k)
        result[f"top_{pct}_percent_positives"] = found
        result[f"precision_at_{pct}_percent"] = found / k
        result[f"recall_at_{pct}_percent"] = found / positives if positives else 0.0
    return result


def make_calibrator(x: np.ndarray, y: np.ndarray) -> LogisticRegression:
    # Deliberately unweighted: this second-stage logistic model estimates the
    # historical event rate, rather than re-balancing the rare positive class.
    model = LogisticRegression(
        class_weight=None,
        C=CALIBRATOR_C,
        solver="lbfgs",
        max_iter=5000,
        random_state=RANDOM_STATE,
    )
    model.fit(x, y)
    return model


def get_coefficients(model: LogisticRegression, feature_names: list[str]) -> dict[str, float]:
    coefficients = model.coef_[0]
    result = {"beta_0": float(model.intercept_[0])}
    for index, feature_name in enumerate(feature_names):
        result[f"beta_{feature_name}"] = float(coefficients[index])
    return result


def main() -> None:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    os.makedirs(MODELS_DIR, exist_ok=True)

    print("\n==================================================")
    print(" CRS BASE COEFFICIENT DERIVATION")
    print("==================================================\n")

    if not os.path.isfile(FINAL_MODEL_FILE):
        raise FileNotFoundError(
            f"Final ML model not found: {FINAL_MODEL_FILE}\n"
            "Run scripts/evaluate_ml_ranking.py successfully first."
        )

    print("[1/6] Loading existing datasets and selected ML model...")
    X_train, y_train, train_meta = load_data(TRAIN_FILE)
    X_test, y_test, test_meta = load_data(TEST_FILE)
    selected_ml_model = joblib.load(FINAL_MODEL_FILE)

    if len(np.unique(y_train)) != 2 or len(np.unique(y_test)) != 2:
        raise ValueError("Both training and test sets must contain positive and negative examples.")

    print(f"Training rows: {len(y_train):,} | positives: {int(y_train.sum())}")
    print(f"Test rows:     {len(y_test):,} | positives: {int(y_test.sum())}")

    print("\n[2/6] Generating out-of-fold ML scores for training rows...")
    cv = StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=RANDOM_STATE)
    oof_probabilities = cross_val_predict(
        clone(selected_ml_model),
        X_train,
        y_train,
        cv=cv,
        method="predict_proba",
        n_jobs=1,
    )[:, 1]
    print("Out-of-fold scores generated. Each training row was scored by a model that did not train on that row.")

    print("\n[3/6] Preparing CVSS and fitting the two candidate base formulas...")
    train_cvss_raw = np.asarray([m["cvss_base_score"] for m in train_meta], dtype=float).reshape(-1, 1)
    test_cvss_raw = np.asarray([m["cvss_base_score"] for m in test_meta], dtype=float).reshape(-1, 1)
    cvss_imputer = SimpleImputer(strategy="median")
    train_cvss = cvss_imputer.fit_transform(train_cvss_raw).reshape(-1) / 10.0
    test_cvss = cvss_imputer.transform(test_cvss_raw).reshape(-1) / 10.0
    train_cvss = np.clip(train_cvss, 0.0, 1.0)
    test_cvss = np.clip(test_cvss, 0.0, 1.0)

    # Candidate A: calibrate the ML score only.
    model_ml_only = make_calibrator(oof_probabilities.reshape(-1, 1), y_train)

    # Candidate B: test whether CVSS adds information beyond the ML score.
    train_two_features = np.column_stack([oof_probabilities, train_cvss])
    model_ml_cvss = make_calibrator(train_two_features, y_train)

    print("\n[4/6] Applying the calibrators to the untouched test set...")
    test_ml_scores = selected_ml_model.predict_proba(X_test)[:, 1]
    test_ml_only = model_ml_only.predict_proba(test_ml_scores.reshape(-1, 1))[:, 1]
    test_ml_cvss = model_ml_cvss.predict_proba(
        np.column_stack([test_ml_scores, test_cvss])
    )[:, 1]

    results = []
    for label, scores in (
        ("ML only (calibrated)", test_ml_only),
        ("ML + CVSS (calibrated)", test_ml_cvss),
        ("Raw ML score", test_ml_scores),
    ):
        metrics = ranking_stats(y_test, scores)
        results.append({"candidate": label, **metrics})
        print(
            f"{label}: PR-AUC={metrics['pr_auc']:.6f}, "
            f"ROC-AUC={metrics['roc_auc']:.6f}, "
            f"Brier={metrics['brier_score']:.6f}, "
            f"Recall@5%={metrics['recall_at_5_percent']:.4f}"
        )

    comparison_fields = [
        "candidate", "samples", "positives", "prevalence", "roc_auc", "pr_auc",
        "brier_score", "top_1_percent_k", "top_1_percent_positives",
        "precision_at_1_percent", "recall_at_1_percent", "top_5_percent_k",
        "top_5_percent_positives", "precision_at_5_percent", "recall_at_5_percent",
        "top_10_percent_k", "top_10_percent_positives", "precision_at_10_percent",
        "recall_at_10_percent",
    ]
    write_csv(os.path.join(RESULTS_DIR, "crs_base_model_comparison.csv"), results, comparison_fields)

    print("\n[5/6] Saving coefficients, calibrators and ranked test findings...")
    joblib.dump(model_ml_only, os.path.join(MODELS_DIR, "crs_ml_only_calibrator.joblib"))
    joblib.dump(model_ml_cvss, os.path.join(MODELS_DIR, "crs_ml_cvss_calibrator.joblib"))

    coefficients = {
        "experiment_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target": "known_exploitation (historical CISA KEV membership by dataset cutoff)",
        "training_rows": int(len(y_train)),
        "training_positives": int(y_train.sum()),
        "training_prevalence": float(y_train.mean()),
        "test_rows": int(len(y_test)),
        "test_positives": int(y_test.sum()),
        "ml_model_file": "models/final_ml_model.joblib",
        "oof_method": f"{N_SPLITS}-fold StratifiedKFold; shuffled; random_state={RANDOM_STATE}",
        "calibrator": "Unweighted L2-regularized LogisticRegression; C=1.0",
        "cvss_normalization": "CVSS Base Score / 10; missing values imputed using training median",
        "candidate_ml_only": {
            "formula": "Z = beta_0 + beta_M * M; calibrated_score = 100 * sigmoid(Z)",
            "coefficients": get_coefficients(model_ml_only, ["M"]),
        },
        "candidate_ml_plus_cvss": {
            "formula": "Z = beta_0 + beta_M * M + beta_C * C; calibrated_score = 100 * sigmoid(Z)",
            "coefficients": get_coefficients(model_ml_cvss, ["M", "C"]),
        },
        "candidate_comparison": results,
        "interpretation_warning": (
            "These are empirical base-model coefficients for the historical known-exploitation "
            "target, not the completed application-context CRS. M is derived from a model that "
            "already uses CVSS, so the ML+CVSS candidate must be retained only if its held-out "
            "results and stability justify the extra CVSS term. The test set contains only a "
            "small number of positive cases; these coefficients are provisional pending further validation."
        ),
        "context_coefficients_status": "NOT DERIVED: exposure, asset criticality, data sensitivity, authentication, exploit availability, known exploitation and detection confidence still require a separately justified context-weighting and validation process.",
    }
    with open(os.path.join(RESULTS_DIR, "crs_base_coefficients.json"), "w", encoding="utf-8") as handle:
        json.dump(coefficients, handle, indent=4)

    ranking_rows = []
    candidate_scores = {
        "ml_only_calibrated": 100.0 * test_ml_only,
        "ml_cvss_calibrated": 100.0 * test_ml_cvss,
        "raw_ml_score_0_100": 100.0 * test_ml_scores,
    }
    ranks_by_candidate = {}
    for candidate_name, scores in candidate_scores.items():
        order = np.argsort(-scores, kind="mergesort")
        ranks = np.empty(len(order), dtype=int)
        ranks[order] = np.arange(1, len(order) + 1)
        ranks_by_candidate[candidate_name] = ranks

    for i, meta in enumerate(test_meta):
        raw_cvss = meta["cvss_base_score"]
        ranking_rows.append({
            "cve_id": meta["cve_id"],
            "known_exploitation": int(y_test[i]),
            "ml_probability_score": float(test_ml_scores[i]),
            "cvss_normalized": float(test_cvss[i]),
            "crs_base_ml_only_0_100": float(candidate_scores["ml_only_calibrated"][i]),
            "crs_base_ml_cvss_0_100": float(candidate_scores["ml_cvss_calibrated"][i]),
            "raw_ml_score_0_100": float(candidate_scores["raw_ml_score_0_100"][i]),
            "rank_ml_only": int(ranks_by_candidate["ml_only_calibrated"][i]),
            "rank_ml_cvss": int(ranks_by_candidate["ml_cvss_calibrated"][i]),
            "original_cvss": "" if np.isnan(raw_cvss) else float(raw_cvss),
        })
    ranking_rows.sort(key=lambda item: item["rank_ml_cvss"])
    write_csv(
        os.path.join(RESULTS_DIR, "crs_base_test_ranking.csv"),
        ranking_rows,
        [
            "cve_id", "known_exploitation", "ml_probability_score", "cvss_normalized",
            "crs_base_ml_only_0_100", "crs_base_ml_cvss_0_100", "raw_ml_score_0_100",
            "rank_ml_only", "rank_ml_cvss", "original_cvss",
        ],
    )

    oof_rows = []
    for i, meta in enumerate(train_meta):
        oof_rows.append({
            "cve_id": meta["cve_id"],
            "known_exploitation": int(y_train[i]),
            "oof_ml_score": float(oof_probabilities[i]),
            "cvss_base_score": "" if np.isnan(meta["cvss_base_score"]) else float(meta["cvss_base_score"]),
            "cvss_normalized": float(train_cvss[i]),
        })
    write_csv(
        os.path.join(RESULTS_DIR, "crs_oof_training_scores.csv"),
        oof_rows,
        ["cve_id", "known_exploitation", "oof_ml_score", "cvss_base_score", "cvss_normalized"],
    )

    print("\n[6/6] Completed.")
    print("Created:")
    print("  data/processed/ml/results/crs_base_coefficients.json")
    print("  data/processed/ml/results/crs_base_model_comparison.csv")
    print("  data/processed/ml/results/crs_oof_training_scores.csv")
    print("  data/processed/ml/results/crs_base_test_ranking.csv")
    print("  models/crs_ml_only_calibrator.joblib")
    print("  models/crs_ml_cvss_calibrator.joblib")
    print("\nImportant: this derives only the empirical ML base. The contextual part of the final CRS is still a separate step.")


if __name__ == "__main__":
    main()
