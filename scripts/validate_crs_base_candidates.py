"""Internal cross-validation check for CRS base candidates.

This script compares two second-stage calibrators without using the existing
held-out test set for candidate selection:
  A) calibrated ML score
  B) calibrated ML score + normalized CVSS

For each outer fold, the calibrator is trained from inner out-of-fold ML
predictions from the outer-training partition, then evaluated on the untouched
outer-validation partition. The already-selected ML pipeline is cloned and
refit inside each fold.

Inputs:
  data/processed/ml/ml_train.csv
  models/final_ml_model.joblib

Outputs:
  data/processed/ml/results/crs_candidate_cv_validation.csv
  data/processed/ml/results/crs_candidate_fold_metrics.csv
  data/processed/ml/results/crs_candidate_coefficient_stability.csv
  data/processed/ml/results/crs_candidate_oof_scores.csv
  data/processed/ml/results/crs_candidate_cv_summary.json

This is internal validation, not an independent external validation.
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
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ML_DIR = os.path.join(ROOT, "data", "processed", "ml")
RESULTS_DIR = os.path.join(ML_DIR, "results")
TRAIN_FILE = os.path.join(ML_DIR, "ml_train.csv")
MODEL_FILE = os.path.join(ROOT, "models", "final_ml_model.joblib")
TARGET = "known_exploitation"
SEED = 42
OUTER_FOLDS = 5
INNER_FOLDS = 4
CALIBRATOR_C = 1.0


def read_csv(path: str) -> list[dict[str, str]]:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Required file not found: {path}")
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError(f"CSV is empty: {path}")
    return rows


def write_csv(path: str, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def num(value: Any) -> float:
    try:
        if value is None or str(value).strip() == "":
            return float("nan")
        x = float(value)
        return x if np.isfinite(x) else float("nan")
    except (TypeError, ValueError):
        return float("nan")


def load_train(path: str):
    rows = read_csv(path)
    needed = [
        "cve_id", "known_exploitation", "cvss_base_score",
        "attack_vector", "attack_complexity", "privileges_required",
        "user_interaction", "primary_cwe", "primary_owasp_category",
    ]
    missing = [c for c in needed if c not in rows[0]]
    if missing:
        raise ValueError(f"Missing columns in training CSV: {missing}")

    features = []
    labels = []
    cve_ids = []
    cvss = []
    for line, row in enumerate(rows, start=2):
        try:
            y = int(float(row[TARGET]))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid target at CSV line {line}") from exc
        if y not in (0, 1):
            raise ValueError(f"Target must be 0/1 at CSV line {line}")
        features.append([
            num(row["cvss_base_score"]),
            row["attack_vector"].strip() or "Unknown",
            row["attack_complexity"].strip() or "Unknown",
            row["privileges_required"].strip() or "Unknown",
            row["user_interaction"].strip() or "Unknown",
            row["primary_cwe"].strip() or "Unknown",
            row["primary_owasp_category"].strip() or "Unknown",
        ])
        labels.append(y)
        cve_ids.append(row.get("cve_id", ""))
        cvss.append(num(row["cvss_base_score"]))

    return (np.asarray(features, dtype=object), np.asarray(labels, dtype=int),
            np.asarray(cvss, dtype=float), cve_ids)


def make_calibrator(x: np.ndarray, y: np.ndarray) -> LogisticRegression:
    return LogisticRegression(
        class_weight=None,
        C=CALIBRATOR_C,
        solver="lbfgs",
        max_iter=5000,
        random_state=SEED,
    ).fit(x, y)


def ranking_metrics(y: np.ndarray, score: np.ndarray) -> dict[str, Any]:
    n = len(y)
    positives = int(y.sum())
    out: dict[str, Any] = {
        "samples": n,
        "positives": positives,
        "prevalence": float(y.mean()),
        "roc_auc": float(roc_auc_score(y, score)) if len(np.unique(y)) == 2 else None,
        "pr_auc": float(average_precision_score(y, score)) if positives else None,
        "brier_score": float(brier_score_loss(y, np.clip(score, 0.0, 1.0))),
    }
    order = np.argsort(-score, kind="mergesort")
    for pct in (1, 5, 10):
        k = max(1, math.ceil(n * pct / 100))
        found = int(y[order[:k]].sum())
        out[f"top_{pct}_percent_k"] = k
        out[f"top_{pct}_percent_positives"] = found
        out[f"precision_at_{pct}_percent"] = found / k
        out[f"recall_at_{pct}_percent"] = found / positives if positives else 0.0
    return out


def main() -> None:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    if not os.path.isfile(MODEL_FILE):
        raise FileNotFoundError(
            f"Missing {MODEL_FILE}. Run evaluate_ml_ranking.py first."
        )

    print("\n=== CRS BASE CANDIDATE INTERNAL VALIDATION ===")
    X, y, cvss_raw, cve_ids = load_train(TRAIN_FILE)
    base_pipeline = joblib.load(MODEL_FILE)

    if int(y.sum()) < OUTER_FOLDS:
        raise ValueError("Too few positive samples for requested outer folds.")

    n = len(y)
    # Each row receives one prediction from an outer model that did not train on it.
    pred_ml_only = np.full(n, np.nan)
    pred_ml_cvss = np.full(n, np.nan)
    fold_id = np.zeros(n, dtype=int)
    fold_rows: list[dict[str, Any]] = []
    stability_rows: list[dict[str, Any]] = []

    outer = StratifiedKFold(n_splits=OUTER_FOLDS, shuffle=True, random_state=SEED)

    for fold, (train_idx, valid_idx) in enumerate(outer.split(X, y), start=1):
        print(f"\nOuter fold {fold}/{OUTER_FOLDS}: train={len(train_idx)}, validation={len(valid_idx)}")
        X_outer_train, y_outer_train = X[train_idx], y[train_idx]
        X_outer_valid, y_outer_valid = X[valid_idx], y[valid_idx]

        inner = StratifiedKFold(
            n_splits=INNER_FOLDS,
            shuffle=True,
            random_state=SEED + fold,
        )
        # Inner OOF probabilities train the calibration layer only.
        inner_oof_ml = cross_val_predict(
            clone(base_pipeline),
            X_outer_train,
            y_outer_train,
            cv=inner,
            method="predict_proba",
            n_jobs=1,
        )[:, 1]

        # Refit base ML model on the complete outer-training partition.
        outer_model = clone(base_pipeline).fit(X_outer_train, y_outer_train)
        valid_ml = outer_model.predict_proba(X_outer_valid)[:, 1]

        # Fit CVSS imputation using outer-training data only.
        imputer = SimpleImputer(strategy="median")
        train_cvss = imputer.fit_transform(cvss_raw[train_idx].reshape(-1, 1)).ravel() / 10.0
        valid_cvss = imputer.transform(cvss_raw[valid_idx].reshape(-1, 1)).ravel() / 10.0
        train_cvss = np.clip(train_cvss, 0.0, 1.0)
        valid_cvss = np.clip(valid_cvss, 0.0, 1.0)

        cal_a = make_calibrator(inner_oof_ml.reshape(-1, 1), y_outer_train)
        cal_b = make_calibrator(np.column_stack([inner_oof_ml, train_cvss]), y_outer_train)

        score_a = cal_a.predict_proba(valid_ml.reshape(-1, 1))[:, 1]
        score_b = cal_b.predict_proba(np.column_stack([valid_ml, valid_cvss]))[:, 1]

        pred_ml_only[valid_idx] = score_a
        pred_ml_cvss[valid_idx] = score_b
        fold_id[valid_idx] = fold

        met_a = ranking_metrics(y_outer_valid, score_a)
        met_b = ranking_metrics(y_outer_valid, score_b)
        fold_rows.append({"fold": fold, "candidate": "ML only", **met_a})
        fold_rows.append({"fold": fold, "candidate": "ML + CVSS", **met_b})

        stability_rows.append({
            "fold": fold,
            "candidate": "ML only",
            "beta_0": float(cal_a.intercept_[0]),
            "beta_M": float(cal_a.coef_[0][0]),
            "beta_C": "",
        })
        stability_rows.append({
            "fold": fold,
            "candidate": "ML + CVSS",
            "beta_0": float(cal_b.intercept_[0]),
            "beta_M": float(cal_b.coef_[0][0]),
            "beta_C": float(cal_b.coef_[0][1]),
        })
        print(
            f"  ML only PR-AUC={met_a['pr_auc']:.5f}; "
            f"ML+CVSS PR-AUC={met_b['pr_auc']:.5f}"
        )

    if np.isnan(pred_ml_only).any() or np.isnan(pred_ml_cvss).any():
        raise RuntimeError("Some rows did not receive outer-fold predictions.")

    pooled_a = ranking_metrics(y, pred_ml_only)
    pooled_b = ranking_metrics(y, pred_ml_cvss)
    candidate_rows = [
        {"candidate": "ML only", **pooled_a},
        {"candidate": "ML + CVSS", **pooled_b},
    ]
    fields = [
        "candidate", "samples", "positives", "prevalence", "roc_auc", "pr_auc", "brier_score",
        "top_1_percent_k", "top_1_percent_positives", "precision_at_1_percent", "recall_at_1_percent",
        "top_5_percent_k", "top_5_percent_positives", "precision_at_5_percent", "recall_at_5_percent",
        "top_10_percent_k", "top_10_percent_positives", "precision_at_10_percent", "recall_at_10_percent",
    ]
    write_csv(os.path.join(RESULTS_DIR, "crs_candidate_cv_validation.csv"), candidate_rows, fields)

    fold_fields = ["fold", "candidate"] + [k for k in fields if k != "candidate"]
    write_csv(os.path.join(RESULTS_DIR, "crs_candidate_fold_metrics.csv"), fold_rows, fold_fields)
    write_csv(
        os.path.join(RESULTS_DIR, "crs_candidate_coefficient_stability.csv"),
        stability_rows,
        ["fold", "candidate", "beta_0", "beta_M", "beta_C"],
    )

    oof_rows = []
    for i in range(n):
        oof_rows.append({
            "cve_id": cve_ids[i],
            "fold": int(fold_id[i]),
            "known_exploitation": int(y[i]),
            "ml_only_calibrated_probability": float(pred_ml_only[i]),
            "ml_cvss_calibrated_probability": float(pred_ml_cvss[i]),
            "ml_only_base_score_0_100": float(100 * pred_ml_only[i]),
            "ml_cvss_base_score_0_100": float(100 * pred_ml_cvss[i]),
        })
    write_csv(
        os.path.join(RESULTS_DIR, "crs_candidate_oof_scores.csv"),
        oof_rows,
        ["cve_id", "fold", "known_exploitation", "ml_only_calibrated_probability",
         "ml_cvss_calibrated_probability", "ml_only_base_score_0_100", "ml_cvss_base_score_0_100"],
    )

    # Coefficient means and standard deviations provide a simple stability diagnostic.
    stability_summary = {}
    for candidate in ("ML only", "ML + CVSS"):
        subset = [r for r in stability_rows if r["candidate"] == candidate]
        coeff_names = ["beta_0", "beta_M"] + (["beta_C"] if candidate == "ML + CVSS" else [])
        stability_summary[candidate] = {}
        for coeff in coeff_names:
            vals = np.asarray([float(r[coeff]) for r in subset], dtype=float)
            stability_summary[candidate][coeff] = {
                "mean": float(vals.mean()),
                "std": float(vals.std(ddof=1)) if len(vals) > 1 else 0.0,
                "fold_values": vals.tolist(),
            }

    # Selection is based on internal pooled OOF PR-AUC, with other metrics reported.
    selected = "ML + CVSS" if pooled_b["pr_auc"] > pooled_a["pr_auc"] else "ML only"
    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "validation_type": "nested-style outer/inner stratified cross-fitting on existing training partition",
        "outer_folds": OUTER_FOLDS,
        "inner_folds": INNER_FOLDS,
        "training_rows": n,
        "positive_rows": int(y.sum()),
        "pooled_oof_metrics": {"ML only": pooled_a, "ML + CVSS": pooled_b},
        "coefficient_stability": stability_summary,
        "provisional_candidate_by_pooled_oof_pr_auc": selected,
        "warning": (
            "Internal cross-validation only. The existing test set was already inspected in the prior exploratory comparison; "
            "do not describe it as a newly untouched final test. Coefficients are calibration-layer coefficients for the "
            "historical KEV target, not the complete contextual CRS."
        ),
    }
    with open(os.path.join(RESULTS_DIR, "crs_candidate_cv_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== POOLED OUTER-OOF COMPARISON ===")
    for name, metrics in (("ML only", pooled_a), ("ML + CVSS", pooled_b)):
        print(
            f"{name}: PR-AUC={metrics['pr_auc']:.6f}; ROC-AUC={metrics['roc_auc']:.6f}; "
            f"Brier={metrics['brier_score']:.6f}; Recall@5%={metrics['recall_at_5_percent']:.4f}; "
            f"Recall@10%={metrics['recall_at_10_percent']:.4f}"
        )
    print(f"\nProvisional candidate by pooled OOF PR-AUC: {selected}")
    print("Created validation CSVs and JSON under data/processed/ml/results/")
    print("Note: this is internal validation, not independent external validation.")


if __name__ == "__main__":
    main()
