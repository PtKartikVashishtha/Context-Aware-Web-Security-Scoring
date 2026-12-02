
import csv
import json
import math
import os
from datetime import datetime, timezone

import joblib
import numpy as np

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


# ============================================================
# PATHS
# ============================================================

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_DIR = os.path.join(ROOT, "data", "processed", "ml")
RESULTS_DIR = os.path.join(DATA_DIR, "results")
MODELS_DIR = os.path.join(ROOT, "models")

TRAIN_FILE = os.path.join(DATA_DIR, "ml_train.csv")
TEST_FILE = os.path.join(DATA_DIR, "ml_test.csv")

os.makedirs(RESULTS_DIR, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)


# ============================================================
# FEATURES AND TARGET
# ============================================================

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

NUMERIC_FEATURES = ["cvss_base_score"]

CATEGORICAL_FEATURES = [
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "primary_cwe",
    "primary_owasp_category",
]


# ============================================================
# CSV UTILITIES
# ============================================================

def read_csv(path):
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, rows, fieldnames):
    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def to_float(value):
    try:
        if value is None or str(value).strip() == "":
            return np.nan

        result = float(value)

        if not np.isfinite(result):
            return np.nan

        return result

    except (ValueError, TypeError):
        return np.nan


def to_category(value):
    if value is None or str(value).strip() == "":
        return "Unknown"

    return str(value).strip()


def load_dataset(path):
    rows = read_csv(path)

    if not rows:
        raise ValueError(f"Dataset is empty: {path}")

    required = FEATURES + [TARGET]

    missing = [column for column in required if column not in rows[0]]

    if missing:
        raise ValueError(
            f"Missing columns in {path}: {missing}\n"
            f"Available columns: {list(rows[0].keys())}"
        )

    X = []
    y = []
    metadata = []

    for row in rows:

        cvss = to_float(row["cvss_base_score"])

        features = [
            cvss,
            to_category(row["attack_vector"]),
            to_category(row["attack_complexity"]),
            to_category(row["privileges_required"]),
            to_category(row["user_interaction"]),
            to_category(row["primary_cwe"]),
            to_category(row["primary_owasp_category"]),
        ]

        target = int(float(row[TARGET]))

        if target not in (0, 1):
            raise ValueError(f"Invalid target value: {target}")

        X.append(features)
        y.append(target)

        metadata.append({
            "cve_id": row.get("cve_id", ""),
            "cvss_base_score": cvss,
            "epss": to_float(row.get("epss")),
        })

    return np.array(X, dtype=object), np.array(y, dtype=int), metadata


# ============================================================
# MODEL PIPELINE
# ============================================================

def build_pipeline(model):

    numeric_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
    ])

    categorical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore")),
    ])

    preprocessing = ColumnTransformer([
        ("numeric", numeric_pipeline, [0]),
        ("categorical", categorical_pipeline, [1, 2, 3, 4, 5, 6]),
    ])

    return Pipeline([
        ("preprocessing", preprocessing),
        ("classifier", model),
    ])


# ============================================================
# RANKING METRICS
# ============================================================

def calculate_ranking_metrics(y_true, scores, name):

    order = np.argsort(-scores)

    total = len(y_true)
    positives = int(np.sum(y_true))

    result = {
        "method": name,
        "samples": total,
        "positive_samples": positives,
        "roc_auc": "",
        "pr_auc": "",
    }

    if len(np.unique(y_true)) == 2:
        result["roc_auc"] = round(
            roc_auc_score(y_true, scores), 6
        )

        result["pr_auc"] = round(
            average_precision_score(y_true, scores), 6
        )

    for percentage in [1, 5, 10]:

        k = max(1, math.ceil(total * percentage / 100))

        selected = order[:k]

        true_positives = int(np.sum(y_true[selected]))

        precision = true_positives / k

        recall = (
            true_positives / positives
            if positives > 0
            else 0
        )

        result[f"top_{percentage}_percent_k"] = k
        result[f"top_{percentage}_percent_positives"] = true_positives
        result[f"precision_at_{percentage}_percent"] = round(
            precision, 6
        )
        result[f"recall_at_{percentage}_percent"] = round(
            recall, 6
        )

    return result


# ============================================================
# MAIN
# ============================================================

def main():

    print("\n========================================")
    print("  ML CROSS-VALIDATION AND EVALUATION")
    print("========================================\n")

    print("[1/6] Loading training and test datasets...")

    X_train, y_train, train_metadata = load_dataset(TRAIN_FILE)
    X_test, y_test, test_metadata = load_dataset(TEST_FILE)

    print(f"Training samples : {len(y_train):,}")
    print(f"Test samples     : {len(y_test):,}")
    print(f"Training positives: {int(y_train.sum())}")
    print(f"Test positives    : {int(y_test.sum())}")

    if len(np.unique(y_train)) != 2:
        raise ValueError("Training data must contain both target classes.")

    if len(np.unique(y_test)) != 2:
        raise ValueError("Test data must contain both target classes.")

    # --------------------------------------------------------
    # MODEL DEFINITIONS
    # --------------------------------------------------------

    models = {
        "Logistic Regression": LogisticRegression(
            class_weight="balanced",
            max_iter=3000,
            solver="liblinear",
            random_state=42,
        ),

        "Random Forest": RandomForestClassifier(
            n_estimators=400,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        ),
    }

    # --------------------------------------------------------
    # CROSS VALIDATION
    # --------------------------------------------------------

    print("\n[2/6] Running 5-fold stratified cross-validation...")

    cv = StratifiedKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )

    cv_results = []
    trained_pipelines = {}

    for name, model in models.items():

        print(f"\nEvaluating: {name}")

        pipeline = build_pipeline(model)

        scores = cross_validate(
            pipeline,
            X_train,
            y_train,
            cv=cv,
            scoring={
                "pr_auc": "average_precision",
                "roc_auc": "roc_auc",
            },
            n_jobs=1,
            return_train_score=False,
        )

        mean_pr = float(np.mean(scores["test_pr_auc"]))
        std_pr = float(np.std(scores["test_pr_auc"]))

        mean_roc = float(np.mean(scores["test_roc_auc"]))
        std_roc = float(np.std(scores["test_roc_auc"]))

        print(f"Mean PR-AUC  : {mean_pr:.6f} (+/- {std_pr:.6f})")
        print(f"Mean ROC-AUC : {mean_roc:.6f} (+/- {std_roc:.6f})")

        cv_results.append({
            "model": name,
            "mean_pr_auc": mean_pr,
            "std_pr_auc": std_pr,
            "mean_roc_auc": mean_roc,
            "std_roc_auc": std_roc,
        })

        trained_pipelines[name] = pipeline

    cv_results.sort(
        key=lambda item: item["mean_pr_auc"],
        reverse=True,
    )

    best_model_name = cv_results[0]["model"]

    print(f"\nSelected model: {best_model_name}")

    write_csv(
        os.path.join(RESULTS_DIR, "cv_model_selection.csv"),
        cv_results,
        [
            "model",
            "mean_pr_auc",
            "std_pr_auc",
            "mean_roc_auc",
            "std_roc_auc",
        ],
    )

    # --------------------------------------------------------
    # FINAL TRAINING
    # --------------------------------------------------------

    print("\n[3/6] Training selected model on all training data...")

    final_model = trained_pipelines[best_model_name]

    final_model.fit(X_train, y_train)

    model_path = os.path.join(MODELS_DIR, "final_ml_model.joblib")

    joblib.dump(final_model, model_path)

    print(f"Saved model: {model_path}")

    # --------------------------------------------------------
    # HELD-OUT TEST EVALUATION
    # --------------------------------------------------------

    print("\n[4/6] Evaluating on held-out test data...")

    ml_scores = final_model.predict_proba(X_test)[:, 1]

    predictions = (ml_scores >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1],
    ).ravel()

    test_result = {
        "model": best_model_name,
        "roc_auc": round(roc_auc_score(y_test, ml_scores), 6),
        "pr_auc": round(average_precision_score(y_test, ml_scores), 6),
        "precision": round(precision_score(
            y_test, predictions, zero_division=0
        ), 6),
        "recall": round(recall_score(
            y_test, predictions, zero_division=0
        ), 6),
        "f1": round(f1_score(
            y_test, predictions, zero_division=0
        ), 6),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }

    print("\nFinal test performance:")
    for key, value in test_result.items():
        print(f"{key}: {value}")

    write_csv(
        os.path.join(RESULTS_DIR, "final_test_results.csv"),
        [test_result],
        list(test_result.keys()),
    )

    # --------------------------------------------------------
    # RANKING COMPARISON: ML vs CVSS vs EPSS
    # --------------------------------------------------------

    print("\n[5/6] Comparing ML, CVSS and EPSS rankings...")

    ranking_results = []

    # ML ranking
    ranking_results.append(
        calculate_ranking_metrics(
            y_test,
            ml_scores,
            "ML",
        )
    )

    # CVSS ranking
    cvss_scores = np.array([
        item["cvss_base_score"]
        if not np.isnan(item["cvss_base_score"])
        else 0.0
        for item in test_metadata
    ])

    ranking_results.append(
        calculate_ranking_metrics(
            y_test,
            cvss_scores,
            "CVSS",
        )
    )

    # EPSS ranking: exclude missing EPSS values
    epss_indices = [
        i for i, item in enumerate(test_metadata)
        if not np.isnan(item["epss"])
    ]

    if epss_indices:

        epss_y = y_test[epss_indices]

        epss_scores = np.array([
            test_metadata[i]["epss"]
            for i in epss_indices
        ])

        ranking_results.append(
            calculate_ranking_metrics(
                epss_y,
                epss_scores,
                "EPSS",
            )
        )

    else:
        print("Warning: No EPSS values available in the test dataset.")

    ranking_fields = [
        "method",
        "samples",
        "positive_samples",
        "roc_auc",
        "pr_auc",
        "top_1_percent_k",
        "top_1_percent_positives",
        "precision_at_1_percent",
        "recall_at_1_percent",
        "top_5_percent_k",
        "top_5_percent_positives",
        "precision_at_5_percent",
        "recall_at_5_percent",
        "top_10_percent_k",
        "top_10_percent_positives",
        "precision_at_10_percent",
        "recall_at_10_percent",
    ]

    write_csv(
        os.path.join(RESULTS_DIR, "ranking_comparison.csv"),
        ranking_results,
        ranking_fields,
    )

    for result in ranking_results:
        print(
            f"{result['method']}: "
            f"PR-AUC={result['pr_auc']}, "
            f"P@1%={result['precision_at_1_percent']}, "
            f"R@1%={result['recall_at_1_percent']}"
        )

    # --------------------------------------------------------
    # SAVE INDIVIDUAL TEST RANKINGS
    # --------------------------------------------------------

    score_rows = []

    order = np.argsort(-ml_scores)

    ranks = np.empty(len(order), dtype=int)
    ranks[order] = np.arange(1, len(order) + 1)

    for i, item in enumerate(test_metadata):

        score_rows.append({
            "cve_id": item["cve_id"],
            "known_exploitation": int(y_test[i]),
            "ml_risk_score": round(float(ml_scores[i]), 8),
            "ml_rank": int(ranks[i]),
            "cvss_base_score": (
                "" if np.isnan(item["cvss_base_score"])
                else item["cvss_base_score"]
            ),
            "epss": (
                "" if np.isnan(item["epss"])
                else item["epss"]
            ),
        })

    score_rows.sort(key=lambda row: row["ml_rank"])

    write_csv(
        os.path.join(RESULTS_DIR, "test_ranking_scores.csv"),
        score_rows,
        [
            "cve_id",
            "known_exploitation",
            "ml_risk_score",
            "ml_rank",
            "cvss_base_score",
            "epss",
        ],
    )

    # --------------------------------------------------------
    # SAVE EXPERIMENT METADATA
    # --------------------------------------------------------

    metadata = {
        "experiment_date_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "selected_model": best_model_name,

        "selection_metric": "Mean 5-fold cross-validation PR-AUC",

        "features": FEATURES,

        "target": TARGET,

        "training_samples": len(y_train),

        "test_samples": len(y_test),

        "training_positives": int(y_train.sum()),

        "test_positives": int(y_test.sum()),

        "cv_folds": 5,

        "random_state": 42,

        "cv_results": cv_results,

        "final_test_result": test_result,

        "ranking_methods": [
            result["method"] for result in ranking_results
        ],

        "important_note": (
            "The held-out test set was not used for model selection. "
            "EPSS is an external benchmark and missing EPSS values "
            "were excluded from EPSS ranking evaluation."
        ),
    }

    with open(
        os.path.join(RESULTS_DIR, "final_evaluation_metadata.json"),
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(metadata, file, indent=4)

    print("\n[6/6] Evaluation completed successfully.")

    print("\nGenerated files:")
    print("1. cv_model_selection.csv")
    print("2. final_test_results.csv")
    print("3. ranking_comparison.csv")
    print("4. test_ranking_scores.csv")
    print("5. final_evaluation_metadata.json")
    print("6. models/final_ml_model.joblib")

    print("\n========================================")
    print("  EVALUATION FINISHED")
    print("========================================")


if __name__ == "__main__":
    main()
