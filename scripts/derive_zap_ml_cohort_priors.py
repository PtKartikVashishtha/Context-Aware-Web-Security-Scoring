"""
Create cohort-level ML priors for ZAP findings using historical CVE records.

Run from the project root:
    python scripts/derive_zap_ml_cohort_priors.py

Method:
- Generate 5-fold out-of-fold predictions on ml_train.csv using the selected
  Logistic Regression pipeline and the same seven model features.
- Aggregate raw ML scores by exact (primary CWE, primary OWASP category).
- Match each ZAP finding to that historical cohort.
- Apply the previously derived ML-only calibration coefficients.
- Mark small cohorts as LOW_SUPPORT; do not use them as reliable numeric priors.

IMPORTANT:
This produces a HISTORICAL COHORT-LEVEL PROXY, not an individual prediction
for a ZAP finding. Missing CVSS / attack-vector features are never invented.
The result is not the final contextual CRS.
"""

import csv
import json
import math
import re
from collections import defaultdict, Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

ROOT = Path(__file__).resolve().parents[1]

TRAIN_FILE = ROOT / "data" / "processed" / "ml" / "ml_train.csv"
ZAP_CANDIDATES = [
    ROOT / "data" / "processed" / "crs" / "zap_context_annotation_mapped_review.csv",
    ROOT / "data" / "processed" / "zap_context_annotation_mapped_review.csv",
    ROOT / "data" / "processed" / "crs" / "zap_context_annotation_template.csv",
    ROOT / "data" / "processed" / "zap_findings_unique_owasp_2025.csv",
]

OUTPUT_DIR = ROOT / "data" / "processed" / "crs"
OOF_OUTPUT = OUTPUT_DIR / "ml_train_oof_scores_for_zap.csv"
COHORT_OUTPUT = OUTPUT_DIR / "ml_cohort_summary_by_cwe_owasp.csv"
FINDING_OUTPUT = OUTPUT_DIR / "zap_ml_cohort_prior_by_finding.csv"
METADATA_OUTPUT = OUTPUT_DIR / "zap_ml_cohort_prior_metadata.json"

FEATURES = [
    "cvss_base_score",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "primary_cwe",
    "primary_owasp_category",
]
TARGET = "known_exploitation"

# Derived previously from the training partition's OOF ML-only calibrator.
# This is used because an individual ZAP CVSS score is not available.
BETA_0 = -6.545284361957763
BETA_M = 2.489214827140836

# A cohort with fewer than this many historical CVEs is marked low-support.
MIN_COHORT_N = 10


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def to_float(value):
    try:
        if value is None or str(value).strip() == "":
            return np.nan
        result = float(value)
        return result if np.isfinite(result) else np.nan
    except (ValueError, TypeError):
        return np.nan


def text_value(value):
    if value is None or str(value).strip() == "":
        return "Unknown"
    return str(value).strip()


def normalize_cwe(value):
    if not value:
        return ""
    match = re.search(r"(?:CWE-)?(\d+)", str(value), re.IGNORECASE)
    return f"CWE-{match.group(1)}" if match else ""


def normalize_owasp(value):
    if not value:
        return ""
    match = re.search(r"(A\d{2})", str(value).strip().upper())
    return match.group(1) if match else ""


def find_zap_file():
    for path in ZAP_CANDIDATES:
        if path.exists():
            return path
    searched = "\n".join(str(p) for p in ZAP_CANDIDATES)
    raise FileNotFoundError("Could not find ZAP annotation CSV. Searched:\n" + searched)


def make_pipeline():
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
    classifier = LogisticRegression(
        class_weight="balanced",
        max_iter=3000,
        solver="liblinear",
        random_state=42,
    )
    return Pipeline([
        ("preprocessing", preprocessing),
        ("classifier", classifier),
    ])


def sigmoid(z):
    # Numerically stable sigmoid.
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    exp_z = math.exp(z)
    return exp_z / (1.0 + exp_z)


def main():
    if not TRAIN_FILE.exists():
        raise FileNotFoundError(f"Training file not found: {TRAIN_FILE}")

    zap_file = find_zap_file()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading training and ZAP data...")
    train_rows = read_csv(TRAIN_FILE)
    zap_rows = read_csv(zap_file)

    if not train_rows:
        raise ValueError("ml_train.csv is empty.")

    missing_cols = [c for c in FEATURES + [TARGET] if c not in train_rows[0]]
    if missing_cols:
        raise ValueError(f"Missing training columns: {missing_cols}")

    X_rows, y_values, train_meta = [], [], []
    for row in train_rows:
        X_rows.append([
            to_float(row.get("cvss_base_score")),
            text_value(row.get("attack_vector")),
            text_value(row.get("attack_complexity")),
            text_value(row.get("privileges_required")),
            text_value(row.get("user_interaction")),
            text_value(row.get("primary_cwe")),
            text_value(row.get("primary_owasp_category")),
        ])
        y_values.append(int(float(row[TARGET])))
        train_meta.append({
            "cve_id": row.get("cve_id", ""),
            "primary_cwe": normalize_cwe(row.get("primary_cwe", "")),
            "primary_owasp_category": normalize_owasp(
                row.get("primary_owasp_category", "")
            ),
        })

    X = np.asarray(X_rows, dtype=object)
    y = np.asarray(y_values, dtype=int)

    if len(np.unique(y)) != 2:
        raise ValueError("Training set must contain both target classes.")

    positives = int(y.sum())
    if positives < 5:
        raise ValueError("Not enough positive cases for 5-fold stratified OOF predictions.")

    print(f"Training rows: {len(y):,}")
    print(f"Training positives: {positives}")
    print("Generating 5-fold out-of-fold ML predictions...")

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    pipeline = make_pipeline()
    oof_scores = cross_val_predict(
        pipeline,
        X,
        y,
        cv=cv,
        method="predict_proba",
        n_jobs=1,
    )[:, 1]

    # Persist CVE-level OOF values so the cohort calculation is auditable.
    oof_rows = []
    cohorts = defaultdict(list)

    for i, meta in enumerate(train_meta):
        pair = (meta["primary_cwe"], meta["primary_owasp_category"])
        score = float(oof_scores[i])
        oof_rows.append({
            "cve_id": meta["cve_id"],
            "primary_cwe": meta["primary_cwe"],
            "primary_owasp_category": meta["primary_owasp_category"],
            "known_exploitation": int(y[i]),
            "oof_raw_ml_score": round(score, 10),
        })
        calibrated_score = 100.0 * sigmoid(BETA_0 + BETA_M * score)
        if pair[0] and pair[1]:
            cohorts[pair].append({
                "score": score,
                "calibrated_score": calibrated_score,
                "target": int(y[i]),
            })

    with OOF_OUTPUT.open("w", encoding="utf-8", newline="") as f:
        fields = [
            "cve_id", "primary_cwe", "primary_owasp_category",
            "known_exploitation", "oof_raw_ml_score",
        ]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(oof_rows)

    # Calculate cohort statistics.
    cohort_stats = {}
    cohort_rows = []

    for (cwe, owasp), items in sorted(cohorts.items()):
        scores = np.asarray([x["score"] for x in items], dtype=float)
        calibrated_scores = np.asarray(
            [x["calibrated_score"] for x in items], dtype=float
        )
        labels = np.asarray([x["target"] for x in items], dtype=int)
        n = len(items)
        mean_score = float(np.mean(scores))
        median_score = float(np.median(scores))
        p75_score = float(np.percentile(scores, 75))
        # Aggregate calibrated per-CVE OOF scores, rather than calibrating
        # the cohort mean; sigmoid is nonlinear.
        calibrated = float(np.mean(calibrated_scores))
        status = "SUPPORTED" if n >= MIN_COHORT_N else "LOW_SUPPORT"

        stats = {
            "cve_count": n,
            "known_exploited_count": int(labels.sum()),
            "known_exploitation_rate": float(labels.mean()),
            "mean_raw_ml_score": mean_score,
            "median_raw_ml_score": median_score,
            "p75_raw_ml_score": p75_score,
            "mean_calibrated_base_score": calibrated,
            "median_calibrated_base_score": float(np.median(calibrated_scores)),
            "p75_calibrated_base_score": float(np.percentile(calibrated_scores, 75)),
            "calibrated_cohort_base_score": calibrated,
            "support_status": status,
        }
        cohort_stats[(cwe, owasp)] = stats

        cohort_rows.append({
            "primary_cwe": cwe,
            "primary_owasp_category": owasp,
            "cve_count": n,
            "known_exploited_count": int(labels.sum()),
            "known_exploitation_rate": round(float(labels.mean()), 8),
            "mean_raw_ml_score": round(mean_score, 10),
            "median_raw_ml_score": round(median_score, 10),
            "p75_raw_ml_score": round(p75_score, 10),
            "mean_calibrated_base_score_0_100": round(calibrated, 6),
            "median_calibrated_base_score_0_100": round(
                float(np.median(calibrated_scores)), 6
            ),
            "p75_calibrated_base_score_0_100": round(
                float(np.percentile(calibrated_scores, 75)), 6
            ),
            "calibrated_cohort_base_score_0_100": round(calibrated, 6),
            "support_status": status,
        })

    with COHORT_OUTPUT.open("w", encoding="utf-8", newline="") as f:
        fields = list(cohort_rows[0].keys()) if cohort_rows else [
            "primary_cwe", "primary_owasp_category", "cve_count",
            "known_exploited_count", "known_exploitation_rate",
            "mean_raw_ml_score", "median_raw_ml_score", "p75_raw_ml_score",
            "mean_calibrated_base_score_0_100",
            "median_calibrated_base_score_0_100",
            "p75_calibrated_base_score_0_100",
            "calibrated_cohort_base_score_0_100", "support_status",
        ]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(cohort_rows)

    # Attach cohort-level priors to ZAP rows. Never call these individual predictions.
    finding_rows = []
    finding_status_counts = Counter()

    for row in zap_rows:
        cwe = normalize_cwe(
            row.get("normalized_cwe")
            or row.get("cwe_id")
            or row.get("primary_cwe")
            or ""
        )
        owasp = normalize_owasp(
            row.get("owasp_category")
            or row.get("primary_owasp_category")
            or ""
        )
        finding_id = row.get("finding_id") or row.get("id") or ""
        alert_name = row.get("alert_name") or row.get("name") or ""

        stats = cohort_stats.get((cwe, owasp))
        if stats is None:
            status = "NO_EXACT_CWE_OWASP_COHORT"
            mean_ml = median_ml = p75_ml = cohort_crs = ""
            cohort_n = 0
            kev_count = ""
            kev_rate = ""
        else:
            cohort_n = stats["cve_count"]
            kev_count = stats["known_exploited_count"]
            kev_rate = round(stats["known_exploitation_rate"], 8)
            mean_ml = round(stats["mean_raw_ml_score"], 10)
            median_ml = round(stats["median_raw_ml_score"], 10)
            p75_ml = round(stats["p75_raw_ml_score"], 10)
            if stats["support_status"] == "SUPPORTED":
                status = "COHORT_PROXY_AVAILABLE_NOT_INDIVIDUAL_PREDICTION"
                cohort_crs = round(stats["calibrated_cohort_base_score"], 6)
            else:
                status = "LOW_SUPPORT_DO_NOT_USE_AS_RELIABLE_NUMERIC_PRIOR"
                cohort_crs = ""

        finding_status_counts[status] += 1
        finding_rows.append({
            "finding_id": finding_id,
            "alert_name": alert_name,
            "primary_cwe": cwe,
            "primary_owasp_category": owasp,
            "historical_cve_cohort_size": cohort_n,
            "cohort_known_exploited_count": kev_count,
            "cohort_known_exploitation_rate": kev_rate,
            "cohort_mean_raw_ml_score": mean_ml,
            "cohort_median_raw_ml_score": median_ml,
            "cohort_p75_raw_ml_score": p75_ml,
            "calibrated_cohort_base_score_0_100": cohort_crs,
            "cohort_status": status,
            "interpretation": (
                "Historical CWE+OWASP cohort proxy; shared by findings in the same cohort. "
                "Not an individual ZAP-finding prediction and not the final CRS."
            ),
        })

    with FINDING_OUTPUT.open("w", encoding="utf-8", newline="") as f:
        fields = list(finding_rows[0].keys()) if finding_rows else []
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(finding_rows)

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "training_file": str(TRAIN_FILE.relative_to(ROOT)),
        "zap_input_file": str(zap_file.relative_to(ROOT)),
        "training_rows": len(y),
        "training_positives": positives,
        "oof_method": "5-fold StratifiedKFold, shuffle=True, random_state=42",
        "features": FEATURES,
        "target": TARGET,
        "calibration": {
            "method": "Previously derived ML-only OOF logistic calibration",
            "beta_0": BETA_0,
            "beta_M": BETA_M,
            "formula": (
                "Apply 100 * sigmoid(beta_0 + beta_M * raw_oof_ml_score) "
                "to each historical CVE, then aggregate calibrated CVE scores "
                "within the exact CWE+OWASP cohort."
            ),
        },
        "cohort_matching": "Exact primary CWE + primary OWASP category",
        "minimum_supported_cohort_size": MIN_COHORT_N,
        "zap_findings": len(zap_rows),
        "historical_cohorts": len(cohort_stats),
        "finding_status_counts": dict(finding_status_counts),
        "outputs": [
            str(OOF_OUTPUT.relative_to(ROOT)),
            str(COHORT_OUTPUT.relative_to(ROOT)),
            str(FINDING_OUTPUT.relative_to(ROOT)),
        ],
        "limitations": [
            "A cohort mean is a historical group-level proxy, not an individual finding prediction.",
            "CWE and OWASP category matching does not establish that the ZAP finding is equivalent to every CVE in the cohort.",
            "Small cohorts are marked LOW_SUPPORT and receive no numeric base score.",
            "The class-weighted model score is used as an input to the previously derived calibration layer.",
            "CVSS and attack-vector fields are not fabricated for ZAP findings.",
            "This output is not the final contextual CRS; seven application-context parameters remain separate.",
        ],
    }

    with METADATA_OUTPUT.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    supported = sum(
        1 for r in finding_rows
        if r["cohort_status"] == "COHORT_PROXY_AVAILABLE_NOT_INDIVIDUAL_PREDICTION"
    )
    low = sum(1 for r in finding_rows if r["cohort_status"].startswith("LOW_SUPPORT"))
    no_cohort = sum(1 for r in finding_rows if r["cohort_status"] == "NO_EXACT_CWE_OWASP_COHORT")

    print("\n=== ZAP ML COHORT-PRIOR RESULTS ===")
    print(f"ZAP findings processed: {len(finding_rows)}")
    print(f"Findings with supported cohort proxy: {supported}")
    print(f"Findings with low-support cohort: {low}")
    print(f"Findings with no exact cohort: {no_cohort}")
    print(f"Historical CWE+OWASP cohorts: {len(cohort_stats)}")
    print("\nCreated:")
    print(f"  {OOF_OUTPUT}")
    print(f"  {COHORT_OUTPUT}")
    print(f"  {FINDING_OUTPUT}")
    print(f"  {METADATA_OUTPUT}")
    print("\nReminder: these are cohort-level proxies, not individual ZAP ML predictions.")


if __name__ == "__main__":
    main()
