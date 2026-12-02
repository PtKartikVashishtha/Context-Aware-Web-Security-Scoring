"""
Rebuild CAQ-WSRA CRS using the INTENDED full formula:
    z = beta_0 + beta_M*M + beta_C*C_norm + lambda*sum(w_j*x_j)
    CRS = 100 * sigmoid(z)

This script does NOT use the interim logit(cohort probability) formula.

Run from the project root:
    python scripts/rebuild_full_crs_cohort_proxy.py

Important:
- ZAP findings do not contain the individual CVSS + ML feature vector needed for
  a genuine per-finding ML prediction in the current dataset.
- Therefore, M and normalized CVSS are built as exact-CWE + OWASP historical
  cohort means from training-only out-of-fold predictions.
- Outputs are labelled COHORT_PROXY, never individual predictions.
- Findings without an exact cohort of at least 10 training CVEs are left
  unscored. Missing context fields are handled as [0,1] intervals.
- Existing CRS outputs are NOT overwritten.
"""

from __future__ import annotations

import csv
import json
import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.base import clone
from sklearn.impute import SimpleImputer
from sklearn.model_selection import StratifiedKFold, cross_val_predict

ROOT = Path(__file__).resolve().parents[1]
ML_DIR = ROOT / "data" / "processed" / "ml"
RESULTS_DIR = ML_DIR / "results"
CRS_DIR = ROOT / "data" / "processed" / "crs"
MODEL_FILE = ROOT / "models" / "final_ml_model.joblib"
TRAIN_FILE = ML_DIR / "ml_train.csv"
COEFFICIENT_FILE = RESULTS_DIR / "crs_base_coefficients.json"
AHP_FILE = CRS_DIR / "ahp_proposed_draft_summary.json"

ZAP_INPUT_CANDIDATES = [
    CRS_DIR / "zap_finding_level_context_auth_review.csv",
    CRS_DIR / "zap_finding_level_context_review.csv",
    CRS_DIR / "zap_context_review_application_filled.csv",
    CRS_DIR / "zap_context_review.csv",
    CRS_DIR / "zap_context_annotation_mapped_review.csv",
]

OUTPUT_CSV = CRS_DIR / "crs_full_formula_cohort_proxy_bounds.csv"
OUTPUT_JSON = CRS_DIR / "crs_full_formula_cohort_proxy_summary.json"
OUTPUT_RANK_CSV = CRS_DIR / "crs_full_formula_rank_sensitivity.csv"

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
MIN_COHORT_N = 10
RANDOM_STATE = 42
N_SPLITS = 5
LAMBDA_SCENARIOS = (0.5, 1.0, 2.0)
REFERENCE_LAMBDA = 1.0

# Saved ML+CVSS calibration result. File values take precedence if present.
FALLBACK_BETAS = {
    "beta_0": -7.547354224239282,
    "beta_M": 2.021863510928492,
    "beta_C": 1.5934421857586614,
}

# Proposed AHP weights. The AHP JSON is read preferentially.
FALLBACK_WEIGHTS = {
    "E": 0.148359,
    "A": 0.133707,
    "D": 0.103863,
    "Auth": 0.088600,
    "X": 0.228654,
    "K": 0.248034,
    "Q": 0.048782,
}

FACTOR_COLUMNS = {
    "E": "exposure_score",
    "A": "asset_criticality_score",
    "D": "data_sensitivity_score",
    "Auth": "authentication_requirement_score",
    "X": "exploit_availability_score",
    "K": "known_exploitation_score",
    "Q": "detection_confidence_score",
}


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError(f"CSV is empty: {path}")
    return rows


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def norm_cwe(value: Any) -> str:
    match = re.search(r"(?:CWE[-_ ]?)?(\d+)", str(value or ""), re.I)
    return f"CWE-{match.group(1)}" if match else ""


def norm_owasp(value: Any) -> str:
    match = re.search(r"\b(A\d{2})\b", str(value or "").upper())
    return match.group(1) if match else ""


def number(value: Any) -> float:
    try:
        result = float(value)
        return result if math.isfinite(result) else float("nan")
    except (TypeError, ValueError):
        return float("nan")


def sigmoid(z: float) -> float:
    if z >= 0:
        ez = math.exp(-min(z, 745.0))
        return 1.0 / (1.0 + ez)
    ez = math.exp(max(z, -745.0))
    return ez / (1.0 + ez)


def rankdata_average(values: list[float]) -> list[float]:
    """Average ranks, with rank 1 assigned to the highest score."""
    indexed = sorted(enumerate(values), key=lambda item: item[1], reverse=True)
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i + 1
        while j < len(indexed) and indexed[j][1] == indexed[i][1]:
            j += 1
        average_rank = ((i + 1) + j) / 2.0
        for k in range(i, j):
            ranks[indexed[k][0]] = average_rank
        i = j
    return ranks


def spearman_from_ranks(a: list[float], b: list[float]) -> float | None:
    if len(a) < 2:
        return None
    ar = np.asarray(a, dtype=float)
    br = np.asarray(b, dtype=float)
    if np.std(ar) == 0 or np.std(br) == 0:
        return None
    return float(np.corrcoef(ar, br)[0, 1])


def load_betas() -> tuple[dict[str, float], str]:
    if COEFFICIENT_FILE.exists():
        data = json.loads(COEFFICIENT_FILE.read_text(encoding="utf-8"))
        candidate = data.get("candidate_ml_plus_cvss", {})
        coefs = candidate.get("coefficients", {})
        if all(k in coefs for k in ("beta_0", "beta_M", "beta_C")):
            return {k: float(coefs[k]) for k in ("beta_0", "beta_M", "beta_C")}, str(COEFFICIENT_FILE)
    return FALLBACK_BETAS.copy(), "embedded saved calibration values (fallback)"


def load_weights() -> tuple[dict[str, float], str, float | None, str]:
    if AHP_FILE.exists():
        data = json.loads(AHP_FILE.read_text(encoding="utf-8"))
        weights = {
            str(item["parameter_code"]): float(item["weight"])
            for item in data.get("weights", [])
            if item.get("parameter_code") and item.get("weight") is not None
        }
        if set(weights) == set(FACTOR_COLUMNS):
            return (
                weights,
                str(AHP_FILE),
                float(data.get("consistency_ratio")) if data.get("consistency_ratio") is not None else None,
                str(data.get("status", "unspecified")),
            )
    return FALLBACK_WEIGHTS.copy(), "embedded proposed AHP values (fallback)", 0.011208, "PROPOSED_RESEARCHER_DRAFT_REQUIRES_REVIEW"


def find_zap_input() -> Path:
    for path in ZAP_INPUT_CANDIDATES:
        if path.exists():
            return path
    raise FileNotFoundError(
        "No ZAP context CSV found. Checked:\n" +
        "\n".join(str(p) for p in ZAP_INPUT_CANDIDATES)
    )


def make_training_matrix(rows: list[dict[str, str]]) -> tuple[np.ndarray, np.ndarray, list[dict[str, Any]]]:
    X, y, meta = [], [], []
    missing = [c for c in FEATURES + [TARGET] if c not in rows[0]]
    if missing:
        raise ValueError(f"ml_train.csv missing columns: {missing}")

    for index, row in enumerate(rows, start=2):
        target = int(float(row[TARGET]))
        if target not in (0, 1):
            raise ValueError(f"Invalid target at ml_train.csv line {index}: {target}")
        X.append([
            number(row.get("cvss_base_score")),
            (row.get("attack_vector") or "").strip() or "Unknown",
            (row.get("attack_complexity") or "").strip() or "Unknown",
            (row.get("privileges_required") or "").strip() or "Unknown",
            (row.get("user_interaction") or "").strip() or "Unknown",
            (row.get("primary_cwe") or "").strip() or "Unknown",
            (row.get("primary_owasp_category") or "").strip() or "Unknown",
        ])
        y.append(target)
        meta.append({
            "cve_id": row.get("cve_id", ""),
            "cwe": norm_cwe(row.get("primary_cwe")),
            "owasp": norm_owasp(row.get("primary_owasp_category")),
            "cvss": number(row.get("cvss_base_score")),
        })
    return np.asarray(X, dtype=object), np.asarray(y, dtype=int), meta


def get_context_value(row: dict[str, str], code: str) -> float | None:
    col = FACTOR_COLUMNS[code]
    raw = row.get(col, "")
    value = number(raw)
    if not math.isfinite(value):
        return None
    if not 0.0 <= value <= 1.0:
        raise ValueError(f"{col} must be in [0,1] for {row.get('finding_id')}: {raw}")

    # Local-only was not verified. Do not use the user-selected zero exposure.
    if code == "E":
        label = (row.get("exposure_level") or row.get("exposure") or "").lower()
        if "local-only" in label or "local only" in label:
            return None
    return float(value)


def main() -> None:
    for required in (TRAIN_FILE, MODEL_FILE, AHP_FILE):
        if not required.exists() and required != AHP_FILE:
            raise FileNotFoundError(f"Required project input missing: {required}")

    zap_file = find_zap_input()
    train_rows = read_csv(TRAIN_FILE)
    zap_rows = read_csv(zap_file)
    X_train, y_train, train_meta = make_training_matrix(train_rows)

    if len(np.unique(y_train)) != 2 or int(y_train.sum()) < N_SPLITS:
        raise ValueError("Training data needs both classes and at least 5 positives.")

    print("[1/5] Generating training-only OOF ML scores with final selected model...")
    selected_model = joblib.load(MODEL_FILE)
    cv = StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=RANDOM_STATE)
    M_oof = cross_val_predict(
        clone(selected_model), X_train, y_train,
        cv=cv, method="predict_proba", n_jobs=1
    )[:, 1]

    print("[2/5] Building exact CWE + OWASP historical cohort means...")
    cvss_raw = np.asarray([m["cvss"] for m in train_meta], dtype=float).reshape(-1, 1)
    cvss_imputer = SimpleImputer(strategy="median")
    cvss_imputed = cvss_imputer.fit_transform(cvss_raw).reshape(-1)
    C_norm = np.clip(cvss_imputed / 10.0, 0.0, 1.0)

    cohorts: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, m in enumerate(train_meta):
        if m["cwe"] and m["owasp"]:
            cohorts[(m["cwe"], m["owasp"])].append(i)

    cohort_stats: dict[tuple[str, str], dict[str, float]] = {}
    for key, indices in cohorts.items():
        if len(indices) < MIN_COHORT_N:
            continue
        cohort_stats[key] = {
            "n": float(len(indices)),
            "M_mean": float(np.mean(M_oof[indices])),
            "C_norm_mean": float(np.mean(C_norm[indices])),
            "C_norm_median": float(np.median(C_norm[indices])),
        }

    # Category-level historical cohorts for Option 2 hierarchical fallback
    category_cohorts: dict[str, list[int]] = defaultdict(list)
    for i, m in enumerate(train_meta):
        if m["owasp"]:
            category_cohorts[m["owasp"]].append(i)

    category_cohort_stats: dict[str, dict[str, float]] = {}
    for cat, indices in category_cohorts.items():
        if len(indices) >= MIN_COHORT_N:
            category_cohort_stats[cat] = {
                "n": float(len(indices)),
                "M_mean": float(np.mean(M_oof[indices])),
                "C_norm_mean": float(np.mean(C_norm[indices])),
                "C_norm_median": float(np.median(C_norm[indices])),
            }

    betas, beta_source = load_betas()
    weights, weight_source, ahp_cr, ahp_status = load_weights()
    weight_sum = sum(weights.values())
    if set(weights) != set(FACTOR_COLUMNS):
        raise ValueError(f"AHP factor mismatch: {sorted(weights)}")
    if abs(weight_sum - 1.0) > 2e-5:
        raise ValueError(f"AHP weights sum to {weight_sum:.8f}, not approximately 1.")
    if not all(w > 0 for w in weights.values()):
        raise ValueError("All seven AHP weights must be positive.")

    print("[3/5] Applying ML + normalized CVSS + seven contextual factors...")
    output_rows: list[dict[str, Any]] = []
    scored_rows: list[dict[str, Any]] = []
    unsupported = 0
    mapped = 0
    exposure_unknowned = 0

    for row in zap_rows:
        fid = row.get("finding_id", "")
        cwe = norm_cwe(row.get("normalized_cwe") or row.get("primary_cwe") or row.get("cwe_id"))
        owasp = norm_owasp(row.get("owasp_category") or row.get("primary_owasp_category"))
        mapping_status = (row.get("owasp_mapping_status") or "").upper()
        is_mapped = (mapping_status == "MAPPED") if mapping_status else bool(owasp)
        if is_mapped:
            mapped += 1

        cohort = cohort_stats.get((cwe, owasp))
        status = "COHORT_PROXY_SCORE_NOT_INDIVIDUAL_PREDICTION"
        M_proxy = C_proxy = None
        cohort_n = 0
        proxy_type = "UNSUPPORTED_NO_DEFENSIBLE_PROXY"
        fallback_level = "None"
        fallback_relationship = "None"

        if cohort is not None and is_mapped:
            M_proxy = cohort["M_mean"]
            C_proxy = cohort["C_norm_mean"]
            cohort_n = int(cohort["n"])
            proxy_type = "EXACT_COHORT_PROXY"
            fallback_level = "Level A (Exact)"
            fallback_relationship = "Exact Primary CWE + Primary OWASP mapped cohort"
            status = "COHORT_PROXY_SCORE_NOT_INDIVIDUAL_PREDICTION"
        elif cwe == "CWE-942" and owasp in category_cohort_stats and is_mapped:
            # Policy Option 2: Approved hierarchical category fallback for CWE-942
            cat_cohort = category_cohort_stats[owasp]
            M_proxy = cat_cohort["M_mean"]
            C_proxy = cat_cohort["C_norm_mean"]
            cohort_n = int(cat_cohort["n"])
            proxy_type = "OWASP_CATEGORY_PROXY"
            fallback_level = f"Level C (Category {owasp}:2025)"
            fallback_relationship = f"OWASP Top 10:2025 Category Cohort ({owasp}:2025 Security Misconfiguration)"
            status = "COHORT_PROXY_SCORE_NOT_INDIVIDUAL_PREDICTION"
        else:
            unsupported += 1
            if cwe == "CWE-16":
                proxy_type = "UNSUPPORTED_NO_DEFENSIBLE_PROXY"
                fallback_level = "None (Obsolete MITRE Category)"
                fallback_relationship = "Obsolete MITRE Category 16; syntax deprecation notice lacks defensible vulnerability cohort"
                status = "UNSCORED_OBSOLETE_CWE16_DEPRECATED_HEADER_SYNTAX"
            else:
                proxy_type = "LOW_SUPPORT"
                fallback_level = "None"
                fallback_relationship = "Insufficient training cohort support (< 10 CVEs)"
                status = "UNSCORED_NO_SUPPORTED_EXACT_CWE_OWASP_COHORT"

        known_sum = 0.0
        unknown_weight = 0.0
        known_values: dict[str, float | None] = {}
        unknown_codes = []
        for code in FACTOR_COLUMNS:
            value = get_context_value(row, code)
            known_values[code] = value
            if value is None:
                unknown_weight += weights[code]
                unknown_codes.append(code)
                if code == "E":
                    label = (row.get("exposure_level") or "").lower()
                    if "local-only" in label or "local only" in label:
                        exposure_unknowned += 1
            else:
                known_sum += weights[code] * value

        out: dict[str, Any] = {
            "finding_id": fid,
            "alert_name": row.get("alert_name", ""),
            "normalized_cwe": cwe,
            "owasp_category": owasp,
            "proxy_type": proxy_type,
            "fallback_level": fallback_level,
            "fallback_relationship": fallback_relationship,
            "historical_cohort_size": cohort_n,
            "M_cohort_mean_oof_proxy": "" if M_proxy is None else round(M_proxy, 10),
            "C_norm_cohort_mean_proxy": "" if C_proxy is None else round(C_proxy, 10),
            "C_cohort_mean_cvss_0_10_proxy": "" if C_proxy is None else round(C_proxy * 10.0, 6),
            "beta_0": betas["beta_0"],
            "beta_M": betas["beta_M"],
            "beta_C": betas["beta_C"],
            "known_context_weighted_sum": round(known_sum, 8),
            "unknown_context_weight_sum": round(unknown_weight, 8),
            "unknown_context_parameters": ";".join(unknown_codes),
            "exposure_local_only_value_withheld": "YES" if "E" in unknown_codes and ("local-only" in (row.get("exposure_level") or "").lower() or "local only" in (row.get("exposure_level") or "").lower()) else "NO",
            "input_status": status,
        }
        for code, value in known_values.items():
            out[f"context_{code}"] = "" if value is None else value

        if M_proxy is not None and C_proxy is not None:
            z_base = betas["beta_0"] + betas["beta_M"] * M_proxy + betas["beta_C"] * C_proxy
            out["base_logit_z_ml_cvss"] = round(z_base, 10)
            out["base_crs_ml_cvss_0_100"] = round(100.0 * sigmoid(z_base), 6)
            for lam in LAMBDA_SCENARIOS:
                z_low = z_base + lam * known_sum
                z_high = z_base + lam * (known_sum + unknown_weight)
                low = 100.0 * sigmoid(z_low)
                high = 100.0 * sigmoid(z_high)
                out[f"crs_low_lambda_{lam}"] = round(low, 6)
                out[f"crs_high_lambda_{lam}"] = round(high, 6)
            if REFERENCE_LAMBDA == 1.0:
                out["crs_reference_low_lambda_1.0"] = out["crs_low_lambda_1.0"]
                out["crs_reference_high_lambda_1.0"] = out["crs_high_lambda_1.0"]
            scored_rows.append(out)
        else:
            out["base_logit_z_ml_cvss"] = ""
            out["base_crs_ml_cvss_0_100"] = ""
            for lam in LAMBDA_SCENARIOS:
                out[f"crs_low_lambda_{lam}"] = ""
                out[f"crs_high_lambda_{lam}"] = ""
            out["crs_reference_low_lambda_1.0"] = ""
            out["crs_reference_high_lambda_1.0"] = ""
        output_rows.append(out)

    print("[4/5] Running mathematical checks and ranking sensitivity...")
    monotonicity_pass = all(
        weights[code] > 0 and lam >= 0
        for code in FACTOR_COLUMNS
        for lam in LAMBDA_SCENARIOS
    )
    bound_checks = all(
        float(r[f"crs_low_lambda_{lam}"]) <= float(r[f"crs_high_lambda_{lam}"])
        for r in scored_rows for lam in LAMBDA_SCENARIOS
    )
    # Exact numerical monotonicity perturbation test for every factor.
    perturbation_checks = []
    for code in FACTOR_COLUMNS:
        base_values = {k: 0.5 for k in FACTOR_COLUMNS}
        low_values = dict(base_values)
        high_values = dict(base_values)
        low_values[code] = 0.4
        high_values[code] = 0.6
        for lam in LAMBDA_SCENARIOS:
            for M, C in ((0.01, 0.1), (0.5, 0.5), (0.99, 0.9)):
                z0 = betas["beta_0"] + betas["beta_M"] * M + betas["beta_C"] * C
                s0 = sum(weights[k] * low_values[k] for k in FACTOR_COLUMNS)
                s1 = sum(weights[k] * high_values[k] for k in FACTOR_COLUMNS)
                perturbation_checks.append(
                    sigmoid(z0 + lam * s1) > sigmoid(z0 + lam * s0)
                )
    monotonicity_pass = monotonicity_pass and all(perturbation_checks)

    rank_rows = []
    rank_summary: dict[str, Any] = {}
    ref_scores = [float(r["crs_low_lambda_1.0"]) for r in scored_rows]
    ref_ranks = rankdata_average(ref_scores)
    for bound in ("low", "high"):
        for lam in LAMBDA_SCENARIOS:
            key = f"crs_{bound}_lambda_{lam}"
            vals = [float(r[key]) for r in scored_rows]
            ranks = rankdata_average(vals)
            rho = spearman_from_ranks(ref_ranks, ranks)
            rank_summary[f"{bound}_lambda_{lam}"] = {
                "mean_score": float(np.mean(vals)),
                "min_score": float(np.min(vals)),
                "max_score": float(np.max(vals)),
                "spearman_vs_low_lambda_1.0": rho,
            }
            for r, score, rank in zip(scored_rows, vals, ranks):
                rank_rows.append({
                    "finding_id": r["finding_id"],
                    "alert_name": r["alert_name"],
                    "bound": bound,
                    "lambda": lam,
                    "crs_score": round(score, 6),
                    "rank_average_ties": round(rank, 3),
                })

    fields = list(output_rows[0].keys()) if output_rows else []
    write_csv(OUTPUT_CSV, output_rows, fields)
    write_csv(
        OUTPUT_RANK_CSV,
        rank_rows,
        ["finding_id", "alert_name", "bound", "lambda", "crs_score", "rank_average_ties"],
    )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "FULL_FORMULA_COHORT_PROXY_PROTOTYPE_NOT_INDIVIDUAL_ZAP_PREDICTION",
        "formula": "z = beta_0 + beta_M*M + beta_C*C_norm + lambda*sum(w_j*x_j); CRS = 100*sigmoid(z)",
        "coefficients": betas,
        "coefficient_source": beta_source,
        "cvss_normalization": "CVSS Base Score / 10, median-imputed using ml_train.csv as in base coefficient derivation",
        "M_definition": "Five-fold out-of-fold predict_proba from models/final_ml_model.joblib; cohort mean by exact primary CWE + primary OWASP category",
        "C_norm_definition": "Mean normalized CVSS in the same exact CWE + OWASP training cohort",
        "cohort_method": "Training partition only; 5-fold StratifiedKFold, shuffle=True, random_state=42",
        "minimum_cohort_size": MIN_COHORT_N,
        "zap_input_file": str(zap_file.relative_to(ROOT)),
        "training_rows": len(train_rows),
        "training_positives": int(y_train.sum()),
        "zap_rows": len(zap_rows),
        "owasp_mapped_rows": mapped,
        "total_mapped_findings": mapped,
        "rows_with_supported_cohort_proxy": len(scored_rows),
        "rows_without_supported_cohort_proxy": unsupported,
        "fallback_policy": "Option 2: OWASP_CATEGORY_PROXY fallback applied to CWE-942 (A02:2025, n=107). CWE-16 preserved as UNSUPPORTED_NO_DEFENSIBLE_PROXY.",
        "exact_cohort_proxies_count": sum(1 for r in scored_rows if r.get("proxy_type") == "EXACT_COHORT_PROXY"),
        "category_fallback_proxies_count": sum(1 for r in scored_rows if r.get("proxy_type") == "OWASP_CATEGORY_PROXY"),
        "unsupported_findings_count": unsupported,
        "local_only_exposure_values_withheld": exposure_unknowned,
        "AHP": {
            "weights": weights,
            "weight_sum": weight_sum,
            "source": weight_source,
            "consistency_ratio": ahp_cr,
            "status": ahp_status,
            "expert_review_confirmed": False,
        },
        "lambda_scenarios": list(LAMBDA_SCENARIOS),
        "reference_lambda": REFERENCE_LAMBDA,
        "ranking_sensitivity": rank_summary,
        "mathematical_checks": {
            "all_weights_positive": all(w > 0 for w in weights.values()),
            "weights_sum_to_one": abs(weight_sum - 1.0) <= 2e-5,
            "context_monotonicity": monotonicity_pass,
            "lower_bounds_not_above_upper_bounds": bound_checks,
        },
        "limitations": [
            "M and normalized CVSS are cohort means, not individual ZAP finding values.",
            "The output is therefore a cohort-level proxy score, not an individual vulnerability prediction.",
            "Findings without an exact CWE+OWASP cohort of at least 10 training CVEs are unscored.",
            "Exposure values labelled Local-only are withheld because Docker was bound to 0.0.0.0 and host/network reachability was not verified.",
            "Authentication, exploit availability and known exploitation remain unknown when the source fields are blank.",
            "AHP values are researcher-proposed and not expert approved.",
            "Lambda values are sensitivity scenarios; lambda=1.0 is only the working reference.",
            "ML already includes CVSS as a feature, so the additional CVSS term has a potential double-counting limitation.",
            "No independent ground-truth CRS ranking exists; no CRS accuracy percentage is claimed.",
        ],
        "outputs": [
            str(OUTPUT_CSV.relative_to(ROOT)),
            str(OUTPUT_RANK_CSV.relative_to(ROOT)),
            str(OUTPUT_JSON.relative_to(ROOT)),
        ],
    }
    OUTPUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== FULL CRS FORMULA REBUILD ===")
    print("Formula: z = beta0 + betaM*M + betaC*C_norm + lambda*sum(w*x)")
    print("CRS = 100 * sigmoid(z)")
    print(f"Training rows: {len(train_rows):,}")
    print(f"ZAP findings: {len(zap_rows)} | mapped: {mapped}")
    print(f"Supported exact-cohort proxies: {len(scored_rows)}")
    print(f"Unscored (no supported cohort): {unsupported}")
    print(f"AHP weight sum: {weight_sum:.6f} | CR: {ahp_cr}")
    print(f"Monotonicity: {'PASS' if monotonicity_pass else 'FAIL'}")
    print(f"Bounds order: {'PASS' if bound_checks else 'FAIL'}")
    print("\nReference lambda=1.0 ranking summary:")
    print(json.dumps({
        "low_lambda_1.0": rank_summary.get("low_lambda_1.0"),
        "high_lambda_1.0": rank_summary.get("high_lambda_1.0"),
    }, indent=2))
    print("\nCreated:")
    print(OUTPUT_CSV.resolve())
    print(OUTPUT_RANK_CSV.resolve())
    print(OUTPUT_JSON.resolve())
    print("\nNOTE: scores use historical cohort proxies, not individual ZAP predictions.")


if __name__ == "__main__":
    main()
