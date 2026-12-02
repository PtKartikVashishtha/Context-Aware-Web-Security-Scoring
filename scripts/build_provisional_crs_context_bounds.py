"""
Build a provisional CRS scoring prototype with explicit uncertainty bounds.

Run from the CAQ-WSRA project root:
    python scripts/build_provisional_crs_context_bounds.py

Inputs:
    data/processed/crs/zap_finding_level_context_auth_review.csv
    data/processed/crs/ahp_proposed_draft_summary.json

Expected columns include:
    finding_id, owasp_mapping_status,
    exposure_score, asset_criticality_score, data_sensitivity_score,
    authentication_requirement_candidate_score,
    exploit_availability_score, known_exploitation_score,
    detection_confidence_score,
    historical_cohort_ml_base_proxy, historical_cohort_status

Outputs:
    data/processed/crs/provisional_crs_context_bounds.csv
    data/processed/crs/provisional_crs_context_bounds_summary.json

Formula:
    p_base = historical cohort-level calibrated ML prior, in [0, 1]
    z_base = logit(p_base)
    S_known = sum(w_j * x_j) over observed context inputs
    W_unknown = sum(w_j) over unknown inputs

    CRS_low  = 100 * sigmoid(z_base + lambda * S_known)
    CRS_high = 100 * sigmoid(z_base + lambda * (S_known + W_unknown))

This is an exploratory interval prototype. It is NOT the final validated CRS:
- ML prior is a CWE+OWASP cohort proxy, not an individual prediction.
- AHP weights are researcher-proposed and require supervisor/domain review.
- lambda values are sensitivity scenarios, not learned/calibrated coefficients.
- Exposure=0 is provisional and flagged for re-verification.
- Authentication candidate is based on unauthenticated resource retrieval,
  not proof that exploitation of the reported weakness needs no authentication.
- Unknown Exploit Availability / Known Exploitation remain intervals [0,1].
"""

import csv
import json
import math
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_CANDIDATES = [
    CRS_DIR / "zap_finding_level_context_auth_review.csv",
    CRS_DIR / "zap_finding_level_context_review.csv",
    CRS_DIR / "zap_context_review_application_filled.csv",
]
AHP_FILE = CRS_DIR / "ahp_proposed_draft_summary.json"

OUTPUT_CSV = CRS_DIR / "provisional_crs_context_bounds.csv"
OUTPUT_JSON = CRS_DIR / "provisional_crs_context_bounds_summary.json"

# Sensitivity scenarios only; not final fitted coefficients.
LAMBDA_SCENARIOS = [0.5, 1.0, 2.0]

# AHP factor names/codes used by the proposed draft.
FACTOR_TO_COLUMN = {
    "E": ("exposure_score", "exposure_level"),
    "A": ("asset_criticality_score", "asset_criticality"),
    "D": ("data_sensitivity_score", "data_sensitivity"),
    "Auth": (
        "authentication_requirement_candidate_score",
        "authentication_requirement_candidate",
    ),
    "X": ("exploit_availability_score", "exploit_availability"),
    "K": ("known_exploitation_score", "known_exploitation_status"),
    "Q": ("detection_confidence_score", "detection_confidence"),
}

SUPPORTED_COHORT_STATUS = "COHORT_PROXY_AVAILABLE_NOT_INDIVIDUAL_PREDICTION"


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader), list(reader.fieldnames)


def parse_score(value):
    if value is None or str(value).strip() == "":
        return None
    try:
        score = float(value)
    except (ValueError, TypeError):
        return None
    if not math.isfinite(score) or score < 0 or score > 1:
        return None
    return score


def sigmoid(z):
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def logit(p):
    # Avoid infinite logits for boundary values.
    eps = 1e-9
    p = min(max(p, eps), 1.0 - eps)
    return math.log(p / (1.0 - p))


def load_weights(path):
    if not path.exists():
        raise FileNotFoundError(f"AHP summary not found: {path}")
    with path.open("r", encoding="utf-8") as f:
        summary = json.load(f)

    weights = {}
    for item in summary.get("weights", []):
        code = item.get("parameter_code")
        value = item.get("weight")
        if code and value is not None:
            weights[code] = float(value)

    missing = set(FACTOR_TO_COLUMN) - set(weights)
    if missing:
        raise ValueError(f"AHP summary missing weights for: {sorted(missing)}")

    total = sum(weights.values())
    if abs(total - 1.0) > 1e-5:
        raise ValueError(f"AHP weights must sum to 1; received {total:.8f}")

    return weights, summary


def main():
    input_file = next((p for p in INPUT_CANDIDATES if p.exists()), None)
    if input_file is None:
        searched = "\n".join(str(p) for p in INPUT_CANDIDATES)
        raise FileNotFoundError("No suitable ZAP context review CSV found:\n" + searched)

    rows, input_fields = read_csv(input_file)
    weights, ahp_summary = load_weights(AHP_FILE)

    output_rows = []
    status_counts = {}
    supported_count = 0
    mapped_count = 0
    provisional_exposure_count = 0
    missing_counts = {code: 0 for code in FACTOR_TO_COLUMN}
    lambda_ranges = {
        str(value): {"low": [], "high": []}
        for value in LAMBDA_SCENARIOS
    }

    for row in rows:
        finding_id = (row.get("finding_id") or "").strip()
        mapped = (row.get("owasp_mapping_status") or "").strip().upper() == "MAPPED"
        if mapped:
            mapped_count += 1

        cohort_status = (row.get("historical_cohort_status") or "").strip()
        base_raw = row.get("historical_cohort_ml_base_proxy")
        if base_raw is None or str(base_raw).strip() == "":
            # Fallback for files that contain the cohort score under the source name.
            base_raw = row.get("calibrated_cohort_base_score_0_100")

        try:
            base_score_0_100 = float(base_raw) if str(base_raw).strip() != "" else None
        except (ValueError, TypeError):
            base_score_0_100 = None

        base_available = (
            mapped
            and cohort_status == SUPPORTED_COHORT_STATUS
            and base_score_0_100 is not None
            and 0.0 < base_score_0_100 < 100.0
        )

        known_context_sum = 0.0
        unknown_weight_sum = 0.0
        observed_weight_sum = 0.0
        observed_inputs = []
        unknown_inputs = []
        auth_is_candidate = False

        for code, (score_column, label_column) in FACTOR_TO_COLUMN.items():
            raw_score = row.get(score_column, "")

            # Authentication's canonical score is intentionally blank; use the
            # resource-access candidate only as explicitly provisional evidence.
            if code == "Auth" and (raw_score is None or str(raw_score).strip() == ""):
                candidate = row.get("authentication_requirement_candidate_score", "")
                candidate_score = parse_score(candidate)
                evidence = (
                    row.get("authentication_requirement_evidence", "")
                    or row.get("authentication_review_status", "")
                )
                if candidate_score is not None and (
                    "RESOURCE_REACHED_WITHOUT_SESSION" in str(evidence)
                    or "PROVISIONAL_RESOURCE_ACCESS_EVIDENCE_ONLY"
                    in str(row.get("authentication_review_status", ""))
                ):
                    raw_score = candidate
                    auth_is_candidate = True

            value = parse_score(raw_score)
            weight = weights[code]

            if value is None:
                unknown_weight_sum += weight
                unknown_inputs.append(code)
                missing_counts[code] += 1
            else:
                known_context_sum += weight * value
                observed_weight_sum += weight
                observed_inputs.append(code)

        # Flag user-selected local-only exposure as provisional (not verified).
        exposure_label = (row.get("exposure_level") or "").lower()
        exposure_warning = (
            "REVERIFY_LOCAL_ONLY_SELECTION"
            if "local-only" in exposure_label or "local only" in exposure_label
            else ""
        )
        if exposure_warning:
            provisional_exposure_count += 1

        record = {
            "finding_id": finding_id,
            "alert_name": row.get("alert_name", ""),
            "normalized_cwe": row.get("normalized_cwe", ""),
            "owasp_category": row.get("owasp_category", ""),
            "historical_cohort_status": cohort_status,
            "historical_cohort_size": row.get("historical_cohort_size", ""),
            "historical_cohort_ml_base_proxy_0_100": (
                "" if base_score_0_100 is None else round(base_score_0_100, 6)
            ),
            "base_proxy_available": "YES" if base_available else "NO",
            "observed_context_weight_coverage": round(observed_weight_sum, 6),
            "unknown_context_weight_share": round(unknown_weight_sum, 6),
            "known_context_weighted_sum_lower": round(known_context_sum, 6),
            "unknown_context_parameters": ";".join(unknown_inputs),
            "observed_context_parameters": ";".join(observed_inputs),
            "authentication_candidate_used": "YES" if auth_is_candidate else "NO",
            "exposure_verification_warning": exposure_warning,
            "score_status": (
                "PROVISIONAL_INTERVAL_NOT_FINAL_CRS"
                if base_available else
                "NO_SUPPORTED_COHORT_BASE_PROXY_NO_CRS_INTERVAL"
            ),
        }

        if base_available:
            p_base = base_score_0_100 / 100.0
            z_base = logit(p_base)
            supported_count += 1

            for lam in LAMBDA_SCENARIOS:
                low = 100.0 * sigmoid(z_base + lam * known_context_sum)
                high = 100.0 * sigmoid(
                    z_base + lam * (known_context_sum + unknown_weight_sum)
                )
                key = str(lam)
                record[f"crs_low_lambda_{key}"] = round(low, 6)
                record[f"crs_high_lambda_{key}"] = round(high, 6)
                lambda_ranges[key]["low"].append(low)
                lambda_ranges[key]["high"].append(high)
        else:
            for lam in LAMBDA_SCENARIOS:
                record[f"crs_low_lambda_{lam}"] = ""
                record[f"crs_high_lambda_{lam}"] = ""

        output_rows.append(record)
        status_counts[record["score_status"]] = (
            status_counts.get(record["score_status"], 0) + 1
        )

    fields = [
        "finding_id", "alert_name", "normalized_cwe", "owasp_category",
        "historical_cohort_status", "historical_cohort_size",
        "historical_cohort_ml_base_proxy_0_100", "base_proxy_available",
        "observed_context_weight_coverage", "unknown_context_weight_share",
        "known_context_weighted_sum_lower", "unknown_context_parameters",
        "observed_context_parameters", "authentication_candidate_used",
        "exposure_verification_warning", "score_status",
    ]
    for lam in LAMBDA_SCENARIOS:
        fields += [f"crs_low_lambda_{lam}", f"crs_high_lambda_{lam}"]

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(output_rows)

    sensitivity_summary = {}
    for key, values in lambda_ranges.items():
        low_values = values["low"]
        high_values = values["high"]
        if low_values:
            sensitivity_summary[key] = {
                "findings_scored": len(low_values),
                "mean_crs_low": sum(low_values) / len(low_values),
                "mean_crs_high": sum(high_values) / len(high_values),
                "minimum_crs_low": min(low_values),
                "maximum_crs_high": max(high_values),
            }
        else:
            sensitivity_summary[key] = {"findings_scored": 0}

    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(input_file.relative_to(ROOT)),
        "ahp_summary_file": str(AHP_FILE.relative_to(ROOT)),
        "total_zap_findings": len(rows),
        "owasp_mapped_findings": mapped_count,
        "supported_cohort_findings_with_interval": supported_count,
        "findings_without_supported_base_proxy": len(rows) - supported_count,
        "ahp_consistency_ratio": ahp_summary.get("consistency_ratio"),
        "ahp_weight_status": ahp_summary.get("status"),
        "ahp_weights": weights,
        "unknown_parameter_row_counts": missing_counts,
        "local_only_exposure_rows_flagged_for_reverification": provisional_exposure_count,
        "lambda_sensitivity_scenarios": sensitivity_summary,
        "formula": (
            "CRS_low/high = 100 * sigmoid(logit(p_base) + lambda * "
            "(known_context_weighted_sum [+ unknown_context_weight_share]))"
        ),
        "critical_interpretation": [
            "This is a prototype uncertainty interval, not the final validated CRS.",
            "p_base is a historical CWE+OWASP cohort-level calibrated ML prior, not an individual finding prediction.",
            "AHP weights come from a researcher-proposed judgement draft and require supervisor/domain review.",
            "Lambda values 0.5, 1.0 and 2.0 are sensitivity scenarios, not experimentally learned coefficients.",
            "Unknown X and K are represented by interval bounds [0,1], not silently assigned zero.",
            "Authentication resource-access candidates are provisional and are not proof about exploit-path authentication.",
            "The selected Local-only exposure value remains flagged for verification.",
            "Findings without a supported cohort base proxy do not receive a numerical CRS interval.",
        ],
        "output_csv": str(OUTPUT_CSV.relative_to(ROOT)),
    }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== PROVISIONAL CRS CONTEXT BOUNDS ===")
    print(f"Total ZAP findings: {len(rows)}")
    print(f"OWASP-mapped findings: {mapped_count}")
    print(f"Supported cohort intervals: {supported_count}")
    print(f"No supported base proxy: {len(rows) - supported_count}")
    print(f"AHP CR: {ahp_summary.get('consistency_ratio')}")
    print("\nAHP weights:")
    for code, weight in weights.items():
        print(f"  {code:>4}: {weight:.6f}")
    print("\nLambda sensitivity:")
    for lam, stats in sensitivity_summary.items():
        print(f"  lambda={lam}: {stats}")
    print("\nCreated:")
    print(f"  {OUTPUT_CSV}")
    print(f"  {OUTPUT_JSON}")
    print("\nReminder: intervals are provisional; no unknown parameter was treated as zero.")


if __name__ == "__main__":
    main()
