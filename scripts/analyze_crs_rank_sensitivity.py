"""
Analyze rank stability of provisional CRS lower/upper bounds across lambda scenarios.

Run from the CAQ-WSRA project root:
    python scripts/analyze_crs_rank_sensitivity.py

Input:
    data/processed/crs/provisional_crs_context_bounds.csv

Outputs:
    data/processed/crs/crs_rank_sensitivity.csv
    data/processed/crs/crs_rank_sensitivity_summary.json

This is a sensitivity analysis of the PROVISIONAL prototype only.
It does not calibrate lambda or validate the CRS against real impact outcomes.
Ties receive average ranks. All 21 cohort-supported findings are included.
"""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_FILE = CRS_DIR / "provisional_crs_context_bounds.csv"
OUTPUT_CSV = CRS_DIR / "crs_rank_sensitivity.csv"
OUTPUT_JSON = CRS_DIR / "crs_rank_sensitivity_summary.json"

LAMBDAS = [0.5, 1.0, 2.0]
BOUNDS = ["low", "high"]


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader)


def average_descending_ranks(values):
    """Return 1=highest rank; ties get their average rank."""
    values = np.asarray(values, dtype=float)
    order = np.argsort(-values, kind="mergesort")
    ranks = np.empty(len(values), dtype=float)

    i = 0
    while i < len(order):
        j = i + 1
        current = values[order[i]]
        while j < len(order) and np.isclose(values[order[j]], current, rtol=1e-10, atol=1e-12):
            j += 1
        average_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[order[k]] = average_rank
        i = j

    return ranks


def spearman_from_ranks(a, b):
    if len(a) < 2:
        return None
    if np.std(a) == 0 or np.std(b) == 0:
        return None
    return float(np.corrcoef(a, b)[0, 1])


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input CRS bounds file not found:\n{INPUT_FILE}\n"
            "Run build_provisional_crs_context_bounds.py first."
        )

    rows = read_csv(INPUT_FILE)
    supported = [
        row for row in rows
        if (row.get("base_proxy_available") or "").strip().upper() == "YES"
    ]

    if len(supported) < 2:
        raise ValueError(
            f"Need at least two supported findings for rank analysis; found {len(supported)}."
        )

    # Collect each scenario's score values and ranks.
    scores = {}
    ranks = {}
    for lam in LAMBDAS:
        key_lam = str(lam)
        for bound in BOUNDS:
            column = f"crs_{bound}_lambda_{key_lam}"
            values = []
            for row in supported:
                raw = row.get(column, "")
                if raw is None or str(raw).strip() == "":
                    raise ValueError(f"Missing score in column {column} for {row.get('finding_id')}")
                values.append(float(raw))
            scenario = f"{bound}_lambda_{key_lam}"
            scores[scenario] = np.asarray(values, dtype=float)
            ranks[scenario] = average_descending_ranks(scores[scenario])

    # Build a joined row-level table.
    output_rows = []
    for index, row in enumerate(supported):
        item = {
            "finding_id": row.get("finding_id", ""),
            "alert_name": row.get("alert_name", ""),
            "normalized_cwe": row.get("normalized_cwe", ""),
            "owasp_category": row.get("owasp_category", ""),
            "historical_cohort_size": row.get("historical_cohort_size", ""),
            "historical_cohort_ml_base_proxy_0_100": row.get(
                "historical_cohort_ml_base_proxy_0_100", ""
            ),
        }

        rank_values = []
        for scenario in scores:
            item[f"score_{scenario}"] = round(float(scores[scenario][index]), 6)
            item[f"rank_{scenario}"] = round(float(ranks[scenario][index]), 3)
            rank_values.append(ranks[scenario][index])

        item["mean_rank_across_scenarios"] = round(float(np.mean(rank_values)), 3)
        item["worst_rank_across_scenarios"] = round(float(np.max(rank_values)), 3)
        item["best_rank_across_scenarios"] = round(float(np.min(rank_values)), 3)
        output_rows.append(item)

    output_rows.sort(key=lambda x: (x["mean_rank_across_scenarios"], x["finding_id"]))

    fields = list(output_rows[0].keys())
    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(output_rows)

    # Correlation matrix across all six scenarios.
    correlations = {}
    scenario_names = list(scores.keys())
    for i, first in enumerate(scenario_names):
        correlations[first] = {}
        for second in scenario_names:
            correlations[first][second] = spearman_from_ranks(
                ranks[first], ranks[second]
            )

    # Score range statistics and top-tier tie-aware memberships.
    score_statistics = {}
    for scenario, values in scores.items():
        score_statistics[scenario] = {
            "min": float(np.min(values)),
            "max": float(np.max(values)),
            "mean": float(np.mean(values)),
            "median": float(np.median(values)),
            "unique_score_values": int(len(np.unique(np.round(values, 10)))),
        }

    # Define a top tier as the top 20% with ties included.
    top_k = max(1, int(np.ceil(len(supported) * 0.20)))
    top_tiers = {}
    for scenario, values in scores.items():
        threshold = float(np.sort(values)[::-1][top_k - 1])
        top_ids = [
            supported[i].get("finding_id", "")
            for i, value in enumerate(values)
            if value >= threshold - 1e-12
        ]
        top_tiers[scenario] = {
            "nominal_top_k": top_k,
            "threshold": threshold,
            "finding_ids_in_top_tier_including_ties": top_ids,
            "actual_top_tier_count": len(top_ids),
        }

    # Compare low/high uncertainty interval width by lambda.
    interval_widths = {}
    for lam in LAMBDAS:
        low = scores[f"low_lambda_{lam}"]
        high = scores[f"high_lambda_{lam}"]
        widths = high - low
        interval_widths[str(lam)] = {
            "mean_width": float(np.mean(widths)),
            "median_width": float(np.median(widths)),
            "maximum_width": float(np.max(widths)),
        }

    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(INPUT_FILE.relative_to(ROOT)),
        "supported_findings_analyzed": len(supported),
        "unsupported_findings_excluded": len(rows) - len(supported),
        "scenarios": scenario_names,
        "rank_correlation_spearman": correlations,
        "score_statistics_0_100_scale": score_statistics,
        "top_tiers": top_tiers,
        "uncertainty_interval_widths": interval_widths,
        "interpretation": [
            "Ranks are compared only among findings with a supported historical cohort proxy.",
            "Ties use average ranks; top tiers include all ties at the cutoff.",
            "A strong rank correlation across lambda scenarios indicates ordering stability within this prototype.",
            "The lower/upper values are uncertainty bounds for unknown context inputs, not confidence intervals.",
            "Lambda values are sensitivity scenarios and are not calibrated coefficients.",
            "AHP judgements remain researcher-proposed and need independent review.",
            "The result is a prototype sensitivity analysis, not final empirical validation of the CRS.",
        ],
        "outputs": [
            str(OUTPUT_CSV.relative_to(ROOT)),
            str(OUTPUT_JSON.relative_to(ROOT)),
        ],
    }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== CRS RANK SENSITIVITY ANALYSIS ===")
    print(f"Supported findings analyzed: {len(supported)}")
    print(f"Unsupported findings excluded: {len(rows) - len(supported)}")

    print("\nMean score by scenario:")
    for scenario, stats in score_statistics.items():
        print(
            f"  {scenario:18s} mean={stats['mean']:.6f}, "
            f"min={stats['min']:.6f}, max={stats['max']:.6f}"
        )

    print("\nSpearman rank correlation vs low_lambda_1.0:")
    reference = "low_lambda_1.0"
    for scenario in scenario_names:
        value = correlations[reference][scenario]
        print(f"  {scenario:18s}: {value if value is not None else 'N/A'}")

    print("\nMean uncertainty interval width:")
    for lam, stats in interval_widths.items():
        print(f"  lambda={lam}: {stats['mean_width']:.6f}")

    print("\nCreated:")
    print(f"  {OUTPUT_CSV}")
    print(f"  {OUTPUT_JSON}")
    print("\nReminder: this does not calibrate lambda or establish final CRS validity.")


if __name__ == "__main__":
    main()
