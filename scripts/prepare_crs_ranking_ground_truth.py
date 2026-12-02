"""
Create an expert ground-truth template for CRS ranking validation.

Run from the project root:
    python scripts/prepare_crs_ranking_ground_truth.py

The template includes only scored findings. A security reviewer must fill
expert_priority_rank (1 = highest priority) and evidence. Do not derive these
labels from CRS or CVSS values.
"""

from __future__ import annotations
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "processed" / "crs" / "crs_full_formula_cohort_proxy_bounds.csv"
OUTPUT = ROOT / "data" / "processed" / "crs" / "crs_expert_ground_truth_template.csv"


def main() -> None:
    if not SOURCE.exists():
        raise FileNotFoundError(f"Run the full CRS rebuild first: {SOURCE}")

    with SOURCE.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    output = []
    for row in rows:
        score = row.get("crs_reference_low_lambda_1.0") or row.get("crs_low_lambda_1.0")
        if score is None or str(score).strip() == "":
            continue
        output.append({
            "finding_id": row.get("finding_id", ""),
            "alert_name": row.get("alert_name", ""),
            "normalized_cwe": row.get("normalized_cwe", ""),
            "owasp_category": row.get("owasp_category", ""),
            "crs_low_lambda_1.0": score,
            "crs_high_lambda_1.0": row.get("crs_high_lambda_1.0", ""),
            "expert_priority_rank": "",
            "expert_relevance_0_3": "",
            "reviewer": "",
            "evidence_or_rationale": "",
        })

    fields = [
        "finding_id", "alert_name", "normalized_cwe", "owasp_category",
        "crs_low_lambda_1.0", "crs_high_lambda_1.0",
        "expert_priority_rank", "expert_relevance_0_3",
        "reviewer", "evidence_or_rationale",
    ]
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(output)

    print(f"Template rows (supported CRS findings): {len(output)}")
    print("Fill expert_priority_rank (1 = highest priority) using independent review.")
    print(f"Created: {OUTPUT.resolve()}")


if __name__ == "__main__":
    main()
