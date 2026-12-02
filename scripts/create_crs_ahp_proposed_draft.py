"""
Create a proposed, explicitly provisional AHP judgement draft and calculate its
weights/consistency for review.

Run from the CAQ-WSRA project root:
    python scripts/create_crs_ahp_proposed_draft.py

Reads:
    data/processed/crs/ahp_pairwise_input_template.csv

Creates:
    data/processed/crs/ahp_pairwise_proposed_draft.csv
    data/processed/crs/ahp_proposed_draft_summary.json

IMPORTANT:
These are a transparent researcher-proposed starting point, NOT external
expert judgements and NOT empirically learned coefficients. Review with your
guide/assessor and edit the draft before adopting it in the project.
The original blank AHP template is not overwritten.
"""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_FILE = CRS_DIR / "ahp_pairwise_input_template.csv"
OUTPUT_CSV = CRS_DIR / "ahp_pairwise_proposed_draft.csv"
OUTPUT_JSON = CRS_DIR / "ahp_proposed_draft_summary.json"

# Factor order matches the template.
FACTOR_ORDER = ["E", "A", "D", "Auth", "X", "K", "Q"]

# importance_of_i_over_j values for the 21 upper-triangle comparisons.
# Values use Saaty's scale or its reciprocals.
JUDGEMENTS = {
    ("E", "A"): (
        1,
        "Exposure and asset criticality are treated as equally important: "
        "reachability affects attacker opportunity, while asset criticality affects impact."
    ),
    ("E", "D"): (
        2,
        "Exposure is judged slightly more important because broader reachability "
        "increases the opportunity for attacks; data sensitivity still drives impact."
    ),
    ("E", "Auth"): (
        2,
        "Exposure is judged slightly more important as an application-wide attack "
        "opportunity factor; authentication remains an important access barrier."
    ),
    ("E", "X"): (
        0.5,
        "Exploit availability is judged slightly more important than exposure because "
        "a usable exploit provides a more direct indication of practical attackability."
    ),
    ("E", "K"): (
        0.5,
        "Known exploitation is judged slightly more important than exposure because "
        "direct evidence of exploitation is a stronger urgency signal than reachability alone."
    ),
    ("E", "Q"): (
        3,
        "Exposure is judged moderately more important than detection confidence: "
        "confidence qualifies evidence quality, whereas exposure changes attack opportunity."
    ),
    ("A", "D"): (
        1,
        "Asset criticality and data sensitivity are treated as equally important "
        "impact dimensions."
    ),
    ("A", "Auth"): (
        2,
        "Asset criticality is judged slightly more important because compromise of a "
        "business-critical service can have high impact even when access controls exist."
    ),
    ("A", "X"): (
        0.5,
        "Exploit availability is judged slightly more important than asset criticality "
        "for practical prioritisation because a usable exploit increases attack feasibility."
    ),
    ("A", "K"): (
        0.5,
        "Known exploitation is judged slightly more important than asset criticality "
        "as a direct urgency signal."
    ),
    ("A", "Q"): (
        3,
        "Asset criticality is judged moderately more important than detection confidence "
        "because business impact is a primary risk dimension."
    ),
    ("D", "Auth"): (
        1,
        "Data sensitivity and authentication requirement are treated as equally important "
        "because both influence the consequence and accessibility of exposure."
    ),
    ("D", "X"): (
        0.5,
        "Exploit availability is judged slightly more important than data sensitivity "
        "for immediate exploit-driven prioritisation."
    ),
    ("D", "K"): (
        0.5,
        "Known exploitation is judged slightly more important than data sensitivity "
        "because observed exploitation indicates an active threat."
    ),
    ("D", "Q"): (
        2,
        "Data sensitivity is judged slightly more important because it represents "
        "potential harm, while confidence represents certainty in the observation."
    ),
    ("Auth", "X"): (
        0.5,
        "Exploit availability is judged slightly more important than authentication "
        "requirements as an indicator of practical attack feasibility."
    ),
    ("Auth", "K"): (
        1 / 3,
        "Known exploitation is judged moderately more important than authentication "
        "requirements because observed exploitation provides direct urgency evidence."
    ),
    ("Auth", "Q"): (
        2,
        "Authentication requirement is judged slightly more important because it "
        "changes access feasibility; detection confidence qualifies evidence quality."
    ),
    ("X", "K"): (
        1,
        "Exploit availability and known exploitation are treated as equally important "
        "threat indicators: one demonstrates a usable method, the other observed use."
    ),
    ("X", "Q"): (
        4,
        "Exploit availability is judged between moderately and strongly more important "
        "than detection confidence because a verified applicable exploit materially "
        "changes practical risk."
    ),
    ("K", "Q"): (
        5,
        "Known exploitation is judged strongly more important than detection confidence "
        "because direct exploitation evidence is a stronger urgency signal."
    ),
}

RI = {
    1: 0.00, 2: 0.00, 3: 0.58, 4: 0.90,
    5: 1.12, 6: 1.24, 7: 1.32, 8: 1.41,
    9: 1.45, 10: 1.49,
}


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader), list(reader.fieldnames)


def calculate_ahp(matrix):
    eigenvalues, eigenvectors = np.linalg.eig(matrix)
    max_index = int(np.argmax(eigenvalues.real))
    lambda_max = float(eigenvalues[max_index].real)

    principal = eigenvectors[:, max_index].real
    # Eigenvector sign is arbitrary; enforce positive orientation.
    if np.sum(principal) < 0:
        principal = -principal
    weights = principal / np.sum(principal)

    n = matrix.shape[0]
    ci = (lambda_max - n) / (n - 1) if n > 1 else 0.0
    ri = RI.get(n, 1.49)
    cr = ci / ri if ri else 0.0
    return weights, lambda_max, ci, cr


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Blank AHP template not found:\n{INPUT_FILE}\n"
            "Run prepare_crs_ahp_template.py first."
        )

    rows, fields = read_csv(INPUT_FILE)
    required = {
        "factor_i_code", "factor_j_code",
        "importance_of_i_over_j", "judgement_rationale",
        "judgement_source_or_reviewer",
    }
    missing = required - set(fields)
    if missing:
        raise ValueError(f"AHP template missing columns: {sorted(missing)}")

    matrix = np.ones((len(FACTOR_ORDER), len(FACTOR_ORDER)), dtype=float)
    index = {code: i for i, code in enumerate(FACTOR_ORDER)}

    updated_rows = []
    for row in rows:
        i_code = row["factor_i_code"].strip()
        j_code = row["factor_j_code"].strip()
        key = (i_code, j_code)

        if key not in JUDGEMENTS:
            raise ValueError(f"No proposed judgement defined for pair: {key}")

        value, rationale = JUDGEMENTS[key]
        if value <= 0 or not np.isfinite(value):
            raise ValueError(f"Invalid judgement {value} for pair {key}")

        row["importance_of_i_over_j"] = f"{value:.8g}"
        row["judgement_rationale"] = rationale
        row["judgement_source_or_reviewer"] = (
            "Proposed researcher draft for review; not external expert input"
        )

        i, j = index[i_code], index[j_code]
        matrix[i, j] = value
        matrix[j, i] = 1.0 / value
        updated_rows.append(row)

    weights, lambda_max, ci, cr = calculate_ahp(matrix)

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(updated_rows)

    weight_rows = [
        {
            "parameter_code": code,
            "weight": float(weights[i]),
            "weight_percent": float(weights[i] * 100),
        }
        for i, code in enumerate(FACTOR_ORDER)
    ]

    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PROPOSED_RESEARCHER_DRAFT_REQUIRES_REVIEW",
        "judgement_count": len(updated_rows),
        "factor_order": FACTOR_ORDER,
        "weights": weight_rows,
        "lambda_max": lambda_max,
        "consistency_index": float(ci),
        "random_index_for_n7": RI[7],
        "consistency_ratio": float(cr),
        "consistency_threshold": 0.10,
        "consistency_check": "PASS" if cr < 0.10 else "FAIL",
        "matrix": matrix.tolist(),
        "interpretation": (
            "AHP weights are relative subjective priorities based on the proposed "
            "pairwise judgements. They are not learned from the CVE dataset. CR below "
            "0.10 indicates internally consistent judgements, not that the judgements "
            "are objectively correct."
        ),
        "limitations": [
            "The judgements are a proposed researcher draft, not independent expert responses.",
            "A supervisor/domain assessor should review or replace judgements and provide attribution.",
            "Known exploitation is unknown for all 31 current ZAP findings; do not convert unknown to zero.",
            "Detection confidence represents evidence quality and should not be conflated with impact.",
            "The AHP weights do not by themselves determine the final CRS equation or its scaling coefficient.",
        ],
        "outputs": [
            str(OUTPUT_CSV.relative_to(ROOT)),
            str(OUTPUT_JSON.relative_to(ROOT)),
        ],
    }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== PROPOSED CRS AHP DRAFT ===")
    print(f"Judgements populated: {len(updated_rows)}")
    print("\nProvisional weights:")
    for item in weight_rows:
        print(
            f"  {item['parameter_code']:>4}: "
            f"{item['weight']:.6f} ({item['weight_percent']:.2f}%)"
        )
    print(f"\nlambda_max: {lambda_max:.6f}")
    print(f"CI:         {ci:.6f}")
    print(f"CR:         {cr:.6f}")
    print(f"Consistency: {'PASS' if cr < 0.10 else 'FAIL'} (threshold 0.10)")
    print("\nCreated:")
    print(f"  {OUTPUT_CSV}")
    print(f"  {OUTPUT_JSON}")
    print("\nIMPORTANT: This is a researcher-proposed draft, not expert-validated weights.")


if __name__ == "__main__":
    main()
