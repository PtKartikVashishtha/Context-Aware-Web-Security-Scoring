"""
Create a blank AHP pairwise-comparison template for the seven CRS context parameters.

Run from the CAQ-WSRA project root:
    python scripts/prepare_crs_ahp_template.py

Creates:
    data/processed/crs/ahp_pairwise_input_template.csv
    data/processed/crs/ahp_pairwise_instructions.txt

The 21 pairwise judgements are intentionally blank. Do not fill them with
arbitrary numbers; obtain reasoned analyst/supervisor judgements and record
a short rationale for every comparison.
"""

import csv
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

PARAMETERS = [
    ("E", "Exposure Level",
     "How reachable is the affected application from an attacker?"),
    ("A", "Asset Criticality",
     "How important is the affected application/service to the organisation?"),
    ("D", "Data Sensitivity",
     "How sensitive is the data that could be affected?"),
    ("Auth", "Authentication Requirement",
     "How much authentication/access control is needed before reaching the weakness?"),
    ("X", "Exploit Availability",
     "Is there an applicable proof of concept or reliable public exploit?"),
    ("K", "Known Exploitation Status",
     "Is exploitation of the specific vulnerability directly confirmed?"),
    ("Q", "Detection Confidence",
     "How confident are we that the observed finding is valid and correctly detected?"),
]

CSV_PATH = CRS_DIR / "ahp_pairwise_input_template.csv"
TXT_PATH = CRS_DIR / "ahp_pairwise_instructions.txt"


def main():
    CRS_DIR.mkdir(parents=True, exist_ok=True)

    rows = []
    for (code_i, name_i, desc_i), (code_j, name_j, desc_j) in combinations(PARAMETERS, 2):
        rows.append({
            "factor_i_code": code_i,
            "factor_i_name": name_i,
            "factor_i_definition": desc_i,
            "factor_j_code": code_j,
            "factor_j_name": name_j,
            "factor_j_definition": desc_j,
            "importance_of_i_over_j": "",
            "judgement_rationale": "",
            "judgement_source_or_reviewer": "",
        })

    fields = list(rows[0].keys())
    with CSV_PATH.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    instructions = """CRS CONTEXT-WEIGHT AHP INPUT — INSTRUCTIONS

Purpose
-------
Derive relative weights for the seven contextual CRS parameters:
E, A, D, Auth, X, K and Q.

There are 21 unique pairwise comparisons for seven parameters.

How to fill
-----------
For each row, enter a value in importance_of_i_over_j describing how much
more important factor i is than factor j for prioritising a web vulnerability.

Use Saaty's AHP scale:
1 = equally important
3 = moderately more important
5 = strongly more important
7 = very strongly more important
9 = extremely more important

Use 2, 4, 6 or 8 for intermediate judgements.

If factor j is more important than factor i, use the reciprocal:
1/3 = 0.333333...
1/5 = 0.2
1/7 = 0.142857...
1/9 = 0.111111...

Examples
--------
If Exposure is judged strongly more important than Data Sensitivity:
importance_of_i_over_j = 5
and explain why in judgement_rationale.

If Data Sensitivity is judged moderately more important than Exposure:
because Exposure is factor i and Data Sensitivity is factor j in that row,
enter 1/3.

Important
---------
- Do not use a value of 0.
- Do not leave comparisons blank when you are ready to calculate weights.
- Record a short rationale and reviewer/source for every judgement.
- Judgements must reflect the project's intended risk-prioritisation policy,
  not be chosen to produce a preferred ranking.
- Unknown field values in a particular ZAP finding are not pairwise weights.
- AHP weights express relative importance; they do not establish missing
  evidence for an individual finding.
- The known-exploitation parameter K remains UNKNOWN for the current 31
  ZAP findings because no direct CVE associations were found. Do not convert
  that unknown status into a zero when calculating an individual CRS.
- After filling, the next script will construct the reciprocal 7x7 matrix,
  compute the principal eigenvector weights, calculate lambda_max, CI and CR,
  and report whether CR < 0.10.

Seven factors
-------------
E    Exposure Level
A    Asset Criticality
D    Data Sensitivity
Auth Authentication Requirement
X    Exploit Availability
K    Known Exploitation Status
Q    Detection Confidence

Outputs
-------
ahp_pairwise_input_template.csv (21 judgements)
ahp_pairwise_instructions.txt (this file)
"""
    TXT_PATH.write_text(instructions, encoding="utf-8")

    print("\n=== CRS AHP TEMPLATE CREATED ===")
    print(f"Parameters: {len(PARAMETERS)}")
    print(f"Pairwise comparisons: {len(rows)}")
    print("\nParameters:")
    for code, name, _ in PARAMETERS:
        print(f"  {code}: {name}")
    print("\nCreated:")
    print(f"  {CSV_PATH}")
    print(f"  {TXT_PATH}")
    print("\nAll 21 judgement cells are intentionally blank.")
    print("Obtain reasoned judgements before calculating weights.")


if __name__ == "__main__":
    main()

