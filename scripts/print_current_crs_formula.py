"""
Print the current CAQ-WSRA CRS formula from the latest rebuild summary.

Run from the project root:
    python scripts/print_current_crs_formula.py

No coefficient values, AHP weights, or lambda values are hardcoded here.
They are read from:
    data/processed/crs/crs_full_formula_cohort_proxy_summary.json

First run:
    python scripts/rebuild_full_crs_cohort_proxy.py
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SUMMARY_FILE = (
    ROOT
    / "data"
    / "processed"
    / "crs"
    / "crs_full_formula_cohort_proxy_summary.json"
)

PARAMETER_LABELS = {
    "E": "Exposure",
    "A": "Asset Criticality",
    "D": "Data Sensitivity",
    "Auth": "Authentication Requirement",
    "X": "Exploit Availability",
    "K": "Known Exploitation",
    "Q": "Detection Confidence",
}


def signed_term(coefficient: float, expression: str) -> str:
    """Format a coefficient and expression with a readable sign."""
    sign = "+" if coefficient >= 0 else "-"
    return f" {sign} {abs(coefficient):.9f} * {expression}"


def load_summary(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(
            f"CRS summary not found:\n{path}\n\n"
            "Run this first from the project root:\n"
            "python scripts/rebuild_full_crs_cohort_proxy.py"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    required = ("beta_0", "beta_M", "beta_C")
    coefficients = data.get("coefficients", {})
    missing = [name for name in required if name not in coefficients]
    if missing:
        raise ValueError(
            "The summary does not contain the required coefficients: "
            + ", ".join(missing)
        )

    weights = data.get("AHP", {}).get("weights", {})
    missing_weights = [key for key in PARAMETER_LABELS if key not in weights]
    if missing_weights:
        raise ValueError(
            "The summary is missing AHP weights for: "
            + ", ".join(missing_weights)
        )

    if not isinstance(data.get("lambda_scenarios"), list):
        raise ValueError("The summary does not contain lambda_scenarios.")

    return data


def main() -> None:
    data = load_summary(SUMMARY_FILE)

    coefficients = data["coefficients"]
    beta_0 = float(coefficients["beta_0"])
    beta_m = float(coefficients["beta_M"])
    beta_c = float(coefficients["beta_C"])

    weights = {
        key: float(data["AHP"]["weights"][key])
        for key in PARAMETER_LABELS
    }

    lambda_scenarios = [float(value) for value in data["lambda_scenarios"]]
    reference_lambda = float(data["reference_lambda"])
    weight_sum = sum(weights.values())

    print("\n" + "=" * 76)
    print("                 CURRENT CAQ-WSRA CRS FORMULA")
    print("=" * 76)

    print("\n1. GENERAL FORMULA")
    print("   z = beta_0 + beta_M * M + beta_C * C_norm")
    print("       + lambda * (w_E*E + w_A*A + w_D*D + w_Auth*Auth")
    print("                    + w_X*X + w_K*K + w_Q*Q)")
    print("\n   CRS = 100 * sigmoid(z)")
    print("   sigmoid(z) = 1 / (1 + exp(-z))")

    print("\n2. CURRENT COEFFICIENT VALUES (READ FROM LATEST RUN)")
    print(f"   beta_0 = {beta_0:.12f}")
    print(f"   beta_M = {beta_m:.12f}")
    print(f"   beta_C = {beta_c:.12f}")
    print(f"   CVSS normalization = CVSS Base Score / 10")

    print("\n3. CURRENT AHP WEIGHTS (READ FROM LATEST RUN)")
    for code, label in PARAMETER_LABELS.items():
        print(f"   w_{code:<4} ({label:<30}) = {weights[code]:.9f}")
    print(f"   Weight sum                               = {weight_sum:.9f}")

    print("\n4. EXPANDED NUMERICAL FORMULA")
    z_formula = (
        f"   z = {beta_0:.9f}"
        + signed_term(beta_m, "M")
        + signed_term(beta_c, "C_norm")
        + "\n       + lambda * ("
    )
    context_terms = " + ".join(
        f"{weights[code]:.9f}*{code}"
        for code in PARAMETER_LABELS
    )
    print(z_formula + context_terms + ")")
    print("\n   CRS = 100 / (1 + exp(-z))")

    print("\n5. LAMBDA SETTINGS")
    print(f"   Working reference lambda = {reference_lambda:g}")
    print(
        "   Sensitivity scenarios   = "
        + ", ".join(f"{value:g}" for value in lambda_scenarios)
    )

    print("\n6. UNKNOWN CONTEXT HANDLING")
    print("   Missing context values are not silently set to zero.")
    print("   For each finding:")
    print("   z_low  = beta_0 + beta_M*M + beta_C*C_norm")
    print("            + lambda * sum(known w_j*x_j)")
    print("   z_high = beta_0 + beta_M*M + beta_C*C_norm")
    print("            + lambda * (sum(known w_j*x_j)")
    print("                         + sum(unknown w_j))")
    print("   CRS_low  = 100 * sigmoid(z_low)")
    print("   CRS_high = 100 * sigmoid(z_high)")

    print("\n7. IMPORTANT: WHAT M AND C_norm MEAN IN THE CURRENT ZAP RUN")
    print("   M       = mean 5-fold OOF ML score for the exact CWE + OWASP cohort.")
    print("   C_norm  = mean normalized CVSS for that same training cohort.")
    print("   Therefore the current ZAP outputs are COHORT-LEVEL PROXY SCORES,")
    print("   not individual predictions for each ZAP finding.")

    print("\n8. RUN METADATA")
    print(f"   Formula status      = {data.get('status', 'not specified')}")
    print(f"   Training rows       = {data.get('training_rows', 'not specified')}")
    print(f"   ZAP findings        = {data.get('zap_rows', 'not specified')}")
    print(
        "   Supported proxies  = "
        f"{data.get('rows_with_supported_cohort_proxy', 'not specified')}"
    )
    print(
        "   Unsupported rows   = "
        f"{data.get('rows_without_supported_cohort_proxy', 'not specified')}"
    )
    print(f"   Coefficient source  = {data.get('coefficient_source', 'not specified')}")
    print(f"   AHP source          = {data.get('AHP', {}).get('source', 'not specified')}")
    print(
        "   AHP consistency CR = "
        f"{data.get('AHP', {}).get('consistency_ratio', 'not specified')}"
    )

    print("\n" + "=" * 76)
    print("Values above were loaded from the latest generated JSON summary.")
    print("=" * 76 + "\n")


if __name__ == "__main__":
    main()
