"""Prepare CRS contextual annotation and AHP input templates.

Reads the existing ZAP-to-OWASP output and creates:
  data/processed/crs/zap_context_annotation_template.csv
  data/processed/crs/crs_context_scoring_rubric.csv
  data/processed/crs/ahp_pairwise_input_template.csv
  data/processed/crs/ahp_pairwise_instructions.txt

This script does not invent context labels or AHP judgements. Blank values must
be completed from application evidence and/or reviewed expert judgement.
"""
from __future__ import annotations

import csv
import os
from itertools import combinations
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INPUT_FILE = os.path.join(
    ROOT, "data", "processed", "zap_findings_unique_owasp_2025.csv"
)
OUTPUT_DIR = os.path.join(ROOT, "data", "processed", "crs")

CONTEXT_FIELDS = [
    "exposure_level",
    "exposure_score",
    "asset_criticality",
    "asset_criticality_score",
    "data_sensitivity",
    "data_sensitivity_score",
    "authentication_requirement",
    "authentication_requirement_score",
    "exploit_availability",
    "exploit_availability_score",
    "known_exploitation_status",
    "known_exploitation_score",
    "detection_confidence",
    "detection_confidence_score",
    "annotation_source",
    "annotation_notes",
    "annotated_by",
    "annotation_date",
    "context_annotation_status",
]

CRITERIA = [
    ("Exposure", "How reachable the affected application/endpoint is."),
    ("Asset criticality", "Business/operational importance of the affected asset."),
    ("Data sensitivity", "Sensitivity of information exposed or affected."),
    ("Authentication requirement", "How strongly access is restricted; higher score means weaker/no authentication."),
    ("Exploit availability", "Availability and maturity of a usable exploit."),
    ("Known exploitation status", "Evidence that the vulnerability is being exploited in practice."),
    ("Detection confidence", "Confidence that the reported finding is valid and reproducible."),
]

RUBRIC = [
    # parameter, category, score, interpretation / evidence rule
    ("Exposure", "Local only", 0.00, "Not reachable from another host; verify deployment/network boundaries."),
    ("Exposure", "Internal/private network", 0.50, "Reachable only from a restricted internal or private network."),
    ("Exposure", "Internet-facing", 1.00, "Reachable from the public internet."),

    ("Asset criticality", "Low", 0.25, "Limited business impact if unavailable or compromised."),
    ("Asset criticality", "Medium", 0.50, "Important supporting business function."),
    ("Asset criticality", "High", 0.75, "Major business function or important service."),
    ("Asset criticality", "Critical", 1.00, "Mission-critical, safety-critical, or essential service."),

    ("Data sensitivity", "Public", 0.00, "Information approved for public disclosure."),
    ("Data sensitivity", "Internal", 0.33, "Non-public routine organisational information."),
    ("Data sensitivity", "Confidential", 0.67, "Sensitive business, personal, or customer information."),
    ("Data sensitivity", "Highly sensitive/restricted", 1.00, "Highly sensitive, regulated, credential, financial, or similarly restricted data."),

    ("Authentication requirement", "No authentication required", 1.00, "The affected action/data is accessible without authenticating."),
    ("Authentication requirement", "Weak/limited authentication", 0.67, "Weak, optional, poorly enforced, or easily bypassed authentication."),
    ("Authentication requirement", "Standard authentication", 0.33, "Authentication is required and reasonably enforced."),
    ("Authentication requirement", "Strong authentication and access control", 0.00, "Strong authentication plus effective authorisation controls are verified."),

    ("Exploit availability", "No known exploit", 0.00, "No usable exploit evidence found after checking documented sources."),
    ("Exploit availability", "Public proof of concept", 0.50, "A public proof of concept exists, but reliability/weaponisation is not established."),
    ("Exploit availability", "Reliable/weaponised exploit", 1.00, "A reliable public or observed exploit is available."),

    ("Known exploitation status", "No known evidence", 0.00, "No known exploitation evidence in the sources checked; this is not proof that exploitation never occurred."),
    ("Known exploitation status", "Credible exploitation report", 0.50, "Credible report exists, but confirmation/KEV inclusion is absent."),
    ("Known exploitation status", "Confirmed exploitation/KEV", 1.00, "Confirmed exploitation evidence, such as CISA KEV inclusion or validated incident evidence."),

    ("Detection confidence", "Low/inferred", 0.25, "Finding is inferred or has weak supporting evidence."),
    ("Detection confidence", "Moderate", 0.50, "Some supporting evidence exists, but reproducibility is incomplete."),
    ("Detection confidence", "High", 0.75, "Strong evidence with repeatable behaviour."),
    ("Detection confidence", "Manually verified", 1.00, "Finding was manually reproduced/validated."),
]


def read_csv(path: str) -> tuple[list[str], list[dict[str, str]]]:
    if not os.path.isfile(path):
        raise FileNotFoundError(
            f"Input not found: {path}\n"
            "Check that zap_findings_unique_owasp_2025.csv exists in data/processed."
        )
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fields = reader.fieldnames or []
        rows = list(reader)
    if not fields or not rows:
        raise ValueError(f"Input CSV is empty or has no header: {path}")
    return fields, rows


def write_csv(path: str, fields: list[str], rows: list[dict[str, object]]) -> None:
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    source_fields, source_rows = read_csv(INPUT_FILE)

    # Preserve every source column and append empty, auditable context fields.
    annotation_rows: list[dict[str, object]] = []
    for source in source_rows:
        row: dict[str, object] = dict(source)
        for field in CONTEXT_FIELDS:
            row[field] = ""
        row["context_annotation_status"] = "PENDING"
        annotation_rows.append(row)

    annotation_path = os.path.join(OUTPUT_DIR, "zap_context_annotation_template.csv")
    output_fields = source_fields + [field for field in CONTEXT_FIELDS if field not in source_fields]
    write_csv(annotation_path, output_fields, annotation_rows)

    rubric_path = os.path.join(OUTPUT_DIR, "crs_context_scoring_rubric.csv")
    rubric_rows = [
        {
            "parameter": parameter,
            "category": category,
            "normalised_score_0_to_1": score,
            "definition_and_evidence_rule": rule,
        }
        for parameter, category, score, rule in RUBRIC
    ]
    write_csv(
        rubric_path,
        ["parameter", "category", "normalised_score_0_to_1", "definition_and_evidence_rule"],
        rubric_rows,
    )

    ahp_path = os.path.join(OUTPUT_DIR, "ahp_pairwise_input_template.csv")
    ahp_rows = []
    for criterion_a, criterion_b in combinations([x[0] for x in CRITERIA], 2):
        ahp_rows.append({
            "criterion_a": criterion_a,
            "criterion_b": criterion_b,
            "importance_of_a_over_b": "",
            "rationale_or_evidence": "",
            "assessor": "",
            "assessment_date": "",
        })
    write_csv(
        ahp_path,
        ["criterion_a", "criterion_b", "importance_of_a_over_b", "rationale_or_evidence", "assessor", "assessment_date"],
        ahp_rows,
    )

    instructions_path = os.path.join(OUTPUT_DIR, "ahp_pairwise_instructions.txt")
    instructions = f"""CRS AHP PAIRWISE-JUDGEMENT INSTRUCTIONS
Generated: {date.today().isoformat()}

There are 7 contextual criteria and 21 unique pairwise comparisons.
Complete importance_of_a_over_b for each row using Saaty's scale:

  1 = equally important
  2 = between equal and moderate
  3 = moderately more important
  4 = between moderate and strong
  5 = strongly more important
  6 = between strong and very strong
  7 = very strongly more important
  8 = between very strong and extreme
  9 = extremely more important

If criterion B is more important than criterion A, enter the reciprocal:
1/2 = 0.5, 1/3 = 0.3333, ..., 1/9 = 0.1111.
Use only positive values from 1/9 through 9. The diagonal values are 1
and the reverse comparisons are calculated as reciprocals automatically.

Do not make arbitrary entries just to complete the matrix. Each comparison
should have a short rationale and should be reviewed by the project guide,
a domain expert, or clearly identified project assessors. Record their names
in the assessor column and the reasoning in rationale_or_evidence.

SCORING RULES
- Use the rubric CSV; do not change a blank/unknown observation to 0.
- Leave a score blank when evidence is unavailable and mark the annotation
  status as NEEDS_REVIEW or PARTIAL.
- Exposure refers to reachability of the affected endpoint in the tested
  deployment, not merely the general reputation of the website.
- Authentication requirement is scored inversely: no authentication means
  a higher risk-oriented score.
- Detection confidence measures confidence that the finding is real; it is
  not a measure of impact.
- Known exploitation is an observed-evidence flag. Do not feed it into the
  ML model or use it as a training predictor for the same KEV target. If it
  is included in the operational CRS, disclose that it is direct evidence
  and may overlap with the exploitation signal predicted by ML.
- The current historical ML target is KEV membership. Consequently, the
  context score and the empirical base score must be described as a
  prioritisation index, not as a calibrated probability of future attack.

AHP OUTPUTS WILL BE ACCEPTED ONLY IF THE CONSISTENCY RATIO IS BELOW 0.10.
If CR >= 0.10, review inconsistent pairwise judgements; do not force weights.

CRITERIA TO COMPARE:
"""
    instructions += "\n".join(f"- {name}: {description}" for name, description in CRITERIA)
    with open(instructions_path, "w", encoding="utf-8") as handle:
        handle.write(instructions)

    print("\nCRS context input templates created successfully.\n")
    print(f"Source ZAP findings: {len(source_rows)}")
    print(f"Annotation template: {annotation_path}")
    print(f"Scoring rubric:      {rubric_path}")
    print(f"AHP input template:  {ahp_path} ({len(ahp_rows)} comparisons)")
    print(f"AHP instructions:    {instructions_path}")
    print("\nNo context annotations or AHP judgements were invented.")


if __name__ == "__main__":
    main()
