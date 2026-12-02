"""
Audit whether ZAP findings contain the features required by the CVE-trained ML model.

Run from the project root:
    python scripts/audit_ml_to_zap_compatibility.py

This script DOES NOT invent missing CVSS/vector values and DOES NOT generate ML scores.
It reports whether each ZAP finding can be scored directly or whether a CWE-level
historical cohort may be available as a clearly-labelled proxy.
"""

import csv
import json
import re
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_DATASET = ROOT / "data" / "processed" / "public_dataset_v1.csv"

ZAP_CANDIDATES = [
    ROOT / "data" / "processed" / "crs" / "zap_context_annotation_mapped_review.csv",
    ROOT / "data" / "processed" / "zap_context_annotation_mapped_review.csv",
    ROOT / "data" / "processed" / "zap_findings_unique_owasp_2025.csv",
    ROOT / "data" / "processed" / "crs" / "zap_context_annotation_template.csv",
]

OUTPUT_DIR = ROOT / "data" / "processed" / "crs"
OUTPUT_CSV = OUTPUT_DIR / "ml_to_zap_compatibility_audit.csv"
OUTPUT_JSON = OUTPUT_DIR / "ml_to_zap_compatibility_summary.json"

MODEL_FEATURES = [
    "cvss_base_score", "attack_vector", "attack_complexity",
    "privileges_required", "user_interaction", "primary_cwe",
    "primary_owasp_category",
]
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def first_nonempty(row, names):
    for name in names:
        value = row.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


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


def is_present(value):
    return value is not None and str(value).strip() not in ("", "NA", "N/A", "None", "null")


def main():
    if not PUBLIC_DATASET.exists():
        raise FileNotFoundError(f"Public CVE dataset not found: {PUBLIC_DATASET}")

    zap_file = next((p for p in ZAP_CANDIDATES if p.exists()), None)
    if zap_file is None:
        searched = "\n".join(str(p) for p in ZAP_CANDIDATES)
        raise FileNotFoundError("Could not locate ZAP CSV. Searched:\n" + searched)

    print("Loading public CVE dataset...")
    public_rows = read_csv(PUBLIC_DATASET)

    exact_pair_counts = Counter()
    primary_cwe_counts = Counter()
    any_cwe_counts = Counter()

    for row in public_rows:
        primary_cwe = normalize_cwe(row.get("primary_cwe", ""))
        category = normalize_owasp(row.get("primary_owasp_category", ""))
        if primary_cwe:
            primary_cwe_counts[primary_cwe] += 1
            if category:
                exact_pair_counts[(primary_cwe, category)] += 1

        all_cwes = row.get("all_cwes", "") or ""
        for token in re.findall(r"(?:CWE-)?\d+", all_cwes, flags=re.IGNORECASE):
            cwe = normalize_cwe(token)
            if cwe:
                any_cwe_counts[cwe] += 1

    print(f"Public CVE rows: {len(public_rows):,}")
    print(f"Reading ZAP file: {zap_file}")
    zap_rows = read_csv(zap_file)

    audit_rows = []
    direct_scoreable = direct_cve_references = 0
    pair_cohort_available = cwe_cohort_available = 0
    missing_feature_counts = Counter()
    status_counts = Counter()

    for row in zap_rows:
        finding_id = first_nonempty(row, ["finding_id", "id", "original_finding_id"])
        alert_name = first_nonempty(row, ["alert_name", "name", "alert"])
        cwe = normalize_cwe(first_nonempty(row, ["normalized_cwe", "cwe_id", "primary_cwe"]))
        owasp = normalize_owasp(first_nonempty(row, ["owasp_category", "primary_owasp_category"]))

        joined_text = " ".join(str(v) for v in row.values() if v is not None)
        cves = sorted(set(m.upper() for m in CVE_PATTERN.findall(joined_text)))
        if cves:
            direct_cve_references += 1

        values = {
            "cvss_base_score": first_nonempty(row, ["cvss_base_score", "cvss"]),
            "attack_vector": first_nonempty(row, ["attack_vector"]),
            "attack_complexity": first_nonempty(row, ["attack_complexity"]),
            "privileges_required": first_nonempty(row, ["privileges_required"]),
            "user_interaction": first_nonempty(row, ["user_interaction"]),
            "primary_cwe": cwe,
            "primary_owasp_category": owasp,
        }
        missing = [f for f in MODEL_FEATURES if not is_present(values.get(f, ""))]
        for feature in missing:
            missing_feature_counts[feature] += 1

        can_score_directly = not missing
        if can_score_directly:
            direct_scoreable += 1

        exact_count = exact_pair_counts.get((cwe, owasp), 0) if cwe and owasp else 0
        primary_count = primary_cwe_counts.get(cwe, 0) if cwe else 0
        any_count = any_cwe_counts.get(cwe, 0) if cwe else 0
        if exact_count:
            pair_cohort_available += 1
        if primary_count or any_count:
            cwe_cohort_available += 1

        if can_score_directly and cves:
            status = "DIRECT_FEATURES_AND_CVE_REFERENCE_PRESENT"
        elif can_score_directly:
            status = "FEATURES_PRESENT_BUT_NO_CVE_LINK"
        elif exact_count:
            status = "NOT_DIRECTLY_SCOREABLE_EXACT_CWE_OWASP_COHORT_AVAILABLE"
        elif primary_count or any_count:
            status = "NOT_DIRECTLY_SCOREABLE_CWE_COHORT_AVAILABLE"
        else:
            status = "NOT_DIRECTLY_SCOREABLE_NO_CWE_COHORT"
        status_counts[status] += 1

        audit_rows.append({
            "finding_id": finding_id,
            "alert_name": alert_name,
            "normalized_cwe": cwe,
            "owasp_category": owasp,
            "linked_cve_ids_found": ";".join(cves),
            "missing_ml_features": ";".join(missing),
            "direct_ml_score_possible_from_zap_row": "YES" if can_score_directly else "NO",
            "exact_primary_cwe_owasp_cve_count": exact_count,
            "primary_cwe_cve_count": primary_count,
            "any_cwe_reference_count": any_count,
            "audit_status": status,
            "important_note": (
                "CWE-cohort counts indicate historical reference records only; "
                "they are not an individual vulnerability prediction."
            ),
        })

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    fields = list(audit_rows[0].keys()) if audit_rows else []
    with OUTPUT_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(audit_rows)

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "zap_input_file": str(zap_file.relative_to(ROOT)),
        "public_dataset_file": str(PUBLIC_DATASET.relative_to(ROOT)),
        "public_cve_rows": len(public_rows),
        "zap_findings_audited": len(zap_rows),
        "directly_scoreable_from_zap_row": direct_scoreable,
        "findings_with_cve_reference_in_export": direct_cve_references,
        "findings_with_exact_primary_cwe_owasp_cohort": pair_cohort_available,
        "findings_with_some_cwe_cohort": cwe_cohort_available,
        "missing_feature_counts": dict(missing_feature_counts),
        "audit_status_counts": dict(status_counts),
        "interpretation": (
            "Compatibility audit only; no scores were generated. Do not invent missing "
            "CVSS/vector values. A CWE/OWASP cohort, when available, is only a historical "
            "proxy and must be labelled as such."
        ),
    }
    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== ML TO ZAP COMPATIBILITY AUDIT ===")
    print(f"ZAP findings audited: {len(zap_rows)}")
    print(f"Directly scoreable from ZAP row: {direct_scoreable}")
    print(f"Findings with CVE reference: {direct_cve_references}")
    print(f"Findings with exact CWE+OWASP cohort: {pair_cohort_available}")
    print(f"Findings with any CWE cohort: {cwe_cohort_available}")
    print("\nMissing model features:")
    for feature in MODEL_FEATURES:
        print(f"  {feature}: {missing_feature_counts.get(feature, 0)}")
    print("\nCreated:")
    print(OUTPUT_CSV)
    print(OUTPUT_JSON)
    print("\nNo ML scores were generated; missing features were not fabricated.")


if __name__ == "__main__":
    main()
