"""
Prepare a finding-level context review sheet for OWASP-mapped ZAP findings.

Run from the CAQ-WSRA project root:
    python scripts/prepare_finding_level_context_review.py

Input:
    data/processed/crs/zap_context_review_application_filled.csv

Outputs:
    data/processed/crs/zap_finding_level_context_review.csv
    data/processed/crs/zap_finding_level_context_summary.json

No authentication, exploit-availability, or known-exploitation values are inferred.
The script also flags the current Local-only exposure choice for re-verification:
localhost success + one failed phone test is insufficient to prove local-only.
"""

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_CANDIDATES = [
    CRS_DIR / "zap_context_review_application_filled.csv",
    CRS_DIR / "zap_context_review.csv",
    CRS_DIR / "zap_context_annotation_confidence_filled.csv",
]

OUTPUT_CSV = CRS_DIR / "zap_finding_level_context_review.csv"
OUTPUT_JSON = CRS_DIR / "zap_finding_level_context_summary.json"


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader), list(reader.fieldnames)


def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def first(row, *names):
    for name in names:
        value = row.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def main():
    input_file = next((p for p in INPUT_CANDIDATES if p.exists()), None)
    if input_file is None:
        searched = "\n".join(str(p) for p in INPUT_CANDIDATES)
        raise FileNotFoundError(
            "Could not find the application-filled context CSV. Searched:\n" + searched
        )

    rows, original_fields = read_csv(input_file)

    mapped_rows = [
        row for row in rows
        if first(row, "owasp_mapping_status").upper() == "MAPPED"
    ]

    if not mapped_rows:
        raise ValueError(
            "No rows with owasp_mapping_status=MAPPED were found. "
            "Check the input file and column values."
        )

    review_rows = []
    alert_summary = defaultdict(lambda: {
        "finding_count": 0,
        "urls": set(),
        "cwes": set(),
        "owasp_categories": set(),
        "zap_confidences": Counter(),
    })

    for source in mapped_rows:
        row = dict(source)

        finding_id = first(row, "finding_id")
        alert_name = first(row, "alert_name")
        cwe = first(row, "normalized_cwe", "cwe_id")
        owasp = first(row, "owasp_category")
        url = first(row, "url")
        confidence = first(row, "confidence")

        # Authentication is a finding/endpoint-level judgement.
        row["authentication_requirement"] = "UNKNOWN"
        row["authentication_requirement_score"] = ""
        row["authentication_test_status"] = "NOT_TESTED"
        row["authentication_test_evidence"] = ""
        row["authentication_review_notes"] = (
            "Test the exact affected resource without an authenticated session. "
            "Do not infer from the homepage or another endpoint."
        )

        # Exploit availability requires an applicable exploit/PoC, not just a CWE.
        row["exploit_availability"] = "UNKNOWN"
        row["exploit_availability_score"] = ""
        row["exploit_evidence_status"] = "NOT_ASSESSED"
        row["exploit_reference_url"] = ""
        row["exploit_validation_notes"] = (
            "Record a PoC/public exploit only when it applies to this exact weakness "
            "and affected technology/version. Generic CWE references are insufficient."
        )

        # No direct CVE is present in the supplied ZAP rows; retain unknown.
        row["known_exploitation_status"] = "UNKNOWN"
        row["known_exploitation_score"] = ""
        row["direct_cve_id"] = ""
        row["kev_match_status"] = "NOT_ESTABLISHED"
        row["observed_exploitation_evidence"] = ""
        row["known_exploitation_review_notes"] = (
            "No direct CVE association has been established for this finding. "
            "A CWE-level historical cohort or KEV rate does not prove that this "
            "individual ZAP finding is exploited."
        )

        # Exposure selected local-only earlier, but current evidence is insufficient.
        row["exposure_verification_status"] = "REQUIRES_REVERIFICATION"
        row["exposure_verification_note"] = (
            "Localhost HTTP 200 confirms local access only. A failed phone/LAN attempt "
            "does not prove local-only access; possible firewall, Wi-Fi client isolation "
            "or routing restrictions remain. Keep exposure score provisional."
        )

        row["finding_level_review_status"] = "PENDING_AUTH_EXPLOIT_KEV_REVIEW"

        review_rows.append(row)

        group = alert_summary[alert_name]
        group["finding_count"] += 1
        if url:
            group["urls"].add(url)
        if cwe:
            group["cwes"].add(cwe)
        if owasp:
            group["owasp_categories"].add(owasp)
        if confidence:
            group["zap_confidences"][confidence] += 1

    # Keep all original columns and append the finding-level review columns.
    extra_fields = [
        "authentication_test_status",
        "authentication_test_evidence",
        "authentication_review_notes",
        "exploit_evidence_status",
        "exploit_reference_url",
        "exploit_validation_notes",
        "direct_cve_id",
        "kev_match_status",
        "observed_exploitation_evidence",
        "known_exploitation_review_notes",
        "exposure_verification_status",
        "exposure_verification_note",
        "finding_level_review_status",
    ]
    fields = list(original_fields)
    for name in extra_fields:
        if name not in fields:
            fields.append(name)

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    write_csv(OUTPUT_CSV, review_rows, fields)

    group_output = []
    for alert_name, group in sorted(alert_summary.items()):
        group_output.append({
            "alert_name": alert_name,
            "finding_count": group["finding_count"],
            "distinct_urls": len(group["urls"]),
            "cwes": ";".join(sorted(group["cwes"])),
            "owasp_categories": ";".join(sorted(group["owasp_categories"])),
            "zap_confidence_distribution": json.dumps(
                dict(group["zap_confidences"]), sort_keys=True
            ),
        })

    auth_counts = Counter(r["authentication_requirement"] for r in review_rows)
    exploit_counts = Counter(r["exploit_availability"] for r in review_rows)
    known_counts = Counter(r["known_exploitation_status"] for r in review_rows)

    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(input_file.relative_to(ROOT)),
        "mapped_findings": len(review_rows),
        "distinct_alert_types": len(group_output),
        "authentication_status": dict(auth_counts),
        "exploit_availability_status": dict(exploit_counts),
        "known_exploitation_status": dict(known_counts),
        "exposure_warning": (
            "The current Local-only (verified) selection is not independently supported "
            "by the evidence recorded so far. localhost success plus a failed phone test "
            "does not prove local-only reachability. Re-verify before treating exposure=0 "
            "as established."
        ),
        "alert_group_summary": group_output,
        "outputs": [
            str(OUTPUT_CSV.relative_to(ROOT)),
            str(OUTPUT_JSON.relative_to(ROOT)),
        ],
        "methodological_rules": [
            "Authentication requirement must be checked for the exact affected endpoint.",
            "Exploit availability requires applicable exploit or proof-of-concept evidence.",
            "Known exploitation requires direct CVE association or direct observed-exploitation evidence.",
            "CWE cohort statistics are contextual historical proxies, not proof of individual exploitation.",
            "Unknown is not equivalent to zero.",
        ],
    }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== FINDING-LEVEL CRS CONTEXT REVIEW ===")
    print(f"Input findings: {len(rows)}")
    print(f"OWASP-mapped findings prepared: {len(review_rows)}")
    print(f"Distinct alert types: {len(group_output)}")
    print("\nFinding-level fields left UNKNOWN pending evidence:")
    print(f"  Authentication requirement: {sum(auth_counts.values())}")
    print(f"  Exploit availability:        {sum(exploit_counts.values())}")
    print(f"  Known exploitation:          {sum(known_counts.values())}")
    print("\nExposure warning:")
    print("  Local-only selection requires re-verification.")
    print("\nAlert groups:")
    for item in group_output:
        print(
            f"  {item['alert_name']}: {item['finding_count']} findings, "
            f"{item['distinct_urls']} distinct URLs, "
            f"CWE={item['cwes']}, OWASP={item['owasp_categories']}"
        )

    print("\nCreated:")
    print(f"  {OUTPUT_CSV}")
    print(f"  {OUTPUT_JSON}")
    print("\nNo finding-level risk score was fabricated.")


if __name__ == "__main__":
    main()
