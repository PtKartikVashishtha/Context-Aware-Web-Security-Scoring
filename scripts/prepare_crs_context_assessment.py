"""
Prepare the next CRS context-assessment workspace.

Run from the CAQ-WSRA project root:
    python scripts/prepare_crs_context_assessment.py

Reads:
    data/processed/crs/zap_context_annotation_confidence_filled.csv
    data/processed/crs/zap_ml_cohort_prior_by_finding.csv (optional)

Creates:
    data/processed/crs/application_context_assessment.json
    data/processed/crs/zap_context_review.csv
    data/processed/crs/context_assessment_rubric.csv

No missing contextual values are guessed. Application-level fields remain
pending until supported by deployment/application evidence. Finding-level
authentication/exploit evidence remains pending. Known exploitation is set
to UNKNOWN (score blank) where no direct finding-to-CVE evidence exists.
"""

import csv
import json
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_FILE = CRS_DIR / "zap_context_annotation_confidence_filled.csv"
COHORT_FILE = CRS_DIR / "zap_ml_cohort_prior_by_finding.csv"

APPLICATION_JSON = CRS_DIR / "application_context_assessment.json"
REVIEW_CSV = CRS_DIR / "zap_context_review.csv"
RUBRIC_CSV = CRS_DIR / "context_assessment_rubric.csv"


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input file not found:\n{INPUT_FILE}\n"
            "Run scripts/fill_zap_detection_confidence.py first."
        )

    rows = read_csv(INPUT_FILE)
    if not rows:
        raise ValueError("The confidence-filled ZAP CSV contains no rows.")

    # Optional historical cohort prior lookup, joined only by finding ID.
    cohort_by_id = {}
    if COHORT_FILE.exists():
        for cohort in read_csv(COHORT_FILE):
            finding_id = (cohort.get("finding_id") or "").strip()
            if finding_id:
                cohort_by_id[finding_id] = cohort

    # Application-level profile: intentionally not filled without evidence.
    application_profile = {
        "application": "OWASP Juice Shop demonstration instance",
        "container_name_recorded": "caq-juice-shop",
        "assessment_created_utc": datetime.now(timezone.utc).isoformat(),
        "deployment_scope": {
            "value": "Standalone Docker demonstration instance (provisional description)",
            "evidence": "Prior project setup notes identify the bkimminich/juice-shop container.",
            "status": "PROVISIONAL",
            "note": "Confirm this is the isolated test instance and not connected to production systems."
        },
        "application_level_context": {
            "exposure_level": {
                "value": None,
                "score": None,
                "status": "PENDING_VERIFICATION",
                "evidence_required": (
                    "Confirm local, LAN and internet reachability. A localhost HTTP 200 "
                    "or Docker 0.0.0.0 binding alone does not prove public reachability."
                ),
                "proposed_scale": {
                    "local_only": 0.0,
                    "internal_or_lan": 0.5,
                    "publicly_reachable": 1.0
                }
            },
            "asset_criticality": {
                "value": None,
                "score": None,
                "status": "PENDING_OWNER_CONFIRMATION",
                "evidence_required": (
                    "Confirm the business/service importance of this instance and whether "
                    "it supports any real operational process."
                ),
                "proposed_scale": {
                    "low": 0.25,
                    "medium": 0.5,
                    "high": 0.75,
                    "critical": 1.0
                }
            },
            "data_sensitivity": {
                "value": None,
                "score": None,
                "status": "PENDING_DATA_REVIEW",
                "evidence_required": (
                    "Confirm whether the instance contains only synthetic/demo data or "
                    "any real personal, customer, financial, credential or business data."
                ),
                "proposed_scale": {
                    "public_or_synthetic": 0.0,
                    "internal": 0.33,
                    "confidential": 0.67,
                    "highly_sensitive": 1.0
                }
            }
        },
        "important_rule": (
            "Do not copy application-level values to findings until the application "
            "profile is confirmed. Preserve unknown values as null, not zero."
        )
    }

    REVIEW_FIELD_GUIDE = [
        {
            "parameter": "Exposure Level",
            "scope": "Application-level",
            "assessment_evidence": (
                "Local, LAN and internet reachability tests; Docker port binding; "
                "host firewall and router configuration."
            ),
            "scale": "Local only=0.00; internal/LAN=0.50; public internet=1.00",
            "status": "PENDING_VERIFICATION"
        },
        {
            "parameter": "Asset Criticality",
            "scope": "Application-level",
            "assessment_evidence": (
                "Application owner confirmation of business function, dependency and "
                "operational impact if unavailable or compromised."
            ),
            "scale": "Low=0.25; medium=0.50; high=0.75; critical=1.00",
            "status": "PENDING_OWNER_CONFIRMATION"
        },
        {
            "parameter": "Data Sensitivity",
            "scope": "Application-level",
            "assessment_evidence": (
                "Inspect database/content and confirm whether data is synthetic, public, "
                "internal, confidential or highly sensitive."
            ),
            "scale": "Public/synthetic=0.00; internal=0.33; confidential=0.67; highly sensitive=1.00",
            "status": "PENDING_DATA_REVIEW"
        },
        {
            "parameter": "Authentication Requirement",
            "scope": "Finding/endpoint-level",
            "assessment_evidence": (
                "Check whether the exact affected URL/resource can be reached without "
                "authentication; record test account/session conditions."
            ),
            "scale": (
                "No authentication=1.00; weak/limited access=0.67; "
                "normal authentication=0.33; strong access restrictions=0.00"
            ),
            "status": "PENDING_ENDPOINT_REVIEW"
        },
        {
            "parameter": "Exploit Availability",
            "scope": "Finding/vulnerability-level",
            "assessment_evidence": (
                "Require a public exploit or proof-of-concept applicable to the exact "
                "vulnerability class/technology and affected version."
            ),
            "scale": "No known exploit=0.00; PoC=0.50; reliable public exploit=1.00",
            "status": "PENDING_EVIDENCE"
        },
        {
            "parameter": "Known Exploitation Status",
            "scope": "Finding/vulnerability-level",
            "assessment_evidence": (
                "Require a direct CVE association and matching CISA KEV or other "
                "credible observed-exploitation evidence. CWE-level cohort rate is not "
                "evidence that this particular finding was exploited."
            ),
            "scale": "Not confirmed=0.00; confirmed=1.00; unknown remains blank",
            "status": "UNKNOWN_UNTIL_DIRECT_EVIDENCE"
        },
        {
            "parameter": "Detection Confidence",
            "scope": "Finding-level",
            "assessment_evidence": "ZAP native confidence field.",
            "scale": "High=0.75; medium=0.50; low=0.25",
            "status": "MAPPED_FROM_ZAP_CONFIDENCE_NOT_MANUALLY_VERIFIED"
        },
    ]

    rubric_rows = REVIEW_FIELD_GUIDE

    # Keep actual base template rows; make unknowns explicit without encoding zero.
    review_rows = []
    for source in rows:
        row = dict(source)
        finding_id = (row.get("finding_id") or "").strip()
        cohort = cohort_by_id.get(finding_id, {})

        # Unknown is categorical; numeric score intentionally remains empty.
        if not (row.get("known_exploitation_status") or "").strip():
            row["known_exploitation_status"] = "UNKNOWN"
        row["known_exploitation_score"] = ""

        # Do not manufacture endpoint authentication or exploit evidence.
        if not (row.get("authentication_requirement") or "").strip():
            row["authentication_requirement"] = "UNKNOWN"
        row["authentication_requirement_score"] = ""

        if not (row.get("exploit_availability") or "").strip():
            row["exploit_availability"] = "UNKNOWN"
        row["exploit_availability_score"] = ""

        # Application-level values remain blank pending profile verification.
        for col in (
            "exposure_level", "exposure_score",
            "asset_criticality", "asset_criticality_score",
            "data_sensitivity", "data_sensitivity_score",
        ):
            if not (row.get(col) or "").strip():
                row[col] = ""

        # Attach historical cohort information in explicitly named audit columns.
        row["historical_cohort_size"] = cohort.get("historical_cve_cohort_size", "")
        row["historical_cohort_kev_count"] = cohort.get("cohort_known_exploited_count", "")
        row["historical_cohort_kev_rate"] = cohort.get("cohort_known_exploitation_rate", "")
        row["historical_cohort_ml_base_proxy"] = cohort.get(
            "calibrated_cohort_base_score_0_100", ""
        )
        row["historical_cohort_status"] = cohort.get("cohort_status", "NO_COHORT_RECORD")

        row["annotation_source"] = (
            "ZAP native confidence plus separate historical cohort reference; "
            "other contextual parameters not yet evidenced."
        )
        row["annotation_notes"] = (
            "Detection confidence mapped from ZAP. Exposure/criticality/data sensitivity "
            "pending application review; authentication/exploit availability pending "
            "endpoint/vulnerability evidence; known exploitation unknown without direct CVE link. "
            "Historical cohort fields are group-level proxies only."
        )
        row["context_annotation_status"] = "PARTIAL_CONTEXT_REVIEW_REQUIRED"
        review_rows.append(row)

    # Include any original fields plus explicit cohort audit columns.
    fields = list(rows[0].keys())
    for field in (
        "historical_cohort_size",
        "historical_cohort_kev_count",
        "historical_cohort_kev_rate",
        "historical_cohort_ml_base_proxy",
        "historical_cohort_status",
    ):
        if field not in fields:
            fields.append(field)

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    write_csv(REVIEW_CSV, review_rows, fields)
    write_csv(RUBRIC_CSV, rubric_rows, [
        "parameter", "scope", "assessment_evidence", "scale", "status"
    ])

    with APPLICATION_JSON.open("w", encoding="utf-8") as f:
        json.dump(application_profile, f, indent=2)

    mapped_count = sum(
        1 for r in review_rows
        if (r.get("owasp_mapping_status") or "").strip().upper() == "MAPPED"
    )
    high = sum(1 for r in review_rows if (r.get("confidence") or "").strip().lower() == "high")
    medium = sum(1 for r in review_rows if (r.get("confidence") or "").strip().lower() == "medium")
    low = sum(1 for r in review_rows if (r.get("confidence") or "").strip().lower() == "low")
    cohort_supported = sum(
        1 for r in review_rows
        if r.get("historical_cohort_status") == "COHORT_PROXY_AVAILABLE_NOT_INDIVIDUAL_PREDICTION"
    )

    print("\n=== CRS CONTEXT ASSESSMENT WORKSPACE ===")
    print(f"ZAP findings: {len(review_rows)}")
    print(f"OWASP-mapped findings: {mapped_count}")
    print(f"Detection confidence: High={high}, Medium={medium}, Low={low}")
    print(f"Findings with historical cohort proxy: {cohort_supported}")
    print("\nApplication-level fields remain pending:")
    print("  Exposure, Asset Criticality, Data Sensitivity")
    print("Finding-level fields remain pending:")
    print("  Authentication Requirement, Exploit Availability, Known Exploitation")
    print("\nCreated:")
    print(f"  {APPLICATION_JSON}")
    print(f"  {REVIEW_CSV}")
    print(f"  {RUBRIC_CSV}")
    print("\nNo unknown contextual value was converted to zero.")


if __name__ == "__main__":
    main()
