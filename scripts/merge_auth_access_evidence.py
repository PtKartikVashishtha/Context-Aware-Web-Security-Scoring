"""
Merge unauthenticated endpoint test evidence into finding-level context review.

Run from the CAQ-WSRA project root:
    python scripts/merge_auth_access_evidence.py

Inputs:
    data/processed/crs/zap_finding_level_context_review.csv
    data/processed/crs/zap_endpoint_auth_access_tests.csv

Outputs:
    data/processed/crs/zap_finding_level_context_auth_review.csv
    data/processed/crs/zap_auth_access_evidence_summary.json

Scoring policy:
- RESOURCE_REACHED_WITHOUT_SESSION -> candidate score 1.00 for "no authentication
  needed to retrieve the affected resource", clearly marked PROVISIONAL.
- HTTP 403, redirects, request errors -> no numerical score; manual review.
- Candidate score is not automatically treated as proof that exploiting the
  weakness needs no authentication.
- Original input files are never overwritten.
"""

import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

REVIEW_INPUT = CRS_DIR / "zap_finding_level_context_review.csv"
TEST_INPUT = CRS_DIR / "zap_endpoint_auth_access_tests.csv"

OUTPUT_CSV = CRS_DIR / "zap_finding_level_context_auth_review.csv"
OUTPUT_JSON = CRS_DIR / "zap_auth_access_evidence_summary.json"


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader), list(reader.fieldnames)


def main():
    for path in (REVIEW_INPUT, TEST_INPUT):
        if not path.exists():
            raise FileNotFoundError(
                f"Required file not found:\n{path}\n"
                "Run the previous context review and endpoint test scripts first."
            )

    review_rows, review_fields = read_csv(REVIEW_INPUT)
    test_rows, _ = read_csv(TEST_INPUT)

    tests_by_id = {
        (row.get("finding_id") or "").strip(): row
        for row in test_rows
        if (row.get("finding_id") or "").strip()
    }

    counts = Counter()
    output_rows = []
    manual_review_rows = []

    for original in review_rows:
        row = dict(original)
        finding_id = (row.get("finding_id") or "").strip()
        test = tests_by_id.get(finding_id, {})
        result = (test.get("access_test_result") or "").strip()
        status_code = (test.get("http_status") or "").strip()
        interpretation = (test.get("interpretation") or "").strip()

        row["authentication_requirement_evidence"] = result or "NO_TEST_RECORD"
        row["authentication_test_http_status"] = status_code
        row["authentication_test_url"] = test.get("test_url", "")
        row["authentication_test_interpretation"] = interpretation

        if result == "RESOURCE_REACHED_WITHOUT_SESSION":
            row["authentication_requirement_candidate"] = (
                "No login required to retrieve affected resource"
            )
            row["authentication_requirement_candidate_score"] = "1.00"
            row["authentication_review_status"] = (
                "PROVISIONAL_RESOURCE_ACCESS_EVIDENCE_ONLY"
            )
            counts["resource_reached_without_session"] += 1

        elif result == "FORBIDDEN_OR_RESTRICTED_REVIEW":
            row["authentication_requirement_candidate"] = (
                "HTTP 403; restriction cause not established"
            )
            row["authentication_requirement_candidate_score"] = ""
            row["authentication_review_status"] = "MANUAL_REVIEW_403"
            counts["http_403_manual_review"] += 1
            manual_review_rows.append({
                "finding_id": finding_id,
                "alert_name": row.get("alert_name", ""),
                "url": test.get("test_url", ""),
                "http_status": status_code,
                "interpretation": interpretation,
            })

        elif result:
            row["authentication_requirement_candidate"] = (
                "Inconclusive endpoint response"
            )
            row["authentication_requirement_candidate_score"] = ""
            row["authentication_review_status"] = "MANUAL_REVIEW_INCONCLUSIVE"
            counts["other_inconclusive"] += 1

        else:
            row["authentication_requirement_candidate"] = "No test evidence"
            row["authentication_requirement_candidate_score"] = ""
            row["authentication_review_status"] = "NO_TEST_RECORD"
            counts["no_test_record"] += 1

        # Keep the original final-score field blank pending review.
        row["authentication_requirement"] = (
            row.get("authentication_requirement") or "UNKNOWN"
        )
        row["authentication_requirement_score"] = ""

        output_rows.append(row)

    extra_fields = [
        "authentication_requirement_evidence",
        "authentication_test_http_status",
        "authentication_test_url",
        "authentication_test_interpretation",
        "authentication_requirement_candidate",
        "authentication_requirement_candidate_score",
        "authentication_review_status",
    ]
    fields = list(review_fields)
    for name in extra_fields:
        if name not in fields:
            fields.append(name)

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(output_rows)

    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "review_input": str(REVIEW_INPUT.relative_to(ROOT)),
        "test_input": str(TEST_INPUT.relative_to(ROOT)),
        "findings_in_review": len(review_rows),
        "test_records": len(test_rows),
        "finding_result_counts": dict(counts),
        "http_403_rows_for_manual_review": manual_review_rows,
        "scoring_interpretation": (
            "Candidate score 1.00 only means the affected resource was retrieved "
            "without a supplied login session. It is provisional evidence for the "
            "authentication parameter, not proof that every exploit path is unauthenticated. "
            "The canonical authentication_requirement_score remains blank."
        ),
        "output_csv": str(OUTPUT_CSV.relative_to(ROOT)),
    }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== AUTHENTICATION EVIDENCE MERGE ===")
    print(f"Findings in review: {len(review_rows)}")
    print(f"Reached without session: {counts['resource_reached_without_session']}")
    print(f"HTTP 403 requiring review: {counts['http_403_manual_review']}")
    print(f"Other inconclusive: {counts['other_inconclusive']}")
    print(f"Without test record: {counts['no_test_record']}")

    if manual_review_rows:
        print("\n=== HTTP 403 FINDING(S) FOR MANUAL REVIEW ===")
        for item in manual_review_rows:
            print(
                f"{item['finding_id']} | {item['alert_name']} | "
                f"HTTP {item['http_status']} | {item['url']}"
            )

    print("\nCreated:")
    print(f"  {OUTPUT_CSV}")
    print(f"  {OUTPUT_JSON}")
    print("\nCanonical authentication scores remain blank pending manual interpretation.")


if __name__ == "__main__":
    main()
