"""
Prepare BLINDED expert ground-truth review templates for CAQ-WSRA ranking validation.

In accordance with Phase 7 instructions:
- The PRIMARY template (`crs_blinded_expert_review_template.csv`) contains strictly the 21
  exact-cohort supported findings (EXACT_COHORT_PROXY) matching the original strict protocol.
- An EXTENDED template (`crs_blinded_expert_review_template_option2_extended.csv`) contains all
  26 supported findings (including the 5 OWASP_CATEGORY_PROXY findings under Option 2).
- Neither template exposes CRS scores, ML scores, CVSS scores, or algorithmic ranks.
- Reviewer fields (expert_priority_rank, expert_relevance_0_3, reviewer_id, reviewer_rationale)
  remain completely blank for independent expert scoring.
"""

from __future__ import annotations
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"
BOUNDS_CSV = CRS_DIR / "crs_full_formula_cohort_proxy_bounds.csv"
ZAP_DETAIL_CSV = CRS_DIR / "zap_finding_level_context_auth_review.csv"
OUTPUT_PRIMARY_CSV = CRS_DIR / "crs_blinded_expert_review_template.csv"
OUTPUT_EXTENDED_CSV = CRS_DIR / "crs_blinded_expert_review_template_option2_extended.csv"
OUTPUT_GROUND_TRUTH_CSV = CRS_DIR / "crs_expert_ground_truth_template.csv"


def build_blinded_rows(bounds_rows: list[dict[str, str]], detail_map: dict[str, dict[str, str]], target_proxy_types: set[str], max_rank: int) -> list[dict[str, str]]:
    blinded_rows = []
    for r in bounds_rows:
        fid = r.get("finding_id", "")
        proxy_type = r.get("proxy_type", "")
        if proxy_type not in target_proxy_types:
            continue

        detail = detail_map.get(fid, {})
        alert_name = r.get("alert_name", "")
        cwe = r.get("normalized_cwe", "")
        owasp = r.get("owasp_category", "")

        url = detail.get("url", detail.get("authentication_test_url", "http://caq-juice-shop:3000/"))
        method = detail.get("method", "GET")
        desc = detail.get("description", "")
        evidence = detail.get("evidence", detail.get("authentication_requirement_evidence", ""))

        # Synthesize technical impact description without exposing numeric scores
        impact = ""
        if "CORS" in alert_name:
            impact = "Overly permissive CORS configuration permits cross-origin read access to sensitive API responses from unauthorized external origins."
        elif "Content Security Policy" in alert_name:
            impact = "Missing CSP allows unrestricted inline script execution and unvalidated framing, increasing XSS exploitability."
        elif "Cross-Origin-Embedder" in alert_name or "Cross-Origin-Opener" in alert_name:
            impact = "Missing COEP/COOP leaves the browsing context open to cross-origin information leaks and Spectre-style timing side channels."
        elif "Dangerous JS Functions" in alert_name:
            impact = "Client-side code includes dangerous native JavaScript functions (e.g. eval, postMessage) that can be abused for client execution."
        elif "Timestamp Disclosure" in alert_name:
            impact = "Leaked Unix timestamp reveals server clock skew and epoch reference data, providing minor reconnaissance information."

        context_notes = "Target: OWASP Juice Shop (Web Application). Network: Docker binding 0.0.0.0:3000. Data: Demonstration/synthetic mock database."

        blinded_rows.append({
            "finding_id": fid,
            "alert_name": alert_name,
            "description": desc.strip().replace("\n", " ")[:300],
            "url_or_endpoint": url,
            "http_method": method,
            "cwe_id": cwe,
            "owasp_category": owasp,
            "scanner_evidence": evidence.strip().replace("\n", " ")[:200],
            "observed_impact_summary": impact,
            "deployment_context_notes": context_notes,
            "expert_priority_rank": "",       # BLANK: Reviewer fills 1 to max_rank (1 = Highest Priority)
            "expert_relevance_0_3": "",       # BLANK: Reviewer fills 0 (None), 1 (Low), 2 (Med), 3 (High/Critical)
            "reviewer_id": "",                # BLANK: Reviewer name/identifier
            "reviewer_rationale": "",         # BLANK: Reviewer notes/reasoning
        })
    return blinded_rows


def main():
    if not BOUNDS_CSV.exists():
        raise FileNotFoundError(f"Missing bounds CSV: {BOUNDS_CSV}")

    with open(BOUNDS_CSV, "r", encoding="utf-8-sig") as f:
        bounds_rows = list(csv.DictReader(f))

    detail_map = {}
    if ZAP_DETAIL_CSV.exists():
        with open(ZAP_DETAIL_CSV, "r", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                detail_map[r.get("finding_id")] = r

    fields = [
        "finding_id",
        "alert_name",
        "cwe_id",
        "owasp_category",
        "url_or_endpoint",
        "http_method",
        "description",
        "scanner_evidence",
        "observed_impact_summary",
        "deployment_context_notes",
        "expert_priority_rank",
        "expert_relevance_0_3",
        "reviewer_id",
        "reviewer_rationale",
    ]

    # 1. PRIMARY TEMPLATE: Exactly 21 findings (EXACT_COHORT_PROXY only)
    primary_rows = build_blinded_rows(bounds_rows, detail_map, {"EXACT_COHORT_PROXY"}, 21)
    with open(OUTPUT_PRIMARY_CSV, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(primary_rows)

    # Also update crs_expert_ground_truth_template.csv (21 rows matching strict protocol)
    with open(OUTPUT_GROUND_TRUTH_CSV, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(primary_rows)

    # 2. EXTENDED TEMPLATE: Exactly 26 findings (EXACT_COHORT_PROXY + OWASP_CATEGORY_PROXY)
    extended_rows = build_blinded_rows(bounds_rows, detail_map, {"EXACT_COHORT_PROXY", "OWASP_CATEGORY_PROXY"}, 26)
    with open(OUTPUT_EXTENDED_CSV, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(extended_rows)

    print(f"Primary Blinded Template created: {OUTPUT_PRIMARY_CSV.name} ({len(primary_rows)} rows, exact cohorts only)")
    print(f"Extended Blinded Template created: {OUTPUT_EXTENDED_CSV.name} ({len(extended_rows)} rows, exact + category fallback)")


if __name__ == "__main__":
    main()
