"""
Test unauthenticated HTTP reachability for the 31 OWASP-mapped ZAP findings.

Run from the CAQ-WSRA project root:
    python scripts/test_zap_endpoint_auth_access.py

Input:
    data/processed/crs/zap_finding_level_context_review.csv

Output:
    data/processed/crs/zap_endpoint_auth_access_tests.csv
    data/processed/crs/zap_endpoint_auth_access_summary.json

Safety/method:
- Sends ordinary unauthenticated GET requests only to URLs already present in
  the user's own ZAP scan for the local Juice Shop demo.
- Rewrites the Docker-only hostname `caq-juice-shop` to `127.0.0.1`.
- Does not send credentials, cookies, exploit payloads, or modify data.
- Does not assign final authentication scores. HTTP reachability is evidence
  for review, not proof of exploitability or authentication requirements.
"""

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import requests

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_FILE = CRS_DIR / "zap_finding_level_context_review.csv"
OUTPUT_CSV = CRS_DIR / "zap_endpoint_auth_access_tests.csv"
OUTPUT_JSON = CRS_DIR / "zap_endpoint_auth_access_summary.json"

DOCKER_HOSTNAME = "caq-juice-shop"
LOCAL_HOSTNAME = "127.0.0.1"
TIMEOUT_SECONDS = 7


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader), list(reader.fieldnames)


def localize_url(original_url):
    parts = urlsplit(original_url)
    if not parts.scheme or not parts.hostname:
        raise ValueError(f"Invalid URL: {original_url}")

    hostname = parts.hostname
    if hostname == DOCKER_HOSTNAME:
        host = LOCAL_HOSTNAME
    else:
        host = hostname

    # Preserve explicit port and IPv6 bracket formatting where relevant.
    if parts.port:
        netloc = f"{host}:{parts.port}"
    else:
        netloc = host

    return urlunsplit((
        parts.scheme,
        netloc,
        parts.path,
        parts.query,
        "",  # Do not transmit fragments.
    ))


def classify_response(response):
    status = response.status_code
    final_path = urlsplit(response.url).path.lower()
    redirect_paths = [urlsplit(r.url).path.lower() for r in response.history]

    login_terms = ("login", "signin", "sign-in", "auth")
    redirected_to_login = any(
        any(term in path for term in login_terms)
        for path in redirect_paths + [final_path]
    )

    if status in (401, 407):
        return "AUTHENTICATION_CHALLENGE", (
            "The unauthenticated request received an HTTP authentication challenge."
        )

    if status == 403:
        return "FORBIDDEN_OR_RESTRICTED_REVIEW", (
            "HTTP 403 was returned. This may be authentication, authorization, "
            "WAF, or route policy; inspect manually."
        )

    if redirected_to_login:
        return "LOGIN_REDIRECT_OBSERVED", (
            "The request was redirected to a path that appears to be an authentication page."
        )

    if 200 <= status < 300:
        return "RESOURCE_REACHED_WITHOUT_SESSION", (
            "The resource returned a successful response without supplied credentials "
            "or cookies. This does not by itself prove that authentication is irrelevant "
            "to exploiting the reported weakness."
        )

    if 300 <= status < 400:
        return "REDIRECT_REQUIRES_REVIEW", (
            "A redirect occurred but no clear login redirect was identified."
        )

    return "OTHER_RESPONSE_REQUIRES_REVIEW", (
        "The response does not establish whether authentication is required."
    )


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input file not found:\n{INPUT_FILE}\n"
            "Run prepare_finding_level_context_review.py first."
        )

    rows, _ = read_csv(INPUT_FILE)
    mapped = [
        row for row in rows
        if (row.get("owasp_mapping_status") or "").strip().upper() == "MAPPED"
    ]

    if not mapped:
        raise ValueError("No OWASP-mapped findings found in the input CSV.")

    request_headers = {
        "User-Agent": "CAQ-WSRA-Local-Context-Audit/1.0",
        "Accept": "text/html,application/json,*/*",
        "Cache-Control": "no-cache",
    }

    # Test each distinct URL once, then associate the result with each finding.
    url_results = {}
    request_errors = Counter()

    distinct_urls = sorted({
        (row.get("url") or "").strip()
        for row in mapped
        if (row.get("url") or "").strip()
    })

    print("\n=== UNAUTHENTICATED ZAP ENDPOINT ACCESS TEST ===")
    print(f"Mapped findings: {len(mapped)}")
    print(f"Distinct URLs:   {len(distinct_urls)}")
    print("Requests are ordinary GETs with no credentials/cookies.")
    print("Docker hostname caq-juice-shop is mapped to 127.0.0.1.")

    for index, original_url in enumerate(distinct_urls, start=1):
        test_url = localize_url(original_url)
        print(f"[{index}/{len(distinct_urls)}] GET {test_url}")

        try:
            # New request without a cookie jar or authentication.
            # requests.get creates a fresh session for this URL, so cookies
            # returned by a prior endpoint are never carried into this test.
            response = requests.get(
                test_url,
                headers=request_headers,
                timeout=TIMEOUT_SECONDS,
                allow_redirects=True,
                stream=True,
                proxies={"http": "", "https": ""},
            )

            # Only read a small sample; do not save response bodies.
            sample = next(response.iter_content(chunk_size=1024), b"")
            result, explanation = classify_response(response)

            url_results[original_url] = {
                "test_url": test_url,
                "http_status": response.status_code,
                "final_url": response.url,
                "redirect_count": len(response.history),
                "redirect_chain": " -> ".join(
                    [r.url for r in response.history] + [response.url]
                ),
                "content_type": response.headers.get("Content-Type", ""),
                "response_sample_bytes": len(sample),
                "access_test_result": result,
                "interpretation": explanation,
                "error": "",
            }
            response.close()

        except requests.RequestException as exc:
            error_type = type(exc).__name__
            request_errors[error_type] += 1
            url_results[original_url] = {
                "test_url": test_url,
                "http_status": "",
                "final_url": "",
                "redirect_count": "",
                "redirect_chain": "",
                "content_type": "",
                "response_sample_bytes": "",
                "access_test_result": "REQUEST_FAILED_REQUIRES_REVIEW",
                "interpretation": (
                    "The request failed. This does not prove that authentication is required; "
                    "check container status, port binding, routing and firewall."
                ),
                "error": f"{error_type}: {exc}",
            }

    output_rows = []
    result_counts = Counter()
    alert_counts = defaultdict(Counter)

    for row in mapped:
        original_url = (row.get("url") or "").strip()
        result = url_results.get(original_url, {})
        access_result = result.get("access_test_result", "URL_MISSING")
        result_counts[access_result] += 1
        alert_counts[row.get("alert_name", "Unknown")][access_result] += 1

        output_rows.append({
            "finding_id": row.get("finding_id", ""),
            "alert_name": row.get("alert_name", ""),
            "normalized_cwe": row.get("normalized_cwe", ""),
            "owasp_category": row.get("owasp_category", ""),
            "original_zap_url": original_url,
            "test_url": result.get("test_url", ""),
            "http_status": result.get("http_status", ""),
            "final_url": result.get("final_url", ""),
            "redirect_count": result.get("redirect_count", ""),
            "redirect_chain": result.get("redirect_chain", ""),
            "content_type": result.get("content_type", ""),
            "access_test_result": access_result,
            "interpretation": result.get("interpretation", ""),
            "error": result.get("error", ""),
            "authentication_requirement_score": "",
            "manual_review_status": "REVIEW_HTTP_EVIDENCE_BEFORE_SCORING",
        })

    fields = [
        "finding_id", "alert_name", "normalized_cwe", "owasp_category",
        "original_zap_url", "test_url", "http_status", "final_url",
        "redirect_count", "redirect_chain", "content_type",
        "access_test_result", "interpretation", "error",
        "authentication_requirement_score", "manual_review_status",
    ]

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(output_rows)

    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(INPUT_FILE.relative_to(ROOT)),
        "mapped_findings_tested": len(mapped),
        "distinct_urls_tested": len(distinct_urls),
        "http_method": "GET",
        "credentials_supplied": False,
        "cookies_supplied": False,
        "docker_hostname_rewrite": {
            "from": DOCKER_HOSTNAME,
            "to": LOCAL_HOSTNAME,
        },
        "finding_result_counts": dict(result_counts),
        "request_errors_by_type": dict(request_errors),
        "alert_group_results": {
            alert: dict(counts)
            for alert, counts in sorted(alert_counts.items())
        },
        "important_limitation": (
            "Successful unauthenticated resource access is not automatically equivalent "
            "to a vulnerability exploitation authentication requirement. Review the exact "
            "weakness and endpoint before assigning a numerical score. No scores are assigned."
        ),
        "output_file": str(OUTPUT_CSV.relative_to(ROOT)),
    }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== RESULTS BY FINDING ===")
    for label, count in result_counts.most_common():
        print(f"{label}: {count}")

    print("\nCreated:")
    print(f"  {OUTPUT_CSV}")
    print(f"  {OUTPUT_JSON}")
    print("\nNo authentication scores were assigned automatically.")
    print("Review these results before updating the CRS annotation CSV.")


if __name__ == "__main__":
    main()
