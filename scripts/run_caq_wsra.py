"""
CAQ-WSRA: Automated Website Security Assessment Tool
Main Entry Point

Interactive CLI application that:
  1. Prompts for or accepts target URL.
  2. Runs OWASP ZAP Passive Baseline Scanner via Docker (or loads provided ZAP JSON).
  3. Extracts, normalises, and maps findings to OWASP Top 10:2025.
  4. Applies CAQ-WSRA Machine Learning historical cohort proxy methodology (Option 2 Policy).
  5. Computes Contextual Risk Score (CRS) bounds and deterministic rankings.
  6. Generates a standalone, professional HTML report and supporting CSV/JSON artifacts.

Usage:
    python scripts/run_caq_wsra.py
    python scripts/run_caq_wsra.py --target-url https://example.com
    python scripts/run_caq_wsra.py --target-url https://example.com --scan-minutes 10
    python scripts/run_caq_wsra.py --target-url https://example.com --zap-report-json path/to/report.json
"""

from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path
from urllib.parse import urlparse

# Ensure repository root is on sys.path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.caq_wsra_engine import CAQWSRAOrchestrator, ZAPScanner


def validate_url(url_str: str) -> tuple[bool, str, str]:
    url_str = url_str.strip()
    if not url_str:
        return False, "", "URL cannot be empty."

    # Prepend https:// if user omitted scheme
    if not re.match(r"^https?://", url_str, re.IGNORECASE):
        url_str = "https://" + url_str

    try:
        parsed = urlparse(url_str)
        if parsed.scheme.lower() not in ("http", "https"):
            return False, "", "Only HTTP and HTTPS protocols are supported."
        if not parsed.netloc:
            return False, "", "Invalid URL format: missing domain or hostname."
        if "@" in parsed.netloc:
            return False, "", "URLs with embedded credentials (user:pass@host) are rejected for security."
        normalized = f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        return True, normalized, ""
    except Exception as e:
        return False, "", f"Malformed URL: {e}"


import re


def print_banner():
    banner = """==============================================================
       CAQ-WSRA
       CONTEXT-AWARE AI & WEB SECURITY RISK ANALYZER
=============================================================="""
    print(banner)


def print_confirmation_banner(target_url: str):
    conf = f"""==============================================================
TARGET CONFIGURATION
==============================================================

Target: {target_url}

Assessment type: ZAP Passive Baseline Scan

This assessment will:
- Crawl and spider the target completely without arbitrary time limits.
- Perform passive security analysis.
- Extract and categorise findings.
- Apply existing CAQ-WSRA ML cohort methodology.
- Calculate Contextual Risk Scores.
- Generate an HTML assessment report.

This is a passive baseline assessment, not an exhaustive
security audit or penetration test.

Only continue if you own this application or have explicit
permission to assess it."""
    print(conf)


def main():
    parser = argparse.ArgumentParser(
        description="CAQ-WSRA: Automated Website Security Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?", default="", help="Target website URL (e.g. https://example.com)")
    parser.add_argument("--target-url", dest="target_url_opt", default="", help="Target website URL")
    parser.add_argument("--scan-minutes", type=int, default=0, help="Spider crawling time limit in minutes (default: 0 = unlimited, crawl until complete)")
    parser.add_argument("--context-file", type=Path, default=None, help="Path to optional context JSON file (E, A, D, Auth, X, K)")
    parser.add_argument("--zap-report-json", type=Path, default=None, help="Path to pre-existing ZAP JSON report (skips Docker scan)")
    parser.add_argument("--open-report", action="store_true", help="Automatically open the HTML report in default browser upon completion")
    parser.add_argument("--non-interactive", action="store_true", help="Skip interactive prompts when arguments are provided")

    args = parser.parse_args()

    target_candidate = args.target_url_opt or args.target

    # Interactive prompt if no target provided
    if not target_candidate:
        print_banner()
        print("\nEnter target website URL:")
        try:
            target_candidate = input("> ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nAssessment cancelled.")
            sys.exit(0)

    # Validate target URL
    is_valid, normalized_url, err_msg = validate_url(target_candidate)
    if not is_valid:
        print(f"\n[ERROR] Invalid URL: {err_msg}")
        sys.exit(1)

    # Confirmation prompt if interactive
    if not args.non_interactive and not args.zap_report_json:
        print()
        print_confirmation_banner(normalized_url)
        try:
            proceed = input("\nProceed? (y/n): ").strip().lower()
            if proceed not in ("y", "yes"):
                print("\nAssessment cancelled by user.")
                sys.exit(0)
        except (KeyboardInterrupt, EOFError):
            print("\nAssessment cancelled.")
            sys.exit(0)

    # If running with pre-existing report, check existence
    if args.zap_report_json and not args.zap_report_json.exists():
        print(f"\n[ERROR] Specified ZAP JSON file does not exist: {args.zap_report_json}")
        sys.exit(1)

    # Progress header
    print("\n==============================================================")
    print("                 CAQ-WSRA")
    print("        WEB SECURITY RISK ANALYZER")
    print("==============================================================")
    print(f"\nTarget: {normalized_url}\n")

    orchestrator = CAQWSRAOrchestrator(
        target_url=normalized_url,
        scan_minutes=args.scan_minutes,
        context_file=args.context_file,
        zap_report_json=args.zap_report_json,
        base_dir=ROOT
    )

    try:
        results = orchestrator.run_pipeline()
    except Exception as e:
        print(f"\n[FATAL ERROR] Assessment pipeline failed: {e}")
        sys.exit(2)

    # Completion Banner
    host = urlparse(normalized_url).netloc or normalized_url
    print("\n==============================================================")
    print("                  ASSESSMENT COMPLETED")
    print("==============================================================")
    print(f"\nTarget: {host}")
    if "context_data" in results and results["context_data"]:
        ctx = results["context_data"]
        print("\nInferred 5-Tier Application & Threat Context:")
        print(f"  Exposure Level (E)        : {float(ctx['E']):.2f}" if ctx.get('E') is not None else "  Exposure Level (E)        : [Withheld]")
        print(f"  Asset Criticality (A)     : {float(ctx.get('A', 0.50)):.2f}")
        print(f"  Data Sensitivity (D)      : {float(ctx.get('D', 0.00)):.2f}")
        print(f"  Authentication Req (Auth) : {float(ctx['Auth']):.2f}" if ctx.get('Auth') is not None else "  Authentication Req (Auth) : [Withheld]")
        print("  Exploit Availability (X)  : 0.25 - 0.75 (Cohort Vuln-Class Tiered)")
        print("  Known Exploitation (K)    : 0.00 - 0.25 (Empirical CISA KEV Cohort Rate)")
        print("  Scanner Confidence (Q)    : 0.25 - 0.75 (Alert Verification Tiered)")

    print(f"\nURLs discovered: {results['urls_discovered']}")
    print(f"Alert types: {results['alert_types']}")
    print(f"Total instances: {results['total_instances']}")
    print(f"Scored findings (Supported Cohorts): {results['scored_findings']}")
    print(f"Unscored findings (Low Support): {results['unscored_findings']}")
    print(f"Unmapped findings: {results['unmapped_findings']}")
    print("\nReport generated successfully.\n")

    html_rel = results['html_report'].relative_to(ROOT)
    csv_rel = results['crs_bounds_csv'].relative_to(ROOT)
    sum_rel = results['summary_json'].relative_to(ROOT)

    print(f"HTML Report:\n{html_rel}\n")
    print(f"CSV Results:\n{csv_rel}\n")
    print(f"Summary:\n{sum_rel}\n")
    print("==============================================================")

    # Open report handling
    if args.open_report:
        webbrowser.open(results['html_report'].resolve().as_uri())
    elif not args.non_interactive and sys.stdin.isatty():
        try:
            open_now = input("\nOpen HTML report in browser now? (y/n): ").strip().lower()
            if open_now in ("y", "yes"):
                webbrowser.open(results['html_report'].resolve().as_uri())
        except (KeyboardInterrupt, EOFError):
            pass


if __name__ == "__main__":
    main()
