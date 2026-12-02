import sys
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.caq_wsra_engine import (
    AutomatedContextExtractor, FindingExtractor, OWASPMapper,
    CohortCRSScorer, GroupedFinding, FindingInstance, CAQWSRAOrchestrator
)

def run_comprehensive_audit():
    print("=" * 75)
    print("      CAQ-WSRA FINAL COMPREHENSIVE LOOPHOLE & EDGE-CASE AUDIT")
    print("=" * 75)

    failures = 0
    checks_passed = 0

    # 1. URL & Exposure Edge Cases
    print("\n[CHECK 1] Network Exposure (E) Hostname & IP Boundaries:")
    test_hosts = [
        ("http://127.0.0.1:8080", 0.00, "Tier 1 (0.00)"),
        ("http://localhost:3000", 0.00, "Tier 1 (0.00)"),
        ("http://192.168.1.100", 0.25, "Tier 2 (0.25)"),
        ("http://10.0.2.15:8000", 0.25, "Tier 2 (0.25)"),
        ("http://172.24.0.5", 0.25, "Tier 2 (0.25)"),
        ("http://caq-juice-shop:3000", 0.25, "Tier 2 (0.25)"),
        ("http://internal.local", 0.25, "Tier 2 (0.25)"),
        ("https://shree-nakshatralok.vercel.app", 1.00, "Tier 5 (1.00)"),
        ("https://WWW.AMAZON.IN/dp/item", 1.00, "Tier 5 (1.00)"),
    ]
    for url, exp_val, exp_tier in test_hosts:
        class DummyExtractor:
            discovered_urls = {url}
            grouped_findings = {}
        ext = AutomatedContextExtractor(url, DummyExtractor())
        res = ext.extract_context()
        if res["E"] == exp_val and res["tier_E"] == exp_tier:
            print(f"  [PASS] {url:<45} -> {res['tier_E']}")
            checks_passed += 1
        else:
            print(f"  [FAIL] {url:<45} -> Expected {exp_tier}, got {res['tier_E']}")
            failures += 1

    # 2. Data Sensitivity (D) Parameter Keywords
    print("\n[CHECK 2] Data Sensitivity (D) Standards-Based Classification:")
    test_cases_D = [
        (["card", "cvv"], 1.00, "Tier 5 (1.00)"),
        (["billing", "pan"], 1.00, "Tier 5 (1.00)"),
        (["password", "token"], 0.75, "Tier 4 (0.75)"),
        (["name", "email", "phone", "dob"], 0.75, "Tier 4 (0.75)"), # Rich PII (>= 3 fields)
        (["email"], 0.50, "Tier 3 (0.50)"),                        # Single PII field
        (["phone"], 0.50, "Tier 3 (0.50)"),                        # Single PII field
        (["q", "sort", "page"], 0.25, "Tier 2 (0.25)"),            # UI params
        ([], 0.00, "Tier 1 (0.00)"),                               # Static baseline
    ]
    for params, exp_val, exp_tier in test_cases_D:
        class DummyExtractor:
            discovered_urls = {"https://example.com"}
            grouped_findings = {}
        ext = AutomatedContextExtractor("https://example.com", DummyExtractor())
        ext.params = set(params)
        res = ext.extract_context()
        if res["D"] == exp_val and res["tier_D"] == exp_tier:
            print(f"  [PASS] Params: {str(params):<36} -> {res['tier_D']}")
            checks_passed += 1
        else:
            print(f"  [FAIL] Params: {str(params):<36} -> Expected {exp_tier}, got {res['tier_D']}")
            failures += 1

    # 3. Asset Criticality (A) Path Recognition
    print("\n[CHECK 3] Asset Criticality (A) Route Hierarchy:")
    test_cases_A = [
        (["https://example.com/admin/login"], 1.00, "Tier 5 (1.00)"),
        (["https://example.com/dashboard/settings"], 1.00, "Tier 5 (1.00)"),
        (["https://example.com/checkout", "https://example.com/cart"], 0.75, "Tier 4 (0.75)"),
        (["https://example.com/services/janam-kundli"], 0.50, "Tier 3 (0.50)"),
        (["https://example.com/api/v1/horoscope"], 0.50, "Tier 3 (0.50)"),
        (["https://example.com/about-us", "https://example.com/team"], 0.25, "Tier 2 (0.25)"),
    ]
    for urls, exp_val, exp_tier in test_cases_A:
        class DummyExtractor:
            discovered_urls = set(urls)
            grouped_findings = {}
        ext = AutomatedContextExtractor(urls[0], DummyExtractor())
        res = ext.extract_context()
        if res["A"] == exp_val and res["tier_A"] == exp_tier:
            print(f"  [PASS] Paths: {str(urls):<50} -> {res['tier_A']}")
            checks_passed += 1
        else:
            print(f"  [FAIL] Paths: {str(urls):<50} -> Expected {exp_tier}, got {res['tier_A']}")
            failures += 1

    # 4. Cohort Scoring & Mathematical Bounding
    print("\n[CHECK 4] Mathematical Bounding & Extreme Value Robustness:")
    scorer = CohortCRSScorer()
    
    # Check weight sum and CR
    w_sum = sum(scorer.weights.values())
    if abs(w_sum - 1.0) < 1e-9:
        print(f"  [PASS] AHP Weight Sum: {w_sum:.10f} (Exact 1.0)")
        checks_passed += 1
    else:
        print(f"  [FAIL] AHP Weight Sum != 1.0 ({w_sum})")
        failures += 1

    if scorer.ahp_cr < 0.10:
        print(f"  [PASS] AHP Consistency Ratio: {scorer.ahp_cr:.6f} (< 0.10 threshold)")
        checks_passed += 1
    else:
        print(f"  [FAIL] AHP CR >= 0.10 ({scorer.ahp_cr})")
        failures += 1

    # Test extreme context values
    for extreme_ctx in [
        {"A": 0.0, "D": 0.0, "E": 0.0, "Auth": 0.0, "X": 0.0, "K": 0.0},
        {"A": 1.0, "D": 1.0, "E": 1.0, "Auth": 1.0, "X": 1.0, "K": 1.0},
    ]:
        dummy_finding = GroupedFinding(
            plugin_id="10038", alert_name="Content Security Policy", normalized_cwe="CWE-693",
            risk="Medium", risk_code="2", confidence="Medium", confidence_code="2", instance_count=1,
            owasp_category="A06", owasp_name="Security Misconfiguration", mapping_status="MAPPED"
        )
        scorer.score_findings([dummy_finding], extreme_ctx)
        score = dummy_finding.crs_score
        if 0.0 <= score <= 100.0:
            print(f"  [PASS] Extreme context {extreme_ctx['A']:.1f} -> CRS: {score:.4f} (Bounded in [0, 100])")
            checks_passed += 1
        else:
            print(f"  [FAIL] Extreme context {extreme_ctx['A']:.1f} resulted in out-of-bound CRS: {score}")
            failures += 1

    # 5. Report Template Verification
    print("\n[CHECK 5] HTML Report Template Cleanliness:")
    # Check generated amazon and shree reports
    for rep in [
        ROOT / "data/processed/www_amazon_in/20261120_232547/final_security_assessment.html",
        ROOT / "data/processed/shree_nakshatralok_vercel_app/20261120_232205/final_security_assessment.html"
    ]:
        if rep.exists():
            content = rep.read_text(encoding="utf-8")
            has_range = "Uncertainty Range" in content
            has_table = "<table" in content and "</table>" in content
            has_all_sections = all(f"<h2>{i}." in content for i in range(1, 6))
            if not has_range and has_table and has_all_sections:
                print(f"  [PASS] {rep.name} in {rep.parent.name}: Clean format, all 5 sections present, uncertainty range removed.")
                checks_passed += 1
            else:
                print(f"  [FAIL] {rep.name}: has_range={has_range}, has_table={has_table}, has_all_sections={has_all_sections}")
                failures += 1

    print("\n" + "=" * 75)
    print(f"AUDIT SUMMARY: {checks_passed} Checks Passed, {failures} Failures")
    print("=" * 75)
    return failures == 0

if __name__ == "__main__":
    success = run_comprehensive_audit()
    sys.exit(0 if success else 1)
