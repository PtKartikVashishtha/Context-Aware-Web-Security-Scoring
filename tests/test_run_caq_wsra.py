"""
CAQ-WSRA Automated Integration & Regression Test Suite
Tests Phase L requirements:
  - Juice Shop frozen scan pipeline
  - Shree Nakshatralok scan pipeline
  - Empty findings scan
  - Malformed JSON scan
  - Unmapped and unsupported CWE handling
  - CLI interactive and non-interactive modes
  - HTML report generation and integrity
  - Regression check of core research validation suite
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.caq_wsra_engine import CAQWSRAOrchestrator, ZAPScanner

JUICE_SHOP_JSON = ROOT / "data" / "raw" / "zap" / "juice_shop_full_scan.json"
SHREE_JSON = ROOT / "data" / "raw" / "zap" / "shree_nakshatralok" / "shree_nakshatralok_report.json"
TEMP_DIR = ROOT / "data" / "raw" / "zap" / "test_scratch"


def test_juice_shop_pipeline():
    print("Testing Juice Shop scan pipeline...")
    orch = CAQWSRAOrchestrator(
        target_url="http://caq-juice-shop:3000",
        zap_report_json=JUICE_SHOP_JSON,
        base_dir=ROOT
    )
    res = orch.run_pipeline()
    assert res["alert_types"] == 11 or res["alert_types"] == 14, f"Unexpected alert types: {res['alert_types']}"
    assert res["total_instances"] == 90, f"Unexpected total instances: {res['total_instances']}"
    assert res["html_report"].exists(), "HTML report was not generated"
    assert res["crs_bounds_csv"].exists(), "CRS bounds CSV was not generated"
    assert res["summary_json"].exists(), "Summary JSON was not generated"

    # Verify that Rank 1 is Content Security Policy
    bounds_file = res["crs_bounds_csv"]
    lines = bounds_file.read_text(encoding="utf-8-sig").splitlines()
    assert any("Content Security Policy" in l and "0.4995" in l for l in lines), "CSP not found or score altered"
    print("  [PASS] Juice Shop pipeline matches frozen results.")


def test_shree_nakshatralok_pipeline():
    print("Testing Shree Nakshatralok scan pipeline...")
    orch = CAQWSRAOrchestrator(
        target_url="https://shree-nakshatralok.vercel.app",
        zap_report_json=SHREE_JSON,
        base_dir=ROOT
    )
    res = orch.run_pipeline()
    assert res["alert_types"] == 15, f"Expected 15 alert types, got {res['alert_types']}"
    assert res["total_instances"] == 56, f"Expected 56 instances, got {res['total_instances']}"
    assert res["html_report"].exists(), "HTML report was not generated"
    print(f"  [PASS] Shree Nakshatralok pipeline completed ({res['scored_findings']} scored, {res['unscored_findings']} unscored).")


def test_empty_findings():
    print("Testing empty findings scan...")
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    empty_json = TEMP_DIR / "empty_scan.json"
    with open(empty_json, "w", encoding="utf-8") as f:
        json.dump({"site": [{"@name": "https://empty-app.test", "alerts": []}]}, f)

    orch = CAQWSRAOrchestrator(
        target_url="https://empty-app.test",
        zap_report_json=empty_json,
        base_dir=ROOT
    )
    res = orch.run_pipeline()
    assert res["total_instances"] == 0
    assert res["alert_types"] == 0
    assert res["html_report"].exists()
    print("  [PASS] Empty findings scan handled gracefully.")


def test_malformed_json():
    print("Testing malformed JSON handling...")
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    bad_json = TEMP_DIR / "bad_scan.json"
    with open(bad_json, "w", encoding="utf-8") as f:
        f.write("{ invalid json content ...")

    orch = CAQWSRAOrchestrator(
        target_url="https://bad-json.test",
        zap_report_json=bad_json,
        base_dir=ROOT
    )
    failed = False
    try:
        orch.run_pipeline()
    except Exception:
        failed = True
    assert failed, "Orchestrator did not raise an error on malformed JSON"
    print("  [PASS] Malformed JSON correctly rejected.")


def test_unmapped_and_unsupported_cwes():
    print("Testing unmapped and unsupported CWE handling...")
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    synth_json = TEMP_DIR / "synth_scan.json"
    synth_data = {
        "site": [{
            "@name": "https://synth-test.org",
            "alerts": [
                {
                    "pluginid": "90001",
                    "alert": "Fake Alert Unmapped",
                    "riskdesc": "Medium",
                    "confidence": "Medium",
                    "cweid": "9999",
                    "instances": [{"uri": "https://synth-test.org/a"}]
                },
                {
                    "pluginid": "90002",
                    "alert": "Fake Alert Unsupported",
                    "riskdesc": "Low",
                    "confidence": "Low",
                    "cweid": "16",  # Obsolete Category 16
                    "instances": [{"uri": "https://synth-test.org/b"}]
                }
            ]
        }]
    }
    with open(synth_json, "w", encoding="utf-8") as f:
        json.dump(synth_data, f)

    orch = CAQWSRAOrchestrator(
        target_url="https://synth-test.org",
        zap_report_json=synth_json,
        base_dir=ROOT
    )
    res = orch.run_pipeline()
    assert res["unmapped_findings"] >= 1, "Unmapped CWE not categorized"
    assert res["unscored_findings"] >= 1, "Unsupported CWE not categorized as unscored"
    print("  [PASS] Unmapped and unsupported CWEs routed correctly.")


def test_cli_execution():
    print("Testing CLI non-interactive execution...")
    cmd = [
        sys.executable,
        str(ROOT / "scripts" / "run_caq_wsra.py"),
        "--target-url", "https://shree-nakshatralok.vercel.app",
        "--zap-report-json", str(SHREE_JSON),
        "--non-interactive"
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, f"CLI exited with code {proc.returncode}: {proc.stderr}"
    assert "ASSESSMENT COMPLETED" in proc.stdout, "Assessment completion banner missing"
    assert "HTML Report:" in proc.stdout, "HTML report path missing in output"
    print("  [PASS] CLI non-interactive execution succeeded.")


def test_cli_cancellation():
    print("Testing CLI user cancellation (entering 'n')...")
    cmd = [
        sys.executable,
        str(ROOT / "scripts" / "run_caq_wsra.py"),
        "--target-url", "https://example.com"
    ]
    proc = subprocess.run(cmd, input="n\n", capture_output=True, text=True)
    assert proc.returncode == 0, f"CLI cancellation exited with code {proc.returncode}"
    assert "Assessment cancelled by user" in proc.stdout, "Cancellation message missing"
    print("  [PASS] CLI user cancellation succeeded.")


def test_regression_existing_suite():
    print("Running existing 15-test CAQ-WSRA validation suite...")
    cmd = [
        sys.executable,
        str(ROOT / "scripts" / "validate_juice_shop_consistency.py")
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, f"Regression test failed: {proc.stderr or proc.stdout}"
    assert "OVERALL VALIDATION SUITE RESULT: PASS (15/15 PASS)" in proc.stdout, "Validation suite did not pass 15/15"
    print("  [PASS] Core research validation suite passed 15/15.")


def run_all_tests():
    print("=" * 70)
    print("    CAQ-WSRA COMPREHENSIVE AUTOMATED TEST SUITE (PHASE L)")
    print("=" * 70)
    test_juice_shop_pipeline()
    test_shree_nakshatralok_pipeline()
    test_empty_findings()
    test_malformed_json()
    test_unmapped_and_unsupported_cwes()
    test_cli_execution()
    test_cli_cancellation()
    test_regression_existing_suite()
    print("=" * 70)
    print(" ALL 8 INTEGRATION & REGRESSION TEST MODULES PASSED SUCCESSFULLY!")
    print("=" * 70)


if __name__ == "__main__":
    run_all_tests()
