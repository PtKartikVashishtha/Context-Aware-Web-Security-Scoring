"""
Automated Validation Test Suite for CAQ-WSRA Juice Shop Audit
Executes 15 rigorous consistency tests across data, formulas, bounds, cohorts,
and terminal outputs.

Usage:
    python scripts/validate_juice_shop_consistency.py
"""

from __future__ import annotations

import csv
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
TRAIN_PATH = ROOT / "data/processed/ml/ml_train.csv"
TEST_PATH = ROOT / "data/processed/ml/ml_test.csv"
COEF_PATH = ROOT / "data/processed/ml/results/crs_base_coefficients.json"
AHP_PATH = ROOT / "data/processed/crs/ahp_proposed_draft_summary.json"
BOUNDS_CSV_PATH = ROOT / "data/processed/crs/crs_full_formula_cohort_proxy_bounds.csv"
SUMMARY_JSON_PATH = ROOT / "data/processed/crs/crs_full_formula_cohort_proxy_summary.json"
EXPERT_PRIMARY_PATH = ROOT / "data/processed/crs/crs_blinded_expert_review_template.csv"
EXPERT_EXTENDED_PATH = ROOT / "data/processed/crs/crs_blinded_expert_review_template_option2_extended.csv"
ZAP_JSON_PATH = ROOT / "data/raw/zap/juice_shop_full_scan.json"
OWASP_MAP_PATH = ROOT / "data/processed/owasp_2025_cwe_map.csv"
VALIDATION_OUT_JSON = ROOT / "data/processed/crs/crs_validation_audit_summary.json"


def sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-min(z, 700.0)))
    ez = math.exp(max(z, -700.0))
    return ez / (1.0 + ez)


def run_tests() -> dict[str, Any]:
    results = {}
    print("=" * 80)
    print("     CAQ-WSRA JUICE SHOP AUTOMATED CONSISTENCY VALIDATION SUITE")
    print("=" * 80)

    # 1. Raw finding count reconciliation
    with open(ZAP_JSON_PATH, "r", encoding="utf-8") as f:
        zdata = json.load(f)
    sites = zdata.get("site", [])
    alerts = sites[0].get("alerts", []) if sites else []
    total_alert_types = len(alerts)
    total_instances = sum(int(a.get("count", len(a.get("instances", [])))) for a in alerts)
    test1_pass = (total_alert_types == 14) and (total_instances == 90)
    results["TEST_01_RAW_FINDING_COUNTS"] = {
        "status": "PASS" if test1_pass else "FAIL",
        "detail": f"Alert types: {total_alert_types} (expected 14), Instances: {total_instances} (expected 90)"
    }
    print(f"Test 01: Raw Finding Counts             : {results['TEST_01_RAW_FINDING_COUNTS']['status']} ({results['TEST_01_RAW_FINDING_COUNTS']['detail']})")

    # 2. Mapping count reconciliation
    owasp_map = {}
    with open(OWASP_MAP_PATH, "r", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            c = re.search(r"(?:CWE[-_ ]?)?(\d+)", r.get("cwe", ""))
            o = re.search(r"\b(A\d{2})\b", r.get("owasp_category", "").upper())
            if c and o:
                owasp_map[f"CWE-{c.group(1)}"] = o.group(1)

    mapped_inst = 0
    unmapped_inst = 0
    for a in alerts:
        cweid = a.get("cweid", "")
        clean_cwe = f"CWE-{cweid}" if cweid and str(cweid).isdigit() and int(cweid) > 0 else "None"
        cnt = int(a.get("count", len(a.get("instances", []))))
        if clean_cwe in owasp_map:
            mapped_inst += cnt
        else:
            unmapped_inst += cnt
    test2_pass = (mapped_inst == 31) and (unmapped_inst == 59)
    results["TEST_02_MAPPING_COUNTS"] = {
        "status": "PASS" if test2_pass else "FAIL",
        "detail": f"Mapped: {mapped_inst} (expected 31), Unmapped: {unmapped_inst} (expected 59)"
    }
    print(f"Test 02: OWASP Mapping Counts           : {results['TEST_02_MAPPING_COUNTS']['status']} ({results['TEST_02_MAPPING_COUNTS']['detail']})")

    # 3. Proxy status accounting
    bounds_df = pd.read_csv(BOUNDS_CSV_PATH)
    exact_count = sum(bounds_df["proxy_type"] == "EXACT_COHORT_PROXY")
    cat_count = sum(bounds_df["proxy_type"] == "OWASP_CATEGORY_PROXY")
    unscored_count = sum(bounds_df["proxy_type"] == "UNSUPPORTED_NO_DEFENSIBLE_PROXY")
    total_bounds = len(bounds_df)
    test3_pass = (exact_count == 21) and (cat_count == 5) and (unscored_count == 5) and (total_bounds == 31)
    results["TEST_03_PROXY_STATUS_ACCOUNTING"] = {
        "status": "PASS" if test3_pass else "FAIL",
        "detail": f"Exact: {exact_count} (exp 21), Cat Proxy: {cat_count} (exp 5), Unscored: {unscored_count} (exp 5), Total: {total_bounds} (exp 31)"
    }
    print(f"Test 03: Proxy Status Accounting        : {results['TEST_03_PROXY_STATUS_ACCOUNTING']['status']} ({results['TEST_03_PROXY_STATUS_ACCOUNTING']['detail']})")

    # 4. CWE-942 cohort count
    train_df = pd.read_csv(TRAIN_PATH)
    test_df = pd.read_csv(TEST_PATH)
    train_942 = train_df[train_df["primary_cwe"].astype(str).str.strip().isin(["CWE-942", "942"])]
    test_942 = test_df[test_df["primary_cwe"].astype(str).str.strip().isin(["CWE-942", "942"])]
    test4_pass = (len(train_942) == 8) and (len(test_942) == 2) and (len(train_942) + len(test_942) == 10)
    results["TEST_04_CWE942_COHORT_COUNTS"] = {
        "status": "PASS" if test4_pass else "FAIL",
        "detail": f"Train: {len(train_942)} (exp 8), Test: {len(test_942)} (exp 2), Full: {len(train_942)+len(test_942)} (exp 10)"
    }
    print(f"Test 04: CWE-942 Cohort Sample Sizes   : {results['TEST_04_CWE942_COHORT_COUNTS']['status']} ({results['TEST_04_CWE942_COHORT_COUNTS']['detail']})")

    # 5. A02 fallback cohort count
    train_a02 = train_df[train_df["primary_owasp_category"].astype(str).str.startswith("A02")]
    test5_pass = (len(train_a02) == 107) and (train_a02["known_exploitation"].sum() == 2)
    results["TEST_05_A02_FALLBACK_COHORT"] = {
        "status": "PASS" if test5_pass else "FAIL",
        "detail": f"A02 Train count: {len(train_a02)} (exp 107), KEV positives: {train_a02['known_exploitation'].sum()} (exp 2)"
    }
    print(f"Test 05: A02 Fallback Cohort Size       : {results['TEST_05_A02_FALLBACK_COHORT']['status']} ({results['TEST_05_A02_FALLBACK_COHORT']['detail']})")

    # 6. CWE-16 strict withholding
    train_16 = train_df[train_df["primary_cwe"].astype(str).str.strip().isin(["CWE-16", "16"])]
    cwe16_rows = bounds_df[bounds_df["normalized_cwe"] == "CWE-16"]
    cwe16_unscored = all(pd.isna(r["base_crs_ml_cvss_0_100"]) or str(r["base_crs_ml_cvss_0_100"]).strip() == "" for _, r in cwe16_rows.iterrows())
    test6_pass = (len(train_16) == 1) and (len(cwe16_rows) == 5) and cwe16_unscored
    results["TEST_06_CWE16_STRICT_WITHHOLDING"] = {
        "status": "PASS" if test6_pass else "FAIL",
        "detail": f"Train CWE-16: {len(train_16)} (exp 1), ZAP instances: {len(cwe16_rows)} (exp 5), Strictly unscored: {cwe16_unscored}"
    }
    print(f"Test 06: CWE-16 Strict Withholding     : {results['TEST_06_CWE16_STRICT_WITHHOLDING']['status']} ({results['TEST_06_CWE16_STRICT_WITHHOLDING']['detail']})")

    # 7. Training/test leakage prevention
    train_cves = set(train_df["cve_id"].dropna())
    test_cves = set(test_df["cve_id"].dropna())
    overlap = train_cves.intersection(test_cves)
    test7_pass = (len(overlap) == 0) and (len(train_df) == 21825) and (len(test_df) == 5457)
    results["TEST_07_LEAKAGE_PREVENTION"] = {
        "status": "PASS" if test7_pass else "FAIL",
        "detail": f"Train/Test CVE Overlap: {len(overlap)} (exp 0), Train: {len(train_df)}, Test: {len(test_df)}"
    }
    print(f"Test 07: Leakage Prevention             : {results['TEST_07_LEAKAGE_PREVENTION']['status']} ({results['TEST_07_LEAKAGE_PREVENTION']['detail']})")

    # 8. Formula recomputation check
    with open(COEF_PATH) as f:
        cdata = json.load(f)
    cand = cdata["candidate_ml_plus_cvss"]["coefficients"]
    b0 = float(cand["beta_0"])
    bM = float(cand["beta_M"])
    bC = float(cand["beta_C"])

    with open(AHP_PATH) as f:
        adata = json.load(f)
    ahp_w = {it["parameter_code"]: float(it["weight"]) for it in adata["weights"]}

    formula_diffs = []
    for _, r in bounds_df.iterrows():
        if r["proxy_type"] == "UNSUPPORTED_NO_DEFENSIBLE_PROXY":
            continue
        m_val = float(r["M_cohort_mean_oof_proxy"])
        c_norm = float(r["C_norm_cohort_mean_proxy"])
        z_base_calc = b0 + bM * m_val + bC * c_norm
        z_base_stored = float(r["base_logit_z_ml_cvss"])
        if abs(z_base_calc - z_base_stored) > 1e-5:
            formula_diffs.append((r["finding_id"], "z_base", z_base_calc, z_base_stored))

        q_val = float(r["context_Q"])
        known_calc = ahp_w["A"] * 0.5 + ahp_w["Q"] * q_val
        unk_calc = ahp_w["E"] + ahp_w["Auth"] + ahp_w["X"] + ahp_w["K"]
        for lam in [0.5, 1.0, 2.0]:
            low_calc = 100.0 * sigmoid(z_base_calc + lam * known_calc)
            high_calc = 100.0 * sigmoid(z_base_calc + lam * (known_calc + unk_calc))
            low_stored = float(r[f"crs_low_lambda_{lam}"])
            high_stored = float(r[f"crs_high_lambda_{lam}"])
            if abs(low_calc - low_stored) > 1e-4:
                formula_diffs.append((r["finding_id"], f"low_{lam}", low_calc, low_stored))
            if abs(high_calc - high_stored) > 1e-4:
                formula_diffs.append((r["finding_id"], f"high_{lam}", high_calc, high_stored))

    test8_pass = len(formula_diffs) == 0
    results["TEST_08_FORMULA_RECOMPUTATION"] = {
        "status": "PASS" if test8_pass else "FAIL",
        "detail": f"Discrepancies found across all rows and lambdas: {len(formula_diffs)}"
    }
    print(f"Test 08: Formula Recomputation         : {results['TEST_08_FORMULA_RECOMPUTATION']['status']} ({results['TEST_08_FORMULA_RECOMPUTATION']['detail']})")

    # 9. Lower <= Upper bound ordering
    order_violations = []
    for _, r in bounds_df.iterrows():
        if r["proxy_type"] == "UNSUPPORTED_NO_DEFENSIBLE_PROXY":
            continue
        for lam in [0.5, 1.0, 2.0]:
            low = float(r[f"crs_low_lambda_{lam}"])
            high = float(r[f"crs_high_lambda_{lam}"])
            if low > high:
                order_violations.append((r["finding_id"], lam, low, high))
    test9_pass = len(order_violations) == 0
    results["TEST_09_BOUND_ORDERING"] = {
        "status": "PASS" if test9_pass else "FAIL",
        "detail": f"Ordering violations (CRS_low > CRS_high): {len(order_violations)}"
    }
    print(f"Test 09: Bound Ordering (Low <= High)  : {results['TEST_09_BOUND_ORDERING']['status']} ({results['TEST_09_BOUND_ORDERING']['detail']})")

    # 10. AHP Weight Sum
    w_sum = sum(ahp_w.values())
    test10_pass = abs(w_sum - 1.0) < 1e-6
    results["TEST_10_AHP_WEIGHT_SUM"] = {
        "status": "PASS" if test10_pass else "FAIL",
        "detail": f"Sum of 7 weights: {w_sum:.10f} (diff: {abs(w_sum - 1.0):.2e})"
    }
    print(f"Test 10: AHP Weight Sum = 1.0           : {results['TEST_10_AHP_WEIGHT_SUM']['status']} ({results['TEST_10_AHP_WEIGHT_SUM']['detail']})")

    # 11. AHP Consistency Ratio
    cr_val = float(adata.get("consistency_ratio", 1.0))
    test11_pass = cr_val < 0.10
    results["TEST_11_AHP_CONSISTENCY_RATIO"] = {
        "status": "PASS" if test11_pass else "FAIL",
        "detail": f"CR: {cr_val:.6f} (< 0.10 threshold PASS)"
    }
    print(f"Test 11: AHP Consistency Ratio < 0.10  : {results['TEST_11_AHP_CONSISTENCY_RATIO']['status']} ({results['TEST_11_AHP_CONSISTENCY_RATIO']['detail']})")

    # 12. Deterministic Ranking
    # Group findings and verify rank order at lambda=1.0 reference
    scored = bounds_df[bounds_df["proxy_type"] != "UNSUPPORTED_NO_DEFENSIBLE_PROXY"]
    grp = scored.groupby("alert_name")["crs_reference_low_lambda_1.0"].mean().sort_values(ascending=False)
    order_names = list(grp.index)
    expected_order = [
        "Content Security Policy (CSP) Header Not Set",
        "CORS Misconfiguration",
        "Cross-Origin-Embedder-Policy Header Missing or Invalid",
        "Cross-Origin-Opener-Policy Header Missing or Invalid",
        "Dangerous JS Functions",
        "Timestamp Disclosure - Unix"
    ]
    # embedder and opener tie
    test12_pass = (order_names[0] == expected_order[0]) and (order_names[1] == expected_order[1]) and (order_names[4] == expected_order[4]) and (order_names[5] == expected_order[5])
    results["TEST_12_DETERMINISTIC_RANKING"] = {
        "status": "PASS" if test12_pass else "FAIL",
        "detail": f"Rank 1: {order_names[0]}, Rank 2: {order_names[1]}, Rank 3/4: {order_names[2]}/{order_names[3]}, Rank 5: {order_names[4]}, Rank 6: {order_names[5]}"
    }
    print(f"Test 12: Deterministic Ranking Order    : {results['TEST_12_DETERMINISTIC_RANKING']['status']} ({results['TEST_12_DETERMINISTIC_RANKING']['detail']})")

    # 13. CSV/JSON/Terminal output consistency
    with open(SUMMARY_JSON_PATH) as f:
        sdata = json.load(f)
    s_mapped = sdata.get("owasp_mapped_rows") or sdata.get("total_mapped_findings")
    s_exact = sdata.get("exact_cohort_proxies_count")
    s_cat = sdata.get("category_fallback_proxies_count")
    s_unscored = sdata.get("unsupported_findings_count")
    test13_pass = (s_mapped == 31) and (s_exact == 21) and (s_cat == 5) and (s_unscored == 5)
    results["TEST_13_CSV_JSON_CONSISTENCY"] = {
        "status": "PASS" if test13_pass else "FAIL",
        "detail": f"Summary JSON: mapped={s_mapped}, exact={s_exact}, cat={s_cat}, unscored={s_unscored}"
    }
    print(f"Test 13: CSV/JSON Consistency           : {results['TEST_13_CSV_JSON_CONSISTENCY']['status']} ({results['TEST_13_CSV_JSON_CONSISTENCY']['detail']})")

    # 14. Primary Blinded Template check (strict 21 rows)
    primary_df = pd.read_csv(EXPERT_PRIMARY_PATH)
    extended_df = pd.read_csv(EXPERT_EXTENDED_PATH)
    no_scores_primary = all(pd.isna(r["expert_priority_rank"]) or str(r["expert_priority_rank"]).strip() == "" for _, r in primary_df.iterrows())
    has_evidence_primary = all(bool(str(r["scanner_evidence"]).strip()) for _, r in primary_df.iterrows())
    test14_pass = (len(primary_df) == 21) and (len(extended_df) == 26) and no_scores_primary and has_evidence_primary
    results["TEST_14_BLINDED_TEMPLATES"] = {
        "status": "PASS" if test14_pass else "FAIL",
        "detail": f"Primary rows: {len(primary_df)} (exp 21), Extended rows: {len(extended_df)} (exp 26), Blinded: {no_scores_primary}"
    }
    print(f"Test 14: Blinded Expert Templates       : {results['TEST_14_BLINDED_TEMPLATES']['status']} ({results['TEST_14_BLINDED_TEMPLATES']['detail']})")

    # 15. CLI Execution Check
    py_exec = sys.executable
    cmd_default = [py_exec, str(ROOT / "scripts/print_zap_final_output.py")]
    res_def = subprocess.run(cmd_default, capture_output=True, text=True)
    cmd_custom = [py_exec, str(ROOT / "scripts/print_zap_final_output.py"), str(ZAP_JSON_PATH)]
    res_cust = subprocess.run(cmd_custom, capture_output=True, text=True)
    test15_pass = (res_def.returncode == 0) and (res_cust.returncode == 0) and ("Rank #2" in res_def.stdout) and ("n=8" in res_def.stdout)
    results["TEST_15_CLI_EXECUTION"] = {
        "status": "PASS" if test15_pass else "FAIL",
        "detail": f"Default returncode: {res_def.returncode}, Custom returncode: {res_cust.returncode}, Rationale updated: {'n=8' in res_def.stdout}"
    }
    print(f"Test 15: CLI Default and Custom Execution: {results['TEST_15_CLI_EXECUTION']['status']} ({results['TEST_15_CLI_EXECUTION']['detail']})")

    print("=" * 80)
    all_pass = all(v["status"] == "PASS" for v in results.values())
    overall_status = "PASS" if all_pass else "FAIL"
    print(f"OVERALL VALIDATION SUITE RESULT: {overall_status} ({sum(1 for v in results.values() if v['status'] == 'PASS')}/15 PASS)")
    print("=" * 80)

    # Save to validation output JSON
    output_payload = {
        "overall_status": overall_status,
        "total_tests": len(results),
        "passed_tests": sum(1 for v in results.values() if v["status"] == "PASS"),
        "failed_tests": sum(1 for v in results.values() if v["status"] != "PASS"),
        "test_results": results
    }
    with open(VALIDATION_OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(output_payload, f, indent=2)
    print(f"Validation summary written to: {VALIDATION_OUT_JSON.resolve()}")

    return output_payload


if __name__ == "__main__":
    run_tests()
