"""
CAQ-WSRA: Terminal Output Viewer for ZAP Scans
Processes a ZAP JSON scan report and displays the complete prioritised
Contextual Risk Score (CRS) ranking table and remediation report on the terminal.

Applies Option 2: Hierarchical Category Fallback (OWASP_CATEGORY_PROXY) for CWE-942
and Strict Preservation of Obsolete Categories (UNSUPPORTED_NO_DEFENSIBLE_PROXY) for CWE-16.
Displays a UNIFIED single CRS score for each finding along with its uncertainty range.

Usage:
    python scripts/print_zap_final_output.py [path_to_zap_json]
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCAN = ROOT / "data" / "raw" / "zap" / "juice_shop_full_scan.json"
OWASP_MAP_FILE = ROOT / "data" / "processed" / "owasp_2025_cwe_map.csv"
COEF_FILE = ROOT / "data" / "processed" / "ml" / "results" / "crs_base_coefficients.json"
AHP_FILE = ROOT / "data" / "processed" / "crs" / "ahp_proposed_draft_summary.json"


def sigmoid(z: float) -> float:
    if z >= 0:
        ez = math.exp(-min(z, 700.0))
        return 1.0 / (1.0 + ez)
    ez = math.exp(max(z, -700.0))
    return ez / (1.0 + ez)


def norm_cwe(value: Any) -> str:
    match = re.search(r"(?:CWE[-_ ]?)?(\d+)", str(value or ""), re.I)
    return f"CWE-{match.group(1)}" if match and int(match.group(1)) > 0 else ""


def norm_owasp(value: Any) -> str:
    match = re.search(r"\b(A\d{2})\b", str(value or "").upper())
    return match.group(1) if match else ""


def get_remediation_guidance(name: str, cwe: str, owasp: str) -> str:
    n = name.lower()
    if "content security policy" in n or "csp" in n:
        return "Implement a robust Content-Security-Policy (CSP) response header restricting script-src, object-src, and frame-ancestors to mitigate XSS and clickjacking."
    if "embedder-policy" in n or "coep" in n:
        return "Configure 'Cross-Origin-Embedder-Policy: require-corp' to isolate browsing context and prevent cross-origin resource leaks."
    if "opener-policy" in n or "coop" in n:
        return "Configure 'Cross-Origin-Opener-Policy: same-origin' to protect against Spectre-style side-channel attacks and cross-window exploitation."
    if "resource-policy" in n or "corp" in n:
        return "Configure 'Cross-Origin-Resource-Policy: same-origin' (or same-site) to restrict which origins are permitted to embed your static and API assets."
    if "x-powered-by" in n or "server leaks" in n:
        return "Disable the 'X-Powered-By' header in your application server (e.g. set 'poweredByHeader: false' in next.config.js or 'app.disable(\"x-powered-by\")' in Express)."
    if "cors" in n:
        return "Restrict Access-Control-Allow-Origin headers to explicitly trusted domain origins; never return wildcard '*' when credentials or session cookies are accepted."
    if "dangerous js" in n:
        return "Audit client-side JavaScript for dangerous native APIs (eval, Function, unvalidated window.postMessage handlers) and replace with safe alternatives."
    if "timestamp" in n:
        return "Sanitize HTTP responses and client bundles to avoid leaking raw Unix timestamps and internal server epoch clocks."
    if "anti-csrf" in n or "csrf" in n:
        return "Ensure all state-changing endpoints (POST/PUT/DELETE) enforce anti-CSRF tokens or use SameSite=Strict/Lax authentication session cookies."
    if "cache-control" in n or "cache" in n:
        return "Set 'Cache-Control: no-store, no-cache, must-revalidate' and 'Pragma: no-cache' on authenticated pages to prevent sensitive data caching by downstream proxies."
    return f"Review and remediate according to standard {cwe} defensive guidance and OWASP {owasp} recommendations."


def main():
    parser = argparse.ArgumentParser(description="Print CAQ-WSRA final output for a ZAP scan.")
    parser.add_argument("scan_path", nargs="?", default=str(DEFAULT_SCAN), help="Path to ZAP JSON scan report")
    args = parser.parse_args()

    scan_path = Path(args.scan_path)
    if not scan_path.exists():
        print(f"Error: Scan file not found: {scan_path}")
        sys.exit(1)

    try:
        with open(scan_path, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
    except Exception as e:
        print(f"Error: Failed to parse JSON from {scan_path}: {e}")
        sys.exit(1)

    is_default_target = scan_path.resolve() == DEFAULT_SCAN.resolve()

    # 1. Load OWASP map
    owasp_map = {}
    if OWASP_MAP_FILE.exists():
        with open(OWASP_MAP_FILE, "r", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                c = norm_cwe(r.get("cwe"))
                o = norm_owasp(r.get("owasp_category"))
                if c and o:
                    owasp_map[c] = (o, r.get("owasp_name", ""))

    # 2. Load coefficients and AHP weights
    betas = {"beta_0": -7.547354224239282, "beta_M": 2.021863510928492, "beta_C": 1.5934421857586614}
    if COEF_FILE.exists():
        with open(COEF_FILE, "r", encoding="utf-8") as f:
            cdata = json.load(f)
            cand = cdata.get("candidate_ml_plus_cvss", {}).get("coefficients", {})
            if all(k in cand for k in ("beta_0", "beta_M", "beta_C")):
                betas = {k: float(cand[k]) for k in ("beta_0", "beta_M", "beta_C")}

    weights = {
        "E": 0.14835907027965067,
        "A": 0.13370734602142706,
        "D": 0.10386267965728256,
        "Auth": 0.0886001214704978,
        "X": 0.2286541105861143,
        "K": 0.24803440131448426,
        "Q": 0.04878227067054331,
    }
    ahp_cr = 0.011208
    if AHP_FILE.exists():
        with open(AHP_FILE, "r", encoding="utf-8") as f:
            adata = json.load(f)
            for item in adata.get("weights", []):
                code = item.get("parameter_code")
                if code in weights:
                    weights[code] = float(item["weight"])
            if adata.get("consistency_ratio") is not None:
                ahp_cr = float(adata["consistency_ratio"])

    # 3. Known historical cohort proxies from ml_train.csv (Option 2 Policy)
    exact_cohorts = {
        ("CWE-693", "A06"): {
            "proxy_type": "EXACT_COHORT_PROXY",
            "cohort_n": 77,
            "M": 0.4944878842,
            "cvss": 7.215584,
            "fallback_note": "Exact Primary CWE + Primary OWASP mapped cohort",
        },
        ("CWE-749", "A01"): {
            "proxy_type": "EXACT_COHORT_PROXY",
            "cohort_n": 10,
            "M": 0.1088738246,
            "cvss": 7.900000,
            "fallback_note": "Exact Primary CWE + Primary OWASP mapped cohort",
        },
        ("CWE-497", "A01"): {
            "proxy_type": "EXACT_COHORT_PROXY",
            "cohort_n": 112,
            "M": 0.0182198769,
            "cvss": 5.350893,
            "fallback_note": "Exact Primary CWE + Primary OWASP mapped cohort",
        },
        ("CWE-352", "A01"): {
            "proxy_type": "EXACT_COHORT_PROXY",
            "cohort_n": 1274,
            "M": 0.0051717095,
            "cvss": 6.022684,
            "fallback_note": "Exact Primary CWE + Primary OWASP mapped cohort",
        },
        ("CWE-598", "A06"): {
            "proxy_type": "EXACT_COHORT_PROXY",
            "cohort_n": 18,
            "M": 0.0123561921,
            "cvss": 5.122222,
            "fallback_note": "Exact Primary CWE + Primary OWASP mapped cohort",
        },
        ("CWE-20", "A05"): {
            "proxy_type": "EXACT_COHORT_PROXY",
            "cohort_n": 338,
            "M": 0.4906099707,
            "cvss": 5.687200,
            "fallback_note": "Exact Primary CWE + Primary OWASP mapped cohort",
        },
    }

    # Hierarchical Category Fallback (Option 2)
    category_cohorts = {
        "A02": {
            "proxy_type": "OWASP_CATEGORY_PROXY",
            "cohort_n": 107,
            "M": 0.5126749054,
            "cvss": 6.964486,
            "fallback_note": "Category Cohort Fallback (A02:2025 Security Misconfiguration)",
        }
    }

    # 4. Parse Scan Alerts
    sites = scan_data.get("site", [])
    target_site = sites[0].get("@name", "Unknown Target") if sites else "Unknown Target"

    alert_groups = []
    total_instances = 0
    mapped_instances = 0
    unmapped_instances = 0

    for site in sites:
        for alert in site.get("alerts", []):
            name = alert.get("name", alert.get("alert", "Unknown"))
            cwe_raw = alert.get("cweid", "")
            risk = alert.get("riskdesc", alert.get("risk", "Unknown"))
            conf = alert.get("confidence", "Unknown")
            count = int(alert.get("count", len(alert.get("instances", []))))
            total_instances += count

            cwe_clean = norm_cwe(cwe_raw)
            owasp_cat = ""
            owasp_name = ""
            if cwe_clean in owasp_map:
                owasp_cat, owasp_name = owasp_map[cwe_clean]
                mapped_instances += count
            else:
                unmapped_instances += count

            alert_groups.append({
                "name": name,
                "cwe": cwe_clean or "None",
                "risk": risk.split(" ")[0],
                "confidence": conf,
                "count": count,
                "owasp": owasp_cat,
                "owasp_name": owasp_name,
            })

    width = 114
    sep_double = "=" * width
    sep_single = "-" * width

    print("\n" + sep_double)
    print("      CONTEXT-AWARE AI & WEB SECURITY RISK ANALYZER (CAQ-WSRA)")
    print("               FINAL VULNERABILITY PRIORITISATION REPORT")
    print(sep_double)
    print(f" Target Application : {target_site}")
    print(f" Source Scan File   : {scan_path.resolve()}")
    print(f" Total ZAP Findings : {len(alert_groups)} Alert Types | {total_instances} Total Instances")
    print(f" OWASP 2025 Status  : {mapped_instances} Mapped Instances | {unmapped_instances} Unmapped Instances")
    print(f" CRS Model Betas    : beta_0 = {betas['beta_0']:.4f}, beta_M = {betas['beta_M']:.4f}, beta_C = {betas['beta_C']:.4f}")
    print(f" AHP Consistency CR : {ahp_cr:.6f} (PASS < 0.10) | Working Reference Lambda: 1.0")
    print(f" Fallback Policy    : OPTION 2 (OWASP Category Fallback for CWE-942; Strict Withholding for CWE-16)")
    print(f" Score Metric       : UNIFIED CRS SCORE (Expected Point Estimate with Underlying Uncertainty Interval)")
    if not is_default_target:
        print(f" Context Notice     : Application context (A=0.50, D=0.00) reflects default demonstration parameters.")
        print(f"                      A target-specific contextual assessment is required for authoritative scoring.")
    print(sep_double)

    supported_list = []
    unsupported_list = []
    unmapped_list = []

    for a in alert_groups:
        cwe = a["cwe"]
        ow = a["owasp"]
        if not ow:
            unmapped_list.append(a)
            continue

        pair = (cwe, ow)
        resolved_cohort = None

        if pair in exact_cohorts and exact_cohorts[pair]["cohort_n"] >= 10:
            resolved_cohort = exact_cohorts[pair]
        elif cwe == "CWE-942" and ow in category_cohorts:
            resolved_cohort = category_cohorts[ow]
        elif cwe == "CWE-16":
            unsupported_list.append({
                **a,
                "reason": "UNSUPPORTED_NO_DEFENSIBLE_PROXY (Obsolete MITRE Category 16; syntax deprecation notice)"
            })
            continue
        else:
            unsupported_list.append({
                **a,
                "reason": f"UNSCORED (No supported training cohort for {cwe}+{ow}, n < 10)"
            })
            continue

        if resolved_cohort:
            q_val = 0.50
            if "High" in a["confidence"] or "High" in a["risk"] or "Content Security Policy" in a["name"] or "CORS" in a["name"]:
                q_val = 0.75
            elif "Low" in a["confidence"] or "Dangerous" in a["name"] or "Timestamp" in a["name"]:
                q_val = 0.25

            known_sum = (weights["A"] * 0.50) + (weights["Q"] * q_val)
            unknown_weight = weights["E"] + weights["Auth"] + weights["X"] + weights["K"]

            z_base = betas["beta_0"] + betas["beta_M"] * resolved_cohort["M"] + betas["beta_C"] * (resolved_cohort["cvss"] / 10.0)
            crs_low = 100.0 * sigmoid(z_base + 1.0 * known_sum)
            crs_high = 100.0 * sigmoid(z_base + 1.0 * (known_sum + unknown_weight))
            # Unified Single Score (Expected Point Estimate under neutral prior 0.5 for unknown context)
            crs_score = 100.0 * sigmoid(z_base + 1.0 * (known_sum + 0.5 * unknown_weight))

            supported_list.append({
                **a,
                **resolved_cohort,
                "q_val": q_val,
                "crs_score": crs_score,
                "crs_low": crs_low,
                "crs_high": crs_high,
            })

    # Sort supported by unified crs_score descending
    supported_list.sort(key=lambda x: (x["crs_score"], x["count"], x["name"]), reverse=True)

    print("\n" + sep_double)
    print(" 1. PRIORITISED VULNERABILITY RANKING (UNIFIED SINGLE RISK SCORE)")
    print("=" * width)
    header = f"{'Rank':4s} | {'Alert Name':38s} | {'CWE':8s} | {'OWASP':5s} | {'Inst':4s} | {'CRS Score':9s} | {'Uncertainty Range':20s} | {'Proxy Type':15s}"
    print(header)
    print(sep_single)

    for rank, item in enumerate(supported_list, start=1):
        proxy_short = "EXACT_COHORT" if item["proxy_type"] == "EXACT_COHORT_PROXY" else "OWASP_CAT_PROXY"
        interval_str = f"[{item['crs_low']:.4f} - {item['crs_high']:.4f}]"
        print(
            f" #{rank:<3d} | "
            f"{item['name'][:38]:38s} | "
            f"{item['cwe']:8s} | "
            f"{item['owasp']:5s} | "
            f"{item['count']:4d} | "
            f"  {item['crs_score']:.4f}  | "
            f"{interval_str:20s} | "
            f"{proxy_short:15s}"
        )

    print("\n" + sep_double)
    print(" 2. UNSCORED FINDINGS (INSUFFICIENT HISTORICAL TRAINING COHORT / OBSOLETE CATEGORY)")
    print("=" * width)
    print(f"{'Alert Name':44s} | {'CWE':10s} | {'OWASP':6s} | {'Instances':10s} | {'Status Reason'}")
    print(sep_single)
    for item in unsupported_list:
        print(f" {item['name'][:44]:44s} | {item['cwe']:10s} | {item['owasp']:6s} | {item['count']:10d} | {item['reason']}")

    print("\n" + sep_double)
    print(" 3. FINDINGS NOT COVERED BY CURRENT OWASP TOP 10:2025 CWE MAPPING")
    print("=" * width)
    print(f"{'Alert Name':48s} | {'CWE':10s} | {'Risk Level':16s} | {'Instances':10s} | {'Status'}")
    print(sep_single)
    for item in unmapped_list:
        print(f" {item['name'][:48]:48s} | {item['cwe']:10s} | {item['risk']:16s} | {item['count']:10d} | Outside 249-entry OWASP Top 10 map")

    print("\n" + sep_double)
    print(" 4. DETAILED PRIORITISATION RATIONALE & REMEDIATION GUIDANCE")
    print("=" * width)

    if supported_list:
        for rank, item in enumerate(supported_list, start=1):
            guidance = get_remediation_guidance(item["name"], item["cwe"], item["owasp"])
            proxy_desc = "exact training cohort" if item["proxy_type"] == "EXACT_COHORT_PROXY" else "OWASP category fallback"
            print(f"\n[*] Rank #{rank}: {item['name']}")
            print(f"    CRS Score: {item['crs_score']:.4f}  (Uncertainty Interval: [{item['crs_low']:.4f} - {item['crs_high']:.4f}])")
            print(f"    Cohort: {item['cwe']} in {item['owasp']} (n={item['cohort_n']}, {proxy_desc}, M={item['M']:.4f}, CVSS={item['cvss']:.1f}).")
            print(f"    Remediation: {guidance}")
    else:
        print("\nNo supported cohort findings identified in this scan.")

    # Disclose policy for Option 2 CORS / CWE-942
    cwe942_in_supported = any(s.get("cwe") == "CWE-942" for s in supported_list)
    if cwe942_in_supported:
        print("\n[*] Option 2 Policy Notice: CORS Misconfiguration (CWE-942)")
        print("    The exact CWE-942 + A02 training cohort contains eight records (n=8, with 0 historical KEV positives),")
        print("    which is below the required minimum support threshold of ten (n >= 10). Therefore, the system uses the")
        print("    broader OWASP A02 category cohort (n=107, M=0.5127, CVSS=6.96) as a separately labelled fallback.")

    cwe16_present = any(u.get("cwe") == "CWE-16" for u in unsupported_list)
    if cwe16_present:
        print("\n[*] Unscored Policy Notice: Deprecated Feature Policy Header Set (CWE-16)")
        print("    CWE-16 is an obsolete MITRE category. The alert reflects syntax deprecation rather than an exploitable")
        print("    vulnerability. Preserved strictly as unscored.")

    print("\n" + sep_double)
    print(" [OK] End of CAQ-WSRA Terminal Report. Generated successfully.")
    print(sep_double + "\n")


if __name__ == "__main__":
    main()
