"""
Score ZAP results against the official OWASP Benchmark expected-results CSV.

Run from the project root:
    python scripts/score_owasp_benchmark_zap.py ^
      --expected path/to/expectedresults-1.2.csv ^
      --report path/to/owasp_benchmark_zap.json

This computes per-test-case TP/FN/TN/FP and common detection metrics.
It evaluates ZAP's detection results, NOT the CRS ranking model.
The benchmark test suite provides expected true/false labels and CWE mappings.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any


TEST_ID_RE = re.compile(r"BenchmarkTest\d+", re.IGNORECASE)


def normalize_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def parse_bool(value: Any) -> bool | None:
    text = str(value or "").strip().lower()
    if text in {"true", "t", "yes", "y", "1", "vulnerable"}:
        return True
    if text in {"false", "f", "no", "n", "0", "not vulnerable", "false positive"}:
        return False
    return None


def load_expected(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = raw.splitlines()

    header_index = None
    delimiter = ","
    for index, line in enumerate(lines):
        normalized = normalize_key(line)
        if "test" in normalized and "cwe" in normalized and (
            "vulnerability" in normalized or "real" in normalized
        ):
            header_index = index
            try:
                delimiter = csv.Sniffer().sniff(line, delimiters=",;\t|").delimiter
            except csv.Error:
                delimiter = ","
            break

    if header_index is None:
        # Fallback: scan likely header lines containing test and cwe.
        for index, line in enumerate(lines):
            if "test" in line.lower() and "cwe" in line.lower():
                header_index = index
                delimiter = "\t" if "\t" in line else ","
                break

    if header_index is None:
        raise ValueError("Could not identify the header row in the expected-results CSV.")

    reader = csv.DictReader(lines[header_index:], delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError("Expected-results CSV has no usable header.")

    names = {normalize_key(name): name for name in reader.fieldnames if name}
    test_col = next((v for k, v in names.items() if "test" in k and ("name" in k or k == "test")), None)
    vuln_col = next((v for k, v in names.items() if ("real" in k and "vuln" in k) or k in {"vulnerable", "vulnerability"}), None)
    cwe_col = next((v for k, v in names.items() if k == "cwe" or k.endswith("cwe")), None)

    if not test_col or not vuln_col or not cwe_col:
        raise ValueError(
            "Could not identify test name, real vulnerability, and CWE columns. "
            f"Detected columns: {reader.fieldnames}"
        )

    expected = []
    for row in reader:
        test_name = str(row.get(test_col, "")).strip()
        match = TEST_ID_RE.search(test_name)
        if not match:
            continue
        label = parse_bool(row.get(vuln_col))
        cwe_match = re.search(r"\d+", str(row.get(cwe_col, "")))
        if label is None or not cwe_match:
            continue
        expected.append({
            "test_id": match.group(0).lower(),
            "expected_vulnerable": label,
            "cwe": cwe_match.group(0),
        })

    if not expected:
        raise ValueError("No usable Benchmark test cases parsed from expected-results CSV.")
    return expected


def load_zap_detections(path: Path) -> set[tuple[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]

    detections: set[tuple[str, str]] = set()
    for site in sites:
        for alert in site.get("alerts", []) or []:
            cwe_match = re.search(r"\d+", str(alert.get("cweid", "")))
            if not cwe_match:
                continue
            cwe = cwe_match.group(0)
            for instance in alert.get("instances", []) or []:
                uri = str(instance.get("uri", ""))
                for test_id in TEST_ID_RE.findall(uri):
                    detections.add((test_id.lower(), cwe))
    return detections


def safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(r["tp"] for r in rows)
    fn = sum(r["fn"] for r in rows)
    tn = sum(r["tn"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    total = tp + fn + tn + fp

    recall = safe_div(tp, tp + fn)
    specificity = safe_div(tn, tn + fp)
    precision = safe_div(tp, tp + fp)
    f1 = safe_div(2 * precision * recall, precision + recall)
    accuracy = safe_div(tp + tn, total)
    fpr = safe_div(fp, fp + tn)
    balanced_accuracy = (recall + specificity) / 2 if total else 0.0
    youden = recall + specificity - 1.0

    return {
        "TP": tp,
        "FN": fn,
        "TN": tn,
        "FP": fp,
        "test_cases": total,
        "accuracy": accuracy,
        "precision": precision,
        "recall_sensitivity": recall,
        "specificity": specificity,
        "false_positive_rate": fpr,
        "f1": f1,
        "balanced_accuracy": balanced_accuracy,
        "youden_index": youden,
        "owasp_benchmark_accuracy_score_0_100": 100.0 * youden,
        "roc_auc": None,
        "pr_auc": None,
        "auc_note": (
            "Not computed: this scorer has binary detected/not-detected outputs, "
            "not a continuous per-test risk probability. AUC must not be fabricated."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--outdir", type=Path, default=Path("data/processed/owasp_benchmark"))
    args = parser.parse_args()

    if not args.expected.exists():
        raise FileNotFoundError(args.expected)
    if not args.report.exists():
        raise FileNotFoundError(args.report)

    expected = load_expected(args.expected)
    detections = load_zap_detections(args.report)

    detail = []
    for item in expected:
        detected = (item["test_id"], item["cwe"]) in detections
        actual = item["expected_vulnerable"]
        detail.append({
            **item,
            "detected_by_zap": detected,
            "tp": int(actual and detected),
            "fn": int(actual and not detected),
            "tn": int((not actual) and not detected),
            "fp": int((not actual) and detected),
        })

    overall = metrics(detail)
    by_cwe: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in detail:
        by_cwe[row["cwe"]].append(row)

    per_cwe = {
        cwe: metrics(rows)
        for cwe, rows in sorted(by_cwe.items())
    }

    args.outdir.mkdir(parents=True, exist_ok=True)
    detail_path = args.outdir / "owasp_benchmark_zap_test_case_results.csv"
    score_path = args.outdir / "owasp_benchmark_zap_scorecard.json"

    with detail_path.open("w", encoding="utf-8-sig", newline="") as f:
        fields = [
            "test_id", "cwe", "expected_vulnerable", "detected_by_zap",
            "tp", "fn", "tn", "fp",
        ]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(detail)

    score = {
        "benchmark": "OWASP Benchmark (version must be confirmed from input expected-results file)",
        "scanner": "OWASP ZAP",
        "expected_results_file": str(args.expected.resolve()),
        "zap_report_file": str(args.report.resolve()),
        "evaluation_type": "CWE-specific DAST detection evaluation",
        "overall": overall,
        "by_cwe": per_cwe,
        "interpretation_warning": (
            "These are ZAP detection metrics against OWASP Benchmark test cases. "
            "They are not ML model metrics and are not CRS ranking accuracy. "
            "CRS ranking validation needs independently labelled severity/risk rankings."
        ),
        "parsed_expected_test_cases": len(expected),
        "matched_detection_pairs": len(detections),
    }
    score_path.write_text(json.dumps(score, indent=2), encoding="utf-8")

    print("\n=== OWASP BENCHMARK / ZAP SCORECARD ===")
    for key in (
        "test_cases", "TP", "FN", "TN", "FP", "accuracy", "precision",
        "recall_sensitivity", "specificity", "false_positive_rate", "f1",
        "balanced_accuracy", "youden_index", "owasp_benchmark_accuracy_score_0_100",
    ):
        value = overall[key]
        if isinstance(value, float):
            print(f"{key:<42} {value:.6f} ({value * 100:.2f}%)" if value <= 1 else f"{key:<42} {value:.4f}")
        else:
            print(f"{key:<42} {value}")
    print("\nROC-AUC / PR-AUC: NOT CALCULATED (no continuous per-test score).")
    print(f"\nCreated: {detail_path.resolve()}")
    print(f"Created: {score_path.resolve()}")
    print("\nReminder: this scorecard evaluates ZAP detection, not CRS ranking accuracy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
