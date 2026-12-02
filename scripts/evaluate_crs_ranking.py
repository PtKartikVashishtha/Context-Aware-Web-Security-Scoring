"""
Evaluate CRS ranking against independently assigned expert priorities.

Run from the project root after completing the ground-truth template:
    python scripts/evaluate_crs_ranking.py

Metrics:
- Spearman rho and Kendall tau-b
- NDCG@5 and NDCG@10 (if expert_relevance_0_3 is filled)
- Expert top-k capture (if expert_priority_rank is filled)

This is ranking validation, not binary classification accuracy. At least
3 independently reviewed findings are required for rank correlations.
"""

from __future__ import annotations
import csv
import json
import math
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import kendalltau, spearmanr

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data" / "processed" / "crs" / "crs_expert_ground_truth_template.csv"
OUTPUT = ROOT / "data" / "processed" / "crs" / "crs_ranking_validation_metrics.json"


def parse_float(value: Any) -> float | None:
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


def dcg(relevances: list[float], k: int) -> float:
    return sum((2.0 ** rel - 1.0) / math.log2(i + 2) for i, rel in enumerate(relevances[:k]))


def ndcg_at_k(rows: list[dict[str, Any]], k: int) -> float | None:
    usable = [r for r in rows if r["relevance"] is not None]
    if len(usable) < 2:
        return None
    predicted = sorted(usable, key=lambda r: r["crs"], reverse=True)
    ideal = sorted(usable, key=lambda r: r["relevance"], reverse=True)
    dcg_pred = dcg([r["relevance"] for r in predicted], k)
    dcg_ideal = dcg([r["relevance"] for r in ideal], k)
    return dcg_pred / dcg_ideal if dcg_ideal > 0 else None


def main() -> int:
    if not INPUT.exists():
        raise FileNotFoundError(
            f"Ground-truth template not found: {INPUT}\n"
            "Run scripts/prepare_crs_ranking_ground_truth.py first."
        )

    with INPUT.open("r", encoding="utf-8-sig", newline="") as f:
        source = list(csv.DictReader(f))

    ranked = []
    for row in source:
        score = parse_float(row.get("crs_low_lambda_1.0"))
        rank = parse_float(row.get("expert_priority_rank"))
        relevance = parse_float(row.get("expert_relevance_0_3"))
        if score is None:
            continue
        if rank is not None or relevance is not None:
            ranked.append({
                "finding_id": row.get("finding_id", ""),
                "crs": score,
                "expert_rank": rank,
                "relevance": relevance,
            })

    if len(ranked) < 3:
        print("Need at least 3 findings with independent expert labels before scoring.")
        print(f"Currently labelled: {len(ranked)}")
        return 2

    rank_rows = [r for r in ranked if r["expert_rank"] is not None]
    metrics: dict[str, Any] = {
        "labelled_findings": len(ranked),
        "rank_labelled_findings": len(rank_rows),
        "ranking_score_used": "crs_low_lambda_1.0",
        "note": "Expert labels must be independent of CRS scores and model outputs.",
    }

    if len(rank_rows) >= 3:
        # Smaller expert rank means higher priority, so negate expert rank.
        predicted_scores = [r["crs"] for r in rank_rows]
        expert_priority = [-r["expert_rank"] for r in rank_rows]
        rho = spearmanr(predicted_scores, expert_priority)
        tau = kendalltau(predicted_scores, expert_priority, variant="b")
        metrics["spearman_rho"] = float(rho.statistic) if np.isfinite(rho.statistic) else None
        metrics["spearman_p_value"] = float(rho.pvalue) if np.isfinite(rho.pvalue) else None
        metrics["kendall_tau_b"] = float(tau.statistic) if np.isfinite(tau.statistic) else None
        metrics["kendall_p_value"] = float(tau.pvalue) if np.isfinite(tau.pvalue) else None

        n = len(rank_rows)
        k = max(1, min(5, n))
        predicted_top = {
            r["finding_id"] for r in sorted(rank_rows, key=lambda r: r["crs"], reverse=True)[:k]
        }
        expert_top = {
            r["finding_id"] for r in sorted(rank_rows, key=lambda r: r["expert_rank"])[:k]
        }
        metrics["expert_top_k"] = k
        metrics["top_k_overlap_count"] = len(predicted_top & expert_top)
        metrics["top_k_recall"] = len(predicted_top & expert_top) / k

    relevance_rows = [r for r in ranked if r["relevance"] is not None]
    metrics["ndcg_at_5"] = ndcg_at_k(relevance_rows, 5)
    metrics["ndcg_at_10"] = ndcg_at_k(relevance_rows, 10)
    metrics["binary_accuracy"] = None
    metrics["accuracy_note"] = (
        "Not applicable to ordinal ranking labels. Do not describe rank correlation "
        "or NDCG as classification accuracy."
    )

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print("\n=== CRS RANKING VALIDATION ===")
    for key, value in metrics.items():
        print(f"{key}: {value}")
    print(f"\nCreated: {OUTPUT.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
