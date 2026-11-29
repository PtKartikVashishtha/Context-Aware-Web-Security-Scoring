import json
import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss

def compute_brier_skill_scores():
    print("=== Computing Brier Scores and Brier Skill Scores (BSS) ===")
    
    # Load test data and predictions
    test_path = "data/processed/ml/ml_test.csv"
    coef_path = "data/processed/ml/results/crs_base_coefficients.json"
    
    df_test = pd.read_csv(test_path)
    y_test = df_test["known_exploitation"].values
    n = len(y_test)
    positives = int(np.sum(y_test))
    prevalence = positives / n
    
    # Constant predictor baseline (predicting base rate / prevalence)
    p_baseline = np.full(n, prevalence)
    bs_baseline = brier_score_loss(y_test, p_baseline)
    
    # Load candidate predictions/scores
    with open(coef_path) as f:
        coef_data = json.load(f)
        
    candidates = coef_data["candidate_comparison"]
    
    # Calculate BSS for each
    results = {
        "test_samples": n,
        "test_positives": positives,
        "prevalence": prevalence,
        "baseline_constant_brier_score": round(float(bs_baseline), 7),
        "candidates": []
    }
    
    print(f"Test Samples: {n}, Positives: {positives}, Prevalence: {prevalence:.6f}")
    print(f"Constant Baseline Brier Score (BS_ref): {bs_baseline:.7f}\n")
    
    for c in candidates:
        name = c["candidate"]
        bs = c["brier_score"]
        # BSS = 1 - (BS / BS_ref)
        bss = 1.0 - (bs / bs_baseline)
        
        c_res = {
            "candidate": name,
            "brier_score": round(float(bs), 7),
            "brier_skill_score": round(float(bss), 5),
            "bss_percentage": round(float(bss) * 100, 3),
            "roc_auc": round(float(c["roc_auc"]), 4),
            "pr_auc": round(float(c["pr_auc"]), 4)
        }
        results["candidates"].append(c_res)
        print(f"Candidate: {name}")
        print(f"  Brier Score: {bs:.7f}")
        print(f"  Brier Skill Score (BSS): {bss:.5f} ({bss*100:+.3f}%)")
        print(f"  Interpretation: {'Positive skill (superior to prevalence baseline)' if bss > 0 else 'Negative skill (distorted probabilities under balanced weighting)'}\n")
        
    out_json = "analysis/brier_skill_scores.json"
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)
    print(f"Saved to {out_json}")
    
    df_out = pd.DataFrame(results["candidates"])
    df_out.to_csv("analysis/brier_skill_scores.csv", index=False)
    print("Saved to analysis/brier_skill_scores.csv")

if __name__ == "__main__":
    compute_brier_skill_scores()
