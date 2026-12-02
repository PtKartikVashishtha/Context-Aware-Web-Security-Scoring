import os
import json
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, average_precision_score, recall_score, precision_score

def compute_bootstrap_ci():
    print("=== Computing 95% Bootstrap Confidence Intervals for Stage 1 Model ===")
    model_path = "models/final_ml_model.joblib"
    test_path = "data/processed/ml/ml_test.csv"
    
    model = joblib.load(model_path)
    df_test = pd.read_csv(test_path)
    
    features = [
        "cvss_base_score", "attack_vector", "attack_complexity",
        "privileges_required", "user_interaction", "primary_cwe", "primary_owasp_category"
    ]
    
    X_test = df_test[features]
    y_test = df_test["known_exploitation"].values
    
    probs = model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)
    
    base_roc = roc_auc_score(y_test, probs)
    base_pr = average_precision_score(y_test, probs)
    base_recall = recall_score(y_test, preds)
    base_precision = precision_score(y_test, preds, zero_division=0)
    
    n_samples = len(y_test)
    n_bootstraps = 2000
    rng = np.random.RandomState(42)
    
    boot_roc = []
    boot_pr = []
    boot_recall = []
    boot_precision = []
    
    for i in range(n_bootstraps):
        idx = rng.randint(0, n_samples, n_samples)
        y_b = y_test[idx]
        # Ensure at least one positive and one negative in bootstrap sample
        if len(np.unique(y_b)) < 2 or np.sum(y_b) == 0:
            continue
        
        p_b = probs[idx]
        pred_b = preds[idx]
        
        boot_roc.append(roc_auc_score(y_b, p_b))
        boot_pr.append(average_precision_score(y_b, p_b))
        boot_recall.append(recall_score(y_b, pred_b, zero_division=0))
        boot_precision.append(precision_score(y_b, pred_b, zero_division=0))
        
    ci_roc = (np.percentile(boot_roc, 2.5), np.percentile(boot_roc, 97.5))
    ci_pr = (np.percentile(boot_pr, 2.5), np.percentile(boot_pr, 97.5))
    ci_recall = (np.percentile(boot_recall, 2.5), np.percentile(boot_recall, 97.5))
    ci_precision = (np.percentile(boot_precision, 2.5), np.percentile(boot_precision, 97.5))
    
    results = {
        "n_test_samples": int(n_samples),
        "n_test_positives": int(np.sum(y_test)),
        "n_bootstraps": len(boot_roc),
        "metrics": {
            "roc_auc": {
                "point_estimate": round(float(base_roc), 4),
                "ci_95_lower": round(float(ci_roc[0]), 4),
                "ci_95_upper": round(float(ci_roc[1]), 4),
                "formatted": f"{base_roc:.4f} [95% CI: {ci_roc[0]:.4f}, {ci_roc[1]:.4f}]"
            },
            "pr_auc": {
                "point_estimate": round(float(base_pr), 4),
                "ci_95_lower": round(float(ci_pr[0]), 4),
                "ci_95_upper": round(float(ci_pr[1]), 4),
                "formatted": f"{base_pr:.4f} [95% CI: {ci_pr[0]:.4f}, {ci_pr[1]:.4f}]"
            },
            "recall": {
                "point_estimate": round(float(base_recall) * 100, 2),
                "ci_95_lower": round(float(ci_recall[0]) * 100, 2),
                "ci_95_upper": round(float(ci_recall[1]) * 100, 2),
                "formatted": f"{base_recall*100:.2f}% [95% CI: {ci_recall[0]*100:.2f}%, {ci_recall[1]*100:.2f}%]"
            },
            "precision": {
                "point_estimate": round(float(base_precision) * 100, 2),
                "ci_95_lower": round(float(ci_precision[0]) * 100, 2),
                "ci_95_upper": round(float(ci_precision[1]) * 100, 2),
                "formatted": f"{base_precision*100:.2f}% [95% CI: {ci_precision[0]*100:.2f}%, {ci_precision[1]*100:.2f}%]"
            }
        }
    }
    
    print("\nResults:")
    for k, v in results["metrics"].items():
        print(f"  {k:12s}: {v['formatted']}")
        
    out_json = "analysis/bootstrap_ci_results.json"
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved to {out_json}")
    
    # Save CSV
    df_res = pd.DataFrame([
        {
            "Metric": "ROC-AUC",
            "Point Estimate": results["metrics"]["roc_auc"]["point_estimate"],
            "95% CI Lower": results["metrics"]["roc_auc"]["ci_95_lower"],
            "95% CI Upper": results["metrics"]["roc_auc"]["ci_95_upper"]
        },
        {
            "Metric": "PR-AUC",
            "Point Estimate": results["metrics"]["pr_auc"]["point_estimate"],
            "95% CI Lower": results["metrics"]["pr_auc"]["ci_95_lower"],
            "95% CI Upper": results["metrics"]["pr_auc"]["ci_95_upper"]
        },
        {
            "Metric": "Recall (%)",
            "Point Estimate": results["metrics"]["recall"]["point_estimate"],
            "95% CI Lower": results["metrics"]["recall"]["ci_95_lower"],
            "95% CI Upper": results["metrics"]["recall"]["ci_95_upper"]
        },
        {
            "Metric": "Precision (%)",
            "Point Estimate": results["metrics"]["precision"]["point_estimate"],
            "95% CI Lower": results["metrics"]["precision"]["ci_95_lower"],
            "95% CI Upper": results["metrics"]["precision"]["ci_95_upper"]
        }
    ])
    df_res.to_csv("analysis/bootstrap_ci_results.csv", index=False)
    print("Saved to analysis/bootstrap_ci_results.csv")

if __name__ == "__main__":
    compute_bootstrap_ci()
