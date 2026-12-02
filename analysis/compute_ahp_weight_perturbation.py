import json
import numpy as np
import pandas as pd
from scipy.stats import spearmanr

def analyze_ahp_perturbation():
    print("=== AHP Weight & Lambda Sensitivity Analysis ===")
    
    # Base AHP weights from ahp_proposed_draft_summary.json
    with open("data/processed/crs/ahp_proposed_draft_summary.json") as f:
        ahp_data = json.load(f)
        
    base_weights = {item["parameter_code"]: item["weight"] for item in ahp_data["weights"]}
    param_codes = list(base_weights.keys())
    w_vec = np.array([base_weights[c] for c in param_codes])
    
    # Load Amazon.in scored findings as realistic benchmark
    df_amz = pd.read_csv("data/processed/www_amazon_in/20261120_232547/crs_bounds.csv")
    df_scored = df_amz[df_amz["rank"].notna()].copy()
    
    # Context matrix X (23 findings x 7 parameters)
    X = np.zeros((len(df_scored), 7))
    for j, p in enumerate(param_codes):
        col = f"context_{p}"
        X[:, j] = df_scored[col].fillna(0.0).values
        
    z_base = df_scored["base_logit_z"].values
    
    def compute_crs_ranks(w, lam=1.0):
        # Normalize w to sum to 1.0
        w_norm = w / np.sum(w)
        ctx_sum = X @ w_norm
        z_score = z_base + lam * ctx_sum
        crs = 100.0 / (1.0 + np.exp(-np.clip(z_score, -700.0, 700.0)))
        # Ranks descending
        ranks = pd.Series(-crs).rank(method="average").values
        return crs, ranks
    
    base_crs, base_ranks = compute_crs_ranks(w_vec, lam=1.0)
    
    # 1. Lambda sensitivity: lambda in {0.5, 0.8, 1.0, 1.2, 1.5, 2.0}
    lambda_results = []
    for lam in [0.5, 0.8, 1.0, 1.2, 1.5, 2.0]:
        crs, ranks = compute_crs_ranks(w_vec, lam=lam)
        rho, _ = spearmanr(base_ranks, ranks)
        lambda_results.append({
            "lambda": lam,
            "spearman_rho_vs_baseline": round(float(rho), 4),
            "top1_finding": df_scored.iloc[np.argmin(ranks)]["alert_name"],
            "top1_crs": round(float(np.max(crs)), 4),
            "mean_crs": round(float(np.mean(crs)), 4)
        })
        
    # 2. AHP weight perturbations: perturb each weight by +20% and -20%
    weight_pert_results = []
    for j, p in enumerate(param_codes):
        for delta in [-0.20, +0.20]:
            w_pert = w_vec.copy()
            w_pert[j] *= (1.0 + delta)
            crs, ranks = compute_crs_ranks(w_pert, lam=1.0)
            rho, _ = spearmanr(base_ranks, ranks)
            weight_pert_results.append({
                "parameter": p,
                "perturbation": f"{delta*100:+.0f}%",
                "original_weight": round(float(w_vec[j]), 4),
                "perturbed_weight_unnormalized": round(float(w_pert[j]), 4),
                "spearman_rho": round(float(rho), 4),
                "top1_finding": df_scored.iloc[np.argmin(ranks)]["alert_name"]
            })
            
    out_data = {
        "lambda_scenarios": lambda_results,
        "weight_perturbations": weight_pert_results
    }
    
    out_json = "analysis/sensitivity_analysis_results.json"
    with open(out_json, "w") as f:
        json.dump(out_data, f, indent=2)
    print(f"Saved to {out_json}")
    
    print("\nLambda Scenarios:")
    for lr in lambda_results:
        print(f"  lambda={lr['lambda']:<4}: Spearman rho = {lr['spearman_rho_vs_baseline']:.4f}, Top #1: {lr['top1_finding']} (CRS = {lr['top1_crs']})")
        
    print("\nSample AHP Weight Perturbations (rho vs baseline):")
    for wp in weight_pert_results[:6]:
        print(f"  Param {wp['parameter']} ({wp['perturbation']}): Spearman rho = {wp['spearman_rho']:.4f}, Top #1: {wp['top1_finding']}")

if __name__ == "__main__":
    analyze_ahp_perturbation()
