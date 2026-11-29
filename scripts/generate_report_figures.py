import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.metrics import roc_curve, precision_recall_curve, roc_auc_score, average_precision_score
from sklearn.calibration import calibration_curve

# Configure clean academic styling
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 11,
    "axes.labelsize": 12,
    "axes.titlesize": 13,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.titlesize": 14,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "axes.grid": True,
    "grid.alpha": 0.4,
    "grid.linestyle": "--"
})

FIGURES_DIR = Path("figures")
FIGURES_DIR.mkdir(exist_ok=True)

# ---------------------------------------------------------------------------
# 1. Stage 1 ROC and PR Curves
# ---------------------------------------------------------------------------
def plot_roc_pr_curves():
    print("Generating Stage 1 ROC and PR Curves...")
    model = joblib.load("models/final_ml_model.joblib")
    df_test = pd.read_csv("data/processed/ml/ml_test.csv")
    
    features = [
        "cvss_base_score", "attack_vector", "attack_complexity",
        "privileges_required", "user_interaction", "primary_cwe", "primary_owasp_category"
    ]
    X_test = df_test[features]
    y_test = df_test["known_exploitation"].values
    
    probs = model.predict_proba(X_test)[:, 1]
    
    fpr, tpr, _ = roc_curve(y_test, probs)
    roc_auc = roc_auc_score(y_test, probs)
    
    precision, recall, _ = precision_recall_curve(y_test, probs)
    pr_auc = average_precision_score(y_test, probs)
    prevalence = np.mean(y_test)
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.8))
    
    # ROC Curve
    ax1.plot(fpr, tpr, color="#1f77b4", lw=2, label=f"Logistic Regression (AUC = {roc_auc:.4f})")
    ax1.plot([0, 1], [0, 1], color="gray", lw=1.2, linestyle="--", label="Random Classifier (AUC = 0.50)")
    ax1.set_xlim([0.0, 1.0])
    ax1.set_ylim([0.0, 1.05])
    ax1.set_xlabel("False Positive Rate (1 - Specificity)")
    ax1.set_ylabel("True Positive Rate (Recall)")
    ax1.set_title("Receiver Operating Characteristic (ROC)")
    ax1.legend(loc="lower right")
    
    # PR Curve
    ax2.plot(recall, precision, color="#d62728", lw=2, label=f"Logistic Regression (PR-AUC = {pr_auc:.4f})")
    ax2.axhline(y=prevalence, color="gray", lw=1.2, linestyle="--", label=f"Prevalence Baseline ({prevalence*100:.2f}%)")
    ax2.set_xlim([0.0, 1.0])
    ax2.set_ylim([0.0, max(precision) * 1.15])
    ax2.set_xlabel("Recall (True Positive Rate)")
    ax2.set_ylabel("Precision (Positive Predictive Value)")
    ax2.set_title("Precision-Recall (PR) Curve")
    ax2.legend(loc="upper right")
    
    plt.tight_layout()
    plt.savefig(FIGURES_DIR / "stage1_roc_pr_curves.pdf")
    plt.savefig(FIGURES_DIR / "stage1_roc_pr_curves.png")
    plt.close()
    print("  Saved figures/stage1_roc_pr_curves.pdf and .png")

# ---------------------------------------------------------------------------
# 2. Calibration Reliability Curves
# ---------------------------------------------------------------------------
def plot_calibration_curves():
    print("Generating Calibration Reliability Curves...")
    df_test = pd.read_csv("data/processed/ml/ml_test.csv")
    y_test = df_test["known_exploitation"].values
    
    model = joblib.load("models/final_ml_model.joblib")
    features = [
        "cvss_base_score", "attack_vector", "attack_complexity",
        "privileges_required", "user_interaction", "primary_cwe", "primary_owasp_category"
    ]
    raw_probs = model.predict_proba(df_test[features])[:, 1]
    
    # Candidate B calibrated scores: z = beta_0 + beta_M * M + beta_C * C
    with open("data/processed/ml/results/crs_base_coefficients.json") as f:
        coefs = json.load(f)["candidate_ml_plus_cvss"]["coefficients"]
    b0, bm, bc = coefs["beta_0"], coefs["beta_M"], coefs["beta_C"]
    
    cvss_norm = df_test["cvss_base_score"].fillna(df_test["cvss_base_score"].median()).values / 10.0
    z_b = b0 + bm * raw_probs + bc * cvss_norm
    cal_probs = 1.0 / (1.0 + np.exp(-z_b))
    
    # Reliability curves (10 bins)
    prob_true_raw, prob_pred_raw = calibration_curve(y_test, raw_probs, n_bins=10, strategy="quantile")
    prob_true_cal, prob_pred_cal = calibration_curve(y_test, cal_probs, n_bins=10, strategy="quantile")
    
    fig, ax = plt.subplots(figsize=(6.5, 5.2))
    
    ax.plot([0, 1], [0, 1], linestyle="--", color="gray", label="Perfect Calibration")
    ax.plot(prob_pred_raw, prob_true_raw, marker="o", color="#d62728", lw=1.8, label="Raw ML (Brier = 0.1239, Distorted)")
    ax.plot(prob_pred_cal, prob_true_cal, marker="s", color="#2ca02c", lw=2, label="Candidate B (Brier = 0.00325, Calibrated)")
    
    ax.set_xlabel("Mean Predicted Probability")
    ax.set_ylabel("Fraction of True Exploits")
    ax.set_title("Reliability Diagram: Pre vs. Post Calibration")
    ax.legend(loc="upper left")
    
    plt.tight_layout()
    plt.savefig(FIGURES_DIR / "calibration_curves.pdf")
    plt.savefig(FIGURES_DIR / "calibration_curves.png")
    plt.close()
    print("  Saved figures/calibration_curves.pdf and .png")

# ---------------------------------------------------------------------------
# 3. AHP Weight Distribution Bar Chart
# ---------------------------------------------------------------------------
def plot_ahp_weights():
    print("Generating AHP Weights Bar Chart...")
    with open("data/processed/crs/ahp_proposed_draft_summary.json") as f:
        ahp = json.load(f)
        
    codes = [item["parameter_code"] for item in ahp["weights"]]
    weights = [item["weight"] * 100 for item in ahp["weights"]]
    labels = [
        "K: Threat Intel (KEV)",
        "X: Exploit Availability",
        "E: Exposure",
        "A: Asset Criticality",
        "D: Data Sensitivity",
        "Auth: Authentication",
        "Q: Detection Quality"
    ]
    # Sort descending
    sorted_indices = np.argsort(weights)[::-1]
    sorted_labels = [labels[i] for i in sorted_indices]
    sorted_weights = [weights[i] for i in sorted_indices]
    
    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.barh(sorted_labels[::-1], sorted_weights[::-1], color="#1f77b4", edgecolor="black", alpha=0.85)
    
    for bar in bars:
        w = bar.get_width()
        ax.text(w + 0.4, bar.get_y() + bar.get_height() / 2, f"{w:.2f}%", va="center", fontsize=9.5)
        
    ax.set_xlim(0, 30)
    ax.set_xlabel("Normalized AHP Weight (%)")
    ax.set_title("Analytic Hierarchy Process (AHP) Context Weights ($CR = 0.0112 < 0.10$)")
    
    plt.tight_layout()
    plt.savefig(FIGURES_DIR / "ahp_weights_bar.pdf")
    plt.savefig(FIGURES_DIR / "ahp_weights_bar.png")
    plt.close()
    print("  Saved figures/ahp_weights_bar.pdf and .png")

# ---------------------------------------------------------------------------
# 4. Cross-Target CRS Comparison (CSP Finding)
# ---------------------------------------------------------------------------
def plot_target_crs_comparison():
    print("Generating Cross-Target CRS Comparison Plot...")
    targets = [
        "OWASP Juice Shop\n(Internal Docker)",
        "Amazon India\n(Public E-Commerce)",
        "Shree Nakshatralok\n(Cloud Portal)"
    ]
    scores = [0.7121, 0.7279, 0.7524]
    lows = [0.4995, 0.7279, 0.7524]
    highs = [1.0144, 0.7279, 0.7524]
    
    yerr_lower = [scores[i] - lows[i] for i in range(3)]
    yerr_upper = [highs[i] - scores[i] for i in range(3)]
    yerr = [yerr_lower, yerr_upper]
    
    fig, ax = plt.subplots(figsize=(7, 4.8))
    colors = ["#4a7bb7", "#e8853b", "#3da864"]
    bars = ax.bar(targets, scores, yerr=yerr, capsize=6, color=colors, edgecolor="black", alpha=0.88, width=0.55)
    
    for bar, score in zip(bars, scores):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.03, f"{score:.4f}", ha="center", va="bottom", fontweight="bold", fontsize=10)
        
    ax.set_ylim(0, 1.25)
    ax.set_ylabel(r"Contextual Risk Score (CRS $\in [0, 100]$)")
    ax.set_title("Contextual Differentiation: 'CSP Header Not Set' Across Targets")
    
    plt.tight_layout()
    plt.savefig(FIGURES_DIR / "target_crs_comparison.pdf")
    plt.savefig(FIGURES_DIR / "target_crs_comparison.png")
    plt.close()
    print("  Saved figures/target_crs_comparison.pdf and .png")

if __name__ == "__main__":
    plot_roc_pr_curves()
    plot_calibration_curves()
    plot_ahp_weights()
    plot_target_crs_comparison()
    print("All report figures generated successfully.")
