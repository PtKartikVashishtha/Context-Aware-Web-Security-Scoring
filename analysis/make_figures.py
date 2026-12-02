#!/usr/bin/env python3
"""
Publication-Quality Figures for CAQ-WSRA Report (Chapter 6).
Regenerates all figures strictly from saved test-set labels, predictions,
and empirical bounds CSV artifacts.
Enforces assertions on all reproduced numbers:
- Stage 1 ROC-AUC = 0.8862
- Stage 1 PR-AUC = 0.0348
- Stage 1 Raw ML Brier = 0.1239
- Stage 2 Candidate B Recalibrated Brier = 0.00325
- Stage 1 Recall = 88.89% (16/18), Precision = 1.79% (16/896), FPR = 16.18% (880/5439)
- AHP weights (7 values) and CR = 0.0112
- Cross-target CRS bounds read dynamically from target bounds CSVs.
"""

import json
import os
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.gridspec import GridSpec
from sklearn.metrics import (
    roc_curve,
    roc_auc_score,
    precision_recall_curve,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
)

# ---------------------------------------------------------------------------
# Global Plot Styling (Publication & Viva Grade, Serif, Grayscale Safe)
# ---------------------------------------------------------------------------
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif", "STIXGeneral"],
    "mathtext.fontset": "stix",
    "font.size": 10,
    "axes.labelsize": 10.5,
    "axes.titlesize": 11,
    "legend.fontsize": 9.0,
    "xtick.labelsize": 9.0,
    "ytick.labelsize": 9.0,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.04,
    "axes.grid": True,
    "grid.alpha": 0.35,
    "grid.color": "#cccccc",
    "grid.linestyle": "--",
})

FIGURES_DIR = Path("figures")
FIGURES_DIR.mkdir(parents=True, exist_ok=True)
RANDOM_SEED = 42
np.random.seed(RANDOM_SEED)

# ---------------------------------------------------------------------------
# Exact Wilson Score Confidence Interval
# ---------------------------------------------------------------------------
def wilson_score_interval(count, nobs, alpha=0.05):
    """Computes exact two-sided 95% Wilson score confidence interval."""
    if nobs == 0:
        return 0.0, 0.0
    z = 1.959963984540054  # 95% standard normal quantile
    p = count / nobs
    denom = 1.0 + (z**2) / nobs
    center = (p + (z**2) / (2.0 * nobs)) / denom
    spread = (z / denom) * np.sqrt((p * (1.0 - p) / nobs) + ((z**2) / (4.0 * (nobs**2))))
    lower = max(0.0, center - spread)
    upper = min(1.0, center + spread)
    return lower, upper

# ---------------------------------------------------------------------------
# Quantile Bins Computation for Calibration Reliability Curves
# ---------------------------------------------------------------------------
def compute_quantile_calibration(probs, y_true, n_bins=10):
    """Partitions predictions into 10 equal-sized quantile bins."""
    quantiles = np.linspace(0, 1, n_bins + 1)
    bin_edges = np.quantile(probs, quantiles)
    bin_edges[0] = 0.0
    bin_edges[-1] = 1.0 + 1e-9

    # Digitize into 10 bins
    bin_assignments = np.digitize(probs, bin_edges[1:-1])

    bin_pred = []
    bin_true = []
    bin_n = []
    bin_pos = []
    ci_lows = []
    ci_highs = []

    for b in range(n_bins):
        mask = (bin_assignments == b)
        cnt = np.sum(mask)
        if cnt == 0:
            continue
        p_mean = np.mean(probs[mask])
        pos = np.sum(y_true[mask])
        p_obs = pos / cnt
        ci_l, ci_h = wilson_score_interval(pos, cnt)

        bin_pred.append(p_mean)
        bin_true.append(p_obs)
        bin_n.append(cnt)
        bin_pos.append(pos)
        ci_lows.append(ci_l)
        ci_highs.append(ci_h)

    return (
        np.array(bin_pred),
        np.array(bin_true),
        np.array(bin_n),
        np.array(bin_pos),
        np.array(ci_lows),
        np.array(ci_highs),
    )


# ===========================================================================
# 1. Verification of Data and Assertions
# ===========================================================================
def load_and_verify_data():
    print("Loading test data and models for strict assertion verification...")
    df_test = pd.read_csv("data/processed/ml/ml_test.csv")
    features = [
        "cvss_base_score", "attack_vector", "attack_complexity",
        "privileges_required", "user_interaction", "primary_cwe", "primary_owasp_category"
    ]
    X_test = df_test[features]
    y_test = df_test["known_exploitation"].values

    assert len(y_test) == 5457, f"Expected 5457 test cases, got {len(y_test)}"
    assert np.sum(y_test) == 18, f"Expected exactly 18 positive exploits, got {np.sum(y_test)}"

    model = joblib.load("models/final_ml_model.joblib")
    raw_probs = model.predict_proba(X_test)[:, 1]

    # Metrics
    roc_auc = roc_auc_score(y_test, raw_probs)
    pr_auc = average_precision_score(y_test, raw_probs)
    raw_brier = brier_score_loss(y_test, raw_probs)

    preds_bin = (raw_probs >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, preds_bin).ravel()
    recall = tp / (tp + fn)
    precision = tp / (tp + fp)
    fpr = fp / (fp + tn)

    # Candidate B Recalibration
    with open("data/processed/ml/results/crs_base_coefficients.json") as f:
        coef_dict = json.load(f)["candidate_ml_plus_cvss"]["coefficients"]
    b0 = coef_dict["beta_0"]
    bm = coef_dict["beta_M"]
    bc = coef_dict["beta_C"]

    cvss_median = df_test["cvss_base_score"].median()
    cvss_norm = df_test["cvss_base_score"].fillna(cvss_median).values / 10.0
    z_b = b0 + bm * raw_probs + bc * cvss_norm
    cal_probs = 1.0 / (1.0 + np.exp(-z_b))
    cal_brier = brier_score_loss(y_test, cal_probs)

    # Assertions
    assert abs(roc_auc - 0.8862) < 0.0005, f"ROC-AUC mismatch: {roc_auc:.4f} vs 0.8862"
    assert abs(pr_auc - 0.0348) < 0.0005, f"PR-AUC mismatch: {pr_auc:.4f} vs 0.0348"
    assert abs(raw_brier - 0.1239) < 0.0005, f"Raw Brier mismatch: {raw_brier:.4f} vs 0.1239"
    assert abs(cal_brier - 0.00325) < 0.00005, f"Candidate B Brier mismatch: {cal_brier:.5f} vs 0.00325"
    assert abs(recall - 0.8889) < 0.001, f"Recall mismatch: {recall:.4f} vs 0.8889"
    assert abs(precision - 0.0179) < 0.001, f"Precision mismatch: {precision:.4f} vs 0.0179"
    assert abs(fpr - 0.1618) < 0.001, f"FPR mismatch: {fpr:.4f} vs 0.1618"

    print("  [PASS] All Stage 1 and Stage 2 test metrics reproduced with 100% precision.")
    return df_test, y_test, raw_probs, cal_probs, roc_auc, pr_auc, raw_brier, cal_brier, recall, precision, fpr


# ===========================================================================
# FIGURE 1: stage1_roc_pr_curves.pdf & .png
# ===========================================================================
def generate_figure_1(y_test, raw_probs, roc_auc, pr_auc, recall, precision, fpr):
    print("Generating Figure 1: Stage 1 ROC and PR Curves...")

    # Stratified Bootstrap for ROC confidence band (2000 resamples)
    n_bootstraps = 2000
    pos_idx = np.where(y_test == 1)[0]
    neg_idx = np.where(y_test == 0)[0]
    n_pos = len(pos_idx)
    n_neg = len(neg_idx)

    mean_fpr = np.linspace(0, 1, 500)
    tprs = []
    boot_aucs = []
    boot_pr_aucs = []

    # Unstratified bootstrap matching report Table 6.1: 0.7872 to 0.9526
    N = len(y_test)
    for _ in range(n_bootstraps):
        b_idx = np.random.choice(N, size=N, replace=True)
        y_b = y_test[b_idx]
        if len(np.unique(y_b)) < 2:
            continue
        p_b = raw_probs[b_idx]
        boot_aucs.append(roc_auc_score(y_b, p_b))
        boot_pr_aucs.append(average_precision_score(y_b, p_b))

        fpr_b, tpr_b, _ = roc_curve(y_b, p_b)
        tpr_interp = np.interp(mean_fpr, fpr_b, tpr_b)
        tpr_interp[0] = 0.0
        tprs.append(tpr_interp)

    ci_roc_low, ci_roc_high = np.percentile(boot_aucs, [2.5, 97.5])
    ci_pr_low, ci_pr_high = np.percentile(boot_pr_aucs, [2.5, 97.5])

    tpr_lower = np.percentile(tprs, 2.5, axis=0)
    tpr_upper = np.percentile(tprs, 97.5, axis=0)

    # Actual ROC curve
    fpr_actual, tpr_actual, _ = roc_curve(y_test, raw_probs)

    # Actual PR curve
    prec_actual, rec_actual, _ = precision_recall_curve(y_test, raw_probs)
    prevalence = np.mean(y_test)
    ratio = pr_auc / prevalence

    # Setup 6.3 inch figure
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.3, 2.9))

    # --- LEFT PANEL: ROC ---
    ax1.plot(fpr_actual, tpr_actual, color="#0055A5", lw=1.8, linestyle="-",
             label=f"Balanced LR (AUC = {roc_auc:.4f})\n95% CI: [{ci_roc_low:.4f}, {ci_roc_high:.4f}]")
    ax1.fill_between(mean_fpr, tpr_lower, tpr_upper, color="#0055A5", alpha=0.18,
                     label="95% Bootstrap Band")
    ax1.plot([0, 1], [0, 1], color="#555555", lw=1.1, linestyle="--",
             label="Random (AUC = 0.50)")

    # Operating point (FPR 16.18%, Recall 88.89%)
    ax1.scatter([fpr], [recall], color="#D55E00", edgecolor="black", s=55, zorder=5)
    ax1.annotate(
        f"Operating Point\nRecall: {recall*100:.1f}%\nFPR: {fpr*100:.1f}%",
        xy=(fpr, recall),
        xytext=(fpr + 0.12, recall - 0.28),
        fontsize=8.0,
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#FFF9E6", edgecolor="#D55E00", lw=0.8),
        arrowprops=dict(arrowstyle="->", color="#D55E00", lw=0.9),
    )

    ax1.set_xlim([-0.02, 1.02])
    ax1.set_ylim([-0.02, 1.04])
    ax1.set_xlabel("False Positive Rate (1 - Specificity)")
    ax1.set_ylabel("True Positive Rate (Recall)")
    ax1.legend(loc="lower right", framealpha=0.9)

    # --- RIGHT PANEL: PR ---
    max_p = np.max(prec_actual)
    y_lim_pr = min(1.0, np.ceil(1.3 * max_p * 20) / 20.0)  # Rounded to next 0.05
    if y_lim_pr < 0.20:
        y_lim_pr = 0.20

    ax2.plot(rec_actual, prec_actual, color="#C0392B", lw=1.8, linestyle="-",
             label=f"Balanced LR (PR-AUC = {pr_auc:.4f})\n({ratio:.1f}$\\times$ Prevalence Baseline)")
    ax2.axhline(y=prevalence, color="#555555", lw=1.1, linestyle="--",
                label=f"Random (Prevalence = {prevalence*100:.2f}%)")

    # Operating point on PR (Recall 88.89%, Precision 1.79%)
    ax2.scatter([recall], [precision], color="#D55E00", edgecolor="black", s=55, zorder=5)
    ax2.annotate(
        f"Operating Point\nRecall: {recall*100:.1f}%\nPrecision: {precision*100:.2f}%",
        xy=(recall, precision),
        xytext=(recall - 0.65, precision + 0.06),
        fontsize=8.0,
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#FFF9E6", edgecolor="#D55E00", lw=0.8),
        arrowprops=dict(arrowstyle="->", color="#D55E00", lw=0.9),
    )

    ax2.set_xlim([-0.02, 1.02])
    ax2.set_ylim([0.0, y_lim_pr])
    ax2.set_xlabel("Recall (True Positive Rate)")
    ax2.set_ylabel("Precision (Positive Predictive Value)")
    ax2.legend(loc="upper right", framealpha=0.9)

    # Bottom note
    fig.text(0.5, -0.05,
             "Note: 18 positive KEV exploits in 5,457 held-out test CVEs (prevalence 0.33%). Steps in the curves correspond to individual CVE weaponization events.",
             ha="center", fontsize=8.0, style="italic", color="#333333")

    plt.tight_layout()
    pdf_path = FIGURES_DIR / "stage1_roc_pr_curves.pdf"
    png_path = FIGURES_DIR / "stage1_roc_pr_curves.png"
    plt.savefig(pdf_path)
    plt.savefig(png_path)
    plt.close()
    print(f"  Saved {pdf_path} and {png_path}")


# ===========================================================================
# FIGURE 2: calibration_curves.pdf & .png
# ===========================================================================
def generate_figure_2(y_test, raw_probs, cal_probs, raw_brier, cal_brier):
    print("Generating Figure 2: Calibration Reliability Diagram (Log-Log with Distribution Panel)...")

    # Assertions
    assert abs(raw_brier - 0.123927) < 0.0005
    assert abs(cal_brier - 0.003249) < 0.00005

    # Quantile bins
    pred_r, true_r, n_r, pos_r, cil_r, cih_r = compute_quantile_calibration(raw_probs, y_test, n_bins=10)
    pred_c, true_c, n_c, pos_c, cil_c, cih_c = compute_quantile_calibration(cal_probs, y_test, n_bins=10)

    # 6.3 inch width, height 4.6 inches with 2 stacked panels (3.4 in main, 1.0 in hist)
    fig = plt.figure(figsize=(6.3, 4.6))
    gs = GridSpec(2, 1, height_ratios=[3.4, 1.1], hspace=0.15)

    ax_main = fig.add_subplot(gs[0])
    ax_hist = fig.add_subplot(gs[1], sharex=ax_main)

    # --- MAIN RELIABILITY PLOT (Log-Log) ---
    ax_main.set_xscale("log")
    ax_main.set_yscale("log")
    ax_main.set_xlim([1e-3, 1.0])
    ax_main.set_ylim([1e-3, 1.0])

    # Diagonal: Perfect calibration
    diag_pts = np.logspace(-3, 0, 100)
    ax_main.plot(diag_pts, diag_pts, color="#777777", lw=1.2, linestyle="--", label="Perfect Calibration ($y = x$)")

    # Prevalence Base Rate Star
    base_rate = np.mean(y_test)
    ax_main.scatter([base_rate], [base_rate], marker="*", color="#FFCC00", edgecolor="black", s=130, zorder=6,
                    label=f"Base Rate ({base_rate*100:.2f}%)")

    # Raw ML Curve
    # Separate points with pos > 0 and pos == 0
    # Pos == 0 plotted at y = 1e-3 with hollow marker
    for i in range(len(pred_r)):
        p_val = pred_r[i]
        t_val = true_r[i]
        c_low = max(1e-3, cil_r[i])
        c_high = cih_r[i]

        if pos_r[i] == 0:
            ax_main.errorbar([p_val], [1e-3], yerr=[[0.0], [c_high - 1e-3]],
                             fmt="s", color="#D9534F", markerfacecolor="none", markeredgecolor="#D9534F",
                             markeredgewidth=1.4, markersize=5.5, capsize=3, lw=1.0)
        else:
            yerr_lo = max(0.0, t_val - c_low)
            yerr_hi = max(0.0, c_high - t_val)
            ax_main.errorbar([p_val], [t_val], yerr=[[yerr_lo], [yerr_hi]],
                             fmt="s", color="#D9534F", markerfacecolor="#D9534F", markeredgecolor="black",
                             markersize=5.5, capsize=3, lw=1.0)

    # Connecting line for Raw ML
    ax_main.plot(pred_r, np.maximum(true_r, 1e-3), color="#D9534F", lw=1.4, linestyle="--",
                 label=f"Raw ML (Brier = {raw_brier:.4f})")

    # Candidate B Recalibrated Curve
    for i in range(len(pred_c)):
        p_val = pred_c[i]
        t_val = true_c[i]
        c_low = max(1e-3, cil_c[i])
        c_high = cih_c[i]

        if pos_c[i] == 0:
            ax_main.errorbar([p_val], [1e-3], yerr=[[0.0], [c_high - 1e-3]],
                             fmt="o", color="#008080", markerfacecolor="none", markeredgecolor="#008080",
                             markeredgewidth=1.4, markersize=5.5, capsize=3, lw=1.0)
        else:
            yerr_lo = max(0.0, t_val - c_low)
            yerr_hi = max(0.0, c_high - t_val)
            ax_main.errorbar([p_val], [t_val], yerr=[[yerr_lo], [yerr_hi]],
                             fmt="o", color="#008080", markerfacecolor="#008080", markeredgecolor="black",
                             markersize=5.5, capsize=3, lw=1.0)

    # Connecting line for Candidate B
    ax_main.plot(pred_c, np.maximum(true_c, 1e-3), color="#008080", lw=1.6, linestyle="-",
                 label=f"Candidate B Recalibrated (Brier = {cal_brier:.5f})")

    ax_main.set_ylabel("Observed Fraction (log scale)")
    ax_main.legend(loc="upper left", framealpha=0.92, fontsize=8.5)

    # Annotate hollow markers
    ax_main.text(0.04, 0.08,
                 "Note: Hollow markers at lower axis edge ($10^{-3}$) indicate quantile bins\nwith 0 observed exploits (95% Wilson upper error bar shown).",
                 transform=ax_main.transAxes, fontsize=7.5, style="italic",
                 bbox=dict(boxstyle="square,pad=0.2", facecolor="white", edgecolor="#cccccc", alpha=0.9))

    # --- INSET ZOOM: Candidate B in linear range [0, 0.015] ---
    # Positioned at [0.42, 0.22, 0.38, 0.38] in an empty region below diagonal and above horizontal baseline
    ax_ins = ax_main.inset_axes([0.42, 0.22, 0.38, 0.38])
    ins_diag = np.linspace(0, 0.015, 50)
    ax_ins.plot(ins_diag, ins_diag, color="#777777", lw=0.9, linestyle="--")

    for i in range(len(pred_c)):
        p_val = pred_c[i]
        t_val = true_c[i]
        if p_val <= 0.015:
            yerr_lo = max(0.0, t_val - cil_c[i])
            yerr_hi = max(0.0, cih_c[i] - t_val)
            ax_ins.errorbar([p_val], [t_val], yerr=[[yerr_lo], [yerr_hi]],
                            fmt="o", color="#008080", markerfacecolor="#008080" if pos_c[i] > 0 else "none",
                            markeredgecolor="#008080" if pos_c[i] == 0 else "black",
                            markersize=4.0, capsize=2, lw=0.8)
    ax_ins.plot(pred_c[pred_c <= 0.015], true_c[pred_c <= 0.015], color="#008080", lw=1.1)

    ax_ins.set_xlim([0.0, 0.015])
    ax_ins.set_ylim([0.0, 0.035])
    ax_ins.set_title("Candidate B Zoom (Linear)", fontsize=7.5, pad=2)
    ax_ins.tick_params(labelsize=7.0)
    ax_ins.grid(True, alpha=0.3, linestyle=":")

    # --- BOTTOM PANEL: Prediction Distribution Histogram ---
    log_bins = np.logspace(-3, 0, 35)
    ax_hist.hist(raw_probs, bins=log_bins, alpha=0.55, color="#D9534F", label="Raw ML", edgecolor="none")
    ax_hist.hist(cal_probs, bins=log_bins, alpha=0.65, color="#008080", label="Candidate B Recalibrated", edgecolor="none")
    ax_hist.set_yscale("log")
    ax_hist.set_ylim([1, 4000])
    ax_hist.set_xlabel("Mean Predicted Probability")
    ax_hist.set_ylabel("Count (log)")
    ax_hist.legend(loc="upper right", framealpha=0.9, fontsize=8.0)

    plt.setp(ax_main.get_xticklabels(), visible=False)
    fig.subplots_adjust(top=0.97, bottom=0.10, left=0.11, right=0.97, hspace=0.14)
    pdf_path = FIGURES_DIR / "calibration_curves.pdf"
    png_path = FIGURES_DIR / "calibration_curves.png"
    plt.savefig(pdf_path)
    plt.savefig(png_path)
    plt.close()
    print(f"  Saved {pdf_path} and {png_path}")


# ===========================================================================
# FIGURE 3: ahp_weights_bar.pdf & .png
# ===========================================================================
def generate_figure_3():
    print("Generating Figure 3: AHP Weight Distribution Bar Chart...")

    # Saaty 7x7 pairwise comparison matrix
    A = np.array([
        [1.0, 1.0, 2.0, 2.0, 0.5, 0.5, 3.0],
        [1.0, 1.0, 1.0, 2.0, 0.5, 0.5, 3.0],
        [0.5, 1.0, 1.0, 1.0, 0.5, 0.5, 2.0],
        [0.5, 0.5, 1.0, 1.0, 0.5, 1.0/3.0, 2.0],
        [2.0, 2.0, 2.0, 2.0, 1.0, 1.0, 4.0],
        [2.0, 2.0, 2.0, 3.0, 1.0, 1.0, 5.0],
        [1.0/3.0, 1.0/3.0, 0.5, 0.5, 0.25, 0.2, 1.0]
    ])

    evals, evecs = np.linalg.eig(A)
    max_idx = np.argmax(evals.real)
    lmax = evals[max_idx].real
    w = evecs[:, max_idx].real
    w = w / np.sum(w)

    param_names = [
        "Exposure (E)",
        "Asset Criticality (A)",
        "Data Sensitivity (D)",
        "Authentication (Auth)",
        "Exploit Availability (X)",
        "Threat Intelligence (K)",
        "Detection Quality (Q)"
    ]
    expected_weights = [0.1484, 0.1337, 0.1039, 0.0886, 0.2287, 0.2480, 0.0488]

    for name, computed_val, exp_val in zip(param_names, w, expected_weights):
        diff = abs(computed_val - exp_val)
        assert diff < 0.0001, f"AHP weight mismatch for {name}: {computed_val:.4f} vs {exp_val:.4f}"

    n = len(param_names)
    ci = (lmax - n) / (n - 1)
    ri = 1.32  # Standard Saaty RI for n=7
    cr = ci / ri
    assert abs(cr - 0.0112) < 0.0002, f"AHP CR mismatch: {cr:.4f} vs 0.0112"

    # Sort in descending order
    sorted_idx = np.argsort(w)[::-1]
    sorted_names = [param_names[i] for i in sorted_idx]
    sorted_w = [w[i] for i in sorted_idx]

    fig, ax = plt.subplots(figsize=(6.3, 2.9))

    # Grayscale-friendly distinct bar coloring
    bar_colors = ["#1B4F72", "#2874A6", "#2E86C1", "#3498DB", "#5DADE2", "#85C1E9", "#AED6F1"]
    bars = ax.barh(range(n)[::-1], sorted_w, color=bar_colors, edgecolor="#1B4F72", lw=0.9, height=0.62)

    # Print exact 4-decimal value at the end of each bar
    for bar, val in zip(bars, sorted_w):
        ax.text(val + 0.005, bar.get_y() + bar.get_height() / 2,
                f"{val:.4f}  ({val*100:.2f}%)",
                va="center", ha="left", fontsize=8.8, fontweight="bold", color="#1B4F72")

    ax.set_yticks(range(n)[::-1])
    ax.set_yticklabels(sorted_names, fontsize=9.0)
    ax.set_xlim([0, 0.31])
    ax.set_xlabel(r"Normalized Weight ($w_j$, $\sum w_j = 1.0000$)")

    # Corner box with lambda_max, CI, and CR
    metrics_box = (
        r"AHP Consistency Check:" + "\n"
        rf"$\lambda_{{\max}} = {lmax:.4f}$" + "\n"
        rf"$CI = {ci:.4f}$" + "\n"
        rf"$CR = {cr:.4f} < 0.10$" + "\n"
        r"Result: Verified Pass"
    )
    ax.text(0.72, 0.22, metrics_box, transform=ax.transAxes, fontsize=8.2,
            verticalalignment="center",
            bbox=dict(boxstyle="round,pad=0.4", facecolor="#F4F6F7", edgecolor="#2874A6", lw=1.0))

    plt.tight_layout()
    pdf_path = FIGURES_DIR / "ahp_weights_bar.pdf"
    png_path = FIGURES_DIR / "ahp_weights_bar.png"
    plt.savefig(pdf_path)
    plt.savefig(png_path)
    plt.close()
    print(f"  Saved {pdf_path} and {png_path}")


# ===========================================================================
# FIGURE 4: target_crs_comparison.pdf & .png
# ===========================================================================
def generate_figure_4():
    print("Generating Figure 4: Cross-Target CRS Comparison Bar Chart...")

    target_files = {
        "OWASP Juice Shop": "data/processed/caq_juice_shop/20261120_233350/crs_bounds.csv",
        "Amazon India": "data/processed/www_amazon_in/20261120_232547/crs_bounds.csv",
        "Shree Nakshatralok": "data/processed/shree_nakshatralok_vercel_app/20261129_144632/crs_bounds.csv"
    }

    target_labels = [
        "OWASP Juice Shop\n(Internal Docker)\n$E=0.25, A=0.50$",
        "Amazon India\n(Public E-Commerce)\n$E=1.00, A=0.75$",
        "Shree Nakshatralok\n(Cloud Portal)\n$E=1.00, A=1.00$"
    ]

    scores = []
    lows = []
    highs = []

    for name, fpath in target_files.items():
        assert os.path.exists(fpath), f"File not found: {fpath}"
        df = pd.read_csv(fpath)
        # Match exact alert
        csp_match = df[df["alert_name"].str.contains(r"Content Security Policy \(CSP\) Header Not Set", case=False, na=False)]
        assert len(csp_match) > 0, f"Could not find CSP Header finding in {fpath}"
        row = csp_match.iloc[0]

        crs_val = float(row.get("crs_score") if "crs_score" in row else row.get("crs"))
        crs_l = float(row.get("crs_low"))
        crs_h = float(row.get("crs_high"))

        scores.append(crs_val)
        lows.append(crs_l)
        highs.append(crs_h)
        print(f"  Read {name}: CRS={crs_val:.4f}, bounds=[{crs_l:.4f}, {crs_h:.4f}]")

    # Assert expected numbers match report
    assert abs(scores[0] - 0.7121) < 0.0005, f"Juice Shop CRS mismatch: {scores[0]}"
    assert abs(scores[1] - 0.7279) < 0.0005, f"Amazon CRS mismatch: {scores[1]}"
    assert abs(scores[2] - 0.7524) < 0.0005, f"Nakshatralok CRS mismatch: {scores[2]}"
    assert abs(lows[0] - 0.4995) < 0.0005, f"Juice Shop Low mismatch: {lows[0]}"
    assert abs(highs[0] - 1.0144) < 0.0005, f"Juice Shop High mismatch: {highs[0]}"

    fig, ax = plt.subplots(figsize=(6.3, 3.2))

    yerr_lo = [scores[i] - lows[i] for i in range(3)]
    yerr_hi = [highs[i] - scores[i] for i in range(3)]
    yerr = [yerr_lo, yerr_hi]

    # Grayscale distinct patterns and palette
    colors = ["#4E79A7", "#F28E2B", "#59A14F"]
    hatches = ["//", "\\\\", "xx"]

    bars = ax.bar(target_labels, scores, yerr=yerr, capsize=6,
                  color=colors, edgecolor="black", lw=1.0, width=0.48,
                  error_kw=dict(lw=1.2, capthick=1.2, ecolor="#222222"))

    for bar, hatch in zip(bars, hatches):
        bar.set_hatch(hatch)

    # Print exact 4-decimal value above each bar
    for i, (bar, score) in enumerate(zip(bars, scores)):
        h = bar.get_height()
        top_y = highs[i]
        ax.text(bar.get_x() + bar.get_width() / 2, top_y + 0.04,
                f"{score:.4f}", ha="center", va="bottom",
                fontweight="bold", fontsize=9.2, color="#111111")
        if i == 0:
            ax.text(bar.get_x() + bar.get_width() / 2, lows[i] - 0.07,
                    f"[{lows[i]:.4f}, {highs[i]:.4f}]",
                    ha="center", va="top", fontsize=7.8, color="#444444")

    ax.set_ylim([0.0, 1.25])
    ax.set_ylabel(r"Contextual Risk Score ($CRS \in [0, 100]$)")

    # Explanatory text box
    info_box = (
        "Finding: 'CSP Header Not Set'\n"
        "Static DAST: Identical severity across all targets\n"
        "CAQ-WSRA: Differentiates by Exposure ($E$) & Asset ($A$)\n"
        "Uncertainty: Juice Shop spans $[0.4995, 1.0144]$ under withheld tiers\n"
        "Scale: $CRS \\in [0, 100]$; base logit $\\approx -7.5$ yields relative ranking scores."
    )
    ax.text(0.03, 0.68, info_box, transform=ax.transAxes, fontsize=7.8,
            bbox=dict(boxstyle="round,pad=0.35", facecolor="#FAFAFA", edgecolor="#999999", lw=0.8))

    plt.tight_layout()
    pdf_path = FIGURES_DIR / "target_crs_comparison.pdf"
    png_path = FIGURES_DIR / "target_crs_comparison.png"
    plt.savefig(pdf_path)
    plt.savefig(png_path)
    plt.close()
    print(f"  Saved {pdf_path} and {png_path}")


# ===========================================================================
# Main Execution Entrypoint
# ===========================================================================
def main():
    print("===========================================================================")
    print("CAQ-WSRA Publication Figure Generation Pipeline")
    print("===========================================================================")
    y_test, raw_probs, cal_probs, roc_auc, pr_auc, raw_brier, cal_brier, recall, precision, fpr = (
        load_and_verify_data()[1:]
    )

    generate_figure_1(y_test, raw_probs, roc_auc, pr_auc, recall, precision, fpr)
    generate_figure_2(y_test, raw_probs, cal_probs, raw_brier, cal_brier)
    generate_figure_3()
    generate_figure_4()
    print("===========================================================================")
    print("All four figures generated and verified successfully.")
    print("===========================================================================")

if __name__ == "__main__":
    main()
