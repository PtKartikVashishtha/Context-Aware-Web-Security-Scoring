"""
Generate the exploratory cohort-fallback comparison report for CAQ-WSRA.
Evaluates Candidate Strategies A, B, and C for low-support findings:
  - CWE-942 (CORS Misconfiguration)
  - CWE-16 (Deprecated Feature Policy Header Set)
Does NOT overwrite or alter authoritative CRS files.
"""

from __future__ import annotations
import json
import re
import pandas as pd
from pathlib import Path

ROOT = Path(r"D:\PROGRAMMING\projects\Minor\CAQ-WSRA")
TRAIN_FILE = ROOT / "data" / "processed" / "ml" / "ml_train.csv"
COEF_FILE = ROOT / "data" / "processed" / "ml" / "results" / "crs_base_coefficients.json"
OOF_FILE = ROOT / "data" / "processed" / "crs" / "ml_train_oof_scores_for_zap.csv"

# Load training data and coefficients
df_train = pd.read_csv(TRAIN_FILE)
df_oof = pd.read_csv(OOF_FILE)
df_train['oof_score'] = df_oof['oof_raw_ml_score']
df_train['cvss_norm'] = df_train['cvss_base_score'].fillna(df_train['cvss_base_score'].median()) / 10.0

with open(COEF_FILE, 'r') as f:
    cdata = json.load(f)
cand = cdata.get("candidate_ml_plus_cvss", {}).get("coefficients", {})
beta_0 = float(cand.get("beta_0", -7.547354224239282))
beta_M = float(cand.get("beta_M", 2.021863510928492))
beta_C = float(cand.get("beta_C", 1.5934421857586614))

def sigmoid(z):
    import numpy as np
    return 1.0 / (1.0 + np.exp(-np.clip(z, -500, 500)))

def norm_cwe(v):
    m = re.search(r"(?:CWE[-_ ]?)?(\d+)", str(v or ""), re.I)
    return f"CWE-{m.group(1)}" if m and int(m.group(1)) > 0 else ""

def norm_owasp(v):
    m = re.search(r"\b(A\d{2})\b", str(v or "").upper())
    return m.group(1) if m else ""

df_train['norm_cwe'] = df_train['primary_cwe'].apply(norm_cwe)
df_train['norm_owasp'] = df_train['primary_owasp_category'].apply(norm_owasp)

def eval_cohort(sub, label, strategy_level, relationship_note):
    n = len(sub)
    if n == 0:
        return {
            "Strategy": strategy_level,
            "Label": label,
            "Relationship": relationship_note,
            "Cohort_N": 0,
            "Positives": 0,
            "KEV_Prevalence": "0.00%",
            "Mean_OOF_M": "N/A",
            "Mean_CVSS": "N/A",
            "Base_CRS": "N/A",
            "Meets_Threshold": "FAIL (n=0)"
        }
    pos = int(sub['known_exploitation'].sum())
    prev = (pos / n) * 100.0
    mean_oof = float(sub['oof_score'].mean())
    mean_cvss = float(sub['cvss_base_score'].mean())
    mean_cvss_norm = float(sub['cvss_norm'].mean())
    z = beta_0 + beta_M * mean_oof + beta_C * mean_cvss_norm
    crs = float(100.0 * sigmoid(z))
    meets = "PASS" if n >= 10 else f"FAIL (n={n}<10)"
    return {
        "Strategy": strategy_level,
        "Label": label,
        "Relationship": relationship_note,
        "Cohort_N": n,
        "Positives": pos,
        "KEV_Prevalence": f"{prev:.2f}%",
        "Mean_OOF_M": f"{mean_oof:.4f}",
        "Mean_CVSS": f"{mean_cvss:.2f}",
        "Base_CRS": f"{crs:.4f}",
        "Meets_Threshold": meets
    }

candidates = []

# --- CWE-942 Candidates ---
# Level A: Exact
sub_942_exact = df_train[(df_train['norm_cwe'] == "CWE-942") & (df_train['norm_owasp'] == "A02")]
candidates.append(eval_cohort(sub_942_exact, "CWE-942 + A02", "Level A (Exact)", "Direct CWE-to-OWASP mapped match"))

# Level B: Ancestors
# CWE-183 (Permissive List of Allowed Inputs)
sub_183 = df_train[df_train['norm_cwe'] == "CWE-183"]
candidates.append(eval_cohort(sub_183, "CWE-183 (All Categories)", "Level B (Ancestor)", "MITRE Parent: Permissive Input List (Class)"))

# CWE-863 (Incorrect Authorization) with A01
sub_863 = df_train[(df_train['norm_cwe'] == "CWE-863") & (df_train['norm_owasp'] == "A01")]
candidates.append(eval_cohort(sub_863, "CWE-863 + A01", "Level B (Ancestor)", "MITRE Parent: Incorrect Authorization (Class in A01)"))

# CWE-923 (Improper Restriction of Comm Channel)
sub_923 = df_train[df_train['norm_cwe'] == "CWE-923"]
candidates.append(eval_cohort(sub_923, "CWE-923 (All Categories)", "Level B (Ancestor)", "MITRE Parent: Channel Restriction (Class)"))

# CWE-284 (Improper Access Control - Pillar)
sub_284 = df_train[(df_train['norm_cwe'] == "CWE-284") & (df_train['norm_owasp'] == "A01")]
candidates.append(eval_cohort(sub_284, "CWE-284 + A01", "Level B (Pillar - Discouraged)", "MITRE Pillar: Access Control (Broad, discouraged)"))

# Level C: Category A02
sub_a02 = df_train[df_train['norm_owasp'] == "A02"]
candidates.append(eval_cohort(sub_a02, "OWASP A02:2025", "Level C (Category)", "Category-level cohort: Security Misconfiguration"))

# --- CWE-16 Candidates ---
# Level A: Exact
sub_16_exact = df_train[(df_train['norm_cwe'] == "CWE-16") & (df_train['norm_owasp'] == "A02")]
candidates.append(eval_cohort(sub_16_exact, "CWE-16 + A02", "Level A (Exact)", "Obsolete MITRE Category: Configuration"))

# Level B: Specific alternative (CWE-693)
sub_693_a06 = df_train[(df_train['norm_cwe'] == "CWE-693") & (df_train['norm_owasp'] == "A06")]
candidates.append(eval_cohort(sub_693_a06, "CWE-693 + A06", "Level B (Alternative)", "Protection Mechanism Failure (If re-mapped)"))

# Level C: Category A02
candidates.append(eval_cohort(sub_a02, "OWASP A02:2025", "Level C (Category)", "Category-level cohort: Security Misconfiguration"))

df_cand = pd.DataFrame(candidates)
print("\n=== EXPLORATORY COHORT-FALLBACK COMPARISON TABLE ===")
print(df_cand.to_string(index=False))
