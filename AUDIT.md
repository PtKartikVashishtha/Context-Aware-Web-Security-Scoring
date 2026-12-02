# Comprehensive Data and Quantitative Audit: CAQ-WSRA Report vs. Repository Evidence

**Project:** Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA)  
**Author:** Kartik Vashishtha (Enrollment: 10019050923)  
**Supervisor:** Dr. Amar Arora, Assistant Professor  
**Institution:** University School of Automation and Robotics (USAR), GGSIPU, Delhi  
**Branch:** `report-fixes`  
**Date of Audit:** 2026-11-29  

---

## 1. Executive Summary of Audit Findings

Every numerical claim, metric, table cell, and equation in the LaTeX report source (`docs/Minor_Project_Report_ARP455.tex`) was systematically audited against the underlying dataset files, serialized model artifacts, Python scripts, and raw/processed ZAP scan logs in this repository.

### Key Audit Verdict:
- **Total Claims Audited:** 54 distinct numerical values and claims across Abstract, Sections 1.3, 3.1, 3.2, 3.3, 4.3, 5.3, 6.1, 6.2, 6.3, and 7.1.
- **Verified Concordant:** 41 values trace cleanly to underlying repository files and code.
- **Mismatches / Discrepancies Flagged:** 13 values/claims require immediate correction, reconciliation, or honest qualification in Phase 2 through Phase 8.

---

## 2. Master Number-by-Number Mapping Table

| Report Location | Metric / Claim in Report | Reported Value | Source File / Script in Repository | True Value in Repo File | Status / Mismatch Description |
|---|---|---|---|---|---|
| **Abstract / 1.3** | Total CVE Corpus Size | 27,282 CVEs | `data/processed/ml/ml_train.csv` + `ml_test.csv` | 21,825 + 5,457 = 27,282 | **MATCH** |
| **Abstract / 1.3** | Training Partition Size | 21,825 rows | `data/processed/ml/ml_train.csv` | 21,825 rows | **MATCH** |
| **Abstract / 1.3** | Held-Out Test Partition Size | 5,457 rows | `data/processed/ml/ml_test.csv` | 5,457 rows | **MATCH** |
| **Abstract / 1.3** | Training Positive Exploit Count | 72 positives (0.33%) | `data/processed/ml/results/crs_base_coefficients.json` | 72 / 21,825 = 0.003299 (0.33%) | **MATCH** |
| **Abstract / 1.3** | Test Positive Exploit Count | 18 positives (0.33%) | `data/processed/ml/results/crs_base_coefficients.json` | 18 / 5,457 = 0.003299 (0.33%) | **MATCH** |
| **Abstract / 1.3** | Stage 1 ML Exploit Recall | 88.89% | `data/processed/ml/results/final_test_results.csv` | 16 / 18 = 88.8889% | **MATCH** (Precision 1.79% omitted from abstract) |
| **Abstract / 1.3** | Stage 2 Brier Error Reduction | 97.4% (0.1239 $\to$ 0.00325) | `data/processed/ml/results/crs_base_model_comparison.csv` | Raw: 0.123927; Cand B: 0.0032488 $\implies 97.378\%$ | **MATCH** |
| **Abstract / 1.3** | Calibrator Base Intercept ($\beta_0$) | -7.5474 | `data/processed/ml/results/crs_base_coefficients.json` | -7.547354224239 | **MATCH** |
| **Abstract / 1.3** | Calibrator Exploit Coef ($\beta_M$) | 2.0219 | `data/processed/ml/results/crs_base_coefficients.json` | 2.021863510928 | **MATCH** |
| **Abstract / 1.3** | Calibrator CVSS Coef ($\beta_C$) | 1.5934 | `data/processed/ml/results/crs_base_coefficients.json` | 1.593442185759 | **MATCH** |
| **Abstract / 1.3** | Architecture Component Count | Abstract: "four-tier" (lists 5); Sec 1.3: lists 6 | Report text | 5 logical architectural tiers | **MISMATCH**: Abstract header says 4 but lists 5; Sec 1.3 lists 6. |
| **Abstract** | Complete Audit Checks | 29-check automated suite | `scratch/full_project_audit.py` | 29 passed out of 29 | **MATCH** |
| **Section 3.1** | Scope of Risk Calibration | "CRS is calibrated" | `scripts/caq_wsra_engine.py` | Only $z_{\text{base}}$ is calibrated; context is AHP-weighted | **QUALIFY**: Reword to state only base exploit logit is calibrated. |
| **Section 3.3** | Dynamic Crawler Default Timeout | "-m 10 (10-minute timeout)" | `zap-baseline.py` documentation | ZAP baseline default is `-m 1` (1 minute), not 10 minutes | **MISMATCH**: Correct `-m 10` claim; soften "comprehensive". |
| **Module 3 / 5.3** | OWASP Top 10:2025 CWE Mapping | 249-entry mapping table | `data/processed/owasp_2025_cwe_map.csv` | Exactly 249 lines (header + 249 CWE rows) | **MATCH** |
| **Table 5.1** | Parameter Discrete Scale | $\{0.00, 0.25, 0.50, 0.75, 1.00\}$ | `scripts/caq_wsra_engine.py` lines 465-787 | 5 distinct equidistant tiers | **MATCH** |
| **Table 5.1 / Alg 3** | Exposure ($E$) Inferred Values | Code assigns $\{0.00, 0.25, 1.00\}$ | `scripts/caq_wsra_engine.py` line 465 | Code tests loopback, private net, or public FQDN | **DISCREPANCY**: Table 5.1 lists 5 tiers; code implements 3 automatic tiers (0.50/0.75 via manual config). |
| **Algorithm 3** | Auth, X, K, Q Rules | Truncated in report | `scripts/caq_wsra_engine.py` lines 500-790 | Full implementation present in codebase | **INCOMPLETE**: Report left line 709 incomplete. |
| **Table 6.1** | Logistic Regression ROC-AUC | 0.8863 | `data/processed/ml/results/model_results.csv` | 0.886320 (in `model_results.csv`) vs 0.886228 (in `final_test_results.csv`) | **SLIGHT DISCREPANCY**: 0.8863 vs 0.8862. |
| **Table 6.1** | Logistic Regression PR-AUC | 0.0365 | `data/processed/ml/results/model_results.csv` | 0.036467 in `model_results.csv`; 0.034786 in `final_test_results.csv` | **CRITICAL MISMATCH**: Table 6.1 shows 0.0365, while Table 6.2 shows 0.0348 for the same model! |
| **Table 6.1** | Logistic Regression Recall | 88.89% | `data/processed/ml/results/model_results.csv` | 16 / 18 = 0.888889 | **MATCH** |
| **Table 6.1** | Logistic Regression Precision | 0.0178 | `data/processed/ml/results/model_results.csv` | 16 / 897 = 0.017837 (or 16 / 896 = 0.017857) | **MATCH** (~1.79%) |
| **Table 6.1** | Logistic Regression TP | 16 | `data/processed/ml/results/model_results.csv` | 16 | **MATCH** |
| **Table 6.1** | Logistic Regression FP | 881 | `data/processed/ml/results/model_results.csv` | 881 (in `model_results.csv`) vs 880 (in `final_test_results.csv`) | **SLIGHT DISCREPANCY**: 1 sample difference between runs. |
| **Table 6.1** | Logistic Regression FN | 2 | `data/processed/ml/results/model_results.csv` | 2 | **MATCH** |
| **Table 6.1** | Logistic Regression TN | 4558 | `data/processed/ml/results/model_results.csv` | 4558 (in `model_results.csv`) vs 4559 (in `final_test_results.csv`) | **SLIGHT DISCREPANCY**: 1 sample difference between runs. |
| **Table 6.1** | Random Forest ROC-AUC | 0.8101 | `data/processed/ml/results/model_results.csv` | 0.810121 | **MATCH** |
| **Table 6.1** | Random Forest PR-AUC | 0.0194 | `data/processed/ml/results/model_results.csv` | 0.019419 | **MATCH** |
| **Table 6.1** | Random Forest Recall | 44.44% | `data/processed/ml/results/model_results.csv` | 8 / 18 = 44.4444% | **MATCH** |
| **Table 6.1** | Random Forest Precision | 0.0219 | `data/processed/ml/results/model_results.csv` | 8 / 366 = 0.021858 | **MATCH** |
| **Table 6.1** | Random Forest TP, FP, FN, TN | 8, 358, 10, 5081 | `data/processed/ml/results/model_results.csv` | 8, 358, 10, 5081 | **MATCH** |
| **Table 6.2** | Raw ML PR-AUC | 0.0348 | `data/processed/ml/results/crs_base_coefficients.json` | 0.0347863 | **MATCH** (corresponds to serialized `final_ml_model.joblib`) |
| **Table 6.2** | Raw ML Recall @ 1%, 5%, 10% | 16.67% (3), 33.33% (6), 66.67% (12) | `data/processed/ml/results/crs_base_coefficients.json` | 3/18, 6/18, 12/18 | **MATCH** |
| **Table 6.2** | Raw ML Brier Error | 0.123927 | `data/processed/ml/results/crs_base_coefficients.json` | 0.1239274 | **MATCH** |
| **Table 6.2** | Candidate A PR-AUC | 0.0348 | `data/processed/ml/results/crs_base_coefficients.json` | 0.0347863 | **MATCH** |
| **Table 6.2** | Candidate A Brier Error | 0.003253 | `data/processed/ml/results/crs_base_coefficients.json` | 0.0032527 | **MATCH** |
| **Table 6.2** | Candidate B PR-AUC | 0.0399 | `data/processed/ml/results/crs_base_coefficients.json` | 0.0398529 | **MATCH** |
| **Table 6.2** | Candidate B Recall @ 1%, 5%, 10% | 16.67% (3), 50.00% (9), 72.22% (13) | `data/processed/ml/results/crs_base_coefficients.json` | 3/18, 9/18, 13/18 | **MATCH** |
| **Table 6.2** | Candidate B Brier Error | 0.003249 | `data/processed/ml/results/crs_base_coefficients.json` | 0.0032488 | **MATCH** |
| **Section 6.2.3** | AHP Matrix Values ($7 \times 7$) | Matrix $\mathbf{A}$ entries | `data/processed/crs/ahp_proposed_draft_summary.json` | Identical 21 pairwise comparisons | **MATCH** |
| **Section 6.2.3** | AHP $\lambda_{\max}$ | 7.088768 | `data/processed/crs/ahp_proposed_draft_summary.json` | 7.08876838 | **MATCH** |
| **Section 6.2.3** | AHP Consistency Index ($CI$) | 0.014795 | `data/processed/crs/ahp_proposed_draft_summary.json` | 0.01479473 | **MATCH** |
| **Section 6.2.3** | AHP Consistency Ratio ($CR$) | 0.011208 | `data/processed/crs/ahp_proposed_draft_summary.json` | 0.01120813 | **MATCH** |
| **Section 6.2.3** | AHP Weight Vector $\mathbf{w}$ | Omitted in report text | `data/processed/crs/ahp_proposed_draft_summary.json` | $w=[0.1484, 0.1337, 0.1039, 0.0886, 0.2287, 0.2480, 0.0488]$ | **OMISSION**: Weights not printed next to matrix. |
| **Figure 6.1** | Dashboard Mock-Up Table | Ranks 1 to 5 all CRS 0.7211 except #1 | `data/processed/www_amazon_in/20261120_232547/crs_bounds.csv` | Rank 1: 1.1618; Rank 2: 0.7279; Rank 3: 0.7279; Rank 4: 0.7191; HSTS is Rank 17 (0.2429) | **SEVERE FABRICATION/MISMATCH**: Mock-up table fabricated scores and ranks; must replace with real rendered screenshot. |
| **Table 6.3** | Amazon Endpoints | 65 | `data/processed/www_amazon_in/20261120_232547/summary.json` | `total_urls_discovered`: 65 | **MATCH** |
| **Table 6.3 / 6.3.2**| Amazon Alert Counts | Sec 6.3.2: 39 alert types, 179 instances; Table 6.3: 23 alerts | `data/processed/www_amazon_in/20261120_232547/summary.json` | `total_alert_types`: 39; `total_instances`: 179; `scored_findings_count`: 23; `unscored_findings_count`: 9 | **MISMATCH / AMBIGUITY**: 23 is *scored grouped findings*, 39 is *alert types*, 179 is *instances*. Clarify column header. |
| **Table 6.3** | Amazon Rank 1 Finding & CRS | Cross-Domain JS Inclusion, 1.1618 | `data/processed/www_amazon_in/20261120_232547/crs_bounds.csv` | Alert: Cross-Domain JavaScript Source File Inclusion (CWE-829), CRS: 1.1618 | **MATCH** |
| **Table 6.3** | Nakshatralok Endpoints & Alerts | Endpoints: 25, Alerts: 8 | `data/processed/shree_nakshatralok_vercel_app/20261120_233351/summary.json` | `total_urls_discovered`: 25, `scored_findings_count`: 8 (`total_alert_types`: 15, `total_instances`: 56) | **MATCH / CLARIFY**: 25 endpoints, 8 scored findings. |
| **Table 6.3** | Nakshatralok Rank 1 Finding & CRS | CSP Not Set, 0.7524 | `data/processed/shree_nakshatralok_vercel_app/20261120_233351/crs_bounds.csv` | CSP Header Not Set (CWE-693), Expected CRS: 0.7524 | **MATCH** |
| **Table 6.3** | Juice Shop Endpoints & Alerts | Endpoints: 5, Alerts: 8 | `data/processed/caq_juice_shop/20261120_233350/summary.json` | `total_urls_discovered`: 51, `total_alert_types`: 14, `total_instances`: 90, `scored_findings_count`: 6 | **SEVERE MISMATCH**: Report wrote 5 endpoints (actually CSP instance count) and 8 alerts (multisite benchmark alert types). True values: 51 endpoints discovered, 6 scored findings (14 alert types, 90 instances). |
| **Table 6.3 / 6.3.1**| Juice Shop CSP Not Set CRS | 0.4995 | `data/processed/caq_juice_shop/20261120_233350/crs_bounds.csv` | Expected CRS: 0.7121; $CRS_{\text{low}}$: 0.4995; $CRS_{\text{high}}$: 1.0144 | **MISMATCH**: Report reported pessimistic lower bound ($CRS_{\text{low}} = 0.4995$) instead of expected point estimate ($CRS = 0.7121$). |
| **Section 6.3.1** | Amazon CSP Not Set CRS | 0.7211 | `data/processed/www_amazon_in/20261120_232547/crs_bounds.csv` | Expected CRS = 0.7279 | **MISMATCH**: 0.7211 was taken from `oof_raw_ml_score` for CWE-693 in training CSV, not Amazon's actual CRS (0.7279). |
| **Section 6.3.3** | Extreme Inputs & Overflow Claims | Claims $x_j = \pm 10.0$ tested, clamped; $z = \pm 1000.0$ tested | `scratch/full_project_audit.py` & `scripts/caq_wsra_engine.py` | Audit tested $x_j \in \{0.0, 1.0\}$. `sigmoid(z)` clamps exponents to $[-700.0, 700.0]$ | **EXAGGERATION**: Code clamps at $\pm 700.0$ (float limit), not 1000; audit tested 0.0 and 1.0. Rephrase factually. |

---

## 3. In-Depth Root Cause Analysis of Primary Discrepancies

### A. Stage 1 PR-AUC Discrepancy: 0.0365 vs. 0.0348
- **Observation:** Table 6.1 reports PR-AUC of **0.0365** for Logistic Regression, while Table 6.2 reports PR-AUC of **0.0348** for "Raw ML score" and "Candidate A (calibrated)" on the exact same held-out test partition ($N=5,457$).
- **Investigation:**
  - `data/processed/ml/results/model_results.csv` (written by `scripts/train_ml_models.py`) records:
    - ROC-AUC: `0.886320`, PR-AUC: `0.036467`, TN: `4558`, FP: `881`, FN: `2`, TP: `16`.
  - `data/processed/ml/results/final_test_results.csv` and `data/processed/ml/results/crs_base_coefficients.json` (written by `scripts/evaluate_ml_ranking.py` and `scripts/derive_crs_base_coefficients.py` using the saved artifact `models/final_ml_model.joblib`) record:
    - ROC-AUC: `0.886228`, PR-AUC: `0.034786`, TN: `4559`, FP: `880`, FN: `2`, TP: `16`.
  - Evaluating `models/final_ml_model.joblib` directly on `ml_test.csv` in Python yields:
    - ROC-AUC = `0.88622806`, PR-AUC = `0.03478630`, TN = `4559`, FP = `880`, FN = `2`, TP = `16`.
- **Root Cause:** In the initial exploratory training run (`train_ml_models.py`), a single borderline negative sample was classified as a false positive (FP=881, TN=4558), giving PR-AUC $\approx 0.0365$. When the pipeline was serialized and evaluated via the standalone evaluator (`evaluate_ml_ranking.py`), that sample was correctly classified as negative (FP=880, TN=4559), yielding the authoritative test metric PR-AUC = **0.0348** (0.034786).
- **Resolution Plan:** Standardize both tables to report the verified serialized artifact performance: **PR-AUC = 0.0348**, **ROC-AUC = 0.8862**, **FP = 880**, **TN = 4559**, **TP = 16**, **FN = 2**, and explain the 1-sample difference in a brief footnote.

---

### B. Amazon.in Finding Counts: 39 vs. 23 vs. 179
- **Observation:** Section 6.3.2 states "179 instances across 39 alert types", whereas Table 6.3 lists "23 Alerts".
- **Investigation:**
  - In `data/processed/www_amazon_in/20261120_232547/summary.json`:
    - `total_urls_discovered`: 65
    - `total_alert_types`: 39
    - `total_instances`: 179
    - `scored_findings_count`: 23
    - `unscored_findings_count`: 9
    - Unmapped alert types: 7 (outside the 249-entry mapping table).
- **Root Cause:** Table 6.3 used the vague column heading "Alerts" to display the number of *scored findings* (23), while Section 6.3.2 cited the *total raw alert types* (39) and *total alert instances* (179).
- **Resolution Plan:** Refactor Table 6.3 headers to distinctly show:
  - `Endpoints Discovered`: 65
  - `Raw Alert Types (Instances)`: 39 (179)
  - `Scored Findings`: 23

---

### C. Juice Shop Discrepancies: Endpoints (5 vs. 51), Alerts (8 vs. 6), and CRS (0.4995 vs. 0.7121)
- **Observation:** Table 6.3 states Juice Shop has 5 endpoints, 8 alerts, and CSP Not Set CRS = 0.4995.
- **Investigation:**
  - In `data/processed/caq_juice_shop/20261120_233350/summary.json`:
    - `total_urls_discovered`: 51
    - `total_alert_types`: 14
    - `total_instances`: 90
    - `scored_findings_count`: 6
    - `unscored_findings_count`: 1
  - In `data/processed/caq_juice_shop/20261120_233350/crs_bounds.csv`:
    - For `Content Security Policy (CSP) Header Not Set` (CWE-693):
      - Expected Point Estimate $CRS = \mathbf{0.7121}$
      - Pessimistic Lower Bound $CRS_{\text{low}} = \mathbf{0.4995}$
      - Worst-Case Upper Bound $CRS_{\text{high}} = \mathbf{1.0144}$
      - Instance count: 5 instances.
  - In `data/processed/multisite_benchmark/multisite_scan_summary.csv`:
    - Row 0 (`juice_shop`): `alert_types = 8`, `alert_instances = 45`.
- **Root Cause:**
  1. The report author mistakenly copied the *instance count* of CSP (5 instances) into the "Endpoints" column.
  2. The author copied the alert type count from the passive baseline benchmark (8 alert types) into the "Alerts" column, rather than the 6 scored findings from the full scan.
  3. The author reported $CRS_{\text{low}}$ (0.4995) instead of the expected point estimate $CRS = 0.7121$.
- **Resolution Plan:** Update Table 6.3 to report:
  - Endpoints Discovered: 51
  - Scored Findings: 6 (14 raw alert types, 90 instances)
  - Expected CRS: 0.7121 (with uncertainty interval $[0.4995, 1.0144]$).

---

### D. Absolute CRS Scale: [0, 100] Definition vs. Observed [0.2, 1.2]
- **Observation:** CRS is defined on $[0.0, 100.0]$, but experimental scores cluster between $0.20$ and $1.16$.
- **Investigation:**
  - $CRS = 100 \times \sigma(z_{\text{score}})$, where:
    $$z_{\text{base}} = \beta_0 + \beta_M M_{\text{proxy}} + \beta_C C_{\text{norm, proxy}}$$
  - The empirical intercept $\beta_0 = -7.547354$ reflects the extremely low base event rate of weaponized exploits in NVD/CISA KEV (prevalence $\approx 0.33\%$).
  - When $M \approx 0.5$ and $C_{\text{norm}} \approx 0.7$, $z_{\text{base}} \approx -7.55 + 2.02(0.5) + 1.59(0.7) \approx -5.35$.
  - With context contribution $\lambda \sum w_j x_j \approx 0.5$, $z_{\text{score}} \approx -4.85$.
  - $\sigma(-4.85) = 0.00776 \implies CRS \approx 0.78$.
  - Even under maximum theoretical worst-case context ($x_j = 1.0, M=1.0, C=1.0$):
    $$z_{\max} = -7.55 + 2.02 + 1.59 + 1.00 = -2.94 \implies 100 \times \sigma(-2.94) \approx 5.02\%$$
- **Root Cause:** CRS represents the calibrated probability of in-the-wild exploitation scaled to a percentage $[0, 100]$. Because true weaponization is a rare event ($<1\%$), absolute probabilities are naturally small.
- **Resolution Plan:** Add an explicit explanation in Section 3.1 and Chapter 6 clarifying that CRS is calibrated to the rare event probability space of CISA KEV, and that its primary operational function is **relative risk prioritization and rank-ordering**, not percentage loss.

---

### E. Figure 6.1 Dashboard Mock-Up Fabrication
- **Observation:** Figure 6.1 currently contains a text `tcolorbox` showing ranks 1 to 5 with fabricated scores (Rank 1: 1.1618, Ranks 2–5 all 0.7211).
- **Investigation:** In the actual Amazon output `final_security_assessment.html` and `crs_bounds.csv`:
  - Rank 1: Cross-Domain JS Inclusion (1.1618)
  - Rank 2: CSP Report-Only Header Found (0.7279)
  - Rank 3: CSP Header Not Set (0.7279)
  - Rank 4: Permissions Policy Header Not Set (0.7191)
  - Rank 5: Cross-Origin-Resource-Policy Header Missing (0.7191)
  - Rank 17: Strict-Transport-Security Header Not Set (0.2429).
- **Resolution Plan:** Eliminate the text mock-up entirely. Use a headless browser / screenshot script to capture the real `final_security_assessment.html` and embed the true high-resolution screenshot as Figure 6.1.

---

### F. Literature and Reference Verification
- **Suspect References Checked:**
  1. `Allodi & Massacci (2014)`: Cited as IEEE Trans Reliability, 63(3), 733–748.  
     **TRUTH:** Published in *ACM Transactions on Information and System Security (TISSEC)*, 17(1), Article 1, 2014. Title: "Comparing Vulnerability Severity and Exploits Using Case-Control Studies". DOI: 10.1145/2630069.
  2. `Chen, Paxson, & Katz (2011)`: Cited as ACM TOCS, 29(4), 1–35, "Large-scale analysis of security vulnerabilities in open source software".  
     **TRUTH:** Fake citation! Chen, Paxson, and Katz (2010) wrote UC Berkeley Tech Report UCB/EECS-2010-5, "What's New About Cloud Computing Security?". They did not write an ACM TOCS paper on AHP.
  3. `Edkrantz, Truvé, & Said (2015)`: Cited as 2nd Int Workshop on Cyber Crime, pp. 1–8.  
     **TRUTH:** Published in *2015 IEEE 2nd International Conference on Cyber Security and Cloud Computing (CSCloud)*, pp. 513–519. DOI: 10.1109/CSCloud.2015.75.
  4. `Jacobs et al. (2021)`: Listed authors include "Mone, M.".  
     **TRUTH:** Real authors: Jay Jacobs, Sasha Romanosky, Benjamin Edwards, Michael Roytman, and Idris Adjerid. Venue: *ACM Digital Threats: Research and Practice*, 2(4), Article 28, pp. 1–17, 2021. DOI: 10.1145/3436242.
  5. `Spring et al. (2021)`: Listed authors as "Houck, A." and "Sacridote, D.".  
     **TRUTH:** Real authors: Jonathan M. Spring, Eric Hatleback, Allen D. Householder, Art Manion, and Deana Shick. Title: "Time to Change the CVSS?". *IEEE Security & Privacy*, 19(2), 74–82, 2021. DOI: 10.1109/MSEC.2020.3044475.
- **Resolution Plan:** Correct all citations to true publisher records and DOIs in Phase 7, and add 4–6 recent (2022–2025) verified references (EPSS v3, CISA SSVC, etc.).

---

## 4. Audit Sign-Off
This audit establishes the definitive baseline of factual truth in the repository. All subsequent edits in git branch `report-fixes` will align strictly with this document.
