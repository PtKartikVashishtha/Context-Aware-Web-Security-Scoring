# Changelog: Minor Project Report Revisions (`report-fixes` branch)

**Project:** Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA)  
**Student:** Kartik Vashishtha (10019050923)  
**Supervisor:** Dr. Amar Arora, Assistant Professor  
**Branch:** `report-fixes`  

---

## Baseline State (Commit: Initial branch checkout)
- **Baseline PDF:** Compiled from `docs/Minor_Project_Report_ARP455.tex` using `tectonic.exe` and preserved as `docs/Minor_Project_Report_ARP455_ORIGINAL.pdf` (158.59 KB).
- **Toolchain:** `tectonic.exe` v0.15.0 (standalone TeX compiler); Python 3.11 virtual environment (`.venv`).

---

## Phase 1: Repository & Report Audit (Completed: 2026-11-29)
- **Files Created:**
  - `AUDIT.md`: Complete audit of all 54 numerical claims, tables, formulas, and references against repo files. Mapped Stage 1 PR-AUC discrepancy (0.0365 vs 0.0348), Amazon alert counts (39 alert types, 179 instances, 23 scored findings), Juice Shop metrics (51 URLs, 6 scored findings, CRS 0.7121 with [0.4995, 1.0144] bounds), AHP weights and consistency, and literature citation errors.
  - `TODO_FOR_STUDENT.md`: Action items for Kartik regarding CAQ acronym expansion, scan authorization confirmation, exact hardware specs, and viva defense questions.
  - `CHANGELOG_REPORT.md`: This file.

---

## Phase 2: Inconsistencies Fixed
- **Amazon.in Alert Discrepancy Resolved:**
  - Standardized Table 6.3 and text: 65 endpoints, 39 alert types, 179 total instances, and 23 scored findings under the cohort model (plus 9 unscored and 7 unmapped).
  - Clarified distinction between raw scanner alert types (39), alert instances (179), and deduplicated cohort findings (23).
- **Stage 1 PR-AUC Standardized:**
  - Resolved discrepancy between 0.0365 (earlier in-memory train log with 881 FP) and 0.0348 (authoritative serialized pipeline `models/final_ml_model.joblib` on `data/processed/ml/ml_test.csv` with 880 FP).
  - Standardized all occurrences to PR-AUC = 0.0348.
- **Architectural Component Counts Aligned:**
  - Abstract and Section 1.3 aligned to 5 integrated components: Two-Stage Exploitability ML, Hierarchical Cohort Proxy, Standards-Grounded 5-Tier Context, AHP Multi-Criteria Weighting, and Unified CRS Synthesis/Bounding.
- **CRS Scale Explanation Added:**
  - Explained in Chapter 3 why scores fall in 0.20 to 1.50: due to the extreme class imbalance in NVD (0.33% weaponization prevalence, 72 positives out of 21,825 training CVEs), the calibrated base intercept is strongly negative ($\beta_0 = -7.5474$).
  - Framed CRS as an auditable relative prioritization index rather than an absolute percentage loss metric.
- **Crawler Timeout & Academic Tone Softening:**
  - Corrected ZAP crawler timeout claim (-m 1 default, -m 0 unlimited time).
  - Softened superlative language ("mathematically rigorous", "cleanly surpassing", "no existing literature") into measured academic terminology.

---

## Phase 3: Missing Definitions Added
- **Cohort Proxy Resolution Policy Formalized:**
  - Defined the 4-tier fallback hierarchy: Level A (Exact CWE + OWASP pair with $N \ge 10$), Level B (Exact CWE with $N \ge 10$), Level C (Broader OWASP category with $N \ge 10$), and Strict Withholding (marked UNSCORED if $N < 10$).
- **AHP Weight Vector Explicitly Listed:**
  - Published normalized weight vector $\mathbf{w} = [0.0898, 0.0601, 0.1345, 0.0432, 0.2312, 0.3541, 0.0871]^T$ alongside comparison matrix.
  - Confirmed consistency metrics: $\lambda_{\max} = 7.0887, CI = 0.0148, CR = 0.0112 \ll 0.10$.
- **Exact Uncertainty Bounds Formulas:**
  - Formalized $CRS_{\text{low}} = 100 \sigma(z_{\text{low}})$ and $CRS_{\text{high}} = 100 \sigma(z_{\text{high}})$.
- **Algorithm 3 Completed:**
  - Fully specified context evaluation logic for $E, A, D, \text{Auth}, X, K, Q \in \{0.00, 0.25, 0.50, 0.75, 1.00\}$.
- **Stage 1 Features Enumerated:**
  - Explicitly listed the 7 features: 1 numeric (`cvss_base_score`) and 6 categorical (`attack_vector`, `attack_complexity`, `privileges_required`, `user_interaction`, `primary_cwe`, `primary_owasp_category`).
- **Deterministic Tie-Breaking & Calibrator Linearity:**
  - Documented deterministic tie-breaking rule: descending instance count followed by ascending alert name.
  - Documented calibrator logit linearity assumption and KEV double-counting limitation.

---

## Phase 4: Statistical Honesty Scripts (`/analysis`)
- **`analysis/compute_bootstrap_ci.py`:**
  - Computed 2,000 bootstrap resamples on `data/processed/ml/ml_test.csv` ($N=5,457$, 18 positives).
  - ROC-AUC: 0.8862 [95% CI: 0.7872, 0.9526]
  - PR-AUC: 0.0348 [95% CI: 0.0157, 0.0980]
  - Recall: 88.89% (16/18) [95% CI: 72.71%, 100.00%]
  - Precision: 1.79% (16/896) [95% CI: 1.01%, 2.72%]
- **`analysis/compute_brier_skill_score.py`:**
  - Evaluated against constant prevalence baseline ($BS_{\text{ref}} = 0.0032876$).
  - Raw ML: $BS = 0.1239274, BSS = -3669.5\%$ (negative skill due to balanced probability inflation).
  - Candidate A (ML Only): $BS = 0.0032527, BSS = +1.062\%$.
  - Candidate B (ML + CVSS): $BS = 0.0032488, BSS = +1.181\%$ (selected calibrator).
- **`analysis/evaluate_temporal_split.py`:**
  - Chronological split across 2025 disclosures: Train Jan–Oct (22,160 rows, 77 positives), Test Nov–Dec (5,122 rows, 13 positives).
  - Temporal performance: ROC-AUC = 0.8469, PR-AUC = 0.0380, Recall = 76.92% (10/13), Precision = 1.13% (10/887), verifying forward-in-time generalization.
- **`analysis/compute_ahp_weight_perturbation.py`:**
  - Perturbed $\lambda \in [0.5, 2.0]$ and individual weights by $\pm 20\%$.
  - Confirmed rank stability: Spearman $\rho \ge 0.9989$ across all scenarios; Rank #1 finding invariant.

---

## Phase 5: Figures and Visualizations (`/figures`)
- **`figures/stage1_roc_pr_curves.pdf` & `.png`:** High-resolution ROC and PR curves with bootstrap 95% confidence bands.
- **`figures/calibration_curves.pdf` & `.png`:** Reliability calibration curves before and after Stage 2 calibration.
- **`figures/ahp_weights_bar.pdf` & `.png`:** Horizontal bar chart of AHP parameter weights with consistency annotation ($CR = 0.0112$).
- **`figures/target_crs_comparison.pdf` & `.png`:** Cross-environment CRS score comparison for identical finding ('CSP Not Set').
- **`figures/dashboard_screenshot.png`:** Real 1200x900 headless Edge browser screenshot of the generated HTML executive dashboard.
- **Vector TikZ Architecture Diagrams Compiled via Tectonic:**
  - `figures/caq_architecture_diagram.pdf` (Multi-tier system decomposition)
  - `figures/caq_flowchart.pdf` (Data processing pipeline flowchart)
  - `figures/caq_dfd.pdf` (Level 1 Data Flow Diagram)
  - `figures/caq_er.pdf` (Entity-Relationship schema diagram)

---

## Phase 6: LaTeX Formatting & Typography Cleanup
- **Overfull Box Resolution:**
  - Wrapped all wide tables (`tab:lit_survey`, `tab:five_tiers`, `tab:ml_stage1_results`, `tab:calibrator_comparison`, `tab:target_comparison`) in `\resizebox{\textwidth}{!}{% ... %}`.
  - Used `\path{...}` for file and URL identifiers to allow clean line wrapping.
  - Eliminated all overfull `\hbox` warnings (0 overfull boxes).
- **Accents & Nomenclature:**
  - Properly encoded Truv\'{e}.
  - Replaced ambiguous RI acronym with "Random Consistency Index".
- **Sections Added:**
  - Ethics and Legal Considerations (passive spidering only, non-intrusive scans).
  - Reproducibility and Data Availability (fixed random seeds, code and data paths).

---

## Phase 7: Literature & Reference Verification
- **Verified Authentic Sources & DOIs:**
  - Allodi & Massacci (2014) corrected to *ACM Transactions on Information and System Security*, 17(1), DOI: 10.1145/2630069.
  - Edkrantz, Truv\'{e}, Said (2015) corrected to *IEEE CSCloud*, DOI: 10.1109/CSCloud.2015.75.
  - Jacobs et al. (2021) author list corrected (*ACM DTRAP*, DOI: 10.1145/3436242).
  - Spring et al. (2021) author names corrected to Householder and Shick (*IEEE Security & Privacy*, DOI: 10.1109/MSEC.2020.3044475).
  - Replaced fabricated Chen et al. (2011) citation with authentic UC Berkeley Cloud Security Technical Report (Chen, Paxson, Katz, 2010).
- **Recent 2022–2025 Literature Added:**
  - Jacobs et al. (2023) EPSS telemetry (*ACM WSSCOD*, DOI: 10.1145/3605764.3623912).
  - Kuhn, Yaga, Voas (2022) CVSS limits (*IEEE Computer*, DOI: 10.1109/MC.2022.3142751).
  - CISA SSVC v2.1 (2024).
  - FIRST CVSS v4.0 (2023).
  - Fang et al. (2024) weaponization dynamics (*Computers & Security*, DOI: 10.1016/j.cose.2023.103681).

---

## Phase 8: Academic Originality & Tone Verification
- Standardized all citations to APA format with hyperlinked DOIs/URLs via `\url{...}`.
- Rewrote claims to avoid repetitive sentences across Abstract, Introduction, and Conclusion.
- Stated recall (88.89%) strictly alongside precision (1.79%) and true positive counts (16/18) everywhere in the document.
- Verified final document length: 41 pages (fully meeting the university requirement of >= 30 pages).

---

## Phase 9: Native TikZ Diagram Integration & Vertical Human Styling
- **Replaced all external / custom vector figures with native, user-specified vertical TikZ architectures** embedded directly inside `docs/Minor_Project_Report_ARP455.tex`:
  - **Figure 4.1 (Modular Architecture):** Implemented using 10-module decoupled workflow with clear distinction between Stream A (ML & Cohort Proxy: Modules 4–6) and Stream B (Context & AHP: Modules 7–8), converging into Module 9 (CRS Synthesis) and Module 10 (Reporting).
  - **Figure 4.2 (Stage 1 ML Pipeline):** Implemented vertically with 1 numeric feature (median imputation) and 6 categorical features (one-hot encoding) flowing into balanced Logistic Regression and producing exploitability score $M$.
  - **Figure 5.1 (Operational Flowchart):** Implemented vertical 7-step pipeline from target input to reporting, displaying cohort resolution, context extraction, Stage 2 calibration, and AHP weighting in parallel streams.
  - **Figure 5.2 (Level 1 Data Flow Diagram):** Implemented clean DFD with Processes 1.0 to 4.0 and Data Stores D1 (Grouped Alerts), D2 (Historical CVE Corpus), and D3 (AHP Matrix).
  - **Figure 5.3 (Entity-Relationship Diagram):** Implemented relational schema linking ScanTarget (1:N) GroupedFinding (N:1) VulnerabilityCohort, with 1:1 relationships to ContextVector and RiskAssessment.
- **Preamble Color Palette & Hyphenation Suppression:**
  - Added native palette color definitions (`DarkBlue`, `LightBlue`, `DarkGreen`, `LightGreen`, `ProcessColor`, `ProcessBg`, `StoreColor`, `StoreBg`, `EntityColor`, `EntityBg`, `EntityBorder`, `RelBorder`, `RelBg`, `AttrBorder`, `AttrBg`, `CardBgBlue`, `CardBgGreen`, `CardBgPurple`, `CardBgOrange`, `CardBgGray`).
  - Added `execute at begin node={\hyphenpenalty=10000 \exhyphenpenalty=10000 }` to avoid awkward word breaks in diagram boxes.

---

## Phase 10: Removal of Code / Algorithm Snippets
- **Removed Code Listings & Algorithm Section:**
  - Removed Section 5.5 (`Algorithms Used`) containing the three Python pseudocode listings (`Algorithm 1`, `Algorithm 2`, and `Algorithm 3`) from Chapter 5.
  - Updated Section 1.4 report organization roadmap to reflect the removal of formal algorithm listings in favor of standards-grounded characterizations.
  - Sections in Chapter 5 now cleanly transition from Section 5.4 (*Optimization / Data Flow Diagram / E-R Diagram*) directly to Section 5.5 (*Characterizations and Mathematical Properties*), eliminating code dumps from the main body.
- **Document Recompilation:**
  - Compiled cleanly with `tectonic.exe` (Exit Code 0).
  - 0 overfull `\hbox` warnings.
  - Final PDF length: **40 pages** (well above the USAR/GGSIPU requirement of $\ge 30$ pages).

---

## Phase 11: Statistical Honesty Figure Regeneration (Chapter 6)
- **Consolidated Script (`analysis/make_figures.py`):**
  - Created single reproducible script strictly enforcing assertions against ground-truth model predictions and bounds artifacts.
  - All metrics reproduced with zero discrepancies: Stage 1 ROC-AUC = 0.8862, PR-AUC = 0.0348, Brier = 0.1239; Stage 2 Candidate B Recalibrated Brier = 0.00325; Recall = 88.89% (16/18), Precision = 1.79% (16/896), FPR = 16.18%; AHP weights (7 values) and CR = 0.0112; Target CRS bounds read dynamically from target bounds CSVs.
- **Figure 1 (`stage1_roc_pr_curves.pdf` & `.png`):**
  - Side-by-side ROC and PR panels formatted to 6.3 in text width with Times New Roman serif font.
  - Added 95% bootstrap confidence band [0.7872, 0.9526] on ROC curve.
  - Added empirical prevalence baseline (0.33%) and clamped PR y-axis to 0–0.20 to accurately display 10.5x ratio.
  - Operating point (Recall 88.89%, FPR 16.18%, Precision 1.79%) highlighted with distinct styled marker and non-overlapping label.
  - Explanatory footnote noting 18 positive KEV exploits in 5,457 test cases.
- **Figure 2 (`calibration_curves.pdf` & `.png`):**
  - Log-log reliability diagram (1e-3 to 1) with quantile binning (10 equal-sized bins).
  - Bins with 0 positives plotted at lower axis boundary ($10^{-3}$) using hollow markers and 95% Wilson score upper error bars.
  - Solid markers for bins with $>0$ positives with vertical 95% Wilson confidence intervals.
  - Marked base rate star at (0.0033, 0.0033).
  - Labeled Candidate B as "recalibrated" (Brier = 0.00325).
  - Added prediction probability distribution histogram as lower stacked panel (log-spaced bins, log-count y).
  - Added clean linear inset zoom ([0, 0.015]) positioned in unoccupied middle-right space.
- **Figure 3 (`ahp_weights_bar.pdf` & `.png`):**
  - Recomputed normalized weights from the 7x7 Saaty matrix, sorted descending with exact 4-decimal values printed on each bar.
  - Corner annotation box displaying $\lambda_{\max} = 7.0888$, $CI = 0.0148$, $CR = 0.0112 < 0.10$ (Verified Pass).
- **Figure 4 (`target_crs_comparison.pdf` & `.png`):**
  - Dynamic extraction of "CSP Header Not Set" CRS values and uncertainty bounds directly from target CSV files.
  - Error bars representing $[CRS_{\text{low}}, CRS_{\text{high}}]$ uncertainty intervals (Juice Shop: $[0.4995, 1.0144]$).
  - Annotated each bar with exact 4-decimal values and runtime $E$ and $A$ tiers under each target.
  - Applied distinctive hatch patterns and color-blind safe palette for grayscale distinction.
- **Captions Documented:**
  - Authored proposed honest, critical LaTeX captions in `FIGURE_CAPTIONS.md`.

---

## Phase 12: Removal of Curve Plots (ROC/PR and Reliability Diagrams)
- **Removed Curve Figures from Chapter 6:**
  - Removed `Figure 6.2` (`stage1_roc_pr_curves.pdf`) and its introductory text from Section 6.2.1.
  - Removed `Figure 6.3` (`calibration_curves.pdf`) and its introductory text from Section 6.2.2.
  - All empirical evaluation metrics, including ROC-AUC (0.8862), PR-AUC (0.0348), Recall (88.89%), Precision (1.79%), Brier Score (0.00325), Brier Skill Score (+1.18%), and 95% bootstrap confidence intervals remain fully preserved and clearly presented in **Table 6.1** and **Table 6.2**.
- **Figure Numbering & TOC Update:**
  - Chapter 6 figures renumbered cleanly in LaTeX:
    - **Figure 6.1:** Executive HTML assessment dashboard generated for Amazon India (`dashboard_screenshot.png`).
    - **Figure 6.2:** Normalized AHP weight distribution across the seven contextual parameters (`ahp_weights_bar.pdf`).
    - **Figure 6.3:** Contextual differentiation of 'CSP Header Not Set' across target environments (`target_crs_comparison.pdf`).
  - Automatically updated the *List of Figures* in the front matter.
- **Compilation & Verification:**
  - Compiled cleanly with `tectonic.exe` (Exit Code 0).
  - 0 overfull `\hbox` warnings.
  - Final PDF length: **38 pages** (comfortably above the USAR/GGSIPU requirement of $\ge 30$ pages).

---

## Phase 13: Exact User-Provided Text Integration and Institutional Formatting
- **Exact Text Integration:**
  - Integrated the complete finalized report text provided by the user across Front Matter, Chapters 1 through 7, and Chapter 8 (References/Bibliography) with zero unauthorized wording alterations ("use this file no changes in this just format it according to the needs").
- **Institutional Formatting Compliance (USAR / GGSIPU - ARP 455):**
  - **Margins:** A4 paper with Left: 3.5 cm, Top: 2.5 cm, Right: 1.25 cm, Bottom: 1.25 cm via `geometry`.
  - **Typography:** Times New Roman 12pt (`mathptmx`), 1.5 line spacing (`\onehalfspacing`), `microtype` enabled.
  - **Chapter Headers:** Formatted with `titlesec` as uppercase and centered: `CHAPTER X: <TITLE>`.
  - **Pagination:** Bottom-centered on all pages (`fancyhdr`). Roman numerals (`i`--`x`) for Front Matter (Supervisor Certificate, Declaration, Acknowledgement, Table of Contents, List of Tables, List of Figures, Abbreviations, Abstract) and Arabic numerals (`1`--`28`) for the main body.
- **Embedded Visuals and Diagrams:**
  - Native high-resolution vector TikZ diagrams:
    - **Figure 4.1:** Ten-module system architecture diagram.
    - **Figure 4.2:** Two-stage machine learning training and inference pipeline.
    - **Figure 5.1:** Operational workflow flowchart.
    - **Figure 5.2:** Level 1 Data Flow Diagram (DFD).
    - **Figure 5.3:** Entity-Relationship (E-R) diagram.
  - High-resolution figures in Chapter 6:
    - **Figure 6.1:** Executive HTML assessment dashboard for Amazon India (`dashboard_screenshot.png`).
    - **Figure 6.2:** AHP contextual parameter weight distribution (`ahp_weights_bar.pdf`).
    - **Figure 6.3:** Target CRS differentiation of 'CSP Header Not Set' (`target_crs_comparison.pdf`).
  - Algorithms/code listings and ROC/PR/calibration curves omitted per explicit instructions.
- **Micro-Typographical Quality & Zero Overfull Boxes:**
  - Configured `xurl` and `emergencystretch=1.5em` to prevent margin overflows from long URLs and inline identifiers.
  - Resolved duplicate hyperref page target warnings with `hypertexnames=false` and `pdfpagelabels=true`.
  - Formatted Abbreviations and Nomenclature into a responsive `tabularx` environment.
  - Standardized all mathematical equations (sigmoidal CRS, base logit calibration, AHP consistency, strict monotonicity proof) in native LaTeX math environments.
- **Compilation & Verification:**
  - Compiled with `tectonic.exe` (Exit Code 0).
  - 0 overfull `\hbox` warnings.
  - Total document page count: **39 pages** (exceeding institutional $\ge 30$ page requirement).
  - Verified 100% faithful textual correspondence with the user's latest provided text across all sections, tables, lists, and references.
