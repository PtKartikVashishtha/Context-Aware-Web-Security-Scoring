"""Generate a clean, human-made, vertical topic-wise PowerPoint presentation (.pptx)
for Kartik Vashishtha's Minor Project Evaluation (USAR / GGSIPU - ARP 455).

Design Philosophy:
- Natural, academic, human-crafted slide layout (NO AI-style rounded colorful card grids).
- Strictly VERTICAL topic-wise flow from top to bottom on each slide.
- Clear, prominent mathematical formulas on dedicated clean lines.
- Professional academic typography, clean white background, high-contrast dark text.
- Full speaker notes and formula definitions for panel defense.
"""

from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_FILE = ROOT / "docs" / "CAQ_WSRA_Minor_Project_Presentation.pptx"

# ---------------------------------------------------------------------------
# COLOR PALETTE (Clean, Academic, Professional Human Style)
# ---------------------------------------------------------------------------
COLOR_NAVY = RGBColor(16, 37, 66)          # Primary Academic Navy
COLOR_SLATE = RGBColor(30, 41, 59)         # Dark Body Text
COLOR_MUTED = RGBColor(90, 105, 120)       # Subtitles / Meta
COLOR_ACCENT = RGBColor(24, 90, 157)       # Professional Blue Accent
COLOR_BORDER = RGBColor(210, 218, 226)     # Subtle Rule Line
COLOR_FORMULA_BG = RGBColor(246, 248, 251) # Very subtle formula strip
COLOR_FORMULA_BORDER = RGBColor(180, 195, 215) # Clean subtle border


def create_clean_deck():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    def add_slide_header(slide, title_text, tracker="MINOR PROJECT EVALUATION | ARP 455 (B.TECH AI-DS)"):
        # Category tracker (small, top left)
        tbox = slide.shapes.add_textbox(Inches(0.9), Inches(0.4), Inches(11.5), Inches(0.3))
        tf = tbox.text_frame
        tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.text = tracker.upper()
        p.font.size = Pt(10)
        p.font.bold = True
        p.font.color.rgb = COLOR_ACCENT

        # Main Title (left-aligned, clean, strong)
        tbox2 = slide.shapes.add_textbox(Inches(0.9), Inches(0.7), Inches(11.5), Inches(0.6))
        tf2 = tbox2.text_frame
        tf2.margin_left = tf2.margin_top = tf2.margin_right = tf2.margin_bottom = 0
        p2 = tf2.paragraphs[0]
        p2.text = title_text
        p2.font.size = Pt(22)
        p2.font.bold = True
        p2.font.color.rgb = COLOR_NAVY

        # Subtle clean horizontal rule across page width
        line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.9), Inches(1.35), Inches(11.5), Inches(0.015))
        line.fill.solid()
        line.fill.fore_color.rgb = COLOR_BORDER
        line.line.color.rgb = COLOR_BORDER

    def add_formula_strip(slide, top, height, formula_text, label="CORE FORMULATION:"):
        # Simple, clean rectangular formula banner spanning the full width
        strip = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.9), top, Inches(11.5), height)
        strip.fill.solid()
        strip.fill.fore_color.rgb = COLOR_FORMULA_BG
        strip.line.color.rgb = COLOR_FORMULA_BORDER
        strip.line.width = Pt(1)

        # Left vertical accent line
        accent_bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.9), top, Inches(0.08), height)
        accent_bar.fill.solid()
        accent_bar.fill.fore_color.rgb = COLOR_ACCENT
        accent_bar.line.fill.background()

        tbox = slide.shapes.add_textbox(Inches(1.2), top + Inches(0.1), Inches(11.0), height - Inches(0.2))
        tf = tbox.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
        
        if label:
            p0 = tf.paragraphs[0]
            p0.text = label.upper()
            p0.font.size = Pt(10)
            p0.font.bold = True
            p0.font.color.rgb = COLOR_ACCENT
            p0.space_after = Pt(2)
            p1 = tf.add_paragraph()
        else:
            p1 = tf.paragraphs[0]

        p1.text = formula_text
        p1.font.size = Pt(15)
        p1.font.bold = True
        p1.font.color.rgb = COLOR_NAVY
        return strip

    # =======================================================================
    # SLIDE 1: TITLE SLIDE (Clean Academic Style)
    # =======================================================================
    s1 = prs.slides.add_slide(blank_layout)

    # University header block
    u_box = s1.shapes.add_textbox(Inches(1.0), Inches(0.8), Inches(11.3), Inches(1.2))
    u_tf = u_box.text_frame
    u_tf.word_wrap = True
    u_p1 = u_tf.paragraphs[0]
    u_p1.text = "GURU GOBIND SINGH INDRAPRASTHA UNIVERSITY, DELHI"
    u_p1.font.size = Pt(14)
    u_p1.font.bold = True
    u_p1.font.color.rgb = COLOR_NAVY

    u_p2 = u_tf.add_paragraph()
    u_p2.text = "University School of Automation and Robotics (USAR), East Delhi Campus"
    u_p2.font.size = Pt(12)
    u_p2.font.color.rgb = COLOR_MUTED

    # Title line
    line_t = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(1.0), Inches(2.1), Inches(11.3), Inches(0.02))
    line_t.fill.solid()
    line_t.fill.fore_color.rgb = COLOR_ACCENT
    line_t.line.fill.background()

    # Project Title (Vertical, clear)
    p_box = s1.shapes.add_textbox(Inches(1.0), Inches(2.4), Inches(11.3), Inches(2.2))
    p_tf = p_box.text_frame
    p_tf.word_wrap = True

    p_p1 = p_tf.paragraphs[0]
    p_p1.text = "Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA)"
    p_p1.font.size = Pt(28)
    p_p1.font.bold = True
    p_p1.font.color.rgb = COLOR_NAVY
    p_p1.space_after = Pt(10)

    p_p2 = p_tf.add_paragraph()
    p_p2.text = "Minor Project Presentation — Subject Code: ARP 455\nBachelor of Technology in Artificial Intelligence and Data Science (AI-DS), 7th Semester"
    p_p2.font.size = Pt(14)
    p_p2.font.color.rgb = COLOR_SLATE

    # Student & Supervisor info (Clean, vertical stacked layout at bottom)
    info_box = s1.shapes.add_textbox(Inches(1.0), Inches(4.8), Inches(11.3), Inches(1.8))
    i_tf = info_box.text_frame
    i_tf.word_wrap = True

    ip1 = i_tf.paragraphs[0]
    ip1.text = "Submitted by:"
    ip1.font.size = Pt(11)
    ip1.font.bold = True
    ip1.font.color.rgb = COLOR_ACCENT

    ip2 = i_tf.add_paragraph()
    ip2.text = "Kartik Vashishtha  |  Enrollment Number: 10019050923  |  B.Tech. AI-DS"
    ip2.font.size = Pt(14)
    ip2.font.bold = True
    ip2.font.color.rgb = COLOR_NAVY
    ip2.space_after = Pt(12)

    ip3 = i_tf.add_paragraph()
    ip3.text = "Under the Supervision of:"
    ip3.font.size = Pt(11)
    ip3.font.bold = True
    ip3.font.color.rgb = COLOR_ACCENT

    ip4 = i_tf.add_paragraph()
    ip4.text = "Dr. Amar Arora  |  Assistant Professor, USAR, GGSIPU"
    ip4.font.size = Pt(14)
    ip4.font.bold = True
    ip4.font.color.rgb = COLOR_NAVY

    # =======================================================================
    # SLIDE 2: BACKGROUND & PROBLEM STATEMENT (Vertical Layout)
    # =======================================================================
    s2 = prs.slides.add_slide(blank_layout)
    add_slide_header(s2, "Background & Problem Statement")

    b_box = s2.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    b_tf = b_box.text_frame
    b_tf.word_wrap = True
    b_tf.margin_left = b_tf.margin_top = b_tf.margin_right = b_tf.margin_bottom = 0

    # Section 1
    p = b_tf.paragraphs[0]
    p.text = "1. Context-Insensitivity in Dynamic Scanners (Static Severity Blindness)"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    pts1 = [
        "Traditional DAST tools (e.g. OWASP ZAP) evaluate vulnerabilities in total isolation from the runtime host environment.",
        "Missing Content Security Policy (CSP) is assigned identical 'Medium' severity on an internal developer loopback (127.0.0.1) as on a public e-commerce checkout page handling payment card numbers.",
        "Fundamental Violation: In cybersecurity, Risk = Threat x Vulnerability x Impact x Exposure. Static tools ignore Exposure and Runtime Impact, resulting in severe triage fatigue."
    ]
    for pt in pts1:
        p = b_tf.add_paragraph()
        p.text = "•  " + pt
        p.font.size = Pt(12)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(4)

    # Section 2
    p = b_tf.add_paragraph()
    p.text = "\n2. The ZAP-to-CVE Identity Gap"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    pts2 = [
        "Vulnerability repositories (NVD) and threat intelligence feeds (CISA KEV, EPSS) index flaws by specific CVE identifiers.",
        "Dynamic web scanners discover generic weakness categories (e.g. CWE-693, CWE-942), NOT pre-computed CVE records.",
        "Core Dilemma: Machine learning models trained on CVE databases cannot be directly evaluated on live DAST alert outputs without an empirical proxy bridge."
    ]
    for pt in pts2:
        p = b_tf.add_paragraph()
        p.text = "•  " + pt
        p.font.size = Pt(12)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(4)

    # Section 3
    p = b_tf.add_paragraph()
    p.text = "\n3. Objective of CAQ-WSRA"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    p = b_tf.add_paragraph()
    p.text = "•  Build a mathematically grounded, two-stage machine learning and multi-criteria engine that dynamically computes contextual risk scores (CRS ∈ [0, 100]) for live web applications."
    p.font.size = Pt(12)
    p.font.color.rgb = COLOR_SLATE

    # =======================================================================
    # SLIDE 3: SYSTEM METHODOLOGY & PIPELINE (Vertical Sequential Flow)
    # =======================================================================
    s3 = prs.slides.add_slide(blank_layout)
    add_slide_header(s3, "System Methodology: Sequential End-to-End Pipeline")

    p_box = s3.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    p_tf = p_box.text_frame
    p_tf.word_wrap = True
    p_tf.margin_left = p_tf.margin_top = p_tf.margin_right = p_tf.margin_bottom = 0

    steps = [
        ("Step 1: Headless Dynamic Spidering (OWASP ZAP)", 
         "Executes zap-baseline.py within Docker container. Unbounded crawl (-m 0, timeout=None) to ensure deep Single Page Application (SPA) endpoint discovery."),
        ("Step 2: Alert Parsing & Instance Normalization", 
         "Parses raw ZAP JSON output, deduplicates identical plugin instances across static assets, and catalogs unique paths, query parameters, and HTML forms."),
        ("Step 3: Weakness Taxonomy Mapping (CWE & OWASP Top 10:2025)", 
         "Maps raw alerts to canonical Common Weakness Enumeration identifiers (e.g. CWE-693) and primary OWASP Top 10:2025 categories (A01 to A10)."),
        ("Step 4: Empirical Cohort Proxy Lookup (Option 2 Policy)", 
         "Matches alerts to statistical historical cohorts in 27,282 CVE corpus (N ≥ 10) to obtain empirical ML exploitability (M) and normalized CVSS severity (C_norm)."),
        ("Step 5: Automated 5-Tier Environmental Context Extraction", 
         "Inspects network topology, route paths, and HTML form inputs to classify 7 parameters (E, A, D, Auth, X, K, Q) into discrete tiers {0.00, 0.25, 0.50, 0.75, 1.00}."),
        ("Step 6: Analytic Hierarchy Process (AHP) & Sigmoidal Risk Scoring", 
         "Applies Saaty AHP weights (CR = 0.0112 << 0.10) to compute combined logit z_score, squashed via logistic sigmoid to produce final CRS ∈ [0, 100].")
    ]

    for idx, (stitle, sdesc) in enumerate(steps):
        p = p_tf.paragraphs[0] if idx == 0 else p_tf.add_paragraph()
        p.text = stitle
        p.font.size = Pt(13)
        p.font.bold = True
        p.font.color.rgb = COLOR_NAVY
        p.space_after = Pt(2)

        p2 = p_tf.add_paragraph()
        p2.text = "   " + sdesc
        p2.font.size = Pt(11.5)
        p2.font.color.rgb = COLOR_SLATE
        p2.space_after = Pt(6)

    # =======================================================================
    # SLIDE 4: CORE MATHEMATICAL FORMULATION (Vertical Flow)
    # =======================================================================
    s4 = prs.slides.add_slide(blank_layout)
    add_slide_header(s4, "Core Mathematical Formulation: Master Risk Equations")

    # Formula Strip (Prominent banner)
    add_formula_strip(
        s4, 
        Inches(1.6), 
        Inches(1.6), 
        "1. Base Empirical Logit:     z_base  =  β₀  +  β_M · M_proxy  +  β_C · C_norm,proxy\n"
        "2. Contextual Logit Sum:    z_score =  z_base  +  λ · ∑( w_j · x_j )\n"
        "3. Final Risk Percentage:   CRS     =  100 · σ( z_score )  =  100 / ( 1 + e^(-z_score) )",
        label="MASTER MATHEMATICAL FORMULATION"
    )

    # Variable Breakdown vertically below formula
    v_box = s4.shapes.add_textbox(Inches(0.9), Inches(3.4), Inches(11.5), Inches(3.7))
    v_tf = v_box.text_frame
    v_tf.word_wrap = True
    v_tf.margin_left = v_tf.margin_top = v_tf.margin_right = v_tf.margin_bottom = 0

    p = v_tf.paragraphs[0]
    p.text = "Mathematical Definitions & Parameter Explanations:"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(4)

    terms = [
        ("M_proxy ∈ [0, 1]", "Out-of-fold Machine Learning exploitability probability predicted from 7 vulnerability attributes against CISA KEV."),
        ("C_norm,proxy ∈ [0, 1]", "Normalized intrinsic technical impact: CVSS Base Score divided by 10.0 (imputed with median)."),
        ("β₀, β_M, β_C", "Empirical base coefficients frozen from second-stage unweighted logistic calibration (β₀ = -7.5474, β_M = 2.0219, β_C = 1.5934)."),
        ("λ = 1.0", "Reference environmental sensitivity multiplier."),
        ("w_j (j=1..7)", "Normalized priority weights derived via Analytic Hierarchy Process (∑ w_j = 1.0, CR = 0.0112)."),
        ("x_j ∈ {0.00, 0.25, 0.50, 0.75, 1.00}", "Discrete 5-tier context variables: Exposure (E), Asset (A), Data (D), Auth, Exploit (X), Threat (K), Quality (Q)."),
        ("σ(z) = 1 / (1 + e^(-z))", "Logistic sigmoid function mapping unbounded logits to a strictly monotonic [0, 100] percentage score.")
    ]
    for sym, desc in terms:
        p = v_tf.add_paragraph()
        p.text = f"•  {sym}:  {desc}"
        p.font.size = Pt(11)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(3)

    # =======================================================================
    # SLIDE 5: STAGE 1 MACHINE LEARNING MODEL
    # =======================================================================
    s5 = prs.slides.add_slide(blank_layout)
    add_slide_header(s5, "Stage 1 Machine Learning: Exploitability Classifier (M)")

    m_box = s5.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    m_tf = m_box.text_frame
    m_tf.word_wrap = True
    m_tf.margin_left = m_tf.margin_top = m_tf.margin_right = m_tf.margin_bottom = 0

    p = m_tf.paragraphs[0]
    p.text = "1. Training Corpus & Ground Truth Target"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(2)

    m1_pts = [
        "Dataset: 27,282 total CVE records from NVD joined with CISA Known Exploited Vulnerabilities (KEV).",
        "Split: 21,825 training CVEs (80%) and 5,457 strictly held-out test CVEs (20%). Stratified split.",
        "Supervised Target (y ∈ {0, 1}): 1 if listed in CISA KEV (actively weaponized by adversaries in the wild), 0 otherwise.",
        "Severe Class Imbalance: Only 72 positives in training set (0.33% prevalence); 18 positives in test set.",
        "Input Features (7): CVSS Base Score (numeric) + Attack Vector, Complexity, Privileges, User Interaction, Primary CWE, OWASP Category (categorical)."
    ]
    for pt in m1_pts:
        p = m_tf.add_paragraph()
        p.text = "•  " + pt
        p.font.size = Pt(11)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(2)

    p = m_tf.add_paragraph()
    p.text = "\n2. Model Selection: Logistic Regression vs Random Forest (Held-Out Test Set N=5,457)"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(2)

    comp_pts = [
        "ROC-AUC: Logistic Regression = 0.8863  vs  Random Forest = 0.8101  (+9.4% improvement)",
        "PR-AUC: Logistic Regression = 0.0365  vs  Random Forest = 0.0194  (+88% improvement)",
        "Exploit Detection Recall: Logistic Regression = 88.89% (Caught 16/18 exploits)  vs  Random Forest = 44.44% (Caught 8/18)",
        "False Negatives (Missed Active Exploits): Logistic Regression = ONLY 2  vs  Random Forest = 10 MISSED"
    ]
    for cp in comp_pts:
        p = m_tf.add_paragraph()
        p.text = "•  " + cp
        p.font.size = Pt(11)
        p.font.bold = ("Recall:" in cp or "False Negatives" in cp)
        p.font.color.rgb = COLOR_NAVY if p.font.bold else COLOR_SLATE
        p.space_after = Pt(2)

    p = m_tf.add_paragraph()
    p.text = "\nCybersecurity Justification: Missing an active weaponized vulnerability is catastrophic. Balanced Logistic Regression captured twice as many real attacks as Random Forest and provides regularized, auditable log-odds."
    p.font.size = Pt(11)
    p.font.italic = True
    p.font.color.rgb = COLOR_MUTED

    # =======================================================================
    # SLIDE 6: STAGE 2 EMPIRICAL CALIBRATION & COEFFICIENTS
    # =======================================================================
    s6 = prs.slides.add_slide(blank_layout)
    add_slide_header(s6, "Stage 2: Empirical Calibration & Base Coefficient Derivation")

    # Formula banner
    add_formula_strip(
        s6,
        Inches(1.6),
        Inches(1.1),
        "Fitted Base Equation:   z_base  =  -7.5474  +  2.0219 · M_proxy  +  1.5934 · C_norm,proxy\n"
        "Derived via:            Unweighted Logistic Regression (C=1.0) on 5-Fold Leak-Free OOF Scores",
        label="STAGE 2 CALIBRATED BASE EQUATION"
    )

    c_box = s6.shapes.add_textbox(Inches(0.9), Inches(2.9), Inches(11.5), Inches(4.3))
    c_tf = c_box.text_frame
    c_tf.word_wrap = True
    c_tf.margin_left = c_tf.margin_top = c_tf.margin_right = c_tf.margin_bottom = 0

    p = c_tf.paragraphs[0]
    p.text = "1. Why Was Stage 2 Necessary? (The Probability Calibration Problem)"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(2)

    c1_pts = [
        "Stage 1 used class_weight='balanced' to catch rare exploits (0.33%). However, artificial class balancing shifts raw probabilities upward, causing severe probability distortion (Raw Stage 1 Brier Error = 0.1239).",
        "Leakage Prevention: 5-Fold Stratified cross_val_predict generated out-of-fold predictions M_OOF so every training CVE was scored by a model that never trained on that row.",
        "Stage 2 Calibrator: Fits an UNWEIGHTED logistic model on [M_OOF, C_norm] against the true historical event rate (0.33%)."
    ]
    for pt in c1_pts:
        p = c_tf.add_paragraph()
        p.text = "•  " + pt
        p.font.size = Pt(11)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(2)

    p = c_tf.add_paragraph()
    p.text = "\n2. Candidate Model Evaluation on Held-Out Test Set (N=5,457)"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(2)

    eval_pts = [
        "Candidate A (ML Only): z = β₀ + β_M·M  -->  PR-AUC = 0.0348 | Brier = 0.00325 | Top 5% Exploit Recall = 33.3% (6/18)",
        "Candidate B (ML + CVSS): z = β₀ + β_M·M + β_C·C_norm  -->  PR-AUC = 0.0399 | Brier = 0.00325 | Top 5% Exploit Recall = 50.0% (9/18)",
        "Top 10% Exploit Recall: Candidate B captured 72.2% (13/18) of all known exploits vs 66.7% for ML only.",
        "Probability Error Reduction: Brier score dropped by 97.4% (from 0.1239 down to 0.00325), achieving exact probability calibration."
    ]
    for ep in eval_pts:
        p = c_tf.add_paragraph()
        p.text = "•  " + ep
        p.font.size = Pt(11)
        p.font.bold = ("Candidate B" in ep)
        p.font.color.rgb = COLOR_NAVY if p.font.bold else COLOR_SLATE
        p.space_after = Pt(2)

    # =======================================================================
    # SLIDE 7: INTERPRETATION OF COEFFICIENTS
    # =======================================================================
    s7 = prs.slides.add_slide(blank_layout)
    add_slide_header(s7, "Understanding the Base Coefficients: Statistical & Security Meaning")

    co_box = s7.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    co_tf = co_box.text_frame
    co_tf.word_wrap = True
    co_tf.margin_left = co_tf.margin_top = co_tf.margin_right = co_tf.margin_bottom = 0

    coef_details = [
        ("β₀ = -7.547354  (Negative Baseline Intercept)",
         ["Why is it negative? In the historical dataset, only 0.33% of vulnerabilities were weaponized in CISA KEV.",
          "In log-odds, ln(0.0033 / 0.9967) ≈ -5.71. The fitted intercept reflects this rare prior probability.",
          "Cybersecurity Meaning: Anchors the baseline so an unexploited, low-severity finding sits near zero (CRS < 1.0), preventing false-alarm panic."]),
        ("β_M = +2.021864  (Machine Learning Exploitability Slope)",
         ["Statistically significant positive coefficient linking empirical adversary interest to risk.",
          "As the Stage 1 model predicts higher weaponization likelihood from attack vector and CWE, the baseline risk logit climbs rapidly.",
          "Reflects active threat actor reconnaissance and weaponized exploit script availability."]),
        ("β_C = +1.593442  (Normalized CVSS Severity Slope)",
         ["Statistically significant positive coefficient ensuring intrinsic technical impact is preserved.",
          "Retaining CVSS boosted Top 5% exploit detection recall from 33.3% to 50.0% on the held-out test set.",
          "Critical Ratio: Notice that β_M (2.0219) > β_C (1.5934) — empirical weaponization carries more risk urgency than purely theoretical severity!"])
    ]

    for idx, (title, points) in enumerate(coef_details):
        p = co_tf.paragraphs[0] if idx == 0 else co_tf.add_paragraph()
        p.text = f"{idx+1}.  {title}"
        p.font.size = Pt(13)
        p.font.bold = True
        p.font.color.rgb = COLOR_NAVY
        p.space_after = Pt(2)

        for pt in points:
            p2 = co_tf.add_paragraph()
            p2.text = "    •  " + pt
            p2.font.size = Pt(11)
            p2.font.color.rgb = COLOR_SLATE
            p2.space_after = Pt(2)
        if idx < len(coef_details) - 1:
            co_tf.add_paragraph().text = ""

    # =======================================================================
    # SLIDE 8: COHORT PROXY FALLBACK LOGIC
    # =======================================================================
    s8 = prs.slides.add_slide(blank_layout)
    add_slide_header(s8, "Cohort Proxy Methodology: Option 2 Hierarchical Fallback")

    add_formula_strip(
        s8,
        Inches(1.6),
        Inches(0.9),
        "Cohort Proxy Resolution:   M_proxy = (1/|S|) ∑ M_OOF,i   and   C_norm,proxy = (1/|S|) ∑ C_norm,i\n"
        "Minimum Support Threshold: |S| ≥ 10 Historical CVE records in training corpus",
        label="COHORT PROXY MATHEMATICAL DEFINITION"
    )

    cp_box = s8.shapes.add_textbox(Inches(0.9), Inches(2.7), Inches(11.5), Inches(4.5))
    cp_tf = cp_box.text_frame
    cp_tf.word_wrap = True
    cp_tf.margin_left = cp_tf.margin_top = cp_tf.margin_right = cp_tf.margin_bottom = 0

    p = cp_tf.paragraphs[0]
    p.text = "How CAQ-WSRA Bridges the ZAP-to-CVE Identity Gap:"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(4)

    tiers = [
        ("Level A: Exact Cohort Proxy (Preferred)",
         "Condition: Training set contains N ≥ 10 historical CVEs matching the exact (CWE, OWASP) pair.\n"
         "Example: CWE-693 (Security Configuration) under OWASP A02:2025 has N = 232 CVEs in ml_train.csv.\n"
         "Calculates exact cohort mean: M_proxy = 0.5230, C_norm,proxy = 0.5422."),
        ("Level C: OWASP Category Cohort Proxy (Fallback)",
         "Condition: Exact cohort has N < 10, but the broader OWASP Top 10:2025 category has N ≥ 10 CVEs.\n"
         "Example: CWE-942 (Permissive CORS) has few exact historical CVEs, but falls under OWASP A01:2025 (Broken Access Control, N = 4,812 CVEs).\n"
         "Calculates category cohort mean: M_proxy = 0.4933, C_norm,proxy = 0.7303."),
        ("Strict Withholding: Unsupported / Obsolete Weakness Types",
         "Condition: Findings with total cohort N < 10, or obsolete MITRE syntax categories (specifically CWE-16).\n"
         "Policy: STRICTLY WITHHELD from numerical scoring to prevent ungrounded risk hallucination. Routed to Section 3 of report with documented rationale.")
    ]

    for t_name, t_desc in tiers:
        p = cp_tf.add_paragraph()
        p.text = "•  " + t_name
        p.font.size = Pt(12)
        p.font.bold = True
        p.font.color.rgb = COLOR_NAVY
        p.space_after = Pt(1)

        for line in t_desc.split("\n"):
            p2 = cp_tf.add_paragraph()
            p2.text = "     " + line
            p2.font.size = Pt(11)
            p2.font.color.rgb = COLOR_SLATE
            p2.space_after = Pt(1)
        cp_tf.add_paragraph().text = ""

    # =======================================================================
    # SLIDE 9: 5-TIER ENVIRONMENTAL CONTEXT PARAMETERS
    # =======================================================================
    s9 = prs.slides.add_slide(blank_layout)
    add_slide_header(s9, "Standards-Grounded 5-Tier Environmental Context Taxonomy")

    tx_box = s9.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    tx_tf = tx_box.text_frame
    tx_tf.word_wrap = True
    tx_tf.margin_left = tx_tf.margin_top = tx_tf.margin_right = tx_tf.margin_bottom = 0

    p = tx_tf.paragraphs[0]
    p.text = "Discrete Scale: x_j ∈ {0.00, 0.25, 0.50, 0.75, 1.00} Grounded in Compliance Standards:"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(4)

    ctx_params = [
        ("1. Network Exposure (E)", "FIRST CVSS v3.1 Attack Vector (AV)",
         "0.00 (Loopback 127.0.0.1) | 0.25 (Docker caq-* / RFC 1918) | 0.50 (Intranet/VPN) | 1.00 (Public Internet FQDN)"),
        ("2. Asset Criticality (A)", "NIST SP 800-30 Rev. 1 (Risk Assessment Framework)",
         "0.00 (Static assets /_next/*) | 0.25 (Brochureware /about) | 0.50 (Interactive services) | 0.75 (Checkout /cart) | 1.00 (Admin /dashboard)"),
        ("3. Data Sensitivity (D)", "NIST SP 800-122, NIST SP 800-63B, PCI-DSS v4.0, GDPR Art. 9",
         "0.00 (Static HTML) | 0.25 (UI query params) | 0.50 (Contact PII email/phone) | 0.75 (Credentials/tokens) | 1.00 (Payment Card PAN/CVV)"),
        ("4. Authentication (Auth)", "FIRST CVSS v3.1 Privileges Required (PR)",
         "0.00 (Anonymous / None) | 0.25 (Self-registered User) | 0.50 (Business Role) | 0.75 (Employee/Moderator) | 1.00 (Root / System Admin)"),
        ("5. Threat Intelligence (K)", "CISA Known Exploited Vulnerabilities (KEV) Catalog",
         "0.00 (KEV Rate = 0%) | 0.25 (Rare < 5%) | 0.50 (Moderate 5% - 20%) | 0.75 (High 20% - 50%) | 1.00 (Severe ≥ 50%)"),
        ("6. Exploit Availability (X) & 7. Scanner Quality (Q)", "CVSS Exploit Code Maturity & ZAP Confidence",
         "X: 0.25 (Passive header omission) | 0.50 (Info disclosure) | 0.75 (Injection/RCE).  Q: 0.25 (Low) | 0.50 (Medium) | 0.75 (High confidence).")
    ]

    for p_name, p_std, p_vals in ctx_params:
        p = tx_tf.add_paragraph()
        p.text = f"•  {p_name}  [{p_std}]"
        p.font.size = Pt(11.5)
        p.font.bold = True
        p.font.color.rgb = COLOR_NAVY
        p.space_after = Pt(1)

        p2 = tx_tf.add_paragraph()
        p2.text = f"    Tiers: {p_vals}"
        p2.font.size = Pt(10.5)
        p2.font.color.rgb = COLOR_SLATE
        p2.space_after = Pt(3)

    # =======================================================================
    # SLIDE 10: ANALYTIC HIERARCHY PROCESS (AHP) WEIGHTING
    # =======================================================================
    s10 = prs.slides.add_slide(blank_layout)
    add_slide_header(s10, "Analytic Hierarchy Process (AHP): Parameter Weights & Consistency")

    add_formula_strip(
        s10,
        Inches(1.6),
        Inches(1.1),
        "Principal Eigenvalue:   λ_max = 7.088768      Consistency Index:   CI = (λ_max - n)/(n - 1) = 0.014795\n"
        "Consistency Ratio:      CR = CI / RI_7 = 0.014795 / 1.32 = 0.011208 << 0.10   (STRICT PASS)",
        label="MATHEMATICAL PROOF OF TRANSITIVITY & CONSISTENCY"
    )

    a_box = s10.shapes.add_textbox(Inches(0.9), Inches(2.9), Inches(11.5), Inches(4.3))
    a_tf = a_box.text_frame
    a_tf.word_wrap = True
    a_tf.margin_left = a_tf.margin_top = a_tf.margin_right = a_tf.margin_bottom = 0

    p = a_tf.paragraphs[0]
    p.text = "Normalized Multi-Criteria Parameter Weights (∑ w_j = 1.0):"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(4)

    weights_list = [
        ("Known Exploitation (K)", "w = 0.248034", "24.80%", "Active threat actor in-the-wild weaponization directly drives breach probability."),
        ("Exploit Availability (X)", "w = 0.228654", "22.87%", "Availability of functional weaponized exploit payloads vs passive configuration omission."),
        ("Network Exposure (E)", "w = 0.148359", "14.84%", "Physical and network blast radius (public internet vs private loopback)."),
        ("Asset Criticality (A)", "w = 0.133707", "13.37%", "Business value and disruption impact of affected endpoint (Admin vs Brochureware)."),
        ("Data Sensitivity (D)", "w = 0.103863", "10.39%", "Direct confidentiality impact (Payment card data, authenticators, contact PII)."),
        ("Authentication (Auth)", "w = 0.088600", "8.86%", "Attacker barrier to entry (anonymous trigger vs high-privilege employee credentials)."),
        ("Scanner Quality (Q)", "w = 0.048782", "4.88%", "Epistemic quality control modifier reflecting DAST scanner detection confidence.")
    ]

    for w_name, w_val, w_pct, w_reason in weights_list:
        p = a_tf.add_paragraph()
        p.text = f"•  {w_name}:  {w_val} ({w_pct})  —  {w_reason}"
        p.font.size = Pt(11)
        p.font.bold = ("Known Exploitation" in w_name or "Exploit Availability" in w_name)
        p.font.color.rgb = COLOR_NAVY if p.font.bold else COLOR_SLATE
        p.space_after = Pt(2)

    # =======================================================================
    # SLIDE 11: MATHEMATICAL PROOF OF STRICT MONOTONICITY
    # =======================================================================
    s11 = prs.slides.add_slide(blank_layout)
    add_slide_header(s11, "Mathematical Proof: Strict Positive Monotonicity")

    add_formula_strip(
        s11,
        Inches(1.6),
        Inches(1.2),
        "Chain Rule Derivative:   ∂CRS / ∂x_k  =  100 · [ dσ(z) / dz ] · [ ∂z_score / ∂x_k ]\n"
        "                         ∂CRS / ∂x_k  =  100 · [ σ(z) · (1 - σ(z)) ] · [ λ · w_k ]  >  0   strictly ∀ x_k",
        label="THEOREM 1: STRICT POSITIVE MONOTONICITY DERIVATION"
    )

    mo_box = s11.shapes.add_textbox(Inches(0.9), Inches(3.0), Inches(11.5), Inches(4.2))
    mo_tf = mo_box.text_frame
    mo_tf.word_wrap = True
    mo_tf.margin_left = mo_tf.margin_top = mo_tf.margin_right = mo_tf.margin_bottom = 0

    p = mo_tf.paragraphs[0]
    p.text = "Step-by-Step Analytical Proof:"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(4)

    proof_steps = [
        ("Step 1: Sigmoid Derivative", "The derivative of the logistic function is dσ(z)/dz = σ(z)·(1 - σ(z))."),
        ("Step 2: Positivity of Sigmoid Product", "Since σ(z) = 1/(1 + e^(-z)) ∈ (0, 1) for all finite z ∈ R, it strictly follows that σ(z)·(1 - σ(z)) > 0 everywhere."),
        ("Step 3: Linear Gradient of z_score", "Differentiating z_score with respect to parameter x_k yields ∂z_score / ∂x_k = λ · w_k."),
        ("Step 4: Strict Positivity of Multipliers", "The scaling factor λ = 1.0 > 0, and every AHP weight w_k > 0 (strictly positive as established in AHP derivation)."),
        ("Step 5: Conclusion (Q.E.D.)", "The product of strictly positive terms is strictly positive: ∂CRS / ∂x_k > 0 for all k ∈ {E, A, D, Auth, X, K, Q}.")
    ]

    for p_step, p_detail in proof_steps:
        p = mo_tf.add_paragraph()
        p.text = f"•  {p_step}:  {p_detail}"
        p.font.size = Pt(11.5)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(3)

    p = mo_tf.add_paragraph()
    p.text = "\nCybersecurity Significance: Increasing exposure (e.g. localhost to public cloud) or data sensitivity (e.g. adding payment card inputs) is mathematically guaranteed to increase risk. Inverse risk anomalies are structurally impossible."
    p.font.size = Pt(11)
    p.font.italic = True
    p.font.color.rgb = COLOR_MUTED

    # =======================================================================
    # SLIDE 12: REAL-WORLD TARGET CASE STUDIES
    # =======================================================================
    s12 = prs.slides.add_slide(blank_layout)
    add_slide_header(s12, "Empirical Validation: Results Across Three Live Environments")

    rw_box = s12.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    rw_tf = rw_box.text_frame
    rw_tf.word_wrap = True
    rw_tf.margin_left = rw_tf.margin_top = rw_tf.margin_right = rw_tf.margin_bottom = 0

    cases = [
        ("Target 1: OWASP Juice Shop (caq-juice-shop:3000)  [Benchmark Baseline]",
         "• Inferred Context: Exposure E = 0.25 (Docker bridge), Asset A = 0.50 (Interactive Services), Data D = 0.00, Auth = 0.00\n"
         "• Discovered: 5 URLs, 8 unique alert categories\n"
         "• Rank #1 Finding: Content Security Policy (CSP) Header Not Set  -->  CRS = 0.4995 (Reproducible baseline benchmark)"),
        ("Target 2: Shree-Nakshatralok (shree-nakshatralok.vercel.app)  [Cloud Platform]",
         "• Inferred Context: Exposure E = 1.00 (Public FQDN), Asset A = 1.00 (Admin Portal / Dashboard), Data D = 0.75 (Creds/PII), Auth = 0.00\n"
         "• Discovered: 25 URLs, 8 unique alert categories\n"
         "• Rank #1 Finding: Content Security Policy (CSP) Header Not Set  -->  CRS = 0.7524 (+51% increase over baseline due to Admin context!)"),
        ("Target 3: Amazon India (www.amazon.in)  [Commercial Enterprise E-Commerce]",
         "• Inferred Context: Exposure E = 1.00 (Public FQDN), Asset A = 0.75 (Checkout routes), Data D = 0.75 (Credentials), Auth = 0.00\n"
         "• Discovered: 65 unique URLs, 39 alert categories, 179 total finding instances\n"
         "• Rank #1 Finding: Cross-Domain JavaScript Source File Inclusion (CWE-829 / OWASP A08)  -->  CRS = 1.1618\n"
         "• Rank #2 - #5: Missing Security Headers (CSP, Anti-Clickjacking, HSTS)  -->  CRS = 0.7211")
    ]

    for c_title, c_body in cases:
        p = rw_tf.add_paragraph()
        p.text = c_title
        p.font.size = Pt(13)
        p.font.bold = True
        p.font.color.rgb = COLOR_NAVY
        p.space_after = Pt(2)

        for line in c_body.split("\n"):
            p2 = rw_tf.add_paragraph()
            p2.text = "   " + line
            p2.font.size = Pt(11)
            p2.font.bold = ("CRS =" in line or "Rank #1" in line)
            p2.font.color.rgb = COLOR_NAVY if p2.font.bold else COLOR_SLATE
            p2.space_after = Pt(1)
        rw_tf.add_paragraph().text = ""

    # =======================================================================
    # SLIDE 13: KEY EXPERIMENTAL INSIGHTS
    # =======================================================================
    s13 = prs.slides.add_slide(blank_layout)
    add_slide_header(s13, "Key Experimental Insights: Proving Context Awareness")

    in_box = s13.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    in_tf = in_box.text_frame
    in_tf.word_wrap = True
    in_tf.margin_left = in_tf.margin_top = in_tf.margin_right = in_tf.margin_bottom = 0

    p = in_tf.paragraphs[0]
    p.text = "1. Proving Contextual Score Differentiation on Identical Alerts"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    in1_pts = [
        "Vulnerability Evaluated: 'Content Security Policy (CSP) Header Not Set' (CWE-693 / OWASP A02).",
        "Traditional DAST Verdict: OWASP ZAP assigns the EXACT SAME 'Medium' severity on all three websites.",
        "CAQ-WSRA Context-Aware Verdict:",
        "    • On Juice Shop (Docker testbed, E=0.25, A=0.50):       CRS = 0.4995",
        "    • On Amazon.in (Public e-commerce, E=1.00, A=0.75):      CRS = 0.7211",
        "    • On Nakshatralok (Public cloud admin, E=1.00, A=1.00): CRS = 0.7524",
        "Takeaway for Panel: The exact same vulnerability is dynamically prioritized based on exposure, asset criticality, and credential handling."
    ]
    for pt in in1_pts:
        p = in_tf.add_paragraph()
        p.text = "•  " + pt
        p.font.size = Pt(11.5)
        p.font.bold = ("CRS =" in pt or "Takeaway" in pt)
        p.font.color.rgb = COLOR_NAVY if p.font.bold else COLOR_SLATE
        p.space_after = Pt(2)

    p = in_tf.add_paragraph()
    p.text = "\n2. Proving Intelligent Supply-Chain Reprioritization on Amazon.in"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    in2_pts = [
        "Traditional DAST: Lists missing passive headers at the top of the report alongside third-party script inclusion.",
        "CAQ-WSRA Ranking: Cross-Domain JavaScript Inclusion correctly surfaced at Rank #1 (CRS = 1.1618), cleanly outranking passive headers (CRS = 0.7211).",
        "Takeaway for Panel: Executing external third-party JavaScript on an e-commerce checkout platform creates direct supply-chain script injection and session hijacking risks. CAQ-WSRA successfully elevates genuine operational threats above benign configuration notices."
    ]
    for pt in in2_pts:
        p = in_tf.add_paragraph()
        p.text = "•  " + pt
        p.font.size = Pt(11.5)
        p.font.bold = ("Rank #1" in pt or "Takeaway" in pt)
        p.font.color.rgb = COLOR_NAVY if p.font.bold else COLOR_SLATE
        p.space_after = Pt(2)

    # =======================================================================
    # SLIDE 14: ENGINEERING DECISIONS & AUDIT VERIFICATION
    # =======================================================================
    s14 = prs.slides.add_slide(blank_layout)
    add_slide_header(s14, "Engineering Decisions & Automated Quality Assurance")

    e_box = s14.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    e_tf = e_box.text_frame
    e_tf.word_wrap = True
    e_tf.margin_left = e_tf.margin_top = e_tf.margin_right = e_tf.margin_bottom = 0

    decisions = [
        ("1. Unbounded Dynamic Crawling (-m 0)",
         "• Standard scripts enforce an arbitrary 10-minute crawl timeout (-m 10).\n"
         "• In modern SPAs and enterprise portals like Amazon, 10 minutes truncates discovery before deep routes are cataloged.\n"
         "• Engineering Solution: Configured ZAP spider with -m 0 and timeout=None for exhaustive crawl convergence."),
        ("2. Presentation Layer Simplification (Unified Point Estimate)",
         "• Analytical engine computes pessimistic lower bound (CRS_low) and worst-case upper bound (CRS_high).\n"
         "• Early UI feedback showed displaying range brackets ([CRS_low - CRS_high]) caused developer decision fatigue.\n"
         "• Engineering Solution: Executive HTML dashboard displays a single unified expected score, while preserving full lower/upper bounds in backend audit CSV (crs_bounds.csv)."),
        ("3. Automated 29-Check Loophole & Consistency Audit (scratch/full_project_audit.py)",
         "• Extreme boundary tests: Inputs clamped to [0.0, 1.0] under adversarial inputs (-10.0, +10.0).\n"
         "• Sigmoid overflow protection verified up to z = ±1000.0 with zero NaN or Infinity exceptions.\n"
         "• Zero data leakage confirmed between training and test sets.\n"
         "• Audit Result: 29 out of 29 checks passed (100% pass rate).")
    ]

    for d_title, d_desc in decisions:
        p = e_tf.add_paragraph()
        p.text = d_title
        p.font.size = Pt(13)
        p.font.bold = True
        p.font.color.rgb = COLOR_NAVY
        p.space_after = Pt(2)

        for line in d_desc.split("\n"):
            p2 = e_tf.add_paragraph()
            p2.text = "   " + line
            p2.font.size = Pt(11)
            p2.font.bold = ("29 out of 29" in line)
            p2.font.color.rgb = COLOR_NAVY if p2.font.bold else COLOR_SLATE
            p2.space_after = Pt(1)
        e_tf.add_paragraph().text = ""

    # =======================================================================
    # SLIDE 15: CONCLUSION & FUTURE SCOPE
    # =======================================================================
    s15 = prs.slides.add_slide(blank_layout)
    add_slide_header(s15, "Conclusion & Future Scope")

    c_box = s15.shapes.add_textbox(Inches(0.9), Inches(1.6), Inches(11.5), Inches(5.4))
    c_tf = c_box.text_frame
    c_tf.word_wrap = True
    c_tf.margin_left = c_tf.margin_top = c_tf.margin_right = c_tf.margin_bottom = 0

    p = c_tf.paragraphs[0]
    p.text = "1. Summary of Project Contributions"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    achieve = [
        "Context-Aware DAST: Replaced static severity heuristics with a dynamic formulation fusing operational exposure, asset value, and data sensitivity.",
        "Bridged the ZAP-to-CVE Gap: Option 2 cohort proxy model enables live DAST alerts to inherit empirical intelligence from 27,282 historical CVE records.",
        "Calibrated 2-Stage Machine Learning: Stage 1 achieved 88.89% exploit detection recall; Stage 2 eliminated probability distortion, reducing Brier error by 97.4% and boosting Top 5% exploit recall to 50.0%.",
        "Mathematical Rigor & Standards: Proved strict positive monotonicity (∂CRS/∂x > 0), verified AHP consistency (CR = 0.0112 << 0.10), and aligned with NIST, PCI-DSS, GDPR, CVSS, and CISA standards."
    ]
    for ac in achieve:
        p = c_tf.add_paragraph()
        p.text = "•  " + ac
        p.font.size = Pt(11.5)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(2)

    p = c_tf.add_paragraph()
    p.text = "\n2. Future Scope"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_NAVY
    p.space_after = Pt(3)

    future = [
        "Deep Reinforcement Learning for dynamic authenticated crawling across complex multi-step workflows.",
        "Hybrid SAST-DAST reachability correlation and automated remediation pull request generation using LLMs."
    ]
    for fu in future:
        p = c_tf.add_paragraph()
        p.text = "•  " + fu
        p.font.size = Pt(11.5)
        p.font.color.rgb = COLOR_SLATE
        p.space_after = Pt(2)

    # =======================================================================
    # SLIDE 16: THANK YOU & Q&A
    # =======================================================================
    s16 = prs.slides.add_slide(blank_layout)

    # University header
    u_box = s16.shapes.add_textbox(Inches(1.0), Inches(1.5), Inches(11.3), Inches(1.0))
    u_tf = u_box.text_frame
    u_tf.word_wrap = True
    up = u_tf.paragraphs[0]
    up.alignment = PP_ALIGN.CENTER
    up.text = "GURU GOBIND SINGH INDRAPRASTHA UNIVERSITY, DELHI\nUniversity School of Automation and Robotics (USAR)"
    up.font.size = Pt(13)
    up.font.bold = True
    up.font.color.rgb = COLOR_MUTED

    # Thank you center box
    t_box = s16.shapes.add_textbox(Inches(1.0), Inches(2.7), Inches(11.3), Inches(2.5))
    t_tf = t_box.text_frame
    t_tf.word_wrap = True

    tp1 = t_tf.paragraphs[0]
    tp1.alignment = PP_ALIGN.CENTER
    tp1.text = "THANK YOU"
    tp1.font.size = Pt(40)
    tp1.font.bold = True
    tp1.font.color.rgb = COLOR_NAVY
    tp1.space_after = Pt(10)

    tp2 = t_tf.add_paragraph()
    tp2.alignment = PP_ALIGN.CENTER
    tp2.text = "Open for Questions, Evaluation, and Discussion"
    tp2.font.size = Pt(16)
    tp2.font.color.rgb = COLOR_ACCENT
    tp2.space_after = Pt(24)

    tp3 = t_tf.add_paragraph()
    tp3.alignment = PP_ALIGN.CENTER
    tp3.text = "Presenter: Kartik Vashishtha  |  Enrollment No.: 10019050923  |  B.Tech. AI-DS (7th Sem)\nSupervisor: Dr. Amar Arora, Assistant Professor  |  USAR, GGSIPU"
    tp3.font.size = Pt(13)
    tp3.font.color.rgb = COLOR_SLATE

    try:
        prs.save(str(OUTPUT_FILE))
        print(f"[SUCCESS] Clean human-made presentation generated: {OUTPUT_FILE}")
    except PermissionError:
        fallback_file = ROOT / "docs" / "CAQ_WSRA_Presentation_v2.pptx"
        prs.save(str(fallback_file))
        print(f"[NOTE] '{OUTPUT_FILE.name}' is currently open in PowerPoint and locked by Windows.")
        print(f"[SUCCESS] Clean human-made presentation saved to: {fallback_file}")


if __name__ == "__main__":
    create_clean_deck()
