"""
Builds the final Minor Project Presentation (.pptx) directly on top of the
official USAR / GGSIPU evaluation template uploaded by the user.

Fixes all layout, overflow, stretching, double bullets, and tone issues:
- Explicit DrawingML bullet XML (<a:buNone/> vs <a:buChar/>) prevents double bullets.
- Enables MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE and MSO_ANCHOR.TOP on all cards.
- Fixes Slide 3 overlapping header and summary text.
- Flowchart image scaled to 6.90" width, perfectly centered with generous margins.
- Aligns Slide 6 Mathematical Formulation header and equations in maroon/navy hierarchy.
- Clean two-column references layout on Slide 11.
- Authentic student viva tone with no AI clichés.
"""

import re
from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR, MSO_AUTO_SIZE
from pptx.dml.color import RGBColor
from pptx.oxml.xmlchemy import OxmlElement

TEMPLATE_PATH = Path(r"C:\Users\ME\.gemini\antigravity\brain\1ec9a85a-e8e5-4ba0-9bcf-dbdc76b90bff\.user_uploaded\media_1795955402486_dd402b98.pptx")
OUTPUT_PATH = Path("docs/CAQ_WSRA_Minor_Project_Presentation_Final.pptx")

# Palette matching university template
C_NAVY = RGBColor(15, 30, 60)
C_SLATE = RGBColor(30, 41, 59)
C_MUTED = RGBColor(80, 95, 115)
C_MAROON = RGBColor(128, 0, 0)
C_WHITE = RGBColor(255, 255, 255)
C_ALT_ROW = RGBColor(248, 250, 252)
C_HILITE_ROW = RGBColor(240, 253, 244)

FONT_SERIF = "Times New Roman"


def set_run_script(run, baseline_val):
    """Set subscript ('-25000') or superscript ('30000') on a pptx run."""
    rPr = run._r.get_or_add_rPr()
    rPr.set("baseline", str(baseline_val))


def add_rich_text(p, text, font_size=10.0, color=C_SLATE, base_bold=False):
    """
    Parse **bold**, _{sub}, and ^{sup} tokens into clean PowerPoint runs,
    including subscripts/superscripts nested inside **bold** spans.
    """
    bold_parts = re.split(r"(\*\*.*?\*\*)", text)
    for bpart in bold_parts:
        if not bpart:
            continue
        is_bold = base_bold
        run_color = color
        inner = bpart
        if bpart.startswith("**") and bpart.endswith("**"):
            is_bold = True
            run_color = C_NAVY if color == C_SLATE else color
            inner = bpart[2:-2]

        sub_parts = re.split(r"(_\{[^{}]*\}|\^\{[^{}]*\})", inner)
        for tok in sub_parts:
            if not tok:
                continue
            run = p.add_run()
            run.font.name = FONT_SERIF
            run.font.size = Pt(font_size)
            run.font.color.rgb = run_color
            run.font.bold = is_bold

            if tok.startswith("_{") and tok.endswith("}"):
                run.text = tok[2:-1]
                set_run_script(run, -25000)
            elif tok.startswith("^{") and tok.endswith("}"):
                run.text = tok[2:-1]
                set_run_script(run, 30000)
            else:
                run.text = tok


def set_p_bullet(p, bullet=False, indent_level=0, hanging_numbered=False):
    """Explicitly configure DrawingML bullet XML to prevent double-bullets or inherited bullets."""
    pPr = p._p.get_or_add_pPr()
    for child in list(pPr):
        if "bu" in child.tag:
            pPr.remove(child)

    if bullet:
        buChar = OxmlElement("a:buChar")
        buChar.set("char", "•")
        pPr.insert(0, buChar)
        if indent_level == 0:
            pPr.set("marL", "216000")    # ~0.24 in
            pPr.set("indent", "-144000") # -0.16 in
        else:
            pPr.set("marL", "432000")    # ~0.47 in
            pPr.set("indent", "-144000")
    elif hanging_numbered:
        buNone = OxmlElement("a:buNone")
        pPr.insert(0, buNone)
        pPr.set("marL", "216000")
        pPr.set("indent", "-216000")
    else:
        buNone = OxmlElement("a:buNone")
        pPr.insert(0, buNone)
        if indent_level > 0:
            pPr.set("marL", str(216000 * indent_level))
            pPr.set("indent", "0")
        else:
            pPr.set("marL", "0")
            pPr.set("indent", "0")


def configure_box(shape, left, top, width, height):
    shape.left = Inches(left)
    shape.top = Inches(top)
    shape.width = Inches(width)
    shape.height = Inches(height)
    tf = shape.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    tf.clear()
    return tf


def add_para(tf, text, font_size=10.0, bold=False, color=C_SLATE, bullet=False,
             indent_level=0, space_after=4, line_spacing=1.15, align=PP_ALIGN.LEFT,
             hanging_numbered=False):
    if len(tf.paragraphs) == 1 and tf.paragraphs[0].text == "" and len(tf.paragraphs[0].runs) == 0:
        p = tf.paragraphs[0]
    else:
        p = tf.add_paragraph()
    p.alignment = align
    p.space_after = Pt(space_after)
    p.line_spacing = line_spacing
    set_p_bullet(p, bullet=bullet, indent_level=indent_level, hanging_numbered=hanging_numbered)
    add_rich_text(p, text, font_size=font_size, color=color, base_bold=bold)
    return p


def set_text(tf, text, font_size=11, bold=False, color=C_SLATE, align=PP_ALIGN.LEFT):
    tf.clear()
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
    p = tf.paragraphs[0]
    p.alignment = align
    set_p_bullet(p, bullet=False)
    add_rich_text(p, text, font_size=font_size, color=color, base_bold=bold)


def find_shape_by_text(slide, snippet):
    for s in slide.shapes:
        if s.has_text_frame:
            for p in s.text_frame.paragraphs:
                if snippet.lower() in p.text.lower():
                    return s
    return None


def remove_shape(shape):
    if shape is not None:
        sp = shape._element
        sp.getparent().remove(sp)


def style_table_cell(cell, text, font_size=9.0, bold=False, color=C_SLATE, bg_color=None, align=PP_ALIGN.LEFT):
    cell.text = ""
    cell.vertical_anchor = MSO_ANCHOR.MIDDLE
    cell.margin_left = Inches(0.06)
    cell.margin_right = Inches(0.06)
    cell.margin_top = Inches(0.02)
    cell.margin_bottom = Inches(0.02)
    if bg_color is not None:
        cell.fill.solid()
        cell.fill.fore_color.rgb = bg_color
    p = cell.text_frame.paragraphs[0]
    p.alignment = align
    set_p_bullet(p, bullet=False)
    add_rich_text(p, text, font_size=font_size, color=color, base_bold=bold)


def build_full_presentation():
    prs = Presentation(TEMPLATE_PATH)

    # =========================================================================
    # SLIDE 1: TITLE SLIDE
    # =========================================================================
    s1 = prs.slides[0]
    s_title = find_shape_by_text(s1, "[PROJECT TITLE]")
    if s_title:
        set_text(s_title.text_frame, "CONTEXT-AWARE AI AND WEB SECURITY RISK ANALYZER (CAQ-WSRA)", font_size=19, bold=True, color=C_MAROON, align=PP_ALIGN.CENTER)

    s_student = find_shape_by_text(s1, "[Student Name(s)]")
    if s_student:
        set_text(s_student.text_frame, "Kartik Vashishtha", font_size=15, bold=True, color=C_NAVY, align=PP_ALIGN.CENTER)

    s_roll = find_shape_by_text(s1, "Enrollment Roll Number(s)")
    if s_roll:
        set_text(s_roll.text_frame, "Enrollment Number: 10019050923", font_size=11.5, color=C_SLATE, align=PP_ALIGN.CENTER)

    s_branch = find_shape_by_text(s1, "Programme: B.Tech.")
    if s_branch:
        set_text(s_branch.text_frame, "Programme: B.Tech.  |  Semester: 7th  |  Branch: Artificial Intelligence and Data Science (AI-DS)", font_size=11, color=C_SLATE, align=PP_ALIGN.CENTER)

    s_sup = find_shape_by_text(s1, "[Supervisor Name]")
    if s_sup:
        set_text(s_sup.text_frame, "Dr. Amar Arora", font_size=14, bold=True, color=C_NAVY, align=PP_ALIGN.CENTER)

    s_desig = find_shape_by_text(s1, "[Designation]")
    if s_desig:
        s_desig.top = Inches(5.72)
        s_desig.height = Inches(0.24)
        set_text(s_desig.text_frame, "Assistant Professor, USAR, GGSIPU", font_size=11, color=C_SLATE, align=PP_ALIGN.CENTER)

    # =========================================================================
    # SLIDE 2: INTRODUCTION
    # =========================================================================
    s2 = prs.slides[1]

    s_ov = find_shape_by_text(s2, "Briefly introduce the project")
    if s_ov:
        tf = configure_box(s_ov, 0.94, 1.98, 5.30, 1.45)
        add_para(tf, "Automated Dynamic Application Security Testing (DAST) for live web applications and APIs.", font_size=10.2, space_after=5, bullet=True)
        add_para(tf, "Pairs headless OWASP ZAP crawling with two-stage machine learning and runtime context extraction.", font_size=10.2, space_after=5, bullet=True)
        add_para(tf, "Generates a continuous, auditable risk score (0–100) instead of coarse, static severity labels.", font_size=10.2, space_after=0, bullet=True)

    s_mot = find_shape_by_text(s2, "Explain why the project was undertaken")
    if s_mot:
        tf = configure_box(s_mot, 7.00, 1.98, 5.30, 1.45)
        add_para(tf, "DAST scanners report hundreds of findings per crawl, creating severe **alert fatigue** for engineers.", font_size=10.2, space_after=5, bullet=True)
        add_para(tf, "Routine missing HTTP headers often receive the same urgency as exploitable attack vectors.", font_size=10.2, space_after=5, bullet=True)
        add_para(tf, "True operational risk depends on exposure and asset value: **Risk = Threat × Vulnerability × Impact × Exposure**.", font_size=10.2, space_after=0, bullet=True)

    s_need_title = find_shape_by_text(s2, "Need")
    if s_need_title:
        set_text(s_need_title.text_frame, "Need & Uniqueness of Work", font_size=15, bold=True, color=C_NAVY)

    s_need = find_shape_by_text(s2, "Highlight the need, issue or limitation")
    if s_need:
        tf = configure_box(s_need, 0.94, 4.30, 11.30, 1.75)
        add_para(tf, "**Static Severity Blindness:** A missing CSP header gets the identical 'Medium' label on an isolated test container as on a public payment portal.", font_size=10.2, space_after=6, bullet=True)
        add_para(tf, "**ZAP-to-CVE Identity Gap:** Threat intelligence models (like EPSS) require CVE IDs, but DAST scanners only detect weakness classes (CWEs).", font_size=10.2, space_after=6, bullet=True)
        add_para(tf, "**Our Contribution:** Resolves this gap through a 4-tier cohort proxy (N ≥ 10 CVEs), leak-free probability calibration, and 7-tier AHP runtime context.", font_size=10.2, space_after=0, bullet=True)

    # =========================================================================
    # SLIDE 3: LITERATURE REVIEW
    # =========================================================================
    s3 = prs.slides[2]
    s3_title = find_shape_by_text(s3, "Literature Review")
    if s3_title:
        set_text(s3_title.text_frame, "Literature Review", font_size=24, bold=True, color=C_NAVY)

    # Header inside card: Review of Related Work
    s3_header = find_shape_by_text(s3, "Review of Related Work")
    if s3_header:
        s3_header.left = Inches(0.94)
        s3_header.top = Inches(1.70)
        s3_header.width = Inches(4.50)
        s3_header.height = Inches(0.30)
        set_text(s3_header.text_frame, "Review of Related Work", font_size=14, bold=True, color=C_NAVY)

    s3_body = find_shape_by_text(s3, "Summarise relevant studies")
    if s3_body:
        tf = configure_box(s3_body, 0.94, 2.05, 11.40, 0.65)
        add_para(tf, "CVSS Base scores reflect theoretical worst-case impact and correlate poorly with actual exploitation (Allodi & Massacci; Kuhn et al.). Furthermore, extreme class imbalance (<1% exploited CVEs) distorts raw ML predictions without calibration (Jacobs et al.).", font_size=9.8, space_after=0, bullet=False)

        table_shape = s3.shapes.add_table(7, 5, Inches(0.94), Inches(2.78), Inches(11.40), Inches(3.25))
        tbl = table_shape.table
        tbl.columns[0].width = Inches(2.35)
        tbl.columns[1].width = Inches(1.20)
        tbl.columns[2].width = Inches(1.20)
        tbl.columns[3].width = Inches(1.65)
        tbl.columns[4].width = Inches(5.00)

        headers = ["Framework / Study", "DAST Scan", "ML Exploit", "Runtime Context", "Primary Operational Limitation"]
        for c_idx, h in enumerate(headers):
            style_table_cell(
                tbl.cell(0, c_idx), h, font_size=9.5, bold=True, color=C_WHITE,
                bg_color=C_NAVY, align=PP_ALIGN.CENTER if c_idx in [1, 2, 3] else PP_ALIGN.LEFT
            )

        rows_data = [
            ("CVSS v3.1 (FIRST, 2019)", "No", "No", "Optional", "Static theoretical impact; context-blind defaults."),
            ("FIRST EPSS (Jacobs, 2021)", "No", "Yes", "No", "Requires known CVE; cannot score live DAST alerts."),
            ("OWASP ZAP Base (2024)", "Yes", "No", "No", "Static heuristics; lacks empirical threat intelligence."),
            ("Jacobs et al. (2021, 2023)", "No", "Yes", "No", "Historical CVE models; ignores runtime app topology."),
            ("CISA SSVC (2024)", "No", "Qualitative", "Yes (Trees)", "Manual decision trees; no quantitative DAST score."),
            ("CAQ-WSRA (This Work)", "Yes", "Yes", "Yes (7-Tier AHP)", "Unifies DAST, 2-Stage ML, Cohort Proxies & AHP.")
        ]
        for r_idx, row in enumerate(rows_data, start=1):
            is_ours = (r_idx == 6)
            bg = C_HILITE_ROW if is_ours else (C_ALT_ROW if r_idx % 2 == 1 else C_WHITE)
            fg = C_MAROON if is_ours else C_SLATE
            for c_idx, val in enumerate(row):
                style_table_cell(
                    tbl.cell(r_idx, c_idx), val, font_size=9.0, bold=is_ours, color=fg,
                    bg_color=bg, align=PP_ALIGN.CENTER if c_idx in [1, 2, 3] else PP_ALIGN.LEFT
                )

    # =========================================================================
    # SLIDE 4: PROBLEM STATEMENT AND OBJECTIVES
    # =========================================================================
    s4 = prs.slides[3]

    s4_ps = find_shape_by_text(s4, "Describe the problem or need")
    if s4_ps:
        tf = configure_box(s4_ps, 0.94, 1.98, 6.85, 1.45)
        add_para(tf, "Static scanner formula **R_{static} = f(Alert, Conf)** ignores exposure (E) and data sensitivity (D).", font_size=10, space_after=4, bullet=True)
        add_para(tf, "DAST alerts lack CVE IDs, preventing direct lookup in CISA KEV or EPSS threat feeds.", font_size=10, space_after=4, bullet=True)
        add_para(tf, "Training ML on 0.33% weaponization prevalence causes severe probability distortion (Brier > 0.12).", font_size=10, space_after=0, bullet=True)

    s4_aim = find_shape_by_text(s4, "State the main aim of the work")
    if s4_aim:
        tf = configure_box(s4_aim, 8.54, 1.98, 3.75, 1.45)
        add_para(tf, "Develop a continuous, strictly monotonic risk scoring engine:", font_size=9.8, space_after=4, bullet=False)
        add_para(tf, "**CRS : A × E_{T} × K → [0.0, 100.0]**", font_size=10.5, space_after=4, bullet=False, color=C_MAROON, align=PP_ALIGN.CENTER)
        add_para(tf, "Converts raw scanner alerts into auditable, context-aware fix priorities.", font_size=9.8, space_after=0, bullet=False)

    s4_obj = find_shape_by_text(s4, "List the key objectives")
    if s4_obj:
        tf = configure_box(s4_obj, 0.94, 4.30, 6.85, 1.75)
        add_para(tf, "1. Train a high-recall Stage 1 ML model (27,282 CVEs) and calibrate via 5-fold OOF.", font_size=10, space_after=4, bullet=False, hanging_numbered=True)
        add_para(tf, "2. Bridge DAST alerts to historical CVE cohorts (N ≥ 10) via hierarchical fallback.", font_size=10, space_after=4, bullet=False, hanging_numbered=True)
        add_para(tf, "3. Extract 7 runtime context tiers grounded in NIST, PCI-DSS v4.0, and GDPR.", font_size=10, space_after=4, bullet=False, hanging_numbered=True)
        add_para(tf, "4. Compute Saaty AHP weights (CR < 0.10) and validate across real-world targets.", font_size=10, space_after=0, bullet=False, hanging_numbered=True)

    s4_scope = find_shape_by_text(s4, "Indicate the intended scope")
    if s4_scope:
        tf = configure_box(s4_scope, 8.54, 4.30, 3.75, 1.75)
        add_para(tf, "**In Scope:** Passive DAST crawling, CWE/OWASP mapping, calibrated ML, AHP context scoring, uncertainty bounds, HTML report.", font_size=9.5, space_after=5, bullet=True)
        add_para(tf, "**Out of Scope:** Active exploitation, state-changing POST requests, brute-force testing, or Denial-of-Service attacks.", font_size=9.5, space_after=0, bullet=True)

    # =========================================================================
    # SLIDE 5: PROPOSED METHODOLOGY
    # =========================================================================
    s5 = prs.slides[4]
    s5_sub = find_shape_by_text(s5, "Present the proposed methodology through a flowchart")
    if s5_sub:
        tf = configure_box(s5_sub, 0.71, 1.28, 11.90, 0.35)
        set_text(tf, "End-to-end pipeline unifying headless DAST crawling, two-stage ML calibration, and AHP environmental context.", font_size=10.5, color=C_MUTED)

    # Flowchart card header: update TextBox 10, remove TextBox 11 placeholder
    s5_flow_header = find_shape_by_text(s5, "Methodology Flowchart / Workfl")
    if s5_flow_header:
        s5_flow_header.left = Inches(1.04)
        s5_flow_header.top = Inches(1.92)
        s5_flow_header.width = Inches(7.20)
        s5_flow_header.height = Inches(0.32)
        set_text(s5_flow_header.text_frame, "Methodology Flowchart / System Architecture", font_size=13.5, bold=True, color=C_NAVY)

    s5_flow_placeholder = find_shape_by_text(s5, "Present the project methodology flowchart")
    if s5_flow_placeholder:
        remove_shape(s5_flow_placeholder)

    # Flowchart picture inside left card (0.82, 1.85, 7.65 x 4.88 -> bottom 6.73)
    img_path = Path("figures/caq_methodology_flowchart.png")
    if img_path.exists():
        # ratio 1.6818 -> width 6.90, height 4.10; top 2.32 -> bottom 6.42
        s5.shapes.add_picture(str(img_path), Inches(1.18), Inches(2.32), width=Inches(6.90))

    s5_app_title = find_shape_by_text(s5, "Approach and Techniques")
    if s5_app_title:
        s5_app_title.left = Inches(8.94)
        s5_app_title.top = Inches(1.92)
        s5_app_title.width = Inches(3.38)
        s5_app_title.height = Inches(0.32)
        set_text(s5_app_title.text_frame, "Approach and Techniques", font_size=13.5, bold=True, color=C_NAVY)

    s5_app = find_shape_by_text(s5, "Briefly explain the approach adopted")
    if s5_app:
        tf = configure_box(s5_app, 8.94, 2.32, 3.38, 4.25)
        add_para(tf, "1. Headless Crawl: Dockerized OWASP ZAP spider with unlimited crawl time (-m 0).", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "2. Ingestion & Mapping: Deduplicates alerts by plugin ID; maps to CWE & OWASP Top 10:2025.", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "3. Stream A (ML & Cohorts): Matches CWE/OWASP cohorts (N ≥ 10) to compute calibrated z_{base}.", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "4. Stream B (Context & AHP): Extracts 7 runtime tiers from URLs/forms; weights via Saaty AHP.", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "5. Synthesis: Combines streams into CRS ∈ [0, 100] with uncertainty bounds.", font_size=9.8, space_after=0, bullet=False, hanging_numbered=True)

    # =========================================================================
    # SLIDE 6: PROPOSED METHODOLOGY (CONTINUED)
    # =========================================================================
    s6 = prs.slides[5]

    s6_c1 = find_shape_by_text(s6, "Hardware and Software Used")
    if s6_c1:
        tf = configure_box(s6_c1, 1.00, 2.02, 5.20, 1.95)
        add_para(tf, "**Hardware:** AMD Ryzen 7 / Core i7 (8C/16T), 16 GB DDR4 RAM, 512 GB NVMe SSD.", font_size=9.8, space_after=5, bullet=True)
        add_para(tf, "**Runtime:** Windows 11 / WSL2 Linux, Docker Engine 25.0, Python 3.11.9.", font_size=9.8, space_after=5, bullet=True)
        add_para(tf, "**Scanner:** Headless OWASP ZAP container (ghcr.io/zaproxy/zaproxy:stable).", font_size=9.8, space_after=5, bullet=True)
        add_para(tf, "**ML Stack:** Scikit-Learn 1.9.1, Pandas 3.0.6, NumPy 2.5.3, SciPy 1.18.1.", font_size=9.8, space_after=0, bullet=True)

    s6_c2 = find_shape_by_text(s6, "Highlight the key contribution")
    if s6_c2:
        tf = configure_box(s6_c2, 1.00, 4.82, 5.20, 1.55)
        add_para(tf, "**Option 2 Cohort Fallback:** Exact (CWE, OWASP) → CWE → OWASP → Unscored if N < 10.", font_size=9.8, space_after=4, bullet=True)
        add_para(tf, "**Zero-Leakage Calibration:** 5-fold OOF calibrator eliminates optimistic probability bias.", font_size=9.8, space_after=4, bullet=True)
        add_para(tf, "**Proven Monotonicity:** ∂CRS/∂x_{k} > 0 for all 7 context factors prevents rank inversions.", font_size=9.8, space_after=0, bullet=True)

    s6_title_r = find_shape_by_text(s6, "Algorithm / Pseudocode")
    if s6_title_r:
        s6_title_r.left = Inches(7.15)
        s6_title_r.top = Inches(1.72)
        s6_title_r.width = Inches(5.20)
        s6_title_r.height = Inches(0.34)
        set_text(s6_title_r.text_frame, "Mathematical Formulation & Scoring Engine", font_size=13.5, bold=True, color=C_MAROON)

    s6_c3 = find_shape_by_text(s6, "Present the relevant algorithm or pseudocode")
    if s6_c3:
        tf = configure_box(s6_c3, 7.15, 2.12, 5.20, 4.20)
        add_para(tf, "**1. Stage 2 Empirical Base Logit:**", font_size=10.2, space_after=2, bullet=False)
        add_para(tf, "z_{base} = −7.5474 + 2.0219 · M_{proxy} + 1.5934 · C_{norm,proxy}", font_size=9.8, space_after=2, bullet=False, indent_level=1, color=C_MAROON)
        add_para(tf, "(Intercept β_{0} = −7.5474 reflects the 0.33% NVD weaponization base rate)", font_size=8.8, space_after=6, bullet=False, indent_level=1, color=C_MUTED)

        add_para(tf, "**2. AHP Weighted Context Sum:**", font_size=10.2, space_after=2, bullet=False)
        add_para(tf, "S_{context} = Σ w_{j} x_{j}   (j = 1..7,  Σ w_{j} = 1.0,  CR = 0.0112 < 0.10)", font_size=9.8, space_after=6, bullet=False, indent_level=1, color=C_MAROON)

        add_para(tf, "**3. Final Contextual Risk Score (CRS):**", font_size=10.2, space_after=2, bullet=False)
        add_para(tf, "z_{score} = z_{base} + λ · S_{context}   (scaling factor λ = 1.0)", font_size=9.8, space_after=2, bullet=False, indent_level=1)
        add_para(tf, "CRS = 100 · σ(z_{score}) = 100 / (1 + exp(−z_{score}))", font_size=9.8, space_after=6, bullet=False, indent_level=1, color=C_MAROON)

        add_para(tf, "**4. Uncertainty Bounds (Unassigned Evidence):**", font_size=10.2, space_after=2, bullet=False)
        add_para(tf, "CRS_{low} = 100 · σ(z_{base} + λ · S_{context}^{min}),   CRS_{high} = 100 · σ(z_{base} + λ · S_{context}^{max})", font_size=9.2, space_after=2, bullet=False, indent_level=1)
        add_para(tf, "(Clamps unobserved parameters across [0.00, 1.00] to show score range)", font_size=8.8, space_after=0, bullet=False, indent_level=1, color=C_MUTED)

    # =========================================================================
    # SLIDE 7: RESULTS AND OBSERVATIONS (TWO-STAGE ML)
    # =========================================================================
    s7 = prs.slides[6]
    remove_shape(find_shape_by_text(s7, "Insert relevant table, figure"))
    for sh in list(s7.shapes):
        if sh.name == "Rounded Rectangle 10":
            remove_shape(sh)

    s7_title = find_shape_by_text(s7, "Results and Observations")
    if s7_title:
        set_text(s7_title.text_frame, "Results and Observations: Two-Stage ML Pipeline", font_size=24, bold=True, color=C_NAVY)

    s7_sub = find_shape_by_text(s7, "Present the results and observations")
    if s7_sub:
        tf = configure_box(s7_sub, 0.95, 1.65, 11.40, 0.35)
        set_text(tf, "Stage 1 exploitability classifier and Stage 2 probability calibrator evaluated on held-out test split (N = 5,457, 18 positives).", font_size=10.5, color=C_MUTED)

    # Table 6.1: Stage 1 ML
    tb1_shape = s7.shapes.add_table(3, 9, Inches(0.95), Inches(2.05), Inches(11.40), Inches(1.10))
    tbl1 = tb1_shape.table
    tbl1.columns[0].width = Inches(3.40)
    for c in range(1, 9):
        tbl1.columns[c].width = Inches(1.00)

    h1 = ["Stage 1 Model Architecture", "ROC-AUC", "PR-AUC", "Recall", "Precision", "TP", "FP", "FN", "TN"]
    for c_idx, h in enumerate(h1):
        style_table_cell(tbl1.cell(0, c_idx), h, font_size=9.0, bold=True, color=C_WHITE, bg_color=C_NAVY, align=PP_ALIGN.CENTER if c_idx > 0 else PP_ALIGN.LEFT)

    d1 = [
        ("Logistic Regression (Balanced, C=1.0)", "0.8862", "0.0348", "88.89%", "0.0179", "16", "880", "2", "4,559"),
        ("Random Forest Classifier", "0.8101", "0.0194", "44.44%", "0.0219", "8", "358", "10", "5,081")
    ]
    for r_idx, row in enumerate(d1, start=1):
        is_best = (r_idx == 1)
        for c_idx, val in enumerate(row):
            style_table_cell(tbl1.cell(r_idx, c_idx), val, font_size=9.0, bold=is_best, color=(C_MAROON if is_best else C_SLATE), bg_color=(C_HILITE_ROW if is_best else C_WHITE), align=PP_ALIGN.CENTER if c_idx > 0 else PP_ALIGN.LEFT)

    # Table 6.2: Stage 2 Calibrator
    tb2_shape = s7.shapes.add_table(4, 7, Inches(0.95), Inches(3.28), Inches(11.40), Inches(1.40))
    tbl2 = tb2_shape.table
    tbl2.columns[0].width = Inches(3.00)
    tbl2.columns[1].width = Inches(1.10)
    tbl2.columns[2].width = Inches(1.50)
    tbl2.columns[3].width = Inches(1.50)
    tbl2.columns[4].width = Inches(1.50)
    tbl2.columns[5].width = Inches(1.40)
    tbl2.columns[6].width = Inches(1.40)

    h2 = ["Stage 2 Calibrator Candidate", "PR-AUC", "Recall @ Top 1%", "Recall @ Top 5%", "Recall @ Top 10%", "Brier Score", "Brier Skill (BSS)"]
    for c_idx, h in enumerate(h2):
        style_table_cell(tbl2.cell(0, c_idx), h, font_size=9.0, bold=True, color=C_WHITE, bg_color=C_NAVY, align=PP_ALIGN.CENTER if c_idx > 0 else PP_ALIGN.LEFT)

    d2 = [
        ("Raw ML (Uncalibrated Stage 1)", "0.0348", "16.67% (3/18)", "33.33% (6/18)", "66.67% (12/18)", "0.123927", "−3669.5%"),
        ("Candidate A: ML Only Calibrator", "0.0348", "16.67% (3/18)", "33.33% (6/18)", "66.67% (12/18)", "0.003253", "+1.06%"),
        ("Candidate B: ML + CVSS Severity", "0.0399", "16.67% (3/18)", "50.00% (9/18)", "72.22% (13/18)", "0.003249", "+1.18%")
    ]
    for r_idx, row in enumerate(d2, start=1):
        is_best = (r_idx == 3)
        bg = C_HILITE_ROW if is_best else (C_ALT_ROW if r_idx == 1 else C_WHITE)
        for c_idx, val in enumerate(row):
            style_table_cell(tbl2.cell(r_idx, c_idx), val, font_size=9.0, bold=is_best, color=(C_MAROON if is_best else C_SLATE), bg_color=bg, align=PP_ALIGN.CENTER if c_idx > 0 else PP_ALIGN.LEFT)

    # Takeaways box safely inside card bottom
    tb_box = s7.shapes.add_textbox(Inches(0.95), Inches(4.82), Inches(11.40), Inches(1.45))
    tf7 = configure_box(tb_box, 0.95, 4.82, 11.40, 1.45)
    add_para(tf7, "**Stage 1 Recall:** Captures **88.89%** of weaponized CVEs (16/18) with ROC-AUC = 0.8862 (95% CI: [0.7872, 0.9526]).", font_size=10, space_after=4, bullet=True)
    add_para(tf7, "**97.4% Calibration Improvement:** Candidate B cuts Brier error from 0.1239 to 0.00325, achieving positive skill (BSS = +1.18%).", font_size=10, space_after=4, bullet=True)
    add_para(tf7, "**Triage Efficiency:** Top 5% exploit capture jumps from 33.33% to **50.00%**, and Top 10% reaches **72.22%** (13/18 exploits).", font_size=10, space_after=0, bullet=True)

    # =========================================================================
    # SLIDE 8: RESULTS AND OBSERVATIONS (AHP & ROBUSTNESS)
    # =========================================================================
    s8 = prs.slides[7]
    remove_shape(find_shape_by_text(s8, "Insert additional table, figure"))
    for sh in list(s8.shapes):
        if sh.name == "Rounded Rectangle 10":
            remove_shape(sh)

    s8_title = find_shape_by_text(s8, "Results and Observations (Continued)")
    if s8_title:
        set_text(s8_title.text_frame, "Results and Observations: AHP Weighting & Robustness", font_size=24, bold=True, color=C_NAVY)

    s8_sub = find_shape_by_text(s8, "Use this slide for any additional results")
    if s8_sub:
        tf = configure_box(s8_sub, 0.95, 1.65, 11.40, 0.35)
        set_text(tf, "Saaty 7×7 AHP priority weights, consistency verification, sensitivity perturbations, and temporal validation.", font_size=10.5, color=C_MUTED)

    ahp_img = Path("figures/ahp_weights_bar.png")
    if ahp_img.exists():
        s8.shapes.add_picture(str(ahp_img), Inches(0.95), Inches(2.40), width=Inches(5.50))

    s8_right = s8.shapes.add_textbox(Inches(6.70), Inches(2.10), Inches(5.65), Inches(4.25))
    tf8 = configure_box(s8_right, 6.70, 2.10, 5.65, 4.25)
    add_para(tf8, "**1. Saaty AHP Consistency Check**", font_size=10.5, space_after=2, bullet=False)
    add_para(tf8, "Principal eigenvalue λ_{max} = 7.0888, Consistency Index CI = 0.0148.", font_size=9.5, space_after=2, bullet=True)
    add_para(tf8, "Consistency Ratio **CR = 0.0112 < 0.10** (Verified Pass, no cyclic bias).", font_size=9.5, space_after=7, bullet=True, color=C_MAROON)

    add_para(tf8, "**2. Sensitivity & Perturbation Stability**", font_size=10.5, space_after=2, bullet=False)
    add_para(tf8, "Varying λ ∈ [0.5, 2.0] preserves Spearman rank correlation **ρ ≥ 0.9989**.", font_size=9.5, space_after=2, bullet=True)
    add_para(tf8, "Adding ±20% noise to each AHP weight preserves **ρ ≥ 0.9989**.", font_size=9.5, space_after=2, bullet=True)
    add_para(tf8, "The #1 ranked vulnerability remains unchanged across all tests.", font_size=9.5, space_after=7, bullet=True)

    add_para(tf8, "**3. Forward-in-Time Temporal Validation**", font_size=10.5, space_after=2, bullet=False)
    add_para(tf8, "Trained on Jan–Oct 2025 (22,160 CVEs); tested on Nov–Dec 2025 (5,122 CVEs, 13 exploits).", font_size=9.5, space_after=2, bullet=True)
    add_para(tf8, "Achieved **ROC-AUC = 0.8469**, PR-AUC = 0.0380, and **76.92% recall** (10/13 future exploits).", font_size=9.5, space_after=0, bullet=True)

    # =========================================================================
    # SLIDE 9: RESULTS AND OBSERVATIONS (REAL-WORLD TARGETS)
    # =========================================================================
    s9 = prs.slides[8]
    remove_shape(find_shape_by_text(s9, "Insert additional table, figure"))
    for sh in list(s9.shapes):
        if sh.name == "Rounded Rectangle 10":
            remove_shape(sh)

    s9_title = find_shape_by_text(s9, "Results and Observations (Continued)")
    if s9_title:
        set_text(s9_title.text_frame, "Results and Observations: Real-World Scans & Key Findings", font_size=24, bold=True, color=C_NAVY)

    s9_sub = find_shape_by_text(s9, "Use this slide for any additional results")
    if s9_sub:
        tf = configure_box(s9_sub, 0.95, 1.65, 11.40, 0.35)
        set_text(tf, "Empirical evaluation across Amazon India (public e-commerce), Shree Nakshatralok (cloud portal), and OWASP Juice Shop.", font_size=10.5, color=C_MUTED)

    targ_img = Path("figures/target_crs_comparison.png")
    if targ_img.exists():
        s9.shapes.add_picture(str(targ_img), Inches(0.95), Inches(2.40), width=Inches(5.50))

    s9_right = s9.shapes.add_textbox(Inches(6.70), Inches(2.10), Inches(5.65), Inches(4.25))
    tf9 = configure_box(s9_right, 6.70, 2.10, 5.65, 4.25)
    add_para(tf9, "**1. Cross-Target Scan Summary**", font_size=10.5, space_after=2, bullet=False)
    add_para(tf9, "**Juice Shop (Docker):** 51 endpoints, 14 alert types, 6 scored findings.", font_size=9.5, space_after=2, bullet=True)
    add_para(tf9, "**Amazon.in (E-Commerce):** 65 endpoints, 39 alert types (179 inst.), 23 scored.", font_size=9.5, space_after=2, bullet=True)
    add_para(tf9, "**Nakshatralok (Cloud):** 25 endpoints, 15 alert types, 8 scored findings.", font_size=9.5, space_after=7, bullet=True)

    add_para(tf9, "**2. Contextual Differentiation (CSP Header Not Set)**", font_size=10.5, space_after=2, bullet=False)
    add_para(tf9, "Standard ZAP gives 'Medium' everywhere; CAQ-WSRA scales risk from **0.7121** (Docker) → **0.7279** (Amazon) → **0.7524** (Cloud Admin).", font_size=9.5, space_after=7, bullet=True)

    add_para(tf9, "**3. Supply-Chain Reprioritization on Amazon.in**", font_size=10.5, space_after=2, bullet=False)
    add_para(tf9, "**Cross-Domain JS Inclusion (CWE-829)** ranked **#1 (CRS = 1.1618)** over passive missing headers (CRS ≈ 0.72) due to script injection risk.", font_size=9.5, space_after=7, bullet=True)

    add_para(tf9, "**4. Automated Audit Suite:** 29/29 boundary and overflow checks passed (100%).", font_size=10, space_after=0, bullet=True)

    # =========================================================================
    # SLIDE 10: CONCLUSION AND FUTURE SCOPE
    # =========================================================================
    s10 = prs.slides[9]

    s10_conc = find_shape_by_text(s10, "Summarise the work and its key outcomes")
    if s10_conc:
        tf = configure_box(s10_conc, 0.94, 2.05, 5.35, 4.15)
        add_para(tf, "**Key Project Outcomes**", font_size=11, bold=True, color=C_NAVY, space_after=4, bullet=False)
        add_para(tf, "Replaced static DAST severity with continuous, auditable risk scoring grounded in NIST, PCI-DSS, and GDPR.", font_size=9.6, space_after=4, bullet=True)
        add_para(tf, "Bridged the scanner-to-CVE gap using Option 2 cohort fallback policy (N ≥ 10 CVEs).", font_size=9.6, space_after=4, bullet=True)
        add_para(tf, "Reduced ML probability error by 97.4% (BSS = +1.18%) while preserving 88.89% exploit recall.", font_size=9.6, space_after=4, bullet=True)
        add_para(tf, "Formally verified AHP consistency (CR = 0.0112) and strict positive monotonicity.", font_size=9.6, space_after=8, bullet=True)

        add_para(tf, "**Honest Limitations**", font_size=11, bold=True, color=C_NAVY, space_after=4, bullet=False)
        add_para(tf, "Small number of test KEV positives (18 CVEs) widens bootstrap confidence intervals.", font_size=9.6, space_after=3, bullet=True)
        add_para(tf, "Headless crawling behind multi-factor authentication (MFA) requires pre-recorded authentication scripts.", font_size=9.6, space_after=0, bullet=True)

    s10_fut = find_shape_by_text(s10, "Mention possible improvements")
    if s10_fut:
        tf = configure_box(s10_fut, 7.00, 2.05, 5.35, 4.15)
        add_para(tf, "**Planned Extensions**", font_size=11, bold=True, color=C_NAVY, space_after=6, bullet=False)
        add_para(tf, "1. Crawl Depth Benchmarking: Quantify trade-offs across spider limits (-m 1 vs -m 10 vs -m 0) on enterprise apps.", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "2. RL-Guided SPA Crawling: Train reinforcement learning agents to navigate complex client-side JavaScript workflows.", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "3. Live Threat Feeds: Stream daily updates from FIRST EPSS and CISA KEV instead of static offline snapshots.", font_size=9.8, space_after=6, bullet=False, hanging_numbered=True)
        add_para(tf, "4. Hybrid DAST–SAST Link: Correlate runtime DAST alerts with static code analysis to confirm AST reachability.", font_size=9.8, space_after=0, bullet=False, hanging_numbered=True)

    # =========================================================================
    # SLIDE 11: REFERENCES / BIBLIOGRAPHY
    # =========================================================================
    s11 = prs.slides[10]
    s11_title = find_shape_by_text(s11, "Reference / Bibliography")
    if s11_title:
        set_text(s11_title.text_frame, "References (APA 7th Edition)", font_size=24, bold=True, color=C_NAVY)

    s11_body = find_shape_by_text(s11, "List all sources referred to")
    if s11_body:
        # Two clean columns inside card (0.72, 1.55, 11.84 x 4.75) -> bottom 6.30
        col1_tf = configure_box(s11_body, 0.94, 2.00, 5.50, 4.20)
        refs_col1 = [
            "[1] Allodi, L., & Massacci, F. (2014). Comparing vulnerability severity and exploits using case-control studies. ACM TISSEC, 17(1), 1–20.",
            "[2] Bau, J., Bursztein, E., Gupta, D., & Mitchell, J. (2010). State of the art: Automated black-box web vulnerability testing. IEEE S&P, 332–345.",
            "[3] Bozorgi, M., Saul, L. K., Savage, S., & Voelker, G. M. (2010). Beyond heuristics: Learning to classify vulnerabilities. ACM SIGKDD, 105–114.",
            "[4] Cybersecurity and Infrastructure Security Agency (CISA). (2021). Known Exploited Vulnerabilities (KEV) Catalog. U.S. DHS.",
            "[5] Cybersecurity and Infrastructure Security Agency (CISA). (2024). Stakeholder-Specific Vulnerability Categorization (SSVC) v2.1.",
            "[6] FIRST.org. (2019/2023). Common Vulnerability Scoring System (CVSS v3.1 / v4.0 Specification)."
        ]
        for ref in refs_col1:
            add_para(col1_tf, ref, font_size=9.0, space_after=5, bullet=False, line_spacing=1.10)

        # Column 2
        col2_box = s11.shapes.add_textbox(Inches(6.78), Inches(2.00), Inches(5.50), Inches(4.20))
        col2_tf = configure_box(col2_box, 6.78, 2.00, 5.50, 4.20)
        refs_col2 = [
            "[7] Jacobs, J., Romanosky, S., Edwards, B., & Roytman, M. (2021/2023). Exploit Prediction Scoring System (EPSS). ACM DTRAP, 2(4), 1–17.",
            "[8] Kuhn, R., Yaga, D., & Voas, J. (2022). Rethinking vulnerability scoring: The limits of CVSS. IEEE Computer, 55(4), 88–93.",
            "[9] Open Web Application Security Project (OWASP). (2024/2025). Zed Attack Proxy (ZAP) & OWASP Top 10 Risks.",
            "[10] Saaty, T. L. (1980). The Analytic Hierarchy Process: Planning, Priority Setting, Resource Allocation. McGraw-Hill.",
            "[11] Spring, J. M., Hatleback, E., Householder, A. D., Manion, A., & Shick, D. (2021). Time to change the CVSS? IEEE Security & Privacy, 19(2), 74–82."
        ]
        for ref in refs_col2:
            add_para(col2_tf, ref, font_size=9.0, space_after=5, bullet=False, line_spacing=1.10)

    prs.save(OUTPUT_PATH)
    print(f"Saved cleaned presentation to {OUTPUT_PATH}")

    try:
        main_path = Path("docs/CAQ_WSRA_Minor_Project_Presentation.pptx")
        prs.save(main_path)
        print(f"Also saved directly to {main_path}")
    except PermissionError:
        print("Note: docs/CAQ_WSRA_Minor_Project_Presentation.pptx is open in PowerPoint. Saved to _Final.pptx.")


if __name__ == "__main__":
    build_full_presentation()
