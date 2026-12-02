import matplotlib.pyplot as plt
import matplotlib.patches as patches

fig, ax = plt.subplots(figsize=(7.4, 4.4), dpi=300)
fig.patch.set_facecolor('#FFFFFF')
ax.set_facecolor('#FFFFFF')
ax.set_xlim(0, 10)
ax.set_ylim(0, 10)
ax.axis('off')

# Style definitions
font_family = 'serif'
c_navy = '#0F1E3C'
c_blue = '#184C78'
c_card_blue = '#F0F5FC'
c_border_blue = '#93C5FD'
c_green = '#107E4A'
c_card_green = '#F0FDF4'
c_border_green = '#86EFAC'
c_purple = '#4F46E5'
c_card_purple = '#F5F3FF'
c_border_purple = '#C4B5FD'
c_orange = '#D97706'
c_card_orange = '#FFF7ED'
c_border_orange = '#FDBA74'
c_gray = '#1E293B'
c_card_gray = '#F8FAFC'
c_border_gray = '#CBD5E1'

def add_box(ax, xy, w, h, title, subtitle, c_border, c_fill, c_text):
    rect = patches.FancyBboxPatch(
        xy, w, h, boxstyle="round,pad=0.08,rounding_size=0.15",
        edgecolor=c_border, facecolor=c_fill, linewidth=1.2, zorder=2
    )
    ax.add_patch(rect)
    cx = xy[0] + w / 2.0
    cy = xy[1] + h / 2.0
    if subtitle:
        ax.text(cx, cy + 0.16, title, ha='center', va='center', fontsize=8.5,
                fontweight='bold', fontfamily=font_family, color=c_text, zorder=3)
        ax.text(cx, cy - 0.20, subtitle, ha='center', va='center', fontsize=7.0,
                fontfamily=font_family, color='#475569', zorder=3)
    else:
        ax.text(cx, cy, title, ha='center', va='center', fontsize=8.5,
                fontweight='bold', fontfamily=font_family, color=c_text, zorder=3)

def add_arrow(ax, p1, p2, label=None):
    ax.annotate('', xy=p2, xytext=p1,
                arrowprops=dict(arrowstyle="->", color='#334155', lw=1.2, shrinkA=2, shrinkB=2),
                zorder=1)
    if label:
        mx = (p1[0] + p2[0]) / 2.0
        my = (p1[1] + p2[1]) / 2.0
        ax.text(mx, my + 0.12, label, ha='center', va='bottom', fontsize=6.5,
                fontfamily=font_family, color='#1E293B', fontweight='bold', zorder=4)

# Row 1: Target -> Crawl -> Alert Ingestion
add_box(ax, (0.4, 8.5), 2.8, 1.1, "1. Target Web Application", "Public FQDN or Docker container", c_border_gray, c_card_gray, c_gray)
add_box(ax, (3.6, 8.5), 2.8, 1.1, "2. Headless DAST Crawl", "OWASP ZAP (-m 0 unlimited time)", c_border_blue, c_card_blue, c_blue)
add_box(ax, (6.8, 8.5), 2.8, 1.1, "3. Ingestion & Grouping", "Deduplicate instances, CWE map", c_border_blue, c_card_blue, c_blue)

add_arrow(ax, (3.2, 9.05), (3.6, 9.05))
add_arrow(ax, (6.4, 9.05), (6.8, 9.05))

# Branching from 3 down to Stream A and Stream B
# Stream A (Left): Cohort Resolution -> Base Calibrator
add_box(ax, (0.4, 5.7), 4.2, 1.3, "Stream A: Cohort Proxy Engine", "Match (CWE, OWASP) cohort with N >= 10\nYields M_proxy and C_norm,proxy", c_border_purple, c_card_purple, c_purple)
add_box(ax, (0.4, 3.4), 4.2, 1.3, "Stage 2: Empirical Calibrator", "z_base = -7.5474 + 2.0219 M + 1.5934 C\nZero leakage 5-fold OOF calibrator", c_border_purple, c_card_purple, c_purple)

# Stream B (Right): Context Extraction -> AHP Weighting
add_box(ax, (5.4, 5.7), 4.2, 1.3, "Stream B: Context Extractor", "Extract 7 tiers: E, A, D, Auth, X, K, Q\nStandards grounded (NIST, PCI, GDPR)", c_border_green, c_card_green, c_green)
add_box(ax, (5.4, 3.4), 4.2, 1.3, "AHP Multi-Criteria Matrix", "7x7 Saaty pairwise matrix w_j\nCR = 0.0112 < 0.10 (Verified)", c_border_green, c_card_green, c_green)

# Arrow from Ingestion down to both streams
ax.plot([8.2, 8.2], [8.5, 7.5], color='#334155', lw=1.2)
ax.plot([2.5, 7.5], [7.5, 7.5], color='#334155', lw=1.2)
add_arrow(ax, (2.5, 7.5), (2.5, 7.0), "Grouped Findings")
add_arrow(ax, (7.5, 7.5), (7.5, 7.0), "Target Evidence")

# Arrows within streams
add_arrow(ax, (2.5, 5.7), (2.5, 4.7))
add_arrow(ax, (7.5, 5.7), (7.5, 4.7))

# Convergence to Risk Synthesis
add_box(ax, (1.5, 1.2), 7.0, 1.3, "Risk Synthesis & Uncertainty Bounds (Module 9)", "z_score = z_base + lambda * S_context   ==>   CRS = 100 * sigma(z_score)\nPoint estimate, [CRS_low, CRS_high] bounds, deterministic priority ranks", c_border_orange, c_card_orange, c_orange)

add_arrow(ax, (2.5, 3.4), (3.2, 2.5), "z_base")
add_arrow(ax, (7.5, 3.4), (6.8, 2.5), "S_context")

# Reporting
add_box(ax, (1.5, -0.05), 7.0, 0.75, "Multi-Format Reporting: Executive HTML, Bounds CSV, Evidence Logs", None, c_border_gray, c_card_gray, c_navy)
add_arrow(ax, (5.0, 1.2), (5.0, 0.7))

plt.tight_layout(pad=0.3)
plt.savefig('figures/caq_methodology_flowchart.png', dpi=300, facecolor='#FFFFFF', edgecolor='none')
plt.close()
print("Saved figures/caq_methodology_flowchart.png successfully.")
