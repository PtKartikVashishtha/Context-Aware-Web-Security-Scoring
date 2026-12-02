from pptx import Presentation
from pathlib import Path

prs = Presentation("docs/CAQ_WSRA_Minor_Project_Presentation.pptx")

for i, slide in enumerate(prs.slides):
    print(f"\n--- Slide {i+1} ---")
    shapes_info = []
    for s in slide.shapes:
        t = ""
        if s.has_text_frame and s.text_frame.text.strip():
            t = s.text_frame.text.strip().replace("\n", " ")[:40]
        elif s.has_table:
            t = f"TABLE ({len(s.table.rows)}x{len(s.table.columns)})"
        elif s.shape_type == 13:
            t = "PICTURE"
        if t:
            shapes_info.append((s.left/914400, s.top/914400, s.width/914400, s.height/914400, t))
            print(f"  pos=({s.left/914400:5.2f}, {s.top/914400:5.2f}) size=({s.width/914400:5.2f} x {s.height/914400:5.2f}) content: {t}")
