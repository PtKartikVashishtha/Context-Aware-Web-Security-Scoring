from pptx import Presentation
from pathlib import Path

pptx_path = Path(r"C:\Users\ME\.gemini\antigravity\brain\1ec9a85a-e8e5-4ba0-9bcf-dbdc76b90bff\.user_uploaded\media_1795955402486_dd402b98.pptx")
prs = Presentation(pptx_path)

for i, slide in enumerate(prs.slides):
    print(f"\n==================== SLIDE {i+1} ====================")
    for j, shape in enumerate(slide.shapes):
        t = ""
        if shape.has_text_frame:
            t = " // ".join([p.text.strip() for p in shape.text_frame.paragraphs if p.text.strip()])
        print(f"  Shape {j:02d}: name='{shape.name}', type={shape.shape_type}, pos=({shape.left/914400:.2f}, {shape.top/914400:.2f}), size=({shape.width/914400:.2f} x {shape.height/914400:.2f})")
        if t:
            print(f"    Text: {t[:150]}")
