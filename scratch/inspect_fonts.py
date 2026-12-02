from pptx import Presentation
from pathlib import Path

pptx_path = Path(r"C:\Users\ME\.gemini\antigravity\brain\1ec9a85a-e8e5-4ba0-9bcf-dbdc76b90bff\.user_uploaded\media_1795955402486_dd402b98.pptx")
prs = Presentation(pptx_path)

for i, slide in enumerate(prs.slides):
    print(f"\n==================== SLIDE {i+1} ====================")
    for j, shape in enumerate(slide.shapes):
        if shape.has_text_frame:
            for k, p in enumerate(shape.text_frame.paragraphs):
                t = p.text.strip()
                if t:
                    font_name = p.font.name if p.font else None
                    font_size = p.font.size.pt if p.font and p.font.size else None
                    font_bold = p.font.bold if p.font else None
                    print(f"  Shape {j} ('{shape.name}') P{k}: font=({font_name}, {font_size}pt, bold={font_bold}) text='{t}'")
