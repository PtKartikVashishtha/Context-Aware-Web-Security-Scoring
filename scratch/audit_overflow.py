from pptx import Presentation

prs = Presentation("docs/CAQ_WSRA_Minor_Project_Presentation_Final.pptx")
for idx, slide in enumerate(prs.slides, 1):
    for s in slide.shapes:
        if s.has_text_frame:
            tf = s.text_frame
            bodyPr = tf._bodyPr
            tags = [c.tag.split("}")[-1] for c in bodyPr]
            top = s.top/914400 if s.top else 0
            h = s.height/914400 if s.height else 0
            w = s.width/914400 if s.width else 0
            txt = tf.text[:30].replace("\n", " ")
            print(f"Slide {idx} {s.name:20} ({top:.2f}, {h:.2f}, {w:.2f}) tags={tags} text={txt!r}")
