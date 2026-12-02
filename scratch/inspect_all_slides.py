from pptx import Presentation

prs = Presentation("docs/CAQ_WSRA_Minor_Project_Presentation_Final.pptx")

for idx, slide in enumerate(prs.slides, 1):
    print(f"\n==================== SLIDE {idx} ====================")
    for s in slide.shapes:
        top = (s.top / 914400) if s.top else 0
        left = (s.left / 914400) if s.left else 0
        w = (s.width / 914400) if s.width else 0
        h = (s.height / 914400) if s.height else 0
        bot = top + h

        if s.has_table:
            # calculate actual row heights
            total_tbl_h = sum(row.height / 914400 for row in s.table.rows)
            print(f"[TABLE] {s.name:20}: left={left:.2f}, top={top:.2f}, w={w:.2f}, declared_h={h:.2f}, actual_h={total_tbl_h:.2f}, bot={top+total_tbl_h:.2f}")
            for r_idx, row in enumerate(s.table.rows):
                rh = row.height / 914400
                txts = [c.text.replace("\n", " ")[:15] for c in row.cells]
                print(f"    row {r_idx} (h={rh:.2f}): {txts}")
        elif s.has_text_frame:
            tf = s.text_frame
            total_len = sum(len(p.text) for p in tf.paragraphs)
            paras = len(tf.paragraphs)
            first_words = tf.text[:30].replace("\n", " ")
            print(f"[TEXT]  {s.name:20}: left={left:.2f}, top={top:.2f}, w={w:.2f}, h={h:.2f}, bot={bot:.2f} | {paras}p, {total_len}c | {first_words!r}")
        else:
            print(f"[SHAPE] {s.name:20}: left={left:.2f}, top={top:.2f}, w={w:.2f}, h={h:.2f}, bot={bot:.2f}")
