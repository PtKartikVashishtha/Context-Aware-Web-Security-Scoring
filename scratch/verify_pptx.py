from pptx import Presentation

prs = Presentation("docs/CAQ_WSRA_Minor_Project_Presentation_Final.pptx")
issues = []

ignore_names = {
    "TextBox 4", "TextBox 5", "TextBox 2",
    "Slide Number Placeholder 18", "Slide Number Placeholder 10",
    "Slide Number Placeholder 22", "Slide Number Placeholder 3",
    "Slide Number Placeholder 14", "Slide Number Placeholder 8",
    "Connector 3", "Connector 4",
}

for i, slide in enumerate(prs.slides, 1):
    for s in slide.shapes:
        if s.has_text_frame:
            txt = s.text_frame.text
            for bad in ["$", "\\ge", "_{", "^{", "**", "[PROJECT", "[Student", "Insert relevant", "Insert additional"]:
                if bad in txt:
                    issues.append(f"Slide {i} ({s.name}): found {bad!r}")
        if s.top is not None and s.height is not None:
            bot = (s.top + s.height) / 914400
            if s.name not in ignore_names and bot > 6.85:
                issues.append(f"Slide {i} ({s.name}): bottom={bot:.2f} > 6.85")

print(f"Checked {len(prs.slides)} slides. Issues found: {len(issues)}")
for iss in issues:
    print("  -", iss)
