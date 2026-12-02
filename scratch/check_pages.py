import pypdf

reader = pypdf.PdfReader("docs/Minor_Project_Report_ARP455.pdf")
print(f"Total pages: {len(reader.pages)}")
for i, page in enumerate(reader.pages[:10]):
    text = page.extract_text() or ""
    first_line = text.split("\n")[0] if text else "EMPTY"
    print(f"Page {i+1}: {first_line[:60]}")
