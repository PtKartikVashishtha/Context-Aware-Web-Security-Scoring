"""
Fill the Detection Confidence contextual parameter from ZAP's native confidence.

Run from the CAQ-WSRA project root (VS Code terminal):
    python scripts/fill_zap_detection_confidence.py

Input:
    data/processed/crs/zap_context_annotation_template.csv

Output:
    data/processed/crs/zap_context_annotation_confidence_filled.csv

This updates only detection-confidence-related fields. All other contextual
parameters remain blank/PENDING; no values are invented for them.
"""

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT_FILE = ROOT / "data" / "processed" / "crs" / "zap_context_annotation_template.csv"
OUTPUT_FILE = ROOT / "data" / "processed" / "crs" / "zap_context_annotation_confidence_filled.csv"

CONFIDENCE_MAP = {
    "high": ("High", 0.75),
    "medium": ("Medium", 0.50),
    "low": ("Low", 0.25),
}


def main() -> None:
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input CSV not found:\n{INPUT_FILE}\n"
            "Check that the template exists in data/processed/crs/."
        )

    with INPUT_FILE.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)

        if not reader.fieldnames:
            raise ValueError("The input CSV has no header row.")

        required_columns = {
            "confidence",
            "detection_confidence",
            "detection_confidence_score",
            "annotation_source",
            "annotation_notes",
            "context_annotation_status",
        }
        missing = sorted(required_columns - set(reader.fieldnames))
        if missing:
            raise ValueError(
                "The input CSV is missing expected columns: "
                + ", ".join(missing)
            )

        rows = list(reader)
        fieldnames = list(reader.fieldnames)

    counts = {"High": 0, "Medium": 0, "Low": 0, "Unmapped": 0}

    for row in rows:
        raw_confidence = (row.get("confidence") or "").strip().lower()
        mapped = CONFIDENCE_MAP.get(raw_confidence)

        if mapped is None:
            counts["Unmapped"] += 1
            # Leave values blank rather than guessing.
            row["detection_confidence"] = ""
            row["detection_confidence_score"] = ""
            row["annotation_source"] = "ZAP confidence unavailable/unrecognised"
            row["annotation_notes"] = (
                "Detection confidence could not be mapped from the ZAP export. "
                "Other contextual fields remain pending."
            )
            row["context_annotation_status"] = "PENDING_MISSING_ZAP_CONFIDENCE"
            continue

        label, score = mapped
        counts[label] += 1

        row["detection_confidence"] = label
        row["detection_confidence_score"] = f"{score:.2f}"
        row["annotation_source"] = "Automated mapping from ZAP native confidence"
        row["annotation_notes"] = (
            "Mapped from ZAP native confidence using the project scoring rubric; "
            "not independently/manual verified. Other contextual fields remain pending."
        )
        row["context_annotation_status"] = "PARTIAL_CONFIDENCE_ONLY"

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8-sig", newline="") as destination:
        writer = csv.DictWriter(destination, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    mapped_total = counts["High"] + counts["Medium"] + counts["Low"]

    print("\n=== ZAP DETECTION CONFIDENCE MAPPING ===")
    print(f"Input rows:       {len(rows)}")
    print(f"High (0.75):      {counts['High']}")
    print(f"Medium (0.50):    {counts['Medium']}")
    print(f"Low (0.25):       {counts['Low']}")
    print(f"Unmapped:         {counts['Unmapped']}")
    print(f"Mapped total:     {mapped_total}")
    print(f"\nOutput written to:\n{OUTPUT_FILE}")

    if counts["Unmapped"]:
        print(
            "\nNote: rows without a recognised ZAP confidence were left blank; "
            "no score was fabricated."
        )

    print(
        "\nAll other contextual fields were preserved and remain unfilled. "
        "This is a partial annotation file, not the final CRS dataset."
    )


if __name__ == "__main__":
    main()
