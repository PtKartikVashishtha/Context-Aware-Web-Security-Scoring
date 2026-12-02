"""
User-reviewed application-level CRS context annotation.

Run from the CAQ-WSRA project root:
    python scripts/finalize_application_context.py

The script asks for three application-level judgements:
- Exposure (must be based on verified reachability)
- Asset criticality (business importance)
- Data sensitivity (actual data stored)

It creates new output files and does not overwrite the existing review/template.
Unknown answers remain blank/null; they are never converted to zero.
"""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRS_DIR = ROOT / "data" / "processed" / "crs"

INPUT_JSON = CRS_DIR / "application_context_assessment.json"
INPUT_CSV = CRS_DIR / "zap_context_review.csv"

OUTPUT_JSON = CRS_DIR / "application_context_assessment_user_reviewed.json"
OUTPUT_CSV = CRS_DIR / "zap_context_review_application_filled.csv"

EXPOSURE_OPTIONS = {
    "local_only": ("Local-only (verified)", 0.00),
    "internal_lan": ("Internal/LAN accessible (verified)", 0.50),
    "public_internet": ("Public internet accessible (already verified)", 1.00),
    "unknown": (None, None),
}

ASSET_OPTIONS = {
    "low": ("Low", 0.25),
    "medium": ("Medium", 0.50),
    "high": ("High", 0.75),
    "critical": ("Critical", 1.00),
    "unknown": (None, None),
}

DATA_OPTIONS = {
    "public_synthetic": ("Public/synthetic/demo data only", 0.00),
    "internal": ("Internal data", 0.33),
    "confidential": ("Confidential data", 0.67),
    "highly_sensitive": ("Highly sensitive data", 1.00),
    "unknown": (None, None),
}


def ask_choice(title, prompt, options):
    valid = ", ".join(options.keys())
    print(f"\n{title}")
    print(prompt)
    print(f"Enter one of: {valid}")
    while True:
        answer = input("> ").strip().lower()
        if answer in options:
            return answer
        print(f"Invalid choice. Enter one of: {valid}")


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"CSV has no header: {path}")
        return list(reader), list(reader.fieldnames)


def main():
    if not INPUT_JSON.exists():
        raise FileNotFoundError(
            f"Missing {INPUT_JSON}. Run prepare_crs_context_assessment.py first."
        )
    if not INPUT_CSV.exists():
        raise FileNotFoundError(
            f"Missing {INPUT_CSV}. Run prepare_crs_context_assessment.py first."
        )

    print("\n=== APPLICATION-LEVEL CRS CONTEXT REVIEW ===")
    print("Only enter values you can support with evidence.")
    print("Use 'unknown' when not verified. Unknown is NOT zero.")
    print(
        "\nExposure note: your localhost test succeeded, but the phone/LAN test failed. "
        "That failure alone does not prove local-only access. Do not select "
        "local_only unless you have verified LAN and public reachability are absent."
    )

    exposure_key = ask_choice(
        "1) EXPOSURE LEVEL",
        "Choose only a reachability level you have already verified.",
        EXPOSURE_OPTIONS,
    )

    asset_key = ask_choice(
        "2) ASSET CRITICALITY",
        "How important is this Juice Shop instance to a real business/service?",
        ASSET_OPTIONS,
    )

    data_key = ask_choice(
        "3) DATA SENSITIVITY",
        "What is the most sensitive type of data actually stored in this instance?",
        DATA_OPTIONS,
    )

    with INPUT_JSON.open("r", encoding="utf-8") as f:
        profile = json.load(f)

    choices = {
        "exposure_level": (exposure_key, EXPOSURE_OPTIONS, "Reachability level selected by user; retain supporting network evidence."),
        "asset_criticality": (asset_key, ASSET_OPTIONS, "Business/service importance selected by user; confirm with application owner where possible."),
        "data_sensitivity": (data_key, DATA_OPTIONS, "Data classification selected by user; based on actual stored data, not the application's demo label."),
    }

    context = profile.setdefault("application_level_context", {})
    for field, (key, options, evidence_note) in choices.items():
        label, score = options[key]
        context[field] = {
            "value": label,
            "score": score,
            "status": (
                "USER_REVIEWED_PROVISIONAL"
                if score is not None else "PENDING_VERIFICATION"
            ),
            "evidence_required": evidence_note,
            "selected_option": key,
        }

    profile["user_reviewed_utc"] = datetime.now(timezone.utc).isoformat()
    profile["overall_status"] = (
        "PARTIALLY_REVIEWED"
        if any(choices[k][0] == "unknown" for k in choices)
        else "USER_REVIEWED_PROVISIONAL"
    )
    profile["important_rule"] = (
        "These are user-reviewed application-level values, not independently "
        "verified measurements. Retain evidence and obtain owner confirmation. "
        "Unknown values remain null and must not be scored as zero."
    )

    rows, fields = read_csv(INPUT_CSV)
    column_map = {
        "exposure_level": ("exposure_level", "exposure_score"),
        "asset_criticality": ("asset_criticality", "asset_criticality_score"),
        "data_sensitivity": ("data_sensitivity", "data_sensitivity_score"),
    }

    for row in rows:
        for field, (label_col, score_col) in column_map.items():
            key, options, _ = choices[field]
            label, score = options[key]
            row[label_col] = label or ""
            row[score_col] = "" if score is None else f"{score:.2f}"

        existing_notes = (row.get("annotation_notes") or "").strip()
        added_note = (
            "Application-level context fields copied from the user-reviewed "
            "application profile; provisional pending evidence/owner verification."
        )
        row["annotation_notes"] = (
            f"{existing_notes} {added_note}".strip()
        )
        row["context_annotation_status"] = "APPLICATION_CONTEXT_USER_REVIEWED"

    CRS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2)

    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    print("\n=== APPLICATION CONTEXT REVIEW SAVED ===")
    for field, (key, options, _) in choices.items():
        label, score = options[key]
        print(f"{field}: {label if label is not None else 'UNKNOWN'}")
        print(f"  score: {score if score is not None else 'BLANK'}")
    print(f"\nJSON: {OUTPUT_JSON}")
    print(f"CSV : {OUTPUT_CSV}")
    print(
        "\nThese values remain provisional until the supporting evidence is recorded. "
        "Finding-level authentication, exploit availability and known-exploitation "
        "status are not filled by this script."
    )


if __name__ == "__main__":
    main()

