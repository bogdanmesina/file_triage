import sys
import csv
import json
import hashlib
from pathlib import Path
from datetime import datetime

# Settings
DEFAULT_FOLDER = "samples"
DEFAULT_REFERENCE = "samples/hashes_reference.csv"
OUTPUT_FOLDER = "output"

# Non-sample files
SKIP_FILES = ["hashes_reference.csv", "README.txt"]


# SHA-256 hash
def hash_file(filepath, hash_algo="sha256"):
    hash_obj = hashlib.new(hash_algo)
    with open(filepath, "rb") as f:
        file_data = f.read()
    hash_obj.update(file_data)
    return hash_obj.hexdigest()


# File metadata
def get_file_metadata(path):
    info = path.stat()
    return {
        "name": path.name,
        "extension": path.suffix if path.suffix else "(none)",
        "size": info.st_size,
        "modified": datetime.fromtimestamp(info.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
    }


# Validate hash
def is_valid_sha256(value):
    if len(value) != 64:
        return False
    for char in value:
        if char not in "0123456789abcdef":
            return False
    return True


# Load references
def load_reference_hashes(csv_path):
    reference = {}
    try:
        with open(csv_path, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            line_number = 1
            for row in reader:
                line_number += 1
                sha = (row.get("sha256") or "").strip().lower()
                label = (row.get("label") or "").strip()

                if not is_valid_sha256(sha):
                    print(f"[WARNING] Reference line {line_number}: invalid hash skipped -> {sha!r}")
                elif label == "":
                    reference[sha] = "Unlabelled reference"
                else:
                    reference[sha] = label
    except FileNotFoundError:
        print(f"[WARNING] Reference file not found: {csv_path}")
        print("          All files will be reported as UNKNOWN.")
    except (IOError, csv.Error) as e:
        print(f"[WARNING] Could not read reference file: {e}")

    return reference


# Scan folder
def scan_folder(folder):
    results = []
    base = Path(folder)

    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        if path.name in SKIP_FILES or OUTPUT_FOLDER in path.parts:
            continue

        try:
            record = get_file_metadata(path)
            record["sha256"] = hash_file(path)
            results.append(record)
        except (IOError, OSError) as e:
            # Unreadable file
            print(f"[ERROR] Could not read {path.name}: {e}")
            results.append({
                "name": path.name,
                "extension": path.suffix if path.suffix else "(none)",
                "size": "N/A",
                "modified": "N/A",
                "sha256": "UNREADABLE",
            })

    return results


# Classify files
def classify_files(results, reference):
    for record in results:
        if record["sha256"] == "UNREADABLE":
            record["status"] = "ERROR"
            record["label"] = "File could not be read"
        elif record["sha256"] in reference:
            record["status"] = "KNOWN"
            record["label"] = reference[record["sha256"]]
        else:
            record["status"] = "UNKNOWN"
            record["label"] = "No reference match"
    return results


# Find duplicates
def find_duplicates(results):
    groups = {}
    for record in results:
        if record["sha256"] == "UNREADABLE":
            continue
        if record["sha256"] not in groups:
            groups[record["sha256"]] = []
        groups[record["sha256"]].append(record["name"])

    duplicates = {}
    for sha, names in groups.items():
        if len(names) > 1:
            duplicates[sha] = names
    return duplicates


# Build report
def build_report_text(results, duplicates, folder):
    known = 0
    unknown = 0
    errors = 0
    for record in results:
        if record["status"] == "KNOWN":
            known += 1
        elif record["status"] == "UNKNOWN":
            unknown += 1
        else:
            errors += 1

    lines = []
    lines.append("=" * 70)
    lines.append("FILE TRIAGE & HASH ANALYSIS REPORT")
    lines.append("=" * 70)
    lines.append(f"Folder analysed : {folder}")
    lines.append(f"Report created  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append("SUMMARY")
    lines.append(f"  Files processed  : {len(results)}")
    lines.append(f"  KNOWN (matched)  : {known}")
    lines.append(f"  UNKNOWN          : {unknown}")
    lines.append(f"  Read errors      : {errors}")
    lines.append(f"  Duplicate groups : {len(duplicates)}")
    lines.append("")
    lines.append("FILE DETAILS")
    for record in results:
        lines.append(f"  [{record['status']}] {record['name']}")
        lines.append(f"      Extension : {record['extension']}")
        lines.append(f"      Size      : {record['size']} bytes")
        lines.append(f"      Modified  : {record['modified']}")
        lines.append(f"      SHA-256   : {record['sha256']}")
        lines.append(f"      Label     : {record['label']}")
    lines.append("")
    lines.append("DUPLICATE FILES (identical SHA-256, different names)")
    if duplicates:
        for sha, names in duplicates.items():
            lines.append(f"  {sha[:16]}... -> {', '.join(names)}")
    else:
        lines.append("  No duplicates found.")
    lines.append("")
    lines.append("ANALYST NOTES")
    lines.append("  - KNOWN means the file content is byte-for-byte identical to a")
    lines.append("    reference sample. It identifies the content, not its behaviour.")
    lines.append("  - UNKNOWN does NOT mean safe or malicious - it means no reference")
    lines.append("    record exists. These files should be prioritised for review.")
    lines.append("  - Duplicates have identical content even though the names differ,")
    lines.append("    so renaming a file does not change its hash.")
    lines.append("=" * 70)
    return lines


# Print and save
def generate_report(results, duplicates, folder):
    lines = build_report_text(results, duplicates, folder)
    for line in lines:
        print(line)

    try:
        out = Path(OUTPUT_FOLDER)
        out.mkdir(exist_ok=True)

        # TXT report
        with open(out / "triage_report.txt", "w", encoding="utf-8") as f:
            for line in lines:
                f.write(line + "\n")

        # CSV report
        with open(out / "triage_report.csv", "w", newline="", encoding="utf-8") as f:
            fields = ["name", "extension", "size", "modified", "sha256", "status", "label"]
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for record in results:
                writer.writerow(record)

        # JSON report
        with open(out / "triage_report.json", "w", encoding="utf-8") as f:
            json.dump({"folder": str(folder), "files": results, "duplicates": duplicates}, f, indent=4)

        print(f"\nReports saved to the '{OUTPUT_FOLDER}' folder (TXT, CSV, JSON).")
    except IOError as e:
        print(f"[ERROR] Could not save reports: {e}")


def main():
    # Parse arguments
    folder = DEFAULT_FOLDER
    reference_file = DEFAULT_REFERENCE
    if len(sys.argv) > 1:
        folder = sys.argv[1]
        reference_file = str(Path(folder) / "hashes_reference.csv")
    if len(sys.argv) > 2:
        reference_file = sys.argv[2]

    # Check folder
    if not Path(folder).is_dir():
        print(f"[ERROR] Folder not found: {folder}")
        print("Usage: python triage.py [folder] [reference.csv]")
        return

    reference = load_reference_hashes(reference_file)
    print(f"Loaded {len(reference)} reference hash(es).\n")

    results = scan_folder(folder)
    if not results:
        print("[WARNING] No files found to analyse.")
        return

    results = classify_files(results, reference)
    duplicates = find_duplicates(results)
    generate_report(results, duplicates, folder)


if __name__ == "__main__":
    main()
