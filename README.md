# COMP H2702: File triage and hash analysis (Scenario C)

`triage.py` inventories every file in a folder, calculates a SHA-256 hash for each one, compares the hashes with a reference list, groups duplicates and saves a triage report.

## Security problem
Analysts often start an investigation with a folder of unknown files. A file's hash acts as a fingerprint for its content, so comparing hashes against a list of known ones quickly sorts files you already know about from files that need review. The same comparison catches files that were renamed but still have identical content.

## Requirements
- Python 3.8 or newer
- No third-party packages. The script uses only the standard library (`hashlib`, `pathlib`, `csv`, `json`, `datetime`, `sys`), so there is no `requirements.txt`.

## Project files
| File | Purpose |
|---|---|
| `triage.py` | The main script |
| `samples/` | The supplied safe sample files plus `hashes_reference.csv` |
| `output/` | Created when the script runs. Holds `triage_report.txt`, `.csv` and `.json` |
| `test_data/` | Error-handling tests: `run_error_tests.py`, a reference file with bad rows and a one-file test folder |

## How to run
```bash
# Analyse the supplied samples folder
python triage.py

# Analyse a different folder (uses <folder>/hashes_reference.csv)
python triage.py path/to/folder

# Analyse a folder with a separate reference file
python triage.py path/to/folder path/to/reference.csv
```

## Testing the error handling
```bash
python test_data/run_error_tests.py
```
This runs `triage.py` with a folder that doesn't exist, then with a reference file that has an invalid hash and an empty label.

## What the output shows
Each file gets its name, extension, size, last-modified time, SHA-256 hash and one of three statuses:
- `KNOWN` means the hash matches an entry in `hashes_reference.csv`.
- `UNKNOWN` means there was no match, so review that file first.
- `ERROR` means the file could not be read.

The report ends with a duplicate summary listing files that share a hash but have different names.

## Error handling
- If the folder is missing, the script prints an error and a usage hint.
- If the reference CSV is missing, it prints a warning and reports every file as UNKNOWN.
- Reference rows with a bad or empty hash are skipped with a warning.
- Unreadable files are reported as ERROR, and the rest are still processed.
- If the report can't be saved, the script prints an error message instead of crashing.

## Limitations
- A hash match only proves the content is identical. It tells you nothing about what the file does.
- UNKNOWN does not mean malicious, and it does not mean safe.
- Changing a single byte produces a completely different hash, so a slightly modified copy of a known file shows up as UNKNOWN.
- A possible next step is a VirusTotal lookup by hash only, with the API key kept in an environment variable. Files would never be uploaded.

All sample files are synthetic teaching files, not malware.
