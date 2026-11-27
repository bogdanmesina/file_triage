# Runs triage.py with bad input to check the error handling.
import subprocess
import sys
from pathlib import Path

project = Path(__file__).resolve().parent.parent

tests = [
    ["missing_folder"],
    ["test_data/one_file", "test_data/bad_reference.csv"],
]

for args in tests:
    print("> python triage.py " + " ".join(args), flush=True)
    subprocess.run([sys.executable, "triage.py"] + args, cwd=project)
    print(flush=True)
