"""Validate the sustained evidence and exact generated deliverables offline."""

import csv
import hashlib
import io
import json

import sustain
from report import render


def check():
    root = sustain.HERE
    hashes = json.loads((root / "evidence.sha256.json").read_text())
    required = {
        "sustain.py",
        "report.py",
        "check_payload.py",
        "workload.json",
        "smoke.json",
        "full-180-te.json",
        "full-180-te.csv",
        "RESULTS-180.md",
        "README.md",
        "test_sustain.py",
    }
    sustain.need(set(hashes) == required, "incorrect inventory")
    for n, sha in hashes.items():
        sustain.need(
            hashlib.sha256((root / n).read_bytes()).hexdigest() == sha, "digest mismatch: " + n
        )
    sustain.rows(json.loads((root / "smoke.json").read_text()))
    d = json.loads((root / "full-180-te.json").read_text())
    rows = sustain.rows(d)
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    sustain.need(
        out.getvalue().encode() == (root / "full-180-te.csv").read_bytes(), "CSV replay mismatch"
    )
    sustain.need(render(d) == (root / "RESULTS-180.md").read_text(), "report replay mismatch")
    print(f"Verified {len(hashes)} file hashes, both matrices, CSV and report.")


if __name__ == "__main__":
    check()
