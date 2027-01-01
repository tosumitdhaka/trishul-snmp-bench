# ruff: noqa: S603  # fixed local stdlib commands and suite scripts, never a shell
"""Offline SNMP suite gate. No wheel installs, external requests or live fixture traffic."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from bridge import need
from calibrate import calibrated
from extended_replay import verify_run
from live import source
from paired import calculate, csv_file
from summary import report

HERE = Path(__file__).resolve().parent


def get(p):
    return json.loads(p.read_bytes())


def seal(root):
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and p != root / "evidence.sha256.json"
    }


def historical(family, receipts):
    for profile, old in receipts.items():
        base = family / ("codec" if profile == "codec" else "startup-mib")
        raw = base / ("results.json" if profile == "codec" else profile + ".json")
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "fresh.csv"
            proc = subprocess.run(
                [sys.executable, "-B", HERE / "fresh_replay.py", profile, family, raw, csv],
                capture_output=True,
                timeout=45,
                check=True,
            )
            need(
                not proc.stderr
                and json.loads(proc.stdout) == old["proof"]
                and hashlib.sha256(csv.read_bytes()).hexdigest() == old["csv_sha256"],
                "fresh CSV replay",
            )


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("release_evidence", type=Path)
    a.add_argument(
        "--historical-study",
        type=Path,
        help="optional original codec/startup/MIB source and raw study root",
    )
    z = a.parse_args()
    root = z.release_evidence.resolve()
    need(get(root / "evidence.sha256.json") == seal(root), "evidence manifest")
    for doc in root.glob("*.md"):
        for href in re.findall(r"\[[^\]]+\]\(([^) ]+)\)", doc.read_text()):
            if href.startswith(("https://", "#")):
                continue
            need((doc.parent / href.split("#")[0]).exists(), "broken evidence link: " + href)
    subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-p", "test_*.py"],
        cwd=HERE,
        check=True,
        timeout=45,
    )
    lock = get(root / "wheels.json")
    fp = get(root / "functional-plan.json")
    cp = get(root / "calibration-plan.json")
    for p, n in ((fp, "functional"), (cp, "calibration")):
        need(
            json.loads(json.dumps(verify_run(p, lock, root / (n + "-run"), negative=True)))
            == get(root / (n + "-replay.json")),
            "run proof differs",
        )
    fixed, proof = calibrated(
        (fp, root / "functional-run"),
        (cp, root / "calibration-run"),
        get(root / "matched-plan.json"),
        lock,
    )
    need(
        fixed == get(root / "fixed-plan.json") and proof == get(root / "calibration-proof.json"),
        "frozen work selection",
    )
    timed = verify_run(fixed, lock, root / "matched-run", negative=True)
    need(json.loads(json.dumps(timed)) == get(root / "matched-replay.json"), "matched proof")
    summary = report(fixed, lock, root / "matched-run")
    need(calculate(summary) == get(root / "paired.json"), "paired/control results")
    with tempfile.TemporaryDirectory() as tmp:
        csv = Path(tmp) / "matched.csv"
        csv_file(csv, summary["slots"])
        need(csv.read_bytes() == (root / "matched.csv").read_bytes(), "all-slot CSV replay")
    if z.historical_study:
        historical(z.historical_study.resolve(), get(root / "fresh-replays.json"))
    print(
        json.dumps(
            {
                "functional": 17,
                "calibration": 2,
                "matched": len(fixed["slots"]),
                "matched_real_mutants": timed["real_record_corruptions_rejected"],
                "v2_source_files": len(source()),
                "fresh_specialist_replay": bool(z.historical_study),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
