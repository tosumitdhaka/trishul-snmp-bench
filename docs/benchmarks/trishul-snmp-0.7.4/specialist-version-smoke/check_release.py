# ruff: noqa: S603  # Exact local pinned launcher, no shell.
"""Replay the actual derivative attempts from readable release evidence, without live SNMP."""

import argparse
import gzip
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMMON = HERE.parent.parent / "common-harness"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def verify_manifest():
    for line in (HERE / "evidence.sha256").read_text().splitlines():
        h, n = line.split("  ", 1)
        p = (HERE / n).resolve()
        require(p.is_relative_to(HERE) and hashlib.sha256(p.read_bytes()).hexdigest() == h, n)


def restore(work, name):
    src = HERE / name
    dest = work / name
    shutil.copytree(src, dest)
    for f in dest.glob("*/raw.archive.jsonl"):
        b = io.BytesIO()
        with gzip.GzipFile(fileobj=b, filename="", mode="wb", mtime=0, compresslevel=1) as obj:
            obj.write(f.read_bytes())
        (f.parent / "raw.json.gz").write_bytes(b.getvalue())
    # Every compressed original is checked by the specialist launcher against raw_sha256.
    return dest


def first_launcher(tmp):
    # Original .py and config files are unchanged in the repaired launcher. The only source
    # inventory addition is the missing existing v3 manifest. Restore that exact prior lock.
    common = tmp / "common-harness"
    common.mkdir()
    for n in ("contract.py", "configuration.py", "install.py"):
        shutil.copyfile(COMMON / n, common / n)
    shutil.copytree(COMMON / "adapters", common / "adapters")
    specs = common / "specialists"
    specs.mkdir()
    manifest = HERE / "first-source" / "design-freeze.sha256"
    for line in manifest.read_text().splitlines():
        h, n = line.split("  ", 1)
        source = (
            HERE / "first-source" / "sources.json"
            if n == "sources.json"
            else COMMON / "specialists" / n
        )
        require(hashlib.sha256(source.read_bytes()).hexdigest() == h, "first source pin " + n)
        shutil.copyfile(source, specs / n)
    return specs


def results(specs, config, work, wheels, source_root):
    p = subprocess.run(
        [
            sys.executable,
            "-B",
            specs / "launch.py",
            specs / config,
            "--wheelhouse",
            wheels,
            "--work",
            work,
            "--source-root",
            source_root,
            "--replay",
            "--negative",
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    require(not p.stderr, "offline replay diagnostics")
    return p.returncode, json.loads(p.stdout)


def check_status(continued, repair):
    want_failed = {
        ("released", "notification-listen"),
        ("released", "collector"),
        ("released", "v3"),
        ("candidate", "v3"),
    }
    failures = {(r["trial"], r["profile"]) for r in continued if r["status"] == "failed"}
    require(failures == want_failed, "retained first-attempt failure set")
    require(
        len(continued) == 21
        and sum(r["status"] == "verified" for r in continued) == 10
        and sum(r["status"] == "unsupported" for r in continued) == 7,
        "first attempt inventory",
    )
    require(
        len(repair) == 2
        and all(r["profile"] == "v3" and r["status"] == "verified" for r in repair),
        "corrected v3 proof",
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument(
        "--source-root",
        type=Path,
        default=HERE.parent,
        help="canonical release containing the exact pinned specialist source",
    )
    a = p.parse_args()
    verify_manifest()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        specs = first_launcher(root)
        first = restore(root, "first-attempt")
        fixed = restore(root, "v3-repair")
        rc, one = results(
            specs, "example.json", first, a.wheelhouse.resolve(), a.source_root.resolve()
        )
        rc2, two = results(
            COMMON / "specialists",
            "v3-repair.json",
            fixed,
            a.wheelhouse.resolve(),
            a.source_root.resolve(),
        )
        require(rc == 2 and rc2 == 0, "first retained failures/repair exit status")
        check_status(one, two)
        print(
            "PASS: ten original successes, seven native exclusions, "
            "four retained first-attempt failures; "
            "both corrected v3 proofs; 24 actual raw-corruption negatives."
        )


if __name__ == "__main__":
    main()
