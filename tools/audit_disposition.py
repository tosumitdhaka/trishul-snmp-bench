"""Optional, offline crosswalk. The audit snapshot is not a runner dependency."""
import argparse
import csv
import hashlib
import io
import json
import sys
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

DIGEST = "9c34104014a9f2248b8f325daf5832b9489ffddb9089c4e64a50fc45d3b342d6"
SIZES = {"N1": 19, "N2": 207, "N3": 45, "N4": 696, "N5": 32,
         "M1": 56, "M2": 136, "M3": 84, "M4": 18}
DEFAULT = {"benchmarked": "original-evidence-only", "functional_only": "original-evidence-only",
           "historical_replay_only": "historical-only", "adapter_or_profile_absent": "deferred",
           "product_unsupported": "original-API-exclusion", "blocked_or_mismatch": "blocked-or-unmatched",
           "unknown": "unverified"}

# Only explicit successors override the old evidence status. An adjacent but
# different contract (GET vs walk, cold vs warm, six nodes vs four) is partial.
SUCCESSORS = {
    "covered: external participant and profile descriptors":
        "N1-007 N1-010 M4-003",
    "partial: local material identity, not general native/CLI coverage":
        "N1-004 N5-015 M4-006",
    "partial: verified IPv4 GET only, not old profile/lifecycle/timing":
        "N2-024 N2-047 N2-070 N2-172 N3-017 N4-002 N4-003 N4-004 N5-016",
    "partial: PyO3 same-PDU multi-GET verified; ten-row benchmark not rerun":
        "N3-019",
    "covered: suite-owned loopback fixture independent of client":
        "N1-009",
    "covered: non-Trishul compiler accepted by neutral oracle":
        "M4-009",
    "covered: local SMIv2 compilation plus independent semantic check":
        "M1-001 M1-002 M1-005 M1-006 M1-009 M1-010 M3-001 M3-002 M3-061 M3-062",
    "covered: fixture input hashes and provenance":
        "M3-023 M3-024",
    "partial: normalized two-module projection, not all old scalar types or nodes":
        "M1-007 M1-008 M2-035 M2-036 M3-005 M3-006 M4-008",
    "partial: same supplied sources; built-in or emitted modules differ":
        "M1-037 M1-038 M3-055 M3-056 M4-011",
    "covered: actual PyO3 compiler distinct from native API": "M4-005",
}


def decisions(rows):
    mapping = {}
    for decision, ids in SUCCESSORS.items():
        for key in ids.split():
            if key in mapping:
                raise ValueError("more than one decision for " + key)
            mapping[key] = decision
    expected = {f"{lane}-{n:03d}": lane for lane, size in SIZES.items() for n in range(1, size + 1)}
    if len(rows) != len(expected) or {r["id"]: r["lane"] for r in rows} != expected:
        raise ValueError("missing, duplicate or unexpected audit rows")
    if not mapping.keys() <= expected.keys():
        raise ValueError("unmatched decision ID")
    return [{"id": r["id"], "lane": r["lane"], "participant": r["participant"],
                 "feature": r["feature"], "original_status": r["status"],
                 "decision": mapping.get(r["id"], DEFAULT[r["status"]])} for r in rows]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--rows", action="store_true", help="print full CSV instead of counts")
    args = parser.parse_args()
    with args.snapshot.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != DIGEST:
            parser.error("audit bytes differ from the pinned snapshot")
        stream.seek(0)
        with ZipFile(stream) as archive, archive.open("matrix.csv") as member:
            rows = decisions(list(csv.DictReader(io.TextIOWrapper(member, encoding="utf-8"))))
    if args.rows:
        writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    else:
        print(json.dumps(Counter(r["decision"].split(":")[0] for r in rows), sort_keys=True))


if __name__ == "__main__":
    main()
