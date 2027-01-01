# ruff: noqa: E402  # Explicit pinned common and release module paths.
"""Replay the moved release-specific neutral evidence using unchanged common tooling."""

import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

RELEASE = Path(__file__).resolve().parent
COMMON = RELEASE.parent.parent / "common-harness"
REF = RELEASE / "reference"
REPO = RELEASE.parents[3]
sys.path.insert(0, str(COMMON))
sys.path.insert(0, str(RELEASE / "evidence"))
from configuration import load_config
from replay import verify
from compact import restore_parts
from v2.integrity import nested
from report import write
from test_harness import Corruptions, Design
from unpack import unpack


def require(condition, why):
    if not condition:
        raise ValueError(why)


def filehash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def design_path(relative):
    if relative in ("example.json", "pair.json"):
        return REF / relative
    return COMMON / relative


def prior_evidence_path(relative):
    match = {
        "design-freeze.sha256": REF / "design-freeze.sha256",
        "README.md": REF / "README.original.txt",
        "DEMO.md": REF / "DEMO.original.txt",
        "example.json": REF / "example.json",
        "pair.json": REF / "pair.json",
        "evidence/check.py": REF / "check.original.txt",
    }
    return match.get(relative, RELEASE / relative)


def hashes(path, resolve):
    for line in path.read_text().splitlines():
        want, rel = line.split("  ", 1)
        require(filehash(resolve(rel)) == want, "historical content drift: " + rel)


def relocation(virtual):
    m = json.loads((RELEASE / "relocation.json").read_text())
    require(
        m["original_commit"] == "aae8ca10f7bd56e9d000976696a22ada70e7956e",
        "original hosted provenance",
    )
    require(set(m["compaction"]) == {"six-arm", "two-arm"}, "compaction inventory")
    for name, item in m["compaction"].items():
        path = (REPO / item["mapping"]).resolve()
        require(path == RELEASE / "evidence" / name / "compact.json"
                and filehash(path) == item["sha256"], "compaction mapping identity")
    seen = set()
    for row in m["files"]:
        new = (REPO / row["new_path"]).resolve()
        require(
            new.is_relative_to(REPO) and filehash(new) == row["new_sha256"],
            "relocated " + row["new_path"],
        )
        if row["change"] == "documentation-or-checker":
            original = (REPO / row["original_copy"]).resolve()
            require(
                original.is_relative_to(REPO) and filehash(original) == row["old_sha256"],
                "old bytes " + row["old_path"],
            )
        elif row["change"] == "lossless-column-table":
            path = row["virtual_path"]
            require(path in virtual and path not in seen and
                    not (REPO / path).exists() and filehash(virtual[path]) == row["old_sha256"],
                    "virtual immutable shard")
            require(str(new.relative_to(REPO)) == path.replace(".jsonl", ".columns.jsonl"),
                    "physical shard mapping")
            seen.add(path)
        else:
            require(
                row["change"] in ("moved", "retained") and row["old_sha256"] == row["new_sha256"],
                "immutable data move",
            )
    require(seen == set(virtual), "missing virtual relocation row")


def main():
    hashes(REF / "design-freeze.sha256", design_path)
    hashes(RELEASE / "original-evidence.sha256", prior_evidence_path)
    # Preserve original relative adapter paths without changing pinned JSON bytes.
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "adapters").mkdir()
        for f in (COMMON / "adapters").glob("*.py"):
            (root / "adapters" / f.name).write_bytes(f.read_bytes())
        for config in ("example.json", "pair.json"):
            (root / config).write_bytes((REF / config).read_bytes())
        virtual = {}
        for part, config, table, counts in (
            ("six-arm", "example.json", "demo.csv", (48, 50224, 77424, 59752, 424, 56)),
            ("two-arm", "pair.json", "pair-demo.csv", (8, 20, 56, 32, 20, 4)),
        ):
            c = load_config(root / config)
            restored = root / part
            restored.mkdir()
            restore_parts(RELEASE / "evidence" / part / "manifest.json", restored)
            for path in restored.glob("*.jsonl"):
                original = RELEASE / "evidence" / part / path.name
                virtual[str(original.relative_to(REPO))] = path
            raw = json.loads(unpack(restored / "manifest.json"))
            stats = verify(c, raw)
            require(
                not stats["unexpected"]
                and (
                    stats["jobs"],
                    stats["verified_timed_operations"],
                    stats["verified_timed_bindings"],
                    stats["all_exchanges_including_warmups"],
                    stats["cells"]["ok"],
                    stats["cells"]["unsupported"],
                )
                == counts,
                "original totals",
            )
            out = io.StringIO(newline="")
            write(c, raw, out)
            require(out.getvalue().encode() == (RELEASE / table).read_bytes(), "original exact CSV")
            stats["nested_batches"] = sum(nested(job) for job in raw["jobs"])
            print(part, json.dumps(stats, sort_keys=True), flush=True)
            # Real impossible clock mutations on reconstructed exact original records.
            if part == "six-arm":
                sys.path.insert(0, str(COMMON / "v2"))
                from regression import legacy
                raw_path = root / "original.json"
                raw_path.write_bytes(unpack(restored / "manifest.json"))
                proof = legacy(root / config, raw_path)
                require(proof["mutated_real_batches_rejected"] == 3, "nested real negatives")
        relocation(virtual)

        class PairCorruptions(Corruptions):
            @classmethod
            def setUpClass(cls):
                cls.c = c
                cls.raw = raw

        suite = unittest.TestSuite(
            unittest.defaultTestLoader.loadTestsFromTestCase(x) for x in (Design, PairCorruptions)
        )
        require(
            unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful(), "negative replay tests"
        )


if __name__ == "__main__":
    main()
