"""Opt-in, small actual native ordered-batch correctness probe, never timing.

Requires the feature-enabled locked smi-native ELF and the exact standards
files referenced by the existing hand-authored fixture oracle.
"""
import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.common import digest, filehash, protocol

LATIN = b"LATIN-MIB DEFINITIONS ::= BEGIN\nlatinValue OBJECT IDENTIFIER ::= { iso 3 }\n-- Caf\xe9\nEND\n"
MISSING = (b"MISSING-PROVIDER-MIB DEFINITIONS ::= BEGIN\nIMPORTS absentRoot FROM ABSENT-MIB;\n"
           b"orphan OBJECT IDENTIFIER ::= { absentRoot 7 }\nEND\n")


def target(source, rel, name):
    from hashlib import sha256
    raw = (source / rel).read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return {"target_id": name, "requested_name": name, "relative_path": rel,
            "source_sha256": sha256(raw).hexdigest(), "text_sha256": sha256(text.encode("utf-8")).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--standards", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary
    if not binary.is_absolute() or binary.is_symlink() or filehash(binary) != args.sha256:
        raise ValueError("native runner digest mismatch")
    lock = json.loads((ROOT / "suites/smi/oracle.json").read_text())
    report = []
    with tempfile.TemporaryDirectory(prefix="native-batch-fixtures-") as tmp:
        base = Path(tmp)
        source = base / "source"
        (source / "vendor").mkdir(parents=True)
        (source / "standards").mkdir()
        for filename, expected in lock["sources"].items():
            authored = filename.endswith(".mib")
            path = (ROOT / "suites/smi/fixtures" if authored else args.standards) / filename
            if filehash(path) != expected:
                raise ValueError("fixture hash mismatch")
            dest = source / ("vendor" if authored else "standards") / filename
            shutil.copyfile(path, dest)
        (source / "vendor/LATIN-MIB.mib").write_bytes(LATIN)
        (source / "vendor/MISSING-PROVIDER-MIB.mib").write_bytes(MISSING)
        source_hashes = {str(p.relative_to(source)): filehash(p) for p in source.rglob("*") if p.is_file()}
        first = [target(source, "vendor/COUNTER-READOUT.mib", "COUNTER-READOUT"),
                 target(source, "vendor/LATIN-MIB.mib", "LATIN-MIB")]
        second = [target(source, "vendor/COUNTER-BASE.mib", "COUNTER-BASE")]
        absent = [target(source, "vendor/MISSING-PROVIDER-MIB.mib", "MISSING-PROVIDER-MIB")]
        assert first[1]["source_sha256"] != first[1]["text_sha256"]
        manifest = digest({"sources": source_hashes, "synthetic_batches": [first, second]})

        def request(mode, batch, targets, cache, output, *, expect="ok"):
            output.mkdir()
            ctx = {"version": 1, "mode": mode, "batch": batch, "manifest_sha256": manifest,
                   "cache_mode": "ordered-warm-batches", "source": str(source), "output": str(output),
                   "cache_root": str(cache), "ordered_reader_dirs": ["vendor", "standards"], "targets": targets}
            req = {"protocol": 1, "op": "run", "profile": {"id": "smi.compile.ordered-batch.v1"}, "context": ctx}
            response = protocol([str(binary)], req)
            if response["status"] != expect:
                raise ValueError(f"unexpected native status: {response}")
            if expect != "ok":
                assert not list(output.iterdir()), "invalid batch wrote output"
                return response
            observed = response["observed"]["batch"]
            assert observed["requested"] == [t["target_id"] for t in targets]
            assert observed["mode"] == mode and observed["batch"] == batch
            assert {p.name: filehash(p) for p in output.iterdir()} == {
                p["relative_path"]: p["sha256"] for p in observed["artifacts"]}
            assert all(filehash(cache / entry["relative_path"]) == entry["sha256"]
                       and entry["schema"] == 2 and entry["mode"] == mode for entry in observed["cache"])
            return observed

        for mode in ("strict", "permissive"):
            work = base / mode
            work.mkdir()
            cache = work / "cache"
            cache.mkdir()
            before = request(mode, 0, first, cache, work / "batch0")
            assert before["cache_before_sha256"] == digest([])
            for spec in first:
                row = next(r for r in before["results"] if r["name"] == spec["requested_name"])
                assert row["requested_name"] == spec["requested_name"] and row["status"] == "compiled" and row["is_dependency"] is False
                assert row["source"] == {"relative_path": spec["relative_path"], "sha256": spec["source_sha256"],
                                         "text_sha256": spec["text_sha256"]}
                key = next(c for c in before["cache"] if c["declared_module"] == spec["requested_name"])
                assert key["source_fingerprint"] == spec["text_sha256"]
            after = request(mode, 1, second, cache, work / "batch1")
            assert after["cache_before_sha256"] == digest(before["cache"])
            row = next(r for r in after["results"] if r["name"] == "COUNTER-BASE")
            assert row["status"] == "cached" and row["requested_name"] == "COUNTER-BASE"
            assert before["cache"] == after["cache"]
            tampered = [{**second[0], "text_sha256": "a" * 64}]
            request(mode, 2, tampered, cache, work / "bad-text", expect="error")
            other = "strict" if mode == "permissive" else "permissive"
            request(other, 2, second, cache, work / "bad-mode", expect="error")
            request(mode, 0, first, cache, work / "bad-restart", expect="error")
            assert all(filehash(cache / entry["relative_path"]) == entry["sha256"] for entry in after["cache"])
            report.append({"mode": mode, "actual_batches": 2, "requested_roots": len(first)+len(second),
                           "cache_entries": len(after["cache"]), "warm_cache_unchanged": True,
                           "negative_controls": 3, "latin1_witness": True})
        # One actual partial-provider case. Keep raw accepted/emitted distinct
        # from complete dependency/OID proof; the reducer owns qualification.
        partial_cache = base / "partial-cache"
        partial_cache.mkdir()
        partial = request("permissive", 0, absent, partial_cache, base / "partial-output")
        assert any(r["name"] == "ABSENT-MIB" and r["status"] == "missing" for r in partial["results"])
        r = next(r for r in partial["results"] if r["name"] == "MISSING-PROVIDER-MIB")
        assert r["status"] in {"compiled", "failed", "missing"}
        assert source_hashes == {str(p.relative_to(source)): filehash(p) for p in source.rglob("*") if p.is_file()}
        report.append({"partial_root_status": r["status"], "missing_dependencies": r["missing_dependencies"],
                       "qualification": "not evaluated: missing provider"})
    print(json.dumps({"probe": "native-ordered-batch-synthetic-only", "runner_sha256": args.sha256, "results": report}, indent=2))


if __name__ == "__main__":
    main()
