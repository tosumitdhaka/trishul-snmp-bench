"""Opt-in tiny real Python ordered-batch probe with independent controller replay.

This tests exact installed public wheels; the 4,820-target hosted launch is
not performed here. All raw output, grammar and native cache files stay local.
"""
import argparse
import importlib.metadata
import importlib.resources
import json
import shutil
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.common import digest, filehash, protocol
from suites.smi import ordered_coverage as oc
from tests.python_smi_installed_pilot import verify_install
from tests.test_smi_ordered_coverage import synthetic_manifest

LATIN = b"LATIN-MIB DEFINITIONS ::= BEGIN\nlatinValue OBJECT IDENTIFIER ::= { iso 3 }\n-- Caf\xe9\nEND\n"
MISSING = (b"MISSING-PROVIDER-MIB DEFINITIONS ::= BEGIN\nIMPORTS absentRoot FROM ABSENT-MIB;\n"
           b"orphan OBJECT IDENTIFIER ::= { absentRoot 7 }\nEND\n")
ALIAS = (b"DECLARED-MIB DEFINITIONS ::= BEGIN\n"
         b"aliasValue OBJECT IDENTIFIER ::= { iso 3 7 }\nEND\n")
BAD_PARSE = b"BAD-PARSE-MIB DEFINITIONS ::= BEGIN\nbroken OBJECT IDENTIFIER ::= { }\nEND\n"
DUPLICATE = b"DUP-MIB DEFINITIONS ::= BEGIN\ndupValue OBJECT IDENTIFIER ::= { iso 3 %d }\nEND\n"
COMMITS = {"0.6.3": "dd82e3d6104f3a37abb65ecd673b860fecdd628f",
           "0.6.4": "2c4f9300b0988e82ea4588f586a1fb54e428399e"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def request(runtime, ctx, home, expect="ok"):
    require(ctx["home"] == str(home), "controller HOME differs from launcher")
    payload = {"protocol": 1, "op": "run", "profile": {"id": oc.PROFILE}, "context": ctx}
    response = protocol([str(runtime), "-I", "-B", str(ROOT / "adapters/smi/python_ordered.py")],
                        payload, timeout=40, limit=64 << 20, extra_env={"HOME": str(home)})
    require(response["status"] == expect, f"unexpected ordered response: {response['reason']}")
    return response["observed"]


def run_probe(runtime, wheel, standards, identity_path):
    require(Path(sys.executable).absolute() == runtime, "probe must run target interpreter")
    version, payload_files = verify_install(runtime, wheel)
    installed = json.loads(identity_path.read_bytes())
    require(installed["packages"][0]["version"] == version and
            installed["packages"][0]["wheel"]["sha256"] == filehash(wheel),
            "installed identity lock mismatch")
    identity = {"producer": "python", "version": version, "source_commit": COMMITS[version],
                "artifact_sha256": filehash(wheel),
                "runtime_lock_sha256": digest(installed)}
    grammar_pkg = importlib.resources.files("trishul_smi.parser.grammar")
    grammar_sources = {dialect: Path(str(grammar_pkg / (dialect + ".lark")))
                       for dialect in ("smiv1", "smiv2")}
    grammar_lock = {"python_version": ".".join(map(str, sys.version_info[:3])),
                    "lark_version": importlib.metadata.version("lark"),
                    "sources": {dialect: sha256(path.read_text(encoding="utf-8").encode()).hexdigest()
                                for dialect, path in grammar_sources.items()}}
    lock = json.loads((ROOT / "suites/smi/oracle.json").read_bytes())
    report = {"version": version, "artifact_sha256": filehash(wheel),
              "verified_runtime_files": payload_files, "modes": []}
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        source = root / "sources"
        (source / "vendor").mkdir(parents=True)
        (source / "standards").mkdir()
        for filename, expected in lock["sources"].items():
            authored = filename.endswith(".mib")
            path = (ROOT / "suites/smi/fixtures" if authored else standards) / filename
            require(filehash(path) == expected, "fixture SHA mismatch")
            shutil.copyfile(path, source / ("vendor" if authored else "standards") / filename)
        (source / "vendor/LATIN-MIB.mib").write_bytes(LATIN)
        (source / "vendor/MISSING-PROVIDER-MIB.mib").write_bytes(MISSING)
        (source / "vendor/ALIAS-MIB.mib").write_bytes(ALIAS)
        (source / "vendor/BAD-PARSE-MIB.mib").write_bytes(BAD_PARSE)
        (source / "alternate").mkdir()
        (source / "vendor/DUP-MIB.mib").write_bytes(DUPLICATE % 4)
        (source / "alternate/DUP-MIB.mib").write_bytes(DUPLICATE % 5)
        all_files = [p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()]
        before_sources = {p: filehash(source / p) for p in all_files}
        targets = [("COUNTER-READOUT", "vendor/COUNTER-READOUT.mib"),
                   ("LATIN-MIB", "vendor/LATIN-MIB.mib"),
                   ("COUNTER-BASE", "vendor/COUNTER-BASE.mib")]
        manifest = synthetic_manifest(source, all_files, targets, ["vendor", "standards"])
        anchors = {("COUNTER-BASE", "objects", "counterBase"): "1.3.6.1.4.1.32473",
                   ("COUNTER-BASE", "objects", "counterBranch"): "1.3.6.1.4.1.32473.89",
                   ("COUNTER-READOUT", "objects", "counterReadout"): "1.3.6.1.4.1.32473.89.1",
                   ("COUNTER-READOUT", "objects", "currentReading"): "1.3.6.1.4.1.32473.89.1.1",
                   ("LATIN-MIB", "objects", "latinValue"): "1.3"}
        for mode in ("strict", "permissive"):
            work = root / mode
            work.mkdir()
            cache, home, evidence = (work / n for n in ("cache", "home", "evidence"))
            for p in (cache, home, evidence):
                p.mkdir()
            plan = oc.make_plan(manifest, mode, identity, synthetic_batch_size=2, known_anchors=anchors,
                                grammar_lock=grammar_lock)
            session = oc.OrderedSession(plan, manifest, source, cache, evidence, anchors,
                                        python_home=home, grammar_sources=grammar_sources)
            grammar, previous_cache = [], []
            responses = []
            for i in range(2):
                out = work / f"out{i}"
                out.mkdir()
                ctx = session.begin(out)
                require(ctx["grammar_before"] == grammar and ctx["cache_before_sha256"] ==
                        digest(previous_cache), "trusted previous state drift")
                observed = request(runtime, ctx, home)
                batch = observed["batch"]
                require(batch["grammar_before_sha256"] == digest(grammar), "grammar predecessor report drift")
                # Trusted parent re-reads actual bytes after child's exit.
                actual = oc.grammar_inventory(home, grammar_sources, grammar_lock)
                require(actual == batch["grammar"], "grammar receipt/disk mismatch")
                grammar = actual
                session.finish(observed)
                responses.append(batch)
                previous_cache = batch["cache"]
            final = session.receipt()
            require(oc.replay(plan, final, evidence, manifest, source, anchors) == final,
                    "ordered receipt replay mismatch")
            first, second = responses
            require(first["cache_before_sha256"] == digest([]) and second["cache_before_sha256"] ==
                    digest(first["cache"]) and first["cache"] == second["cache"], "cache lineage drift")
            base = next(r for r in second["results"] if r["name"] == "COUNTER-BASE")
            require(base["status"] == "cached" and base["requested_name"] == "COUNTER-BASE",
                    "warm dependency did not become exact cached root")
            latin = next(r for r in first["results"] if r["name"] == "LATIN-MIB")
            require(latin["source"]["sha256"] != latin["source"]["text_sha256"], "lost Latin-1 witness")
            require(final["totals"]["exact_compile"] == 3 and final["totals"]["identity_hold"] == 0 and
                    final["status"] == "COLLECTED_PENDING_REVIEW" and not final["semantic_qualified"],
                    "synthetic coverage unexpectedly unqualified")
            bad = {**ctx, "batch": 2, "grammar_before": grammar,
                   "cache_before_sha256": digest(previous_cache)}
            for label, changed in (
                ("bad-text", {"targets": [{**ctx["targets"][0], "text_sha256": "a"*64}]}),
                ("bad-mode", {"mode": "permissive" if mode == "strict" else "strict"}),
                ("bad-restart", {"batch": 0}),
                ("bad-grammar-predecessor", {"grammar_before": []}),
            ):
                rejected = work / label
                rejected.mkdir()
                request(runtime, {**bad, **changed, "output": str(rejected)}, home, "error")
                require(not list(rejected.iterdir()), "negative case wrote output")
            require(grammar and all(filehash(home/".cache/trishul-smi/lark"/r["relative_path"]) == r["sha256"]
                                    for r in grammar), "grammar files changed by bad batch")
            # The predecessor bytes, not merely an expected file name/header,
            # must still match before the engine can load its grammar pickle.
            grammar_file = home / ".cache/trishul-smi/lark" / grammar[0]["relative_path"]
            original = grammar_file.read_bytes()
            grammar_file.write_bytes(original + b"tamper")
            rejected = work / "bad-grammar-bytes"
            rejected.mkdir()
            request(runtime, {**bad, "output": str(rejected)}, home, "error")
            grammar_file.write_bytes(original)
            require(not list(rejected.iterdir()) and oc.grammar_inventory(home, grammar_sources, grammar_lock) == grammar and
                    oc.cache_inventory(cache, "python", mode) == second["cache"],
                    "negative case altered native state")
            cached_file = cache / second["cache"][0]["relative_path"]
            raw = cached_file.read_bytes()
            changed = json.loads(raw)
            suffix = ":permissive" if mode == "permissive" else ""
            changed["source_fingerprint"] = "b" * 64 + suffix
            cached_file.write_text(json.dumps(changed))
            rejected = work / "bad-cache-fingerprint"
            rejected.mkdir()
            request(runtime, {**bad, "output": str(rejected)}, home, "error")
            cached_file.write_bytes(raw)
            require(not list(rejected.iterdir()) and oc.cache_inventory(cache, "python", mode) ==
                    second["cache"], "cache mismatch control changed trusted state")
            report["modes"].append({"mode": mode, "ordered_batches": 2, "negative_controls": 6,
                                    "cache_entries": len(second["cache"]), "grammar_entries": len(grammar),
                                    "warm_dependency_cached": True, "latin1_witness": True,
                                    "totals": final["totals"],
                                    "semantic_commitments": [
                                        batch_artifact_digest(evidence, item) for item in final["chunks"]]})

        # Actual missing provider/parsed-but-blocked scenario; the common
        # collector must HOLD cache entries without independently witnessed
        # successful/native parser sources. Never convert this to a success.
        for name, rel, mode in (
            ("MISSING-PROVIDER-MIB", "vendor/MISSING-PROVIDER-MIB.mib", "permissive"),
            ("ALIAS-MIB", "vendor/ALIAS-MIB.mib", "permissive"),
            ("BAD-PARSE-MIB", "vendor/BAD-PARSE-MIB.mib", "strict"),
            ("DUP-MIB", "alternate/DUP-MIB.mib", "strict"),
        ):
            work = root / name
            work.mkdir()
            cache, home, evidence, out = (work / n for n in ("cache", "home", "evidence", "out"))
            for p in (cache, home, evidence, out):
                p.mkdir()
            # The deliberately displaced duplicate is an explicit identity
            # negative: a real reader must select vendor before alternate.
            reader_dirs = ["vendor", "standards", "alternate"]
            m = synthetic_manifest(source, all_files, [(name, rel)], reader_dirs)
            p = oc.make_plan(m, mode, identity, synthetic_batch_size=1, grammar_lock=grammar_lock)
            s = oc.OrderedSession(p, m, source, cache, evidence,
                                  python_home=home, grammar_sources=grammar_sources)
            ctx = s.begin(out)
            observed = request(runtime, ctx, home)
            batch = observed["batch"]
            proof = {"results": [{k: row[k] for k in ("name", "requested_name", "status",
                                                      "is_dependency", "source", "missing_dependencies")}
                                 for row in batch["results"]],
                     "cache": batch["cache"], "aliases": batch["resolved_aliases"],
                     "parsed_cache_witnesses": batch["parsed_cache_witnesses"]}
            try:
                s.finish(observed)
            except ValueError as exc:
                proof["collector"] = "HOLD: " + str(exc)
            else:
                rec = s.receipt()
                require(oc.replay(p, rec, evidence, m, source) == rec, "edge replay mismatch")
                proof["collector"] = rec["status"]
                proof["totals"] = rec["totals"]
            if name == "MISSING-PROVIDER-MIB":
                witness = batch["parsed_cache_witnesses"]
                require(len(witness) == 1 and witness[0]["declared_module"] == name and
                        witness[0]["parse_status"] == "parsed" and
                        {key for key in witness[0]["cache_keys"]} ==
                        {entry["relative_path"] for entry in batch["cache"]},
                        "parsed-but-blocked cache entry lacks real trace witness")
                require(any(r["name"] == name and r["status"] == "failed" and
                            r["missing_dependencies"] == ["ABSENT-MIB"] for r in batch["results"]),
                        "parsed-but-blocked result was not preserved")
                require(proof["collector"] == "COLLECTED_PENDING_REVIEW" and
                        proof["totals"]["raw_compile"] == proof["totals"]["exact_compile"] == 0 and
                        proof["totals"]["identity_hold"] == 0, "parsed-but-blocked proof not retained")
            if name == "BAD-PARSE-MIB":
                row = next(r for r in batch["results"] if r["name"] == name)
                require(row["status"] == "failed" and row["source"] is not None and
                        row["source"]["relative_path"] == rel and not batch["cache"] and
                        not batch["artifacts"], "strict native parse rejection identity lost")
            if name == "DUP-MIB":
                row = next(r for r in batch["results"] if r["name"] == name)
                require(row["status"] == "compiled" and row["requested_name"] is None and
                        row["source"]["relative_path"] == "vendor/DUP-MIB.mib" and
                        proof["collector"].startswith("HOLD") and
                        ("totals" not in proof or proof["totals"]["exact_compile"] == 0),
                        "wrong selected provider was treated as exact root")
            report[name] = proof
        require(before_sources == {p: filehash(source / p) for p in all_files}, "source bytes changed")
    return report


def batch_artifact_digest(evidence, item):
    payload = oc.unpack((evidence / item["name"]).read_bytes())
    # Version-neutral commitments from the trusted collector (not raw producer
    # metadata or path-dependent grammar/cache bytes).
    return {"module_fields": digest(payload["artifacts"]["module_field_commitments"]),
            "owners": digest(payload["artifacts"]["owners"]),
            "references": digest(payload["artifacts"]["reference_commitments"]),
            "index": payload["artifacts"]["singleton_index_sha256"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("python", type=Path)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("standards", type=Path)
    parser.add_argument("identity", type=Path)
    args = parser.parse_args()
    print(json.dumps(run_probe(args.python.absolute(), args.wheel.absolute(),
                               args.standards.absolute(), args.identity.absolute()), indent=2, sort_keys=True))
