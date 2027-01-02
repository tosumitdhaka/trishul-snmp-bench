import copy
import json
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from suites.smi import corpus, coverage, suite


def digest_bytes(data):
    return sha256(data).hexdigest()


def doc(name, nodes, types=None, imports=None):
    return {"module": name, "imports": imports or {},
            "objects": nodes, "notifications": {}, "types": types or {}}


def node(oid):
    return {"oid": oid, "class": "objectidentifier"}


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.lock = {
            "sources": {"BASE-MIB.mib": digest_bytes(b"BASE-MIB"),
                        "TYPE-MIB.mib": digest_bytes(b"TYPE-MIB")},
            "modules": {"BASE-MIB": {"symbols": {"x": ["1.3.6.1", "branch", None, None, None]}},
                        "TYPE-MIB": {"symbols": {}, "types": ["MyType"]}},
        }
        self.raw_docs = {"BASE-MIB": doc("BASE-MIB", {"x": node("1.3.6.1")}),
                         "TYPE-MIB": doc("TYPE-MIB", {}, types={"MyType": {"type": "INTEGER"}})}

    def _run(self, mutate=None):
        with TemporaryDirectory() as d:
            root = Path(d) / "src"
            out = Path(d) / "out"
            root.mkdir()
            out.mkdir()
            for name in self.lock["modules"]:
                (root / (name + ".mib")).write_bytes(name.encode())
            ctx = coverage.context(self.lock, "strict", root, out)
            rows = []
            for target in ctx["targets"]:
                name = target["target_id"]
                folder = out / name
                folder.mkdir()
                volume = self.raw_docs[name]
                index = {obj["oid"]: {"module": name, "object": key}
                         for key, obj in volume["objects"].items()
                         if obj.get("oid")}
                documents = {name + ".json": volume, "oid_index.json": {"oids": index},
                             "manifest.json": {"modules": [{"module": name, "file": name + ".json"}]}}
                artifacts = []
                for filename, payload in documents.items():
                    raw = json.dumps(payload).encode()
                    (folder / filename).write_bytes(raw)
                    artifacts.append({"relative_path": name + "/" + filename, "sha256": digest_bytes(raw)})
                rows.append({**target, "status": "compiled", "is_dependency": False,
                             "source_identity_verified": True, "artifact_identity_verified": True,
                             "dependency_status": "unknown", "references_status": "unknown",
                             "artifacts": artifacts,
                             "results": [{"name": name, "status": "compiled", "is_dependency": False,
                                          "error": None, "warnings": [], "missing_dependencies": [],
                                          "outputs": [name + ".json"], "source": {
                                 "relative_path": target["relative_path"], "sha256": target["source_sha256"]}}]})
            observed = {"coverage": {"version": 1, "manifest_sha256": ctx["manifest_sha256"],
                         "cache_mode": "cold-per-target", "mode": ctx["mode"], "targets": rows}}
            if mutate is not None:
                mutate(observed, root, out)
            fixture = coverage.collect(self.lock, root, out)
            return coverage.evaluate(self.lock, "strict", fixture, observed)

    def test_valid_type_only_and_anchored_target(self):
        report = self._run()
        self.assertEqual(report["qualification"], "GO")
        self.assertEqual(report["comparison"], "coverage-only")
        self.assertEqual(report["raw_compiled_or_cached"], 2)
        self.assertEqual(report["verified_usable"], 1)
        self.assertEqual(report["verified_type_only"], 1)
        self.assertTrue(report["targets"][0]["native_source_witness"])

    def test_missing_or_extra_or_duplicate_row_is_hold(self):
        changes = [
            lambda o, *_: o["coverage"]["targets"].pop(),
            lambda o, *_: o["coverage"]["targets"].append(copy.deepcopy(o["coverage"]["targets"][0])),
            lambda o, *_: o["coverage"]["targets"].reverse(),
            lambda o, *_: o["coverage"].update(manifest_sha256="0"*64),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.assertEqual(self._run(change)["qualification"], "HOLD")

    def test_direct_identity_and_artifact_hash_required(self):
        changes = [
            lambda o, *_: o["coverage"]["targets"][0].update(is_dependency=True),
            lambda o, *_: o["coverage"]["targets"][0]["artifacts"][0].update(sha256="0"*64),
            lambda o, *_: o["coverage"]["targets"][0]["results"][0]["source"].update(relative_path="wrong.mib"),
            lambda o, *_: o["coverage"]["targets"][0].update(declared_module="TYPE-MIB"),
            lambda o, root, _: (root / "BASE-MIB.mib").write_text("changed"),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.assertEqual(self._run(change)["qualification"], "HOLD")

    def test_native_evidence_fail_closed(self):
        def raw(o):
            return o["coverage"]["targets"][0]

        changes = [
            lambda o, *_: raw(o).pop("results"),
            lambda o, *_: raw(o).update(results=None),
            lambda o, *_: raw(o)["results"][0].update(status="failed", error="native rejection"),
            lambda o, *_: raw(o)["results"][0].update(status="cached"),
            lambda o, *_: raw(o)["results"].append({
                "name": "TYPE-MIB", "is_dependency": True, "status": "cached",
                "error": None, "warnings": [], "source": None, "missing_dependencies": []}),
            lambda o, *_: raw(o)["results"].append({
                "name": "MISSING-MIB", "is_dependency": True, "status": "missing",
                "error": None, "warnings": [], "source": None,
                "missing_dependencies": ["PROVIDER-MIB"]}),
            lambda o, *_: raw(o)["results"][0].update(missing_dependencies=["PROVIDER-MIB"]),
            lambda o, *_: raw(o).update(source_identity_verified="false", artifact_identity_verified=0),
            lambda o, *_: raw(o).pop("source_identity_verified"),
            lambda o, *_: raw(o).pop("artifact_identity_verified"),
            lambda o, *_: raw(o)["results"][0].update(source=None),
            lambda o, *_: raw(o)["results"][0].pop("source"),
            lambda o, *_: raw(o)["results"][0].update(error="native rejection"),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.assertEqual(self._run(change)["qualification"], "HOLD")

    def test_cold_native_dependency_hit_is_partial_even_when_bundle_matches(self):
        row = {"source_identity_verified": None, "artifact_identity_verified": None,
               "dependency_status": "unknown", "references_status": "unknown",
               "results": [
                   {"name": "BASE-MIB", "status": "compiled", "is_dependency": False,
                    "error": None, "warnings": [], "missing_dependencies": [], "source": None},
                   {"name": "TYPE-MIB", "status": "cached", "is_dependency": True,
                    "error": None, "warnings": [], "missing_dependencies": [], "source": None}]}
        ok, witness, partial, modules = coverage._native_evidence(
            row, coverage.target_manifest(self.lock)[0], "compiled", self.lock["sources"])
        self.assertTrue(ok)
        self.assertIsNone(witness)
        self.assertEqual(modules, {"BASE-MIB", "TYPE-MIB"})
        self.assertTrue(partial)

    def test_contradictory_failure_not_counted_as_real_rejection(self):
        for status in ("rejected", "missing"):
            with self.subTest(status=status):
                report = self._run(lambda o, *_, status=status: o["coverage"]["targets"][0].update(status=status))
                self.assertEqual(report["qualification"], "HOLD")
                self.assertEqual(report["targets"][0]["category"], "identity_hold")

    def test_explicit_native_unavailable_is_limited_fixture_witness(self):
        def unavailable(o, *_):
            row = o["coverage"]["targets"][0]
            row.update(source_identity_verified=None, artifact_identity_verified=None)
            row["results"][0].update(source=None, missing_dependencies=None)

        report = self._run(unavailable)
        self.assertEqual(report["qualification"], "GO")
        self.assertIsNone(report["targets"][0]["native_source_witness"])
        self.assertTrue(report["targets"][0]["fixture_identity"])

    def test_numeric_suffix_or_invalid_root_is_not_anchor(self):
        for oid in ("1.3", "99.999", None, "1.3.06.1"):
            with self.subTest(oid=oid):
                self.raw_docs["BASE-MIB"]["objects"]["x"]["oid"] = oid
                report = self._run()
                self.assertEqual(report["qualification"], "HOLD")
                self.assertEqual(report["raw_compiled_or_cached"], 2)
                self.assertEqual(report["targets"][0]["anchored_oid_nodes"], 0)
                self.assertEqual(report["targets"][0]["category"], "compiled_partial")

    def test_same_stem_variants_not_eligible_for_null_native_witness(self):
        self.lock["sources"]["base-mib.txt"] = digest_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "casefold duplicate coverage source stem"):
            coverage.target_manifest(self.lock)

    def test_type_only_requires_actual_type(self):
        self.raw_docs["TYPE-MIB"]["types"] = {}
        report = self._run()
        self.assertEqual(report["qualification"], "HOLD")
        self.assertEqual(report["verified_type_only"], 0)

    def test_duplicate_sections_preserved_and_wrong_owner_held(self):
        self.raw_docs["BASE-MIB"]["notifications"]["x"] = node("1.3.6.1")
        report = self._run()
        self.assertEqual(report["qualification"], "HOLD")
        self.assertEqual(report["targets"][0]["anchored_oid_nodes"], 0)
        self.assertGreater(report["targets"][0]["ambiguous_owner_keys"], 0)

    def test_aggregate_bytes_files_and_projection_budgets(self):
        for key, limit, reason in (
            ("MAX_TOTAL_BYTES", 200, "artifact exceeds bound"),
            ("MAX_TOTAL_FILES", 7, "too many staged/output files"),
            ("MAX_FIXTURE_BYTES", 100, "fixture projection exceeds bound"),
        ):
            with (self.subTest(key=key), patch.object(coverage, key, limit),
                  self.assertRaisesRegex(ValueError, reason)):
                self._run()

    def test_ambiguity_count_is_distinct_oid(self):
        lock = copy.deepcopy(self.lock)
        lock["modules"]["TYPE-MIB"] = copy.deepcopy(lock["modules"]["BASE-MIB"])
        # Two modules contribute the same key, not two distinct ambiguities.
        bundle = {
            "modules": {n: coverage._module_projection(doc(n, {"x": node("1.3.6.1")}))
                        for n in lock["modules"]},
            "sidecars": {"manifest": [{"module": n, "file": n + ".json"} for n in lock["modules"]],
                         "oid_index": {}},
        }
        self.assertEqual(coverage._index_matches(lock, bundle), (True, 1))

    def test_raw_compiled_partial_dependency_is_not_usable(self):
        report = self._run(lambda o, *_: o["coverage"]["targets"][0].update(dependency_status="partial"))
        self.assertEqual(report["raw_compiled_or_cached"], 2)
        self.assertEqual(report["verified_usable"], 0)
        self.assertEqual(report["qualification"], "HOLD")

    def test_legacy_corpus_no_vacuous_or_unanchored_pass(self):
        for observed in ({}, {"modules": ["M"], "symbols": {"x": {"oid": "1.3"}}},
                         {"modules": ["M"], "symbols": {"x": {"oid": "99.999", "anchor_verified": True}}}):
            self.assertFalse(corpus.evaluate_corpus_result("rfc-core", observed)["passed"])

    def test_suite_actual_context_binds_staged_sources(self):
        # Unit-test stand-ins only; real integration uses the original pinned standard material.
        orig = json.loads((Path(suite.__file__).parent / "oracle.json").read_text())
        with TemporaryDirectory() as d:
            root = Path(d)
            stand = root / "standards"
            stand.mkdir()
            for name in orig["sources"]:
                if name.endswith(".txt"):
                    data = name.encode()
                    (stand / name).write_bytes(data)
                    orig["sources"][name] = digest_bytes(data)
            oracle = root / "oracle.json"
            oracle.write_text(json.dumps(orig))
            wd = root / "work"
            wd.mkdir()
            profile = {"id": coverage.PROFILE, "oracle": str(oracle),
                       "params": {"mode": "permissive", "standards_dir": "standards"}}
            with suite.prepare(profile, wd) as session:
                self.assertEqual(session.context["mode"], "permissive")
                self.assertEqual(len(session.context["targets"]), 2)
                fixture = session.finish()
            report = suite.verify(profile, fixture, {})
            self.assertEqual(report["qualification"], "HOLD")
            self.assertEqual(report["target_count"], 2)


if __name__ == "__main__":
    unittest.main()
