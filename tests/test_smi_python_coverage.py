"""Focused stdlib tests; installed-package pilot is invoked separately."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from adapters.smi.python_native import observe_coverage


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.out = self.root / "output"
        self.out.mkdir()
        self.path = self.source / "CASE-MIB.mib"
        self.path.write_text("CASE-MIB DEFINITIONS ::= BEGIN END", encoding="utf-8")
        self.row = {
            "target_id": "case",
            "requested_name": "CASE-MIB",
            "relative_path": self.path.name,
            "source_sha256": hashlib.sha256(self.path.read_bytes()).hexdigest(),
        }
        self.context = {
            "source": str(self.source), "output": str(self.out),
            "targets": [self.row], "mode": "strict",
            "manifest_sha256": "a" * 64, "cache_mode": "cold-per-target",
        }

    def package(self, status="compiled", name="CASE-MIB", source=None, missing=None):
        test = self
        calls = []

        class Compiler:
            def __init__(self, config):
                self.config = config
                calls.append(config)

            def add_reader(self, reader):
                self.reader = reader
                return self

            async def compile(self, requested):
                test.assertEqual(requested, "CASE-MIB")
                conf = self.config
                test.assertEqual(conf["permissive"], test.context["mode"] == "permissive")
                outs = []
                if status in {"compiled", "cached"}:
                    path = conf["output_dir"] / (name + ".json")
                    path.write_text(json.dumps({
                        "module": name,
                        "objects": {"leaf": {"oid": "1.2", "oid_path": [1, 2]}},
                        "notifications": {"leaf": {"oid": None, "oid_path": [1, 2]}},
                        "types": {},
                    }))
                    outs.append(path)
                return [SimpleNamespace(
                    name=name, status=status, error="bad syntax" if status == "failed" else None,
                    missing_dependencies=missing or [], warnings=["synthetic warning"],
                    is_dependency=False, source_path=source or test.path, output_paths=outs,
                )]

        return SimpleNamespace(MibCompiler=Compiler, CompilerConfig=lambda **kw: kw,
                               FileReader=lambda *paths: paths, calls=calls)

    def observed(self, pkg=None):
        return observe_coverage(pkg or self.package(), self.context)["targets"][0]

    def test_compiled_row_retains_native_evidence_not_a_semantic_pass(self):
        row = self.observed()
        self.assertEqual(row["status"], "compiled")
        self.assertTrue(row["source_identity_verified"])
        self.assertEqual(row["dependency_status"], "unknown")
        self.assertEqual(row["references_status"], "unknown")
        self.assertEqual(len(row["nodes"]), 2)
        self.assertEqual({x["section"] for x in row["nodes"]}, {"objects", "notifications"})
        self.assertTrue(all(x["anchor_verified"] is None for x in row["nodes"]))
        self.assertTrue(any(x["oid"] is None for x in row["nodes"]))
        self.assertEqual(row["results"][0]["warnings"], ["synthetic warning"])
        self.assertEqual(row["artifacts"][0]["relative_path"], "case/CASE-MIB.json")

    def test_rejection_and_missing_are_not_inferred_from_files(self):
        row = self.observed(self.package(status="failed", missing=["NO-PROVIDER"]))
        self.assertEqual(row["status"], "rejected")
        self.assertEqual(row["dependency_status"], "partial")
        self.assertEqual(row["artifacts"], [])

    def test_different_declared_identity_is_held(self):
        row = self.observed(self.package(name="OTHER-MIB"))
        self.assertEqual(row["status"], "identity_hold")
        self.assertEqual(row["declared_module"], "OTHER-MIB")

    def test_digest_mismatch_aborts_before_compiler(self):
        self.row["source_sha256"] = "f" * 64
        pkg = self.package()
        with self.assertRaises(ValueError):
            self.observed(pkg)
        self.assertEqual(pkg.calls, [])

    def test_target_path_escape_or_duplicate_aborts(self):
        self.row["target_id"] = "../escape"
        with self.assertRaises(ValueError):
            self.observed()

    def test_cache_hits_are_not_cold_compilation(self):
        with self.assertRaises(ValueError):
            self.observed(self.package(status="cached"))

    def test_coverage_rejects_controlled_steady_state(self):
        self.context["timing_scope"] = "steady-state"
        with self.assertRaises(ValueError):
            self.observed()


if __name__ == "__main__":
    unittest.main()
