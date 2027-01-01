from pathlib import Path
import tempfile
import unittest

from suites.smi import corpus, ir_validation


def _sample_ir(nodes=None, diagnostics=None):
    return {
        "schema_version": 1,
        "modules": ["TEST-MIB"],
        "nodes": nodes if nodes is not None else [
            {
                "module": "TEST-MIB",
                "symbol": "sysDescr",
                "oid": "1.3.6.1.2.1.1.1",
                "parent_oid": "1.3.6.1.2.1.1",
                "kind": "object",
            }
        ],
        "diagnostics": diagnostics if diagnostics is not None else [
            {"severity": "warning", "message": "unused import", "line": 4}
        ],
    }


class SmiCorpusTests(unittest.TestCase):
    def test_hash_corpus_dir_determinism_and_oversized_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.mib").write_bytes(b"small-b")
            sub = root / "sub"
            sub.mkdir()
            (sub / "a.mib").write_bytes(b"small-a")
            (root / "huge.mib").write_bytes(b"x" * 100)

            res1 = corpus.hash_corpus_dir(root, max_file_bytes=64)
            res2 = corpus.hash_corpus_dir(root, max_file_bytes=64)
            self.assertEqual(res1, res2)
            self.assertEqual([f["path"] for f in res1["files"]], ["b.mib", "sub/a.mib"])
            self.assertEqual(res1["excluded_oversized"], [{"path": "huge.mib", "bytes": 100}])
            self.assertEqual(len(res1["manifest_sha256"]), 64)

    def test_evaluate_corpus_result_catches_issues_25_26_29(self):
        zero = corpus.evaluate_corpus_result(
            "zero-oid-regression",
            {"modules": ["TEST-MIB"], "symbols": {"a": {"oid": None}, "b": {"oid": ""}}},
        )
        self.assertFalse(zero["passed"])
        self.assertTrue(any("#29" in i for i in zero["issues"]))

        coll = corpus.evaluate_corpus_result(
            "case-collision",
            {
                "modules": ["FOO-MIB", "foo-mib"],
                "symbols": {"a": {"oid": "1.3.6.1.2.1.1"}},
            },
        )
        self.assertFalse(coll["passed"])
        self.assertTrue(any("#25" in i for i in coll["issues"]))

        strict_bad = corpus.evaluate_corpus_result(
            "adversarial-strict-vs-permissive",
            {"mode": "strict", "status": "ok", "modules": [], "symbols": {}, "diagnostics": []},
        )
        self.assertFalse(strict_bad["passed"])
        self.assertTrue(any("#26" in i for i in strict_bad["issues"]))

        strict_ok = corpus.evaluate_corpus_result(
            "adversarial-strict-vs-permissive",
            {
                "mode": "strict",
                "status": "error",
                "modules": [],
                "symbols": {},
                "diagnostics": [{"severity": "error", "message": "syntax error"}],
            },
        )
        self.assertTrue(strict_ok["passed"])

    def test_evaluate_corpus_result_rejects_non_strict_mode_and_bad_diagnostics(self):
        permissive = corpus.evaluate_corpus_result(
            "adversarial-strict-vs-permissive",
            {
                "mode": "permissive",
                "status": "error",
                "modules": [],
                "symbols": {},
                "diagnostics": [{"severity": "error", "message": "syntax error"}],
            },
        )
        self.assertFalse(permissive["passed"])
        self.assertTrue(any("mode='strict'" in i for i in permissive["issues"]))

        for bad_diag in ("not-a-list", {"severity": "error"}, 123, None):
            with self.subTest(diagnostics=bad_diag):
                with self.assertRaises(ValueError):
                    corpus.evaluate_corpus_result(
                        "adversarial-strict-vs-permissive",
                        {"mode": "strict", "status": "error", "diagnostics": bad_diag},
                    )


class SmiIrValidationTests(unittest.TestCase):
    def test_validate_ir_document_valid_and_invalid_cases(self):
        ok = ir_validation.validate_ir_document(_sample_ir())
        self.assertEqual(
            ok,
            {"valid": True, "module_count": 1, "node_count": 1, "diagnostic_count": 1},
        )

        for bad_oid in (".1.3.6", "1.3.6.", "1", "3.1.2", "1.40.2", "1.a.3", "1.\u0663.6", "1.3.06.1"):
            with self.subTest(oid=bad_oid):
                doc = _sample_ir(nodes=[{
                    "module": "TEST-MIB", "symbol": "x", "oid": bad_oid, "kind": "object"
                }])
                with self.assertRaises(ValueError):
                    ir_validation.validate_ir_document(doc)

        dup_doc = _sample_ir(nodes=[
            {"module": "TEST-MIB", "symbol": "x", "oid": "1.3.6.1", "kind": "object"},
            {"module": "TEST-MIB", "symbol": "x", "oid": "1.3.6.2", "kind": "object"},
        ])
        with self.assertRaises(ValueError):
            ir_validation.validate_ir_document(dup_doc)

        parent_doc = _sample_ir(nodes=[{
            "module": "TEST-MIB",
            "symbol": "x",
            "oid": "1.3.6.1.2",
            "parent_oid": "1.3.6.1.2",
            "kind": "object",
        }])
        with self.assertRaises(ValueError):
            ir_validation.validate_ir_document(parent_doc)

        diag_doc = _sample_ir(diagnostics=[{"severity": "error", "message": "bad", "line": -1}])
        with self.assertRaises(ValueError):
            ir_validation.validate_ir_document(diag_doc)

    def test_diff_ir_trees_rejects_duplicate_symbols(self):
        valid_doc = _sample_ir(nodes=[
            {"module": "M", "symbol": "x", "oid": "1.3.6.2", "kind": "object"},
        ])
        dup_doc = _sample_ir(nodes=[
            {"module": "M", "symbol": "x", "oid": "1.3.6.1", "kind": "object"},
            {"module": "M", "symbol": "x", "oid": "1.3.6.2", "kind": "object"},
        ])
        with self.assertRaises(ValueError):
            ir_validation.diff_ir_trees(dup_doc, valid_doc)
        with self.assertRaises(ValueError):
            ir_validation.diff_ir_trees(valid_doc, dup_doc)

    def test_diff_ir_trees(self):
        expected = _sample_ir(nodes=[
            {"module": "M", "symbol": "same", "oid": "1.3.6.1", "kind": "object"},
            {"module": "M", "symbol": "gone", "oid": "1.3.6.2", "kind": "object"},
            {"module": "M", "symbol": "oid_chg", "oid": "1.3.6.3", "kind": "object"},
            {"module": "M", "symbol": "kind_chg", "oid": "1.3.6.4", "kind": "scalar"},
        ])
        self.assertTrue(ir_validation.diff_ir_trees(expected, expected)["equal"])

        actual = _sample_ir(nodes=[
            {"module": "M", "symbol": "same", "oid": "1.3.6.1", "kind": "object"},
            {"module": "M", "symbol": "added", "oid": "1.3.6.5", "kind": "object"},
            {"module": "M", "symbol": "oid_chg", "oid": "1.3.6.99", "kind": "object"},
            {"module": "M", "symbol": "kind_chg", "oid": "1.3.6.4", "kind": "table"},
        ])
        diff = ir_validation.diff_ir_trees(expected, actual)
        self.assertFalse(diff["equal"])
        self.assertEqual(diff["missing"], [["M", "gone"]])
        self.assertEqual(diff["extra"], [["M", "added"]])
        self.assertEqual(
            diff["oid_mismatches"],
            [{"key": ["M", "oid_chg"], "expected": "1.3.6.3", "actual": "1.3.6.99"}],
        )
        self.assertEqual(
            diff["kind_mismatches"],
            [{"key": ["M", "kind_chg"], "expected": "scalar", "actual": "table"}],
        )


if __name__ == "__main__":
    unittest.main()
