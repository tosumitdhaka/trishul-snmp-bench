"""Ordered Python adapter protocol preflight; no package dependency or timing."""
import os
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from adapters.smi.python_ordered import preflight, validate_grammar_predecessor
from core.common import digest
from suites.smi.ordered_coverage import source_text_hash


class PythonOrderedPreflight(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name).resolve()
        self.source, self.out, self.cache, self.home = (root / n for n in
                                                        ("source", "out", "cache", "home"))
        for path in (self.source, self.out, self.cache, self.home):
            path.mkdir()
        source = self.source / "A-MIB"
        raw = b"A-MIB DEFINITIONS ::= BEGIN --\xe9\nEND"
        source.write_bytes(raw)
        self.ctx = {"version": 1, "mode": "strict", "batch": 0, "manifest_sha256": "a" * 64,
                    "cache_mode": "ordered-warm-batches", "source": str(self.source),
                    "output": str(self.out), "cache_root": str(self.cache), "home": str(self.home),
                    "ordered_reader_dirs": ["."], "grammar_before": [], "cache_before_sha256": digest([]),
                    "targets": [{"target_id": "A-MIB", "requested_name": "A-MIB",
                                 "relative_path": "A-MIB", "source_sha256": sha256(raw).hexdigest(),
                                 "text_sha256": source_text_hash(raw)}]}
        self.environ = patch.dict(os.environ, {"HOME": str(self.home)})
        self.environ.start()
        self.addCleanup(self.environ.stop)

    def test_exact_staged_latin1_identity(self):
        result = preflight(self.ctx)
        witness = result["expected"]["A-MIB"]
        self.assertEqual(witness["sha256"], self.ctx["targets"][0]["source_sha256"])
        self.assertEqual(witness["text_sha256"], self.ctx["targets"][0]["text_sha256"])
        self.assertNotEqual(witness["sha256"], witness["text_sha256"])

    def test_bad_decoded_hash_or_target_order_duplicates_fail(self):
        self.ctx["targets"][0]["text_sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            preflight(self.ctx)
        self.ctx["targets"][0]["text_sha256"] = source_text_hash((self.source / "A-MIB").read_bytes())
        self.ctx["targets"] *= 2
        with self.assertRaises(ValueError):
            preflight(self.ctx)

    def test_cold_restart_or_shared_home_fail(self):
        (self.home / "stale").write_bytes(b"x")
        with self.assertRaises(ValueError):
            preflight(self.ctx)
        (self.home / "stale").unlink()
        with patch.dict(os.environ, {"HOME": str(self.cache)}), self.assertRaises(ValueError):
            preflight(self.ctx)

    def test_warm_grammar_receipt_must_match_real_predecessor(self):
        self.ctx["batch"] = 1
        self.ctx["grammar_before"] = [{"relative_path": "example.lalr", "sha256": "a" * 64}]
        with self.assertRaises(ValueError):
            validate_grammar_predecessor(self.ctx, [])
        validate_grammar_predecessor(self.ctx, self.ctx["grammar_before"])


if __name__ == "__main__":
    unittest.main()
