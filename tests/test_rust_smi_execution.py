"""Released-Rust SMI adapter boundary tests; no optional engine imports in tests."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "smi"))
from rust_cli import compile_argv, run_check, run_cli, run_lint, validate_binary
from rust_execution import cache_compile, collect_coverage, prepare_coverage

sys.path.pop(0)


class RustExecutionTests(unittest.TestCase):
    def test_cli_compile_flags_and_root_only(self):
        args = compile_argv("/bin/tsmi", "/input", "/output", "ROOT-MIB",
                            "permissive", "/cache", True)
        self.assertEqual(args[:2], ["/bin/tsmi", "compile"])
        for flag in ("--permissive", "--reproducible", "--emit-manifest", "--emit-oid-index", "--verbose"):
            self.assertIn(flag, args)
        self.assertNotIn("--online", args)
        self.assertEqual(args[args.index("--") + 1:], ["ROOT-MIB"])
        self.assertEqual(args[args.index("--cache-dir") + 1], "/cache")
        with self.assertRaises(ValueError):
            compile_argv("/bin/tsmi", "/input", "/output", "--source", "strict", None, False)

    def test_cli_identity_must_bind_exact_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "tsmi"
            binary.write_bytes(b"\x7fELFfake")
            expected = hashlib.sha256(binary.read_bytes()).hexdigest()
            with patch("rust_cli.os.access", return_value=True):
                self.assertEqual(validate_binary(str(binary), expected), binary)
                binary.write_bytes(b"\x7fELFchanged")
                with self.assertRaises(ValueError):
                    validate_binary(str(binary), expected)
            with self.assertRaises(ValueError):
                validate_binary("tsmi", expected)

    def test_cli_does_not_treat_sidecars_or_success_as_compiled(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fake(argv, payload, extra_env=None):
                out = Path(argv[argv.index("--output-dir") + 1])
                (out / "manifest.json").write_text("{}")
                (out / "oid_index.json").write_text("{}")
                return 0, b"ROOT-MIB: cached\nMISSING-MIB: missing\nSummary: 0 compiled, 1 cached, 0 failed, 1 missing\n", b""
            rows = run_cli("/bin/tsmi", Path(tmp), Path(tmp), "ROOT-MIB", "strict",
                           None, True, runner=fake)
            self.assertEqual([r["status"] for r in rows], ["cached", "missing"])
            self.assertNotIn("manifest", [r["name"] for r in rows])
            self.assertIsNone(rows[1]["missing_dependencies"])

    def test_cli_check_and_lint_use_real_subcommands(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "ROOT-MIB"
            source.write_text("fixture")
            calls = []
            def fake(argv, payload, extra_env=None):
                calls.append(argv)
                return 0, b"{}", b""
            run_check("/bin/tsmi", source, "strict", runner=fake)
            run_lint("/bin/tsmi", source.parent, "ROOT-MIB", "permissive", runner=fake)
            self.assertEqual(calls[0][1], "check")
            self.assertEqual(calls[0][-2:], ["--", str(source)])
            self.assertEqual(calls[1][1], "lint")
            self.assertEqual(calls[1][-2:], ["--", "ROOT-MIB"])
            self.assertIn("--permissive", calls[1])
            for forbidden in ("--fix", "--online", "--source", "--mib-zip"):
                self.assertNotIn(forbidden, calls[1])

    def test_cli_aggregate_must_match_actual_rows(self):
        def bad(argv, payload, extra_env=None):
            return 0, b"Summary: 1 compiled, 0 cached, 0 failed, 0 missing\n", b""
        with self.assertRaises(ValueError):
            run_cli("/bin/tsmi", "/src", "/out", "ROOT-MIB", "strict", None, False, runner=bad)

    def test_warm_and_offline_are_separately_primed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "ROOT-MIB").write_text("fixture")
            for state in ("cold", "warm", "offline"):
                out = root / state
                out.mkdir()
                calls = []
                def fake(src, output, target, mode, cache, sidecars, calls=calls):
                    calls.append((src, output, cache))
                    if cache is not None and len(calls) == 1:
                        (cache / "compiled").mkdir()
                        (cache / "compiled" / (target + ".json")).write_text(json.dumps({
                            "cache_schema_version": 2, "compile_mode": mode.capitalize(), "include_texts": True,
                            "module": {"name": target}, "source_fingerprint": "a" * 64}))
                    for name in (target + ".json", "manifest.json", "oid_index.json"):
                        (output / name).write_text("{}")
                    return [{"name": target, "status": "compiled" if len(calls) == 1 else "cached",
                             "is_dependency": False, "error": None}]
                result = cache_compile(fake, source, out, "ROOT-MIB", "strict", state)
                self.assertEqual(result[0]["status"], "compiled" if state == "cold" else "cached")
                self.assertEqual(len(calls), 1 if state == "cold" else 2)
                if state != "cold":
                    self.assertEqual(calls[0][0], source)
                    self.assertEqual(calls[0][2], calls[1][2])
                    self.assertNotEqual(calls[0][1], calls[1][1])
                    self.assertEqual(calls[1][0] == source, state == "warm")

    def test_coverage_keeps_missing_unknown_and_partial_raw(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            data = b"ROOT-MIB DEFINITIONS ::= BEGIN\nEND\n"
            (source / "ROOT-MIB").write_bytes(data)
            out = root / "out"
            out.mkdir()
            ctx = {"source": str(source), "output": str(out), "manifest_sha256": "a" * 64,
                   "mode": "permissive", "cache_mode": "cold-per-target", "coverage_version": 1,
                   "targets": [{"target_id": "r1", "requested_name": "ROOT-MIB", "relative_path": "ROOT-MIB",
                                "declared_module": "ROOT-MIB", "source_sha256": hashlib.sha256(data).hexdigest()}]}
            def fake(src, target_out, target, mode, cache, sidecars):
                self.assertIsNone(cache)
                self.assertTrue(sidecars)
                (target_out / "ROOT-MIB.json").write_text(json.dumps({"module": "ROOT-MIB", "objects": {}}))
                return [{"name": "ROOT-MIB", "status": "compiled", "is_dependency": False, "error": None,
                         "warnings": [], "missing_dependencies": None}]
            result = collect_coverage(ctx, fake, lambda *_: {"status": "parsed", "name": "ROOT-MIB"})
            row = result["targets"][0]
            self.assertEqual(row["status"], "compiled")
            self.assertIsNone(row["source_identity_verified"])
            self.assertEqual(row["dependency_status"], "unknown")
            self.assertEqual(row["artifacts"][0]["relative_path"], "r1/ROOT-MIB.json")
            ctx["targets"][0]["relative_path"] = "../ROOT-MIB"
            with self.assertRaises(ValueError):
                prepare_coverage(ctx)


if __name__ == "__main__":
    unittest.main()
