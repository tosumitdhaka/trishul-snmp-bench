"""Tests for v0.3.0 SMI coverage, semantic completeness, CLI contract, and downstream interop."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from suites.smi import accounting, corpus, parity, suite

ROOT = Path(__file__).resolve().parents[1]
SMI_ADAPTER_DIR = ROOT / "adapters" / "smi"


class V030SmiCoverageTests(unittest.TestCase):
    def test_zero_denominator_and_type_only_negative_controls(self):
        empty = accounting.compute_oid_completeness({})
        self.assertEqual(empty["completeness_ratio"], 0.0)
        self.assertFalse(empty["all_resolved"])
        self.assertTrue(empty["zero_oid_failure"])
        self.assertEqual(empty["classification"], "empty-failure")

        tc_only = accounting.compute_oid_completeness({}, allow_type_only=True)
        self.assertIsNone(tc_only["completeness_ratio"])
        self.assertIsNone(tc_only["all_resolved"])
        self.assertFalse(tc_only["zero_oid_failure"])
        self.assertEqual(tc_only["classification"], "type-only-na")

        bad_corpus = corpus.evaluate_corpus_result("rfc-core", {"symbols": {}, "modules": ["IF-MIB"]})
        self.assertFalse(bad_corpus["passed"])
        self.assertTrue(any("zero-symbol" in issue for issue in bad_corpus["issues"]))

    def test_partial_zero_oid_modules_never_count_as_usable_coverage(self):
        expected = [
            "IF-MIB",
            "SNMPv2-TC",
            "AH-INTERFACE-MIB",
            "ARRIS-D5-VIDEO-MIB",
            "AX-SMC-MIB",
            "Juniper-LICENSE-MIB",
            "MISSING-MIB",
        ]
        records = {
            "IF-MIB": {"status": "compiled", "total_symbols": 42, "resolved_oids": 42},
            "SNMPv2-TC": {"status": "compiled", "total_symbols": 0, "resolved_oids": 0, "type_only": True},
            "AH-INTERFACE-MIB": {"status": "compiled", "total_symbols": 98, "resolved_oids": 0},
            "ARRIS-D5-VIDEO-MIB": {"status": "compiled", "total_symbols": 370, "resolved_oids": 0},
        }
        cov = corpus.evaluate_corpus_coverage(
            expected,
            records,
            excluded_oversized=["AX-SMC-MIB"],
            case_collision_holds=["Juniper-LICENSE-MIB"],
        )
        self.assertEqual(cov["counts"]["accepted"], 1)
        self.assertEqual(cov["counts"]["type_only_na"], 1)
        self.assertEqual(cov["counts"]["partial"], 2)
        self.assertEqual(cov["counts"]["missing"], 1)
        self.assertEqual(cov["counts"]["excluded_oversized"], 1)
        self.assertEqual(cov["counts"]["excluded_collision"], 1)
        self.assertEqual(cov["usable_accepted"], 1)
        self.assertEqual(cov["evaluable_targets"], 4)
        self.assertEqual(cov["zero_oid_modules"], ["AH-INTERFACE-MIB", "ARRIS-D5-VIDEO-MIB"])

        with self.assertRaisesRegex(ValueError, "zero-OID partial modules"):
            suite.verify(
                {"id": suite.COVERAGE_PROFILE, "params": {"targets": expected}},
                {},
                {
                    "expected_targets": expected,
                    "module_records": records,
                    "excluded_oversized": ["AX-SMC-MIB"],
                    "case_collision_holds": ["Juniper-LICENSE-MIB"],
                },
            )

    def test_librenms_chunking_and_clean_coverage_pass(self):
        chunks = corpus.chunk_corpus_targets([f"MOD-{i:04d}" for i in range(125)], chunk_size=50)
        self.assertEqual([len(c) for c in chunks], [50, 50, 25])
        self.assertEqual(corpus.CORPUS_PROFILES["librenms-full"]["expected_targets"], 4820)

        proof = suite.verify(
            {"id": suite.COVERAGE_PROFILE, "params": {"targets": ["IF-MIB", "SNMPv2-TC"], "min_usable_coverage_ratio": 1.0}},
            {},
            {
                "expected_targets": ["IF-MIB", "SNMPv2-TC"],
                "module_records": {
                    "IF-MIB": {"status": "cached", "total_symbols": 10, "resolved_oids": 10},
                    "SNMPv2-TC": {"status": "compiled", "total_symbols": 0, "resolved_oids": 0, "type_only": True},
                },
            },
        )
        self.assertEqual(proof["coverage"]["usable_coverage_ratio"], 1.0)

    def test_tsmi_rust_cli_contract_sidecars_and_oid_extraction(self):
        sys.path.insert(0, str(SMI_ADAPTER_DIR))
        try:
            import compiler as smi_compiler
            import native_smi_cli
        finally:
            sys.path.remove(str(SMI_ADAPTER_DIR))

        self.assertIn("tsmi", native_smi_cli.BINARIES["tsmi-rust"])

        opts = smi_compiler._resolve_compile_options(
            {"target": "IF-MIB", "mode": "permissive", "cache_mode": "warm", "cache_dir": "/tmp/c", "no_texts": True}
        )
        self.assertTrue(opts["permissive"])
        self.assertEqual(opts["cache_dir"], Path("/tmp/c"))
        self.assertTrue(opts["no_texts"])

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "manifest.json").write_text(json.dumps({"modules": ["IF-MIB"]}), encoding="utf-8")
            (out / "oid_index.json").write_text(json.dumps({"1.3.6.1.2.1.2": "IF-MIB::interfaces"}), encoding="utf-8")
            (out / "IF-MIB.json").write_text(
                json.dumps({
                    "module": "IF-MIB",
                    "objects": {
                        "ifNumber": {
                            "oid": "1.3.6.1.2.1.2.1",
                            "class": "objecttype",
                            "nodetype": "scalar",
                            "syntax": {"type": "Integer32"},
                            "max_access": "read-only",
                        }
                    },
                }),
                encoding="utf-8",
            )
            captured = {}

            def fake_run(argv, payload=b"", extra_env=None):
                captured["argv"] = argv
                return 0, b"{}", b""

            res = native_smi_cli.serve(
                "tsmi-rust",
                {
                    "protocol": 1,
                    "op": "run",
                    "profile": {"id": "smi.v2.coverage.corpus"},
                    "context": {
                        "source": td,
                        "output": td,
                        "target": "IF-MIB",
                        "mode": "permissive",
                        "cache_mode": "cold",
                        "no_texts": True,
                    },
                },
                which=lambda name: "/usr/local/bin/tsmi" if name == "tsmi" else None,
                runner=fake_run,
            )
            self.assertEqual(res["status"], "ok")
            argv = captured["argv"]
            self.assertEqual(argv[1], "compile")
            self.assertIn("--permissive", argv)
            self.assertIn("--no-texts", argv)
            self.assertIn("--reproducible", argv)
            self.assertEqual(res["observed"]["emitted"], ["IF-MIB"])
            self.assertEqual(sorted(res["observed"]["sidecars"]), ["manifest.json", "oid_index.json"])
            self.assertEqual(
                res["observed"]["module_records"]["IF-MIB"]["symbols"]["ifNumber"]["oid"],
                "1.3.6.1.2.1.2.1",
            )

            # Verify lint and check subcommands
            lint_argv = native_smi_cli._cli_args(
                "tsmi-rust", "/usr/local/bin/tsmi", "emit", {"source": td, "target": "IF-MIB", "subcommand": "lint"}
            )
            self.assertEqual(lint_argv[:4], ["/usr/local/bin/tsmi", "lint", "--format", "json"])
            check_argv = native_smi_cli._cli_args(
                "tsmi-rust", "/usr/local/bin/tsmi", "emit", {"source": td, "target": "IF-MIB", "subcommand": "check", "mode": "permissive"}
            )
            self.assertIn("check", check_argv)
            self.assertIn("--permissive", check_argv)

    def test_downstream_bundle_interop_oracle(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "manifest.json").write_text(json.dumps({"modules": ["IF-MIB"]}), encoding="utf-8")
            (out / "IF-MIB.json").write_text(
                json.dumps({
                    "module": "IF-MIB",
                    "objects": {
                        "ifAdminStatus": {
                            "oid": "1.3.6.1.2.1.2.2.1.7",
                            "syntax": {
                                "type": "INTEGER",
                                "constraints": {"enumeration": {"1": "up", "2": "down", "3": "testing"}},
                            },
                            "max_access": "read-write",
                        }
                    },
                }),
                encoding="utf-8",
            )
            report = parity.verify_downstream_bundle_interop(
                out,
                [
                    {
                        "module": "IF-MIB",
                        "symbol": "ifAdminStatus",
                        "oid": "1.3.6.1.2.1.2.2.1.7",
                        "syntax": "INTEGER",
                        "max_access": "read-write",
                        "enum": {"1": "up", "2": "down"},
                    }
                ],
            )
            self.assertEqual(report["modules_loaded"], 1)
            self.assertEqual(report["sidecars_present"], ["manifest.json"])
            self.assertTrue(report["bidirectional_ok"])

            proof = suite.verify(
                {"id": suite.INTEROP_PROFILE, "params": {}},
                {"output_dir": str(out)},
                {
                    "expected_queries": [
                        {"module": "IF-MIB", "symbol": "ifAdminStatus", "oid": "1.3.6.1.2.1.2.2.1.7"}
                    ]
                },
            )
            self.assertEqual(proof["interop"]["queries_verified"], 1)


if __name__ == "__main__":
    unittest.main()
