import unittest

from suites.smi import parity


class SmiParityDeterminismTests(unittest.TestCase):
    def test_parity_fixtures_present_and_valid_smiv2_clauses(self):
        expected = {
            "smiv1_trap_type",
            "smiv2_table_index_augments",
            "textual_convention",
            "malformed_strict_edge",
        }
        self.assertEqual(set(parity.PARITY_FIXTURES.keys()), expected)
        for name, spec in parity.PARITY_FIXTURES.items():
            with self.subTest(name=name):
                self.assertIn("BEGIN", spec["mib"])
                self.assertIn("END", spec["mib"])

        aug = parity.PARITY_FIXTURES["smiv2_table_index_augments"]["mib"]
        for clause in (
            "MODULE-IDENTITY",
            "LAST-UPDATED",
            "ORGANIZATION",
            "CONTACT-INFO",
            "DESCRIPTION",
            "::= { enterprises 99998 }",
            "synthBaseTable OBJECT-TYPE",
            "SYNTAX      SEQUENCE OF SynthBaseEntry",
            "MAX-ACCESS  not-accessible",
            "STATUS      current",
            "INDEX       { synthIdx }",
            "SynthBaseEntry ::= SEQUENCE {",
            "synthIdx OBJECT-TYPE",
            "SYNTAX      Integer32 (1..100)",
            "synthExtTable OBJECT-TYPE",
            "AUGMENTS    { synthBaseEntry }",
            "SynthExtEntry ::= SEQUENCE {",
            "synthExtVal OBJECT-TYPE",
        ):
            self.assertIn(clause, aug)

        tc = parity.PARITY_FIXTURES["textual_convention"]["mib"]
        for clause in (
            "MODULE-IDENTITY",
            "LAST-UPDATED",
            "DESCRIPTION",
            "SynthLabel ::= TEXTUAL-CONVENTION",
            'DISPLAY-HINT "64a"',
        ):
            self.assertIn(clause, tc)

    def test_strict_permissive_parity(self):
        ok = parity.check_strict_permissive_parity(
            {"status": "error", "diagnostics": ["unknown type"]},
            {"status": "compiled", "diagnostics": ["unknown type"], "total_symbols": 5, "resolved_oids": 4},
        )
        self.assertTrue(ok["parity_ok"])

        with self.assertRaisesRegex(ValueError, "0 resolved OIDs"):
            parity.check_strict_permissive_parity(
                {"status": "error", "diagnostics": ["bad"]},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": 10, "resolved_oids": 0},
            )

        with self.assertRaisesRegex(ValueError, "strict mode failed"):
            parity.check_strict_permissive_parity(
                {"status": "compiled", "diagnostics": []},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": 1, "resolved_oids": 1},
            )

        with self.assertRaisesRegex(ValueError, "strict mode failed"):
            parity.check_strict_permissive_parity(
                {"status": "compiled", "diagnostics": ["warning only"]},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": 1, "resolved_oids": 1},
            )

        with self.assertRaisesRegex(ValueError, "strict diagnostics must be a list"):
            parity.check_strict_permissive_parity(
                {"status": "error", "diagnostics": "not-a-list"},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": 1, "resolved_oids": 1},
            )

        for bad_diags in ([], [""], ["   "], [None]):
            with self.subTest(bad_diags=bad_diags), self.assertRaises(ValueError):
                parity.check_strict_permissive_parity(
                    {"status": "error", "diagnostics": ["err"]},
                    {"status": "compiled", "diagnostics": bad_diags, "total_symbols": 1, "resolved_oids": 1},
                )

        with self.assertRaisesRegex(ValueError, "explicitly include"):
            parity.check_strict_permissive_parity(
                {"status": "error", "diagnostics": ["err"]},
                {"status": "compiled", "diagnostics": ["warn"], "resolved_oids": 1},
            )

        with self.assertRaisesRegex(ValueError, "explicitly include"):
            parity.check_strict_permissive_parity(
                {"status": "error", "diagnostics": ["err"]},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": 1},
            )

        with self.assertRaisesRegex(ValueError, "cannot exceed"):
            parity.check_strict_permissive_parity(
                {"status": "error", "diagnostics": ["err"]},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": 2, "resolved_oids": 3},
            )

        with self.assertRaisesRegex(ValueError, "non-negative ints"):
            parity.check_strict_permissive_parity(
                {"status": "error", "diagnostics": ["err"]},
                {"status": "compiled", "diagnostics": ["warn"], "total_symbols": True, "resolved_oids": 1},
            )

    def test_validate_sarif_diagnostics(self):
        valid_doc = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "trishul-smi"}},
                    "results": [
                        {
                            "ruleId": "SMI-UNRESOLVED-OID",
                            "level": "warning",
                            "message": {"text": "symbol missing parent"},
                        }
                    ],
                }
            ],
        }
        self.assertEqual(
            parity.validate_sarif_diagnostics(valid_doc),
            {"valid": True, "run_count": 1, "result_count": 1},
        )

        with self.assertRaises(ValueError):
            parity.validate_sarif_diagnostics({**valid_doc, "version": "2.0.0"})

        bad_level = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "trishul-smi"}},
                    "results": [
                        {
                            "ruleId": "R1",
                            "level": "fatal",
                            "message": {"text": "bad level"},
                        }
                    ],
                }
            ],
        }
        with self.assertRaises(ValueError):
            parity.validate_sarif_diagnostics(bad_level)

    def test_verify_cold_determinism(self):
        res = parity.verify_cold_determinism([b'{"a":1}', b'{"a":1}', b'{"a":1}'])
        self.assertTrue(res["deterministic"])
        self.assertEqual(res["runs"], 3)
        self.assertEqual(len(res["sha256"]), 64)

        with self.assertRaisesRegex(ValueError, "index 1"):
            parity.verify_cold_determinism([b'{"a":1}', b'{"a":2}'])

        with self.assertRaises(ValueError):
            parity.verify_cold_determinism([b'{"a":1}'])

    def test_verify_downstream_oid_lookup(self):
        oid_map = {
            "sysDescr": "1.3.6.1.2.1.1.1",
            "sysUpTime": "1.3.6.1.2.1.1.3",
        }
        res = parity.verify_downstream_oid_lookup(
            oid_map,
            [("sysDescr", "1.3.6.1.2.1.1.1"), ("sysUpTime", "1.3.6.1.2.1.1.3")],
        )
        self.assertEqual(res, {"verified": 2, "bidirectional_ok": True})

        with self.assertRaisesRegex(ValueError, "forward lookup mismatch"):
            parity.verify_downstream_oid_lookup(oid_map, [("sysDescr", "1.3.6.1.2.1.1.9")])

        with self.assertRaisesRegex(ValueError, "duplicate OID"):
            parity.verify_downstream_oid_lookup(
                {"a": "1.3.6.1.1", "b": "1.3.6.1.1"},
                [("a", "1.3.6.1.1")],
            )


if __name__ == "__main__":
    unittest.main()
