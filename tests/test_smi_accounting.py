import importlib.util
import json
import unittest
from pathlib import Path

from suites.smi.accounting import (
    compute_bootstrap_accounting,
    compute_oid_completeness,
    detect_case_collisions,
)

ROOT = Path(__file__).resolve().parents[1]
SUITE_PATH = ROOT / "suites" / "smi" / "suite.py"
ORACLE_PATH = ROOT / "suites" / "smi" / "oracle.json"


def _load_suite_direct():
    spec = importlib.util.spec_from_file_location("_harness_suite", SUITE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SmiAccountingTests(unittest.TestCase):
    def test_oid_completeness_full_partial_empty(self):
        full = compute_oid_completeness(
            {
                "sysDescr": {"oid": "1.3.6.1.2.1.1.1"},
                "sysObjectID": {"oid": "1.3.6.1.2.1.1.2"},
            }
        )
        self.assertEqual(full["resolved_oids"], 2)
        self.assertTrue(full["all_resolved"])
        self.assertFalse(full["zero_oid_failure"])

        partial = compute_oid_completeness(
            {
                "okObj": {"oid": "1.3.6.1.4.1.99999.1"},
                "symNamed": {"oid": "iso.3.6.1"},
                "emptyOid": {"oid": ""},
                "missingOid": {},
                "singleArc": {"oid": "1"},
            }
        )
        self.assertEqual(partial["total_symbols"], 5)
        self.assertEqual(partial["resolved_oids"], 1)
        self.assertEqual(partial["unresolved_oids"], 4)
        self.assertEqual(
            partial["unresolved_names"],
            ["emptyOid", "missingOid", "singleArc", "symNamed"],
        )
        self.assertFalse(partial["zero_oid_failure"])

        empty = compute_oid_completeness({})
        self.assertEqual(empty["completeness_ratio"], 0.0)
        self.assertFalse(empty["all_resolved"])
        self.assertTrue(empty["zero_oid_failure"])
        type_only = compute_oid_completeness({}, allow_type_only=True)
        self.assertIsNone(type_only["completeness_ratio"])
        self.assertEqual(type_only["classification"], "type-only-na")
        self.assertFalse(type_only["zero_oid_failure"])

    def test_oid_completeness_catches_issue_29_zero_oid_failure(self):
        zero = compute_oid_completeness(
            {"alpha": {"oid": None}, "beta": {"oid": "org.dod.internet"}}
        )
        self.assertEqual(zero["resolved_oids"], 0)
        self.assertTrue(zero["zero_oid_failure"])

    def test_detect_case_collisions_issue_25(self):
        collisions = detect_case_collisions(
            ["JUNIPER-LICENSE-MIB.mib", "Juniper-LICENSE-MIB.mib", "SNMPv2-SMI.txt"]
        )
        self.assertEqual(collisions, [["JUNIPER-LICENSE-MIB.mib", "Juniper-LICENSE-MIB.mib"]])
        self.assertEqual(detect_case_collisions(["A.mib", "B.mib", "A.mib"]), [])

    def test_bootstrap_accounting(self):
        report = compute_bootstrap_accounting(
            all_sources=["SNMPv2-SMI.txt", "JUNIPER-LICENSE-MIB.mib", "Juniper-LICENSE-MIB.mib", "CUSTOM-MIB.mib"],
            target_modules=["CUSTOM-MIB", "MISSING-MIB"],
            compiled_modules=["CUSTOM-MIB", "SNMPv2-SMI"],
            standard_modules=["SNMPv2-SMI"],
        )
        self.assertEqual(report["compiled_targets"], ["CUSTOM-MIB"])
        self.assertEqual(report["missing_targets"], ["MISSING-MIB"])
        self.assertEqual(report["extra_compiled"], ["SNMPv2-SMI"])
        self.assertEqual(report["case_collisions"], [["JUNIPER-LICENSE-MIB.mib", "Juniper-LICENSE-MIB.mib"]])

    def test_suite_direct_load_v010_compat_and_zero_oid_rejection(self):
        suite = _load_suite_direct()
        profile = {"id": "smi.v2.compile.local-dependency", "oracle": str(ORACLE_PATH), "params": {}}
        lock = json.loads(ORACLE_PATH.read_text(encoding="utf-8"))
        digest_hex = "a" * 64
        outputs = {f"{mod}.json": digest_hex for mod in lock["modules"]}
        fixture = {"sources": lock["sources"], "outputs": outputs}
        observed = {
            "modules": lock["modules"],
            "target": lock["target"],
            "outcomes": {mod: "compiled" for mod in lock["modules"]},
            "missing": [],
            "warnings": 0,
            "artifact_hashes": outputs,
        }
        proof_v010 = suite.verify(profile, fixture, observed)
        self.assertNotIn("oid_completeness", proof_v010)
        observed_ok = {**observed, "symbols": {"testObj": {"oid": "1.3.6.1.4.1.99999.1"}}}
        proof_with_oid = suite.verify(profile, fixture, observed_ok)
        self.assertTrue(proof_with_oid["oid_completeness"]["all_resolved"])
        observed_zero = {**observed, "symbols": {"testObj": {"oid": "not.a.numeric.oid"}}}
        with self.assertRaisesRegex(ValueError, "zero resolved numeric OIDs"):
            suite.verify(profile, fixture, observed_zero)
        acct = suite.verify_accounting(lock, observed_ok)
        self.assertEqual(acct["bootstrap"]["compiled_targets"], sorted(lock["modules"]))
