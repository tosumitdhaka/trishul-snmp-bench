"""Unit tests for modular Python SNMP adapter descriptors and runner."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = ROOT / "adapters" / "snmp"

EXPECTED_DESCRIPTORS = [
    ("trishul_snmp.json", "trishul-snmp", "python-api", "python-snmp-typed"),
    ("trishul_snmp_rust_py.json", "trishul-snmp-rust-py", "python-native-binding", "python-snmp-values"),
    ("pysnmp_v3arch.json", "pysnmp-v3arch", "python-api", "python-snmp-v3arch"),
    ("pysnmp_v1arch.json", "pysnmp-v1arch", "python-api", "python-snmp-v1arch"),
    ("puresnmp.json", "puresnmp", "python-api", "python-snmp-values"),
]


class SnmpPythonAdapterTests(unittest.TestCase):
    def test_descriptors_schema_and_cohorts(self):
        cohorts = set()
        for filename, expected_id, expected_iface, expected_cohort in EXPECTED_DESCRIPTORS:
            path = ADAPTER_DIR / filename
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["id"], expected_id)
            self.assertEqual(data["protocol"], 1)
            self.assertEqual(data["interface"], expected_iface)
            self.assertEqual(data["cohort"], expected_cohort)
            self.assertEqual(data["argv"][:4], ["{runtime}", "-I", "-B", "python_clients.py"])
            self.assertIsInstance(data["capabilities"], list)
            self.assertTrue(len(data["capabilities"]) >= 3)
            cohorts.add(data["cohort"])

        self.assertEqual(
            cohorts,
            {"python-snmp-typed", "python-snmp-values", "python-snmp-v3arch", "python-snmp-v1arch"},
        )
        rust_desc = json.loads((ADAPTER_DIR / "trishul_snmp_rust_py.json").read_text(encoding="utf-8"))
        self.assertIn("snmp.v2c.get.mixed-values", rust_desc["capabilities"])
        self.assertNotIn("snmp.v2c.get.mixed", rust_desc["capabilities"])
        pure_desc = json.loads((ADAPTER_DIR / "puresnmp.json").read_text(encoding="utf-8"))
        self.assertIn("snmp.v2c.get.mixed-values", pure_desc["capabilities"])
        self.assertNotIn("snmp.v2c.get.mixed", pure_desc["capabilities"])

    def test_pure_stdlib_import_and_unavailable_handling(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import python_clients
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        req = {"protocol": 1, "op": "probe", "profile": {"id": "snmp.v2c.get.integer"}, "context": {}}
        with patch("importlib.import_module", side_effect=ImportError("no module")):
            for flavor in python_clients.FLAVORS:
                res = python_clients.serve(flavor, req)
                self.assertEqual(res["protocol"], 1)
                self.assertEqual(res["status"], "unavailable")
                self.assertIn("not installed", res["reason"])

        bad_proto = python_clients.serve("trishul_snmp", {"protocol": True, "op": "probe", "profile": {"id": "x"}})
        self.assertEqual(bad_proto["status"], "error")

    def test_unsupported_profile_and_unknown_flavor(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import python_clients
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        unknown = python_clients.serve("nonexistent", {"protocol": 1, "op": "probe", "profile": {"id": "x"}})
        self.assertEqual(unknown["status"], "error")

        class FakeMod:
            __file__ = "/fake/mod.py"

        with patch.object(python_clients.importlib.metadata, "version", return_value="9.9.9"), patch.object(python_clients.importlib, "import_module", return_value=FakeMod()):
            res = python_clients.serve(
                "trishul_snmp_rust_py",
                {"protocol": 1, "op": "probe", "profile": {"id": "snmp.v2c.get.mixed"}, "context": {}},
            )
            self.assertEqual(res["status"], "unsupported")
            self.assertEqual(res["identity"]["version"], "9.9.9")

            ok = python_clients.serve(
                "trishul_snmp_rust_py",
                {"protocol": 1, "op": "probe", "profile": {"id": "snmp.v2c.get.mixed-values"}, "context": {}},
            )
            self.assertEqual(ok["status"], "ok")


if __name__ == "__main__":
    unittest.main()
