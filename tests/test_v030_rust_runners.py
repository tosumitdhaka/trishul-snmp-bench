"""Contract tests for v0.3.0 Rust native runners, feature gates, provenance, and adapter descriptors."""
import json
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class V030RustRunnersTests(unittest.TestCase):
    def test_trishul_smi_native_descriptor(self):
        desc = json.loads((ROOT / "adapters" / "smi" / "trishul_smi_native.json").read_text(encoding="utf-8"))
        self.assertEqual(desc["id"], "trishul-smi-native")
        self.assertEqual(desc["protocol"], 1)
        self.assertEqual(desc["cohort"], "smi-rust")
        self.assertEqual(desc["interface"], "native-executable")
        self.assertIn("smi.v2.compile.local-dependency", desc["capabilities"])
        self.assertIn("smi.v2.coverage.corpus", desc["capabilities"])
        self.assertIn("smi.v2.interop.bundle", desc["capabilities"])

    def test_cargo_manifests_keep_default_empty_and_unpublishable(self):
        for rel in ("runners/snmp-native/Cargo.toml", "runners/smi-native/Cargo.toml"):
            data = tomllib.loads((ROOT / rel).read_text(encoding="utf-8"))
            self.assertFalse(data["package"]["publish"])
            self.assertEqual(data["features"]["default"], [])

    def test_runners_wire_real_feature_gated_execution_and_provenance(self):
        snmp_rs = (ROOT / "runners" / "snmp-native" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("fn run_trishul_snmp", snmp_rs)
        self.assertIn("Manager::connect_v2c", snmp_rs)
        self.assertIn("Manager::connect_v3", snmp_rs)
        self.assertIn("bulkwalk", snmp_rs)
        self.assertIn("build_profile", snmp_rs)
        self.assertIn("crate_version", snmp_rs)
        self.assertIn("snmp.v2c.get.serial500", snmp_rs)
        self.assertIn("snmp.v2c.get.batch10", snmp_rs)

        smi_rs = (ROOT / "runners" / "smi-native" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("fn run_trishul_smi", smi_rs)
        self.assertIn("MibCompiler::new", smi_rs)
        self.assertIn("compile_modules", smi_rs)
        self.assertIn("smi.v2.coverage.corpus", smi_rs)
        self.assertIn("smi.v2.interop.bundle", smi_rs)
        self.assertIn("build_profile", smi_rs)
        self.assertIn("crate_version", smi_rs)


if __name__ == "__main__":
    unittest.main()
