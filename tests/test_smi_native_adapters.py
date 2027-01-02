"""Unit tests for native SMI runner crate, adapter descriptors, and CLI wrapper."""
import json
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SMI_ADAPTER_DIR = ROOT / "adapters" / "smi"
CARGO_TOML = ROOT / "runners" / "smi-native" / "Cargo.toml"

DESCRIPTORS = [
    ("trishul_smi_rust_py.json", "smi-python", "python-native-binding"),
    ("tsmi_py_cli.json", "smi-cli", "native-executable"),
    ("tsmi_rust_cli.json", "smi-cli", "native-executable"),
    ("pysmi_cli.json", "smi-cli", "native-executable"),
    ("mib_rs.json", "smi-rust", "native-executable"),
    ("smidump.json", "smi-cli", "native-executable"),
]


class SmiNativeAdapterTests(unittest.TestCase):
    def test_cargo_manifest_edition_msrv_and_features(self):
        data = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pkg = data["package"]
        self.assertRegex(pkg["version"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(pkg["version"], pyproject["project"]["version"])
        self.assertEqual(pkg["edition"], "2024")
        self.assertEqual(pkg["rust-version"], "1.88")
        feats = data["features"]
        self.assertEqual(feats["default"], [])
        self.assertEqual(feats["arm-trishul-smi"], ["dep:trishul-smi"])
        self.assertEqual(feats["arm-mib-rs"], ["dep:mib-rs"])
        deps = data["dependencies"]
        self.assertTrue(deps["trishul-smi"]["optional"])
        self.assertTrue(deps["mib-rs"]["optional"])

    def test_descriptors_and_cohorts(self):
        cohorts = set()
        for filename, expected_cohort, expected_iface in DESCRIPTORS:
            with self.subTest(file=filename):
                obj = json.loads((SMI_ADAPTER_DIR / filename).read_text(encoding="utf-8"))
                self.assertEqual(obj["protocol"], 1)
                self.assertEqual(obj["cohort"], expected_cohort)
                self.assertEqual(obj["interface"], expected_iface)
                if filename in {"pysmi_cli.json", "smidump.json"}:
                    self.assertEqual(obj["capabilities"], [])
                else:
                    self.assertTrue(obj["capabilities"])
                cohorts.add(obj["cohort"])
        self.assertEqual(cohorts, {"smi-python", "smi-rust", "smi-cli"})

    def test_native_smi_cli_isolation_stage_and_unavailable(self):
        sys.path.insert(0, str(SMI_ADAPTER_DIR))
        try:
            import native_smi_cli
        finally:
            sys.path.remove(str(SMI_ADAPTER_DIR))

        bad = native_smi_cli.serve(
            "smidump",
            {"protocol": 1, "op": "probe", "profile": {"id": "smi.unknown"}, "context": {}},
        )
        self.assertEqual(bad["status"], "unsupported")

        miss = native_smi_cli.serve(
            "smidump",
            {"protocol": 1, "op": "run", "profile": {"id": "smi.v2.parse"}, "context": {}},
            which=lambda _: None,
        )
        self.assertEqual(miss["status"], "unavailable")

        captured = {}

        def fake_run(argv, payload=b"", extra_env=None):
            captured["argv"] = argv
            captured["extra_env"] = extra_env
            return 0, b"ok-output", b""

        def fake_ver(argv, payload=b"", extra_env=None):
            return 0, b"smidump 0.5.0\n", b""

        res = native_smi_cli.serve(
            "smidump",
            {"protocol": 1, "op": "run", "profile": {"id": "smi.v2.load"},
             "context": {"mib_path": "TEST-MIB.txt"}},
            which=lambda _: "/usr/bin/smidump",
            runner=fake_run,
            version_runner=fake_ver,
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["identity"]["version"], "0.5.0")
        self.assertEqual(res["observed"]["stage"], "load")
        self.assertEqual(res["observed"]["output_bytes"], len(b"ok-output"))
        self.assertEqual(captured["extra_env"], {"SMIPATH": ""})
        self.assertIn("--", captured["argv"])

    def test_native_smi_cli_suite_context_keys_and_dash_guard(self):
        sys.path.insert(0, str(SMI_ADAPTER_DIR))
        try:
            import native_smi_cli
        finally:
            sys.path.remove(str(SMI_ADAPTER_DIR))

        captured = {}

        def fake_run(argv, payload=b"", extra_env=None):
            captured["argv"] = argv
            return 0, b"{}", b""

        res = native_smi_cli.serve(
            "tsmi-py",
            {
                "protocol": 1,
                "op": "run",
                "profile": {"id": "smi.v2.compile.local-dependency"},
                "context": {
                    "source": "/tmp/in",
                    "output": "/tmp/out",
                    "target": "COUNTER-READOUT",
                    "subjects": ["COUNTER-BASE", "COUNTER-READOUT"],
                },
            },
            which=lambda _: "/usr/bin/tsmi",
            runner=fake_run,
        )
        self.assertEqual(res["status"], "ok")
        argv = captured["argv"]
        self.assertIn("--mib-dir", argv)
        self.assertIn("/tmp/in", argv)
        self.assertIn("--output-dir", argv)
        self.assertIn("/tmp/out", argv)
        self.assertIn("--", argv)
        self.assertEqual(argv[argv.index("--") + 1:], ["COUNTER-BASE", "COUNTER-READOUT"])

        bad_arg = native_smi_cli.serve(
            "smidump",
            {
                "protocol": 1,
                "op": "run",
                "profile": {"id": "smi.v2.load"},
                "context": {"source": "-evil"},
            },
            which=lambda _: "/usr/bin/smidump",
            runner=fake_run,
        )
        self.assertEqual(bad_arg["status"], "error")
        self.assertIn("unsafe", bad_arg["reason"])


if __name__ == "__main__":
    unittest.main()
