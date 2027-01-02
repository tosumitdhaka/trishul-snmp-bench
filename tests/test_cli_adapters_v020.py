"""Unit tests for tsnmp-py/tsnmp-rust SNMP CLI and tsmi-py/tsmi-rust/pysmi-cli SMI CLI adapters."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNMP_DIR = ROOT / "adapters" / "snmp"
SMI_DIR = ROOT / "adapters" / "smi"


class CliAdaptersV020Tests(unittest.TestCase):
    def test_tsnmp_cli_descriptors_exist_and_share_snmp_cli_cohort(self):
        for fname, expected_id, expected_tool in (
            ("tsnmp_py_cli.json", "tsnmp-py-cli", "tsnmp-py"),
            ("tsnmp_rust_cli.json", "tsnmp-rust-cli", "tsnmp-rust"),
        ):
            obj = json.loads((SNMP_DIR / fname).read_text(encoding="utf-8"))
            self.assertEqual(obj["id"], expected_id)
            self.assertEqual(obj["cohort"], "snmp-cli")
            self.assertEqual(obj["argv"][-2:], ["tsnmp_cli.py", expected_tool])
            self.assertIn("snmp.v2c.get.integer", obj["capabilities"])
            self.assertIn("snmp.v2c.walk.bulk200", obj["capabilities"])

    def test_tsnmp_cli_serve_probe_and_steady_state(self):
        sys.path.insert(0, str(SNMP_DIR))
        try:
            import tsnmp_cli
        finally:
            sys.path.remove(str(SNMP_DIR))

        calls = []

        def fake_runner(argv, _stdin, extra_env=None):
            calls.append((argv, extra_env))
            if "version" in argv or "--version" in argv:
                return 0, b"0.7.4\n", b""
            payload = json.dumps({"varbinds": [{"oid": "1.3.6.1.2.1.1.3.0", "type": "INTEGER", "value": 42}]})
            return 0, payload.encode("utf-8"), b""

        res = tsnmp_cli.serve(
            "tsnmp-py",
            {
                "protocol": 1,
                "op": "run",
                "profile": {"id": "snmp.v2c.get.integer"},
                "context": {
                    "host": "127.0.0.1",
                    "port": 1161,
                    "community": "public",
                    "oids": ["1.3.6.1.2.1.1.3.0"],
                    "timing_scope": "steady-state",
                    "warmup_ops": 1,
                    "measure_ops": 2,
                },
            },
            which=lambda _name: "/usr/local/bin/tsnmp",
            runner=fake_runner,
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["timing"]["scope"], "steady-state")
        self.assertEqual(res["timing"]["ops"], 2)
        self.assertEqual(len(res["observed"]["replies"]), 2)
        self.assertEqual(res["observed"]["replies"][0], [["1.3.6.1.2.1.1.3.0", "INTEGER", 42]])

    def test_smi_cli_tsmi_py_tsmi_rust_and_pysmi_cli_argv(self):
        sys.path.insert(0, str(SMI_DIR))
        try:
            import native_smi_cli
        finally:
            sys.path.remove(str(SMI_DIR))

        ctx = {"source": "/tmp/src", "output": "/tmp/out", "target": "COUNTER-READOUT"}
        argv_py = native_smi_cli._cli_args("tsmi-py", "/bin/tsmi", "emit", ctx)
        self.assertEqual(argv_py[:4], ["/bin/tsmi", "compile", "--cache-dir", ""])
        self.assertIn("--mib-dir", argv_py)
        self.assertIn("--output-dir", argv_py)

        for deprecated in ("tsmi-rust", "trishul-smi"):
            with self.assertRaisesRegex(ValueError, "SHA-bound"):
                native_smi_cli._cli_args(deprecated, "/bin/tsmi-rust", "emit", ctx)
            def never_lookup(_name):
                self.fail("deprecated wrapper attempted PATH lookup")
            result = native_smi_cli.serve(deprecated, {"protocol": 1, "op": "run",
                "profile": {"id": "smi.v2.compile.local-dependency"}, "context": ctx}, which=never_lookup)
            self.assertEqual(result["status"], "unsupported")
            self.assertIn("SHA-bound", result["reason"])

        argv_pysmi = native_smi_cli._cli_args("pysmi-cli", "/bin/mibdump", "emit", ctx)
        self.assertIn("--destination-format=json", argv_pysmi)
        self.assertIn("--mib-source=file:///tmp/src", argv_pysmi)


if __name__ == "__main__":
    unittest.main()
