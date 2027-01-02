"""A peer cannot claim unavailable functionality or use default HTTP borrowers."""
import json
import unittest
from pathlib import Path

from adapters.smi import native_smi_cli

ROOT = Path(__file__).resolve().parents[1] / "adapters/smi"


class PeerCapabilities(unittest.TestCase):
    def test_pysmi_api_only_claims_validated_oracle(self):
        self.assertEqual(json.loads((ROOT / "pysmi.json").read_bytes())["capabilities"],
                         ["smi.v2.compile.local-dependency"])

    def test_unqualified_cli_profiles_are_not_advertised(self):
        for name in ("pysmi_cli.json", "smidump.json"):
            with self.subTest(name=name):
                self.assertEqual(json.loads((ROOT / name).read_bytes())["capabilities"], [])

    def test_direct_pysmi_cli_request_cannot_fall_back_to_http(self):
        def not_allowed(*args, **kwargs):
            self.fail("unqualified PySMI CLI attempted execution")

        for operation in ("probe", "run"):
            out = native_smi_cli.serve(
                "pysmi-cli",
                {"protocol": 1, "op": operation, "profile": {"id": "smi.v2.compile.local-dependency"},
                 "context": {"source": "/tmp/source", "output": "/tmp/output", "target": "NO-MIB"}},
                which=not_allowed, runner=not_allowed, version_runner=not_allowed,
            )
            self.assertEqual(out["status"], "unsupported")


if __name__ == "__main__":
    unittest.main()
