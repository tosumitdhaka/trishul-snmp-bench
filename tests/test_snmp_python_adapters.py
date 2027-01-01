"""Unit tests for modular Python SNMP adapters (pure stdlib)."""
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

from core import manifest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = ROOT / "adapters" / "snmp"
RUNNER = ADAPTER_DIR / "python_clients.py"

DESCRIPTORS = [
    ("trishul_snmp.json", "python-snmp-typed"),
    ("trishul_snmp_rust_py.json", "python-snmp-values"),
    ("pysnmp_v3arch.json", "python-snmp-v3arch"),
    ("pysnmp_v1arch.json", "python-snmp-v1arch"),
    ("puresnmp.json", "python-snmp-typed"),
]


class SnmpPythonAdapterTests(unittest.TestCase):
    def test_descriptors_valid_and_cohorts_distinct(self):
        seen_cohorts = set()
        for filename, expected_cohort in DESCRIPTORS:
            with self.subTest(file=filename):
                data, pin = manifest.descriptor(ADAPTER_DIR / filename, suite=False)
                self.assertEqual(data["cohort"], expected_cohort)
                self.assertEqual(data["protocol"], 1)
                self.assertTrue(pin["descriptor"])
                seen_cohorts.add(data["cohort"])
        self.assertEqual(
            seen_cohorts,
            {"python-snmp-typed", "python-snmp-values", "python-snmp-v3arch", "python-snmp-v1arch"},
        )

    def test_unavailable_when_package_missing(self):
        req = {"protocol": 1, "op": "probe", "profile": {"id": "snmp.v2c.get.integer"}, "context": {}}
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(RUNNER), "puresnmp"],
            input=json.dumps(req),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = json.loads(proc.stdout)
        self.assertEqual(resp["protocol"], 1)
        self.assertEqual(resp["status"], "unavailable")
        self.assertTrue(resp["reason"])

    def test_probe_and_run_with_mock_module(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import python_clients
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        fake_mod = types.ModuleType("puresnmp")
        fake_mod.__file__ = "/fake/puresnmp/__init__.py"

        class FakeV2C:
            def __init__(self, community):
                self.community = community

        class FakeClient:
            def __init__(self, host, credentials, port=161):
                pass

            async def multiget(self, oids):
                return [42 for _ in oids]

        fake_mod.Client = FakeClient
        fake_mod.V2C = FakeV2C

        with patch.dict(sys.modules, {"puresnmp": fake_mod}), \
             patch("importlib.metadata.version", return_value="2.0.0"):
            probe = python_clients.serve(
                "puresnmp",
                {"protocol": 1, "op": "probe", "profile": {"id": "snmp.v2c.get.integer"}, "context": {}},
            )
            self.assertEqual(probe["status"], "ok")
            self.assertEqual(
                probe["identity"],
                {"distribution": "puresnmp", "version": "2.0.0",
                 "module": "puresnmp", "origin": "/fake/puresnmp/__init__.py"},
            )
            run = python_clients.serve(
                "puresnmp",
                {"protocol": 1, "op": "run", "profile": {"id": "snmp.v2c.get.integer"},
                 "context": {"host": "127.0.0.1", "port": 16100, "community": "public",
                             "count": 1, "oids": ["1.3.6.1.2.1.1.3.0"]}},
            )
            self.assertEqual(run["status"], "ok")
            self.assertEqual(
                run["observed"]["replies"],
                [[["1.3.6.1.2.1.1.3.0", "INTEGER", 42]]],
            )
