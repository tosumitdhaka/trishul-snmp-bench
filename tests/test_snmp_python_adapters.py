"""Unit tests for modular Python SNMP adapter descriptors and runner."""
import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = ROOT / "adapters" / "snmp"

EXPECTED_DESCRIPTORS = [
    ("trishul_snmp.json", "trishul-snmp", "python-api", "snmp-python-typed"),
    ("trishul_snmp_rust_py.json", "trishul-snmp-rust-py", "python-native-binding", "snmp-python-pyo3"),
    ("pysnmp_v3arch.json", "pysnmp-v3arch", "python-api", "snmp-python-v3arch"),
    ("pysnmp_v1arch.json", "pysnmp-v1arch", "python-api", "snmp-python-v1arch"),
    ("puresnmp.json", "puresnmp", "python-api", "snmp-python-values"),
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
            {
                "snmp-python-typed",
                "snmp-python-pyo3",
                "snmp-python-values",
                "snmp-python-v3arch",
                "snmp-python-v1arch",
            },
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

        with (
            patch.object(python_clients.importlib.metadata, "version", return_value="9.9.9"),
            patch.object(python_clients.importlib, "import_module", return_value=FakeMod()),
        ):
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

    def test_trishul_rust_client_without_close_and_steady_state(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import python_clients
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        class NoCloseV2cClient:
            def __init__(self, host, port, community, retries, timeout):
                pass

            def get(self, oid):
                return (oid, 72)

            def get_many(self, oids):
                return [(oids[0], 72), (oids[1], b"ok")]

        fake_pkg = type("FakeTrishulRust", (), {"V2cClient": NoCloseV2cClient})
        ctx = {
            "host": "127.0.0.1",
            "port": 16100,
            "community": "bench",
            "oids": ["1.3.6.1.2.1.1.7.0", "1.3.6.1.2.1.1.5.0"],
            "count": 2,
            "timing_scope": "steady-state",
            "warmup_ops": 1,
            "measure_ops": 2,
        }
        with patch.dict(sys.modules, {"trishul_snmp_rust": fake_pkg}):
            replies, timing = python_clients._run_trishul_rust_py("snmp.v2c.get.mixed-values", ctx)
        expected = [
            [["1.3.6.1.2.1.1.7.0", "python-int", 72], ["1.3.6.1.2.1.1.5.0", "python-bytes", b"ok".hex()]]
        ] * 2
        self.assertEqual(replies, expected)
        self.assertEqual(timing["scope"], "steady-state")
        self.assertEqual(timing["ops"], 2)
        self.assertEqual(len(timing["per_op_ns"]), 2)
        self.assertGreaterEqual(timing["elapsed_ns"], sum(timing["per_op_ns"]))

    def test_puresnmp_uses_pywrapper(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import python_clients
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        wrapped = []

        class FakeClient:
            def __init__(self, host, creds, port):
                self.host, self.creds, self.port = host, creds, port

        class FakePyWrapper:
            def __init__(self, inner):
                wrapped.append(inner)

            async def multiget(self, oids):
                assert all(isinstance(o, str) for o in oids)
                return [72, bytearray(b"ok")][: len(oids)]

        fake_puresnmp = type(
            "FakePureSnmp",
            (),
            {"Client": FakeClient, "PyWrapper": FakePyWrapper, "V2C": lambda comm: ("v2c", comm)},
        )
        ctx = {
            "host": "127.0.0.1",
            "port": 16100,
            "community": "bench",
            "oids": ["1.3.6.1.2.1.1.7.0", "1.3.6.1.2.1.1.5.0"],
            "count": 2,
        }
        with patch.dict(sys.modules, {"puresnmp": fake_puresnmp}):
            replies, timing = asyncio.run(python_clients._run_puresnmp("snmp.v2c.get.mixed-values", ctx))
        self.assertEqual(len(wrapped), 1)
        self.assertIsInstance(wrapped[0], FakeClient)
        self.assertIsNone(timing)
        self.assertEqual(
            replies,
            [[["1.3.6.1.2.1.1.7.0", "python-int", 72], ["1.3.6.1.2.1.1.5.0", "python-bytes", b"ok".hex()]]] * 2,
        )


if __name__ == "__main__":
    unittest.main()
