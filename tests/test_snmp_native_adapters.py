import importlib.util
import json
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_PATH = ROOT / "adapters" / "snmp" / "netsnmp_cli.py"
spec = importlib.util.spec_from_file_location("netsnmp_cli", ADAPTER_PATH)
netsnmp_cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(netsnmp_cli)


class SnmpNativeAdaptersTests(unittest.TestCase):
    def test_cargo_manifest_contract(self):
        cargo_path = ROOT / "runners" / "snmp-native" / "Cargo.toml"
        data = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
        pkg = data["package"]
        self.assertEqual(pkg["name"], "snmp-native")
        self.assertEqual(pkg["edition"], "2024")
        self.assertEqual(pkg["rust-version"], "1.88")

        features = data["features"]
        self.assertEqual(features["default"], [])
        self.assertIn("dep:trishul-snmp", features["arm-trishul-v2c"])
        self.assertIn("trishul-snmp/v3", features["arm-trishul-v3"])
        self.assertIn("dep:snmp2", features["arm-snmp2"])
        self.assertIn("dep:async-snmp", features["arm-async-snmp"])

        deps = data["dependencies"]
        self.assertEqual(deps["trishul-snmp"]["version"], "0.2.4")
        self.assertFalse(deps["trishul-snmp"]["default-features"])
        self.assertEqual(deps["snmp2"]["version"], "0.5.3")
        self.assertFalse(deps["snmp2"]["default-features"])
        self.assertEqual(
            deps["snmp2"]["features"],
            ["tokio", "crypto-rust", "heap_buffers"],
        )

    def test_adapter_descriptors_and_cohorts(self):
        rust = json.loads((ROOT / "adapters" / "snmp" / "rust_native.json").read_text("utf-8"))
        self.assertEqual(rust["protocol"], 1)
        self.assertEqual(rust["interface"], "native-executable")
        self.assertEqual(rust["cohort"], "snmp-rust")
        self.assertEqual(rust["argv"], ["{runtime}"])
        for cap in (
            "snmp.v2c.get.integer",
            "snmp.v2c.get.mixed-typed",
            "snmp.v2c.get.mixed-values",
            "snmp.v2c.get.batch20",
            "snmp.v2c.walk.bulk200",
            "snmp.v2c.get.concurrent32",
            "snmp.v3.usm.get",
        ):
            self.assertIn(cap, rust["capabilities"])

        cli = json.loads((ROOT / "adapters" / "snmp" / "netsnmp_cli.json").read_text("utf-8"))
        self.assertEqual(cli["protocol"], 1)
        self.assertEqual(cli["interface"], "native-executable")
        self.assertEqual(cli["cohort"], "snmp-cli")
        for cap in (
            "snmp.v2c.get.integer",
            "snmp.v2c.get.mixed",
            "snmp.v2c.get.batch20",
            "snmp.v2c.walk.bulk200",
            "snmp.v1.get.integer",
            "snmp.v2c.set.readback",
        ):
            self.assertIn(cap, cli["capabilities"])

    def test_parse_output_all_snmp_types(self):
        sample = "\n".join([  # noqa: FLY002
            ".1.3.6.1.2.1.1.1.0 = STRING: \"test-agent\"",
            ".1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.9999",
            ".1.3.6.1.2.1.1.3.0 = Timeticks: (12345) 0:02:03.45",
            ".1.3.6.1.2.1.2.2.1.3.1 = INTEGER: 6",
            ".1.3.6.1.2.1.2.2.1.10.1 = Counter32: 42000",
            ".1.3.6.1.2.1.2.2.1.5.1 = Gauge32: 1000000000",
            ".1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 999999999999",
            ".1.3.6.1.2.1.4.20.1.1.127.0.0.1 = IpAddress: 127.0.0.1",
        ])
        self.assertEqual(
            netsnmp_cli.parse_output(sample),
            [
                ["1.3.6.1.2.1.1.1.0", "STRING", "test-agent"],
                ["1.3.6.1.2.1.1.2.0", "OID", "1.3.6.1.4.1.9999"],
                ["1.3.6.1.2.1.1.3.0", "TimeTicks", 12345],
                ["1.3.6.1.2.1.2.2.1.3.1", "INTEGER", 6],
                ["1.3.6.1.2.1.2.2.1.10.1", "Counter32", 42000],
                ["1.3.6.1.2.1.2.2.1.5.1", "Gauge32", 1000000000],
                ["1.3.6.1.2.1.31.1.1.1.6.1", "Counter64", 999999999999],
                ["1.3.6.1.2.1.4.20.1.1.127.0.0.1", "IpAddress", "127.0.0.1"],
            ],
        )

    def test_netsnmp_cli_unavailable_and_mock_run_env_isolation(self):
        req = {
            "protocol": 1,
            "op": "probe",
            "profile": {"id": "snmp.v2c.get.integer"},
        }
        absent = netsnmp_cli.serve(req, which=lambda _: None)
        self.assertEqual(absent["status"], "unavailable")

        calls = []

        def fake_runner(argv, timeout=25, extra_env=None):
            calls.append((argv, extra_env))
            return 0, b".1.3.6.1.2.1.1.7.0 = INTEGER: 72\n", b""

        run_req = {
            "protocol": 1,
            "op": "run",
            "profile": {"id": "snmp.v2c.get.integer"},
            "context": {
                "host": "127.0.0.1",
                "port": 16100,
                "community": "public",
                "oids": ["1.3.6.1.2.1.1.7.0"],
                "count": 1,
            },
        }
        res = netsnmp_cli.serve(run_req, which=lambda _: "/usr/bin/snmpget", runner=fake_runner)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["observed"]["replies"], [[["1.3.6.1.2.1.1.7.0", "INTEGER", 72]]])
        self.assertEqual(len(calls), 1)
        argv, extra_env = calls[0]
        self.assertEqual(extra_env, {"MIBDIRS": ""})
        self.assertIn("-m", argv)
        self.assertEqual(argv[argv.index("-m") + 1], "")
        self.assertIn("-On", argv)
        self.assertIn("-r", argv)
        self.assertEqual(argv[argv.index("-r") + 1], "0")
        self.assertIn("--", argv)

    def test_netsnmp_cli_version_detection_dash_guard_and_error_boundary(self):
        def fake_ver(argv, timeout=10, extra_env=None):
            return 0, b"", b"NET-SNMP version: 5.9.4\n"

        def bad_runner(argv, timeout=25, extra_env=None):
            raise OSError("exec failed")

        probe = netsnmp_cli.serve(
            {"protocol": 1, "op": "probe", "profile": {"id": "snmp.v2c.get.integer"}},
            which=lambda _: "/usr/bin/snmpget",
            version_runner=fake_ver,
        )
        self.assertEqual(probe["status"], "ok")
        self.assertEqual(probe["identity"]["version"], "5.9.4")

        bad_oid = netsnmp_cli.serve(
            {
                "protocol": 1,
                "op": "run",
                "profile": {"id": "snmp.v2c.get.integer"},
                "context": {
                    "host": "127.0.0.1",
                    "port": 16100,
                    "community": "public",
                    "oids": ["-c"],
                    "count": 1,
                },
            },
            which=lambda _: "/usr/bin/snmpget",
            runner=bad_runner,
        )
        self.assertEqual(bad_oid["status"], "error")
        self.assertIn("unsafe", bad_oid["reason"])

        exec_err = netsnmp_cli.serve(
            {
                "protocol": 1,
                "op": "run",
                "profile": {"id": "snmp.v2c.get.integer"},
                "context": {
                    "host": "127.0.0.1",
                    "port": 16100,
                    "community": "public",
                    "oids": ["1.3.6.1.2.1.1.7.0"],
                    "count": 1,
                },
            },
            which=lambda _: "/usr/bin/snmpget",
            runner=bad_runner,
        )
        self.assertEqual(exec_err["status"], "error")
        self.assertIn("OSError", exec_err["reason"])


if __name__ == "__main__":
    unittest.main()
