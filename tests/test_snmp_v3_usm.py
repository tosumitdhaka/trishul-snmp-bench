"""Unit tests for pure-stdlib SNMPv3 USM codec, responder, suite, CLI builders, and PyO3 lock check."""
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from adapters.snmp import netsnmp_cli, tsnmp_cli
from core import driver
from suites.snmp import ber, suite, workloads


class SnmpV3UsmTests(unittest.TestCase):
    def test_rfc3414_sha1_test_vector(self):
        # RFC 3414 Appendix A.3.2 test vector
        password = "maplesyrup"
        engine_id = bytes.fromhex("000000000000000000000002")
        ku = ber.usm_password_to_key(password, "sha1")
        self.assertEqual(
            ku.hex(),
            "9fb5cc0381497b3793528939ff788d5d79145211",
        )
        kul = ber.usm_localize_key(password, engine_id, "sha1")
        self.assertEqual(
            kul.hex(),
            "6695febc9288e36282235fc7151f128497b38f3f",
        )

    def test_v3_encode_decode_and_hmac_verification(self):
        engine_id = bytes.fromhex("80001f888000000000000001")
        for proto in ("sha1", "sha256"):
            kul = ber.usm_localize_key("benchauthpass123", engine_id, proto)
            pkt = ber.encode_v3_message(
                msg_id=101,
                msg_flags=0x05,  # auth + reportable
                engine_id=engine_id,
                engine_boots=1,
                engine_time=42,
                username="benchuser",
                pdu_tag=ber.PDU_GET,
                req_id=7,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[("1.3.6.1.2.1.1.7.0", (ber.TAG_NULL, None))],
                auth_protocol=proto,
                kul=kul,
            )
            dec = ber.decode_v3_message(pkt)
            self.assertEqual(dec["version"], 3)
            self.assertEqual(dec["msg_id"], 101)
            self.assertTrue(dec["auth_flag"])
            self.assertFalse(dec["priv_flag"])
            self.assertEqual(dec["username"], "benchuser")
            self.assertTrue(ber.verify_v3_auth(pkt, dec, kul, proto))
            # Flipping a byte in the payload must fail HMAC verification
            tampered = pkt[:-1] + bytes([pkt[-1] ^ 0xFF])
            self.assertFalse(ber.verify_v3_auth(tampered, dec, kul, proto))

    def test_local_responder_v3_discovery_and_auth_get(self):
        engine_id = bytes.fromhex("80001f888000000000000001")
        store = {"1.3.6.1.2.1.1.7.0": (ber.TAG_INTEGER, 72)}
        users = {"benchuser": {"auth_protocol": "sha256", "auth_password": "benchauthpass123"}}
        with (
            workloads.LocalSnmpResponder(store, v3_engine_id=engine_id, v3_users=users) as resp,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
        ):
            sock.settimeout(2.0)
            # 1. Discovery probe (empty engineID)
            disc = ber.encode_v3_message(
                msg_id=1,
                msg_flags=0x04,
                engine_id=b"",
                engine_boots=0,
                engine_time=0,
                username="",
                pdu_tag=ber.PDU_GET,
                req_id=1,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[],
            )
            sock.sendto(disc, (resp.host, resp.port))
            raw_rep, _ = sock.recvfrom(65535)
            rep = ber.decode_v3_message(raw_rep)
            self.assertEqual(rep["pdu_tag"], ber.PDU_REPORT)
            self.assertEqual(rep["engine_id"], engine_id)
            self.assertEqual(rep["varbinds"][0][0], "1.3.6.1.6.3.15.1.1.4.0")

            # 2. Authenticated GET using discovered boots/time
            kul = ber.usm_localize_key("benchauthpass123", engine_id, "sha256")
            get_pkt = ber.encode_v3_message(
                msg_id=2,
                msg_flags=0x05,
                engine_id=engine_id,
                engine_boots=rep["engine_boots"],
                engine_time=rep["engine_time"],
                username="benchuser",
                pdu_tag=ber.PDU_GET,
                req_id=2,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[("1.3.6.1.2.1.1.7.0", (ber.TAG_NULL, None))],
                auth_protocol="sha256",
                kul=kul,
            )
            sock.sendto(get_pkt, (resp.host, resp.port))
            raw_ans, _ = sock.recvfrom(65535)
            ans = ber.decode_v3_message(raw_ans)
            self.assertEqual(ans["pdu_tag"], ber.PDU_RESPONSE)
            self.assertTrue(ber.verify_v3_auth(raw_ans, ans, kul, "sha256"))
            self.assertEqual(ans["varbinds"], [("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))])

            # 3. Wrong digest triggers usmStatsWrongDigests REPORT
            bad_kul = ber.usm_localize_key("wrongpassword99", engine_id, "sha256")
            bad_pkt = ber.encode_v3_message(
                msg_id=3,
                msg_flags=0x05,
                engine_id=engine_id,
                engine_boots=rep["engine_boots"],
                engine_time=rep["engine_time"],
                username="benchuser",
                pdu_tag=ber.PDU_GET,
                req_id=3,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[("1.3.6.1.2.1.1.7.0", (ber.TAG_NULL, None))],
                auth_protocol="sha256",
                kul=bad_kul,
            )
            sock.sendto(bad_pkt, (resp.host, resp.port))
            raw_bad, _ = sock.recvfrom(65535)
            bad_rep = ber.decode_v3_message(raw_bad)
            self.assertEqual(bad_rep["pdu_tag"], ber.PDU_REPORT)
            self.assertEqual(bad_rep["varbinds"][0][0], "1.3.6.1.6.3.15.1.1.5.0")

    def test_suite_verify_v3_enforces_wire_packets_and_hmac(self):
        oracle = str(Path(__file__).resolve().parents[1] / "suites" / "snmp" / "oracle.json")
        profile = {
            "id": "snmp.v3.usm.get",
            "oracle": oracle,
            "params": {"count": 1, "security_level": "authNoPriv", "auth_protocol": "sha256"},
        }
        # Reject empty wire or forged hex
        with self.assertRaises(ValueError):
            suite.verify(profile, {"exchanges": [], "errors": []}, {"replies": [[["1.3.6.1.2.1.1.7.0", "INTEGER", 72]]]})
        with self.assertRaises(ValueError):
            suite.verify(profile, {"exchanges": [[50000, "deadbeef", "cafebabe"]], "errors": []}, {"replies": [[["1.3.6.1.2.1.1.7.0", "INTEGER", 72]]]})
        # Reject invalid v3 params
        for bad_params in (
            {"security_level": "authPriv"},
            {"auth_protocol": "md5"},
            {"security_level": "noAuthNoPriv", "auth_protocol": "sha256"},
            {"engine_id": "not-hex"},
        ):
            with self.assertRaises(ValueError):
                suite.oracle({"id": "snmp.v3.usm.get", "oracle": oracle, "params": bad_params})

        # Valid encoded authNoPriv SHA-256 packets pass
        eid = bytes.fromhex("80001f888000000000000001")
        kul = ber.usm_localize_key("benchauthpass123", eid, "sha256")
        req_pkt = ber.encode_v3_message(
            msg_id=1, msg_flags=0x05, engine_id=eid, engine_boots=1, engine_time=10,
            username="benchuser", pdu_tag=ber.PDU_GET, req_id=1, err_or_non_rep=0, err_idx_or_max_rep=0,
            varbinds=[("1.3.6.1.2.1.1.7.0", (ber.TAG_NULL, None))], auth_protocol="sha256", kul=kul,
        )
        resp_pkt = ber.encode_v3_message(
            msg_id=1, msg_flags=0x01, engine_id=eid, engine_boots=1, engine_time=10,
            username="benchuser", pdu_tag=ber.PDU_RESPONSE, req_id=1, err_or_non_rep=0, err_idx_or_max_rep=0,
            varbinds=[("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))], auth_protocol="sha256", kul=kul,
        )
        proof = suite.verify(
            profile,
            {"exchanges": [[50000, req_pkt.hex(), resp_pkt.hex()]], "errors": []},
            {"replies": [[["1.3.6.1.2.1.1.7.0", "python-int", 72]]]},
        )
        self.assertEqual(proof["requests"], 1)
        # Tampered HMAC must fail verify()
        bad_resp = resp_pkt[:-1] + bytes([resp_pkt[-1] ^ 0xFF])
        with self.assertRaises(ValueError):
            suite.verify(
                profile,
                {"exchanges": [[50000, req_pkt.hex(), bad_resp.hex()]], "errors": []},
                {"replies": [[["1.3.6.1.2.1.1.7.0", "INTEGER", 72]]]},
            )

    def test_cli_v3_argv_builders(self):
        ctx = {
            "host": "127.0.0.1",
            "port": 16161,
            "oids": ["1.3.6.1.2.1.1.7.0"],
            "security_level": "authNoPriv",
            "auth_protocol": "sha256",
            "username": "benchuser",
            "auth_password": "benchauthpass123",
        }
        ns_argv = netsnmp_cli._build_argv("/usr/bin/snmpget", "snmp.v3.usm.get", "3", ctx)
        self.assertIn("-v3", ns_argv)
        self.assertIn("SHA-256", ns_argv)
        self.assertIn("benchuser", ns_argv)

        ts_argv = tsnmp_cli._build_argv("/usr/bin/tsnmp", "snmp.v3.usm.get", ctx)
        self.assertIn("--snmp-version", ts_argv)
        self.assertIn("3", ts_argv)
        self.assertIn("--auth-protocol", ts_argv)
        self.assertIn("sha256", ts_argv)

    def test_driver_native_binding_accepts_pyo3_package_init(self):
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "pyo3_pkg"
            pkg_dir.mkdir()
            init_py = pkg_dir / "__init__.py"
            init_py.write_text("# wrapper\n", encoding="utf-8")
            (pkg_dir / "pyo3_pkg.cpython-311-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")

            pure_dir = Path(td) / "pure_pkg"
            pure_dir.mkdir()
            pure_init = pure_dir / "__init__.py"
            pure_init.write_text("# pure python\n", encoding="utf-8")

            adapter = {
                "id": "test-pyo3",
                "interface": "python-native-binding",
                "argv": ["{runtime}", "-I", "-B", "dummy.py"],
                "capabilities": ["snmp.v2c.get.integer"],
            }
            arm = {"id": "arm1", "identity": {"runtime": "/bin/python3", "packages": []}}
            profile = {"id": "snmp.v2c.get.integer", "params": {}}
            policy = {"mode": "functional"}

            # With sibling .so, should pass the native-binding check and proceed to response()
            with (
                mock.patch.object(
                    driver,
                    "inspect",
                    return_value=(
                        {"runtime": "/bin/python3", "packages": [{"distribution": "d", "version": "1", "module": "m"}]},
                        str(init_py),
                    ),
                ),
                mock.patch.object(driver, "response", side_effect=driver.Exclusion("unsupported", "reached_probe")),
            ):
                res = driver.execute(arm, adapter, {}, Path(td), mock.MagicMock(), profile, policy, None)
            self.assertEqual(res["status"], "unsupported")
            self.assertEqual(res["reason"], "reached_probe")

            # Without sibling .so, pure-Python __init__.py must fail closed with mismatch
            with mock.patch.object(
                driver,
                "inspect",
                return_value=(
                    {"runtime": "/bin/python3", "packages": [{"distribution": "d", "version": "1", "module": "m"}]},
                    str(pure_init),
                ),
            ):
                res2 = driver.execute(arm, adapter, {}, Path(td), mock.MagicMock(), profile, policy, None)
            self.assertEqual(res2["status"], "mismatch")


if __name__ == "__main__":
    unittest.main()
