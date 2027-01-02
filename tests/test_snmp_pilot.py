"""No optional participant package needed for fixture and replay-negative checks."""
import copy
import importlib.util
from pathlib import Path
import socket
import unittest

BASE = Path(__file__).resolve().parents[1] / "suites" / "snmp"
SPEC = importlib.util.spec_from_file_location("snmp_pilot", BASE / "suite.py")
suite = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(suite)

# Independent known GET and response bytes (short BER, request id 17).
GET = bytes.fromhex("3025020101040562656e6368a019020111020100020100300e300c06082b060102010107000500")
REPLY = bytes.fromhex("3026020101040562656e6368a21a020111020100020100300f300d06082b06010201010700020148")


class PilotTest(unittest.TestCase):
    def setUp(self):
        self.profile = {"id":"snmp.v2c.get.integer","params":{},"oracle":str(BASE / "oracle.json")}
        self.row = ["1.3.6.1.2.1.1.7.0", "INTEGER", 72]
        self.obs = {"replies":[[self.row], [self.row]]}

    def test_actual_session_packets_and_strict_replay(self):
        with suite.prepare(self.profile, None) as s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            for _ in range(2):
                client.sendto(GET, ("127.0.0.1", s.context["port"]))
                self.assertEqual(REPLY, client.recvfrom(256)[0])
            wire = s.finish()
        proof = suite.verify(self.profile, wire, self.obs)
        self.assertEqual((2, 2, 1), (proof["requests"], proof["responses"], proof["source_count"]))
        for case in ("wrong-reply", "wrong-request", "extra", "different-sources", "fixture-error"):
            with self.subTest(case=case):
                x = copy.deepcopy(wire)
                if case == "wrong-reply": x["exchanges"][1][2] = GET.hex()
                if case == "wrong-request": x["exchanges"][1][1] = REPLY.hex()
                if case == "extra": x["exchanges"].append(x["exchanges"][0])
                if case == "different-sources": x["exchanges"][0][0] = x["exchanges"][0][0] % 65535 + 1
                if case == "fixture-error": x["errors"].append("failed")
                with self.assertRaises(ValueError):
                    suite.verify(self.profile, x, self.obs)
        for row in (["1.2", "INTEGER", 72], [self.row[0],"Counter32",72], [self.row[0],"INTEGER", True]):
            with self.subTest(row=row), self.assertRaises(ValueError):
                suite.verify(self.profile, wire, {"replies":[[row], [row]]})
        bindings = {"replies":[[[self.row[0], "python-int", 72]]] * 2}
        self.assertEqual(proof, suite.verify(self.profile, wire, bindings))

    def test_mixed_primitive_is_only_values_profile(self):
        self.profile["id"] = "snmp.v2c.get.mixed"
        rows = suite.oracle(self.profile)
        rid = bytes.fromhex("020111")
        report = {"exchanges": [[12345, suite.packet(rid, rows, False).hex(),
                                   suite.packet(rid, rows, True).hex()]] * 2,
                  "errors": []}
        primitive = {"replies": [[
            [rows[0][0], "python-int", rows[0][2]],
            [rows[1][0], "python-bytes", rows[1][2]]]] * 2}
        with self.assertRaises(ValueError):
            suite.verify(self.profile, report, primitive)
        self.profile["id"] = "snmp.v2c.get.mixed-values"
        proof = suite.verify(self.profile, report, primitive)
        self.assertEqual(proof["bindings_per_pdu"], 2)
        wrong = copy.deepcopy(primitive)
        wrong["replies"][0][1][1] = "python-int"
        with self.assertRaises(ValueError):
            suite.verify(self.profile, report, wrong)

    def test_stop_on_wrong_profile(self):
        self.profile["params"] = {"host":"1.2.3.4"}
        with self.assertRaises(ValueError), suite.prepare(self.profile, None):
            self.fail("unexpected context")

    def test_allow_ephemeral_ports(self):
        wire = {
            "exchanges": [
                [40001, GET.hex(), REPLY.hex()],
                [40002, GET.hex(), REPLY.hex()],
            ],
            "errors": [],
        }
        # Default (False) rejects distinct ephemeral source ports.
        with self.assertRaisesRegex(ValueError, "one source"):
            suite.verify(self.profile, wire, self.obs)
        # Explicit False also rejects distinct ports.
        self.profile["params"] = {"allow_ephemeral_ports": False}
        with self.assertRaisesRegex(ValueError, "one source"):
            suite.verify(self.profile, wire, self.obs)
        # Explicit True accepts 1 <= len(ports) <= COUNT and reports source_count.
        self.profile["params"] = {"allow_ephemeral_ports": True}
        proof = suite.verify(self.profile, wire, self.obs)
        self.assertEqual(proof["source_count"], 2)
        # Non-bool values are rejected.
        for bad in (1, "true", None, []):
            with self.subTest(bad=bad):
                self.profile["params"] = {"allow_ephemeral_ports": bad}
                with self.assertRaisesRegex(ValueError, "boolean"):
                    suite.verify(self.profile, wire, self.obs)


if __name__ == "__main__":
    unittest.main()
