"""Unit tests for golden SNMP BER wire vectors."""
import unittest

from suites.snmp import ber, wire_vectors


class SnmpWireVectorsTests(unittest.TestCase):
    def test_verify_all_vectors_passes(self):
        summary = wire_vectors.verify_all_vectors()
        self.assertGreaterEqual(summary["vector_count"], 8)
        self.assertIn("requests_sha256", summary)
        self.assertIn("responses_sha256", summary)

    def test_pr1_literal_vectors_preserved(self):
        req_hex = "302a020101040766697874757265a01c0201110201000201003011300f060b2b0601040181fd590b01010500"
        resp_hex = "302b020101040766697874757265a21d02011102010002010030123010060b2b0601040181fd590b01010201f8"
        req_decoded = ber.decode_message(bytes.fromhex(req_hex))
        resp_decoded = ber.decode_message(bytes.fromhex(resp_hex))
        self.assertEqual(req_decoded["version"], 1)
        self.assertEqual(req_decoded["community"], b"fixture")
        self.assertEqual(req_decoded["req_id"], 17)
        self.assertEqual(resp_decoded["pdu_tag"], ber.PDU_RESPONSE)
        self.assertEqual(resp_decoded["varbinds"][0][1][1], -8)

    def test_v1_trap_round_trip(self):
        encoded = ber.encode_trap_v1(
            community="public",
            enterprise="1.3.6.1.4.1.99999",
            agent_addr=bytes((127, 0, 0, 1)),
            generic_trap=6,
            specific_trap=42,
            timestamp=12345,
            varbinds=[("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))],
        )
        decoded = ber.decode_message(encoded)
        self.assertEqual(decoded["version"], 0)
        self.assertEqual(decoded["pdu_tag"], ber.PDU_TRAP_V1)
        self.assertEqual(decoded["enterprise"], "1.3.6.1.4.1.99999")
        self.assertEqual(decoded["agent_addr"], bytes((127, 0, 0, 1)))
        self.assertEqual(decoded["generic_trap"], 6)
        self.assertEqual(decoded["specific_trap"], 42)
        self.assertEqual(decoded["timestamp"], 12345)
        self.assertEqual(decoded["varbinds"], [("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))])


if __name__ == "__main__":
    unittest.main()
