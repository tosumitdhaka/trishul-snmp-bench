# ruff: noqa: PT009, PT027  # portable stdlib unittest suite
import unittest

from bridge import number, oidbytes, pieces, tlv
from bridge import respond as old_response
from peer import Witness
from profiles import BEYOND, MIX, MIX_ROWS, design, events, jsonrow, proof, respond


class Profiles(unittest.TestCase):
    def test_known_get(self):
        # Independently specified exact v2c GET/RESPONSE with fixed request ID 17, value -8.
        req = bytes.fromhex(
            "302a020101040766697874757265a01c0201110201000201003011300f060b2b0601040181fd590b01010500"
        )
        expected = bytes.fromhex(
            "302b020101040766697874757265a21d02011102010002010030123010060b2b0601040181fd590b01010201f8"
        )
        packet, event = old_response(req)
        self.assertEqual(packet, expected)
        for mode in ("immediate", "deferred"):
            w = Witness(mode, old_response)
            w.add(req, packet, 1234, event)
            self.assertEqual(w.finish()["wire"], proof("first-get1", 1))

    def test_rep25(self):
        for cursor, want in ((MIX, MIX_ROWS), (MIX_ROWS[-1][0], BEYOND)):
            binding = tlv(48, oidbytes(cursor) + tlv(5, b""))
            req = tlv(
                48,
                number(1)
                + tlv(4, b"fixture")
                + tlv(165, number(89) + number(0) + number(25) + tlv(48, binding)),
            )
            real, event = respond(req)
            self.assertEqual(event[4], list(map(jsonrow, want)))
            outer = next(iter(pieces(real)))[1]
            pdu = list(pieces(outer))[-1][1]
            rows = [list(pieces(v))[1] for _, v in pieces(list(pieces(pdu))[-1][1])]
            if cursor == MIX:
                self.assertEqual([t for t, _ in rows][:7], [2, 4, 65, 70, 66, 67, 6])
                self.assertEqual(int.from_bytes(rows[3][1], "big"), (1 << 63) + 4)
                self.assertEqual(rows[1][1], b"\x00\xff\x02")
                self.assertEqual(proof("mixed-rep25", 1)["wire_rows"], 50)

    def test_source_capture_and_bounds(self):
        from unittest.mock import patch

        req = bytes.fromhex(
            "302a020101040766697874757265a01c0201110201000201003011300f060b2b0601040181fd590b01010500"
        )
        packet, event = old_response(req)
        with patch("peer.MAX_EXCHANGES", 1):
            w = Witness("deferred", old_response)
            w.add(req, packet, 1, event)
            with self.assertRaisesRegex(ValueError, "budget"):
                w.add(req, packet, 1, event)
        w = Witness("deferred", old_response)
        w.add(req, b"wrong", 1, event)
        with self.assertRaisesRegex(ValueError, "wire replay"):
            w.finish()

    def test_profiles(self):
        for name, n, ex in (
            ("bulkwalk", 16, 3),
            ("sparse-bulkwalk", 24, 4),
            ("scaled-bulkwalk", 256, 33),
        ):
            self.assertEqual(len(design(name)[0][0][1]), n)
            self.assertEqual(proof(name, 1)["exchanges"], ex)
        stock = design("stock-values4")[0]
        self.assertEqual(len(stock), 4)
        self.assertTrue(all(row[0] is None for _, rows in stock for row in rows))
        self.assertEqual(len({event[3][0] for event in events("stock-values4")}), 4)


if __name__ == "__main__":
    unittest.main()
