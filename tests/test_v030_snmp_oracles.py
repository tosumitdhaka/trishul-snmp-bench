"""v0.3.0 Child PR #2: Hardened SNMP SET/walk oracles, negative controls & Rust tsnmp display_value tests."""
import json
import sys
import unittest
from pathlib import Path

from suites.snmp import ber, suite

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = ROOT / "adapters" / "snmp"
ORACLE = str(ROOT / "suites" / "snmp" / "oracle.json")


class SnmpOraclesV030Tests(unittest.TestCase):
    def test_set_readback_rejects_missing_get_or_wrong_value_and_accepts_correlated_get(self):
        prof = {"id": "snmp.v2c.set.readback", "oracle": ORACLE, "params": {}}
        rows = suite.oracle(prof)
        oid, _tag, expected_val = rows[0]

        set_req = ber.encode_message(1, "bench", ber.PDU_SET, 1, 0, 0, [(oid, (ber.TAG_INTEGER, expected_val))])
        set_resp = ber.encode_message(1, "bench", ber.PDU_RESPONSE, 1, 0, 0, [(oid, (ber.TAG_INTEGER, expected_val))])
        get_req = ber.encode_message(1, "bench", ber.PDU_GET, 2, 0, 0, [(oid, (ber.TAG_NULL, None))])
        get_resp_ok = ber.encode_message(1, "bench", ber.PDU_RESPONSE, 2, 0, 0, [(oid, (ber.TAG_INTEGER, expected_val))])
        get_resp_bad = ber.encode_message(1, "bench", ber.PDU_RESPONSE, 2, 0, 0, [(oid, (ber.TAG_INTEGER, expected_val + 99))])

        # Negative control 1: SET only (no GET readback) must fail
        with self.assertRaises(ValueError):
            suite.verify(prof, {"exchanges": [[50001, set_req.hex(), set_resp.hex()]], "errors": []}, {"replies": [rows]})

        # Negative control 2: GET readback returned wrong value on wire must fail
        with self.assertRaises(ValueError):
            suite.verify(
                prof,
                {"exchanges": [[50001, set_req.hex(), set_resp.hex()], [50001, get_req.hex(), get_resp_bad.hex()]], "errors": []},
                {"replies": [rows]},
            )

        # Negative control 3: Adapter reported wrong value must fail
        with self.assertRaises(ValueError):
            suite.verify(
                prof,
                {"exchanges": [[50001, set_req.hex(), set_resp.hex()], [50001, get_req.hex(), get_resp_ok.hex()]], "errors": []},
                {"replies": [[[oid, "INTEGER", expected_val + 1]]]},
            )

        # Positive: real SET followed by correlated GET with exact value passes
        proof = suite.verify(
            prof,
            {"exchanges": [[50001, set_req.hex(), set_resp.hex()], [50001, get_req.hex(), get_resp_ok.hex()]], "errors": []},
            {"replies": [rows]},
        )
        self.assertEqual(proof["requests"], 2)

    def test_walk_oracle_rejects_unrelated_get_and_wrong_values(self):
        prof = {"id": "snmp.v2c.walk.bulk200", "oracle": ORACLE, "params": {}}
        rows = suite.oracle(prof)

        # Unrelated GET wire must fail
        get_req = ber.encode_message(1, "bench", ber.PDU_GET, 1, 0, 0, [(rows[0][0], (ber.TAG_NULL, None))])
        get_resp = ber.encode_message(1, "bench", ber.PDU_RESPONSE, 1, 0, 0, [(rows[0][0], (ber.TAG_COUNTER32, rows[0][2]))])
        with self.assertRaises(ValueError):
            suite.verify(prof, {"exchanges": [[50002, get_req.hex(), get_resp.hex()]], "errors": []}, {"replies": [rows]})

        # Valid GETBULK wire with terminal EndOfMibView
        bulk_req = ber.encode_message(1, "bench", ber.PDU_GETBULK, 1, 0, 25, [(rows[0][0], (ber.TAG_NULL, None))])
        bulk_resp = ber.encode_message(
            1, "bench", ber.PDU_RESPONSE, 1, 0, 0,
            [(rows[0][0], (ber.TAG_COUNTER32, rows[0][2])), (rows[-1][0], (ber.TAG_END_OF_MIB_VIEW, None))],
        )

        # Negative control: right OIDs but wrong value in adapter reply must fail
        bad_rows = [list(r) for r in rows]
        bad_rows[0][2] = bad_rows[0][2] + 999
        with self.assertRaises(ValueError):
            suite.verify(prof, {"exchanges": [[50002, bulk_req.hex(), bulk_resp.hex()]], "errors": []}, {"replies": [bad_rows]})

        # Positive: real GETBULK wire + terminal EndOfMibView + exact values passes
        proof = suite.verify(prof, {"exchanges": [[50002, bulk_req.hex(), bulk_resp.hex()]], "errors": []}, {"replies": [rows]})
        self.assertEqual(proof["bindings_per_pdu"], len(rows))

    def test_tsnmp_rust_cli_display_value_normalization(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import tsnmp_cli
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        # Rust tsnmp CLI emits "display_value" (never "value", "hex", or "raw_hex")
        rust_json = json.dumps({
            "request_id": 99,
            "error_status": "no_error",
            "error_status_code": 0,
            "error_index": 0,
            "varbinds": [
                {"oid": "1.3.6.1.2.1.1.7.0", "value_type": "integer", "display_value": "72"},
                {"oid": "1.3.6.1.2.1.1.5.0", "value_type": "octet_string", "display_value": "0x62656e6368"},
            ],
        }).encode("utf-8")
        rows = tsnmp_cli._normalize_varbinds(rust_json)
        self.assertEqual(rows, [
            ["1.3.6.1.2.1.1.7.0", "INTEGER", 72],
            ["1.3.6.1.2.1.1.5.0", "OCTET STRING", "62656e6368"],
        ])

    def test_serial500_and_batch10_oracles(self):
        b10 = suite.oracle({"id": "snmp.v2c.get.batch10", "oracle": ORACLE, "params": {}})
        self.assertEqual(len(b10), 10)
        s500 = suite.oracle({"id": "snmp.v2c.get.serial500", "oracle": ORACLE, "params": {}})
        self.assertEqual(len(s500), 1)
        self.assertEqual(suite._expected_count({"id": "snmp.v2c.get.serial500", "params": {}}), 500)
