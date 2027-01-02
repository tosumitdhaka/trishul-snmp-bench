"""Offline golden ASN.1/BER wire vectors for SNMP v1/v2c/v3 parity tests (pure stdlib)."""

import json
import sys
from hashlib import sha256
from pathlib import Path

try:
    from . import ber
except ImportError:
    ROOT = Path(__file__).resolve().parents[2]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from suites.snmp import ber

# Literal independent request/response wire vectors anchored to PR #1 (fixture community, req_id 17).
PR1_GET_REQ_HEX = (
    "302a020101040766697874757265a01c0201110201000201003011300f060b2b0601040181fd590b01010500"
)
PR1_GET_RESP_HEX = (
    "302b020101040766697874757265a21d02011102010002010030123010060b2b0601040181fd590b01010201f8"
)


def _build_vectors() -> list[dict]:
    vectors: list[dict] = []

    # 1. Literal PR #1 v2c GET vector
    vectors.append(
        {
            "name": "pr1_v2c_get1",
            "version": 1,
            "pdu_tag": ber.PDU_GET,
            "request_hex": PR1_GET_REQ_HEX,
            "response_hex": PR1_GET_RESP_HEX,
        }
    )

    # 2. v1 GET integer
    v1_req = ber.encode_message(
        0, "bench", ber.PDU_GET, 17, 0, 0, [("1.3.6.1.2.1.1.7.0", (ber.TAG_NULL, None))]
    )
    v1_resp = ber.encode_message(
        0, "bench", ber.PDU_RESPONSE, 17, 0, 0, [("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))]
    )
    vectors.append(
        {
            "name": "v1_get_integer",
            "version": 0,
            "pdu_tag": ber.PDU_GET,
            "request_hex": v1_req.hex(),
            "response_hex": v1_resp.hex(),
        }
    )

    # 3. v2c GETNEXT
    gn_req = ber.encode_message(
        1, "bench", ber.PDU_GETNEXT, 18, 0, 0, [("1.3.6.1.2.1.1.7", (ber.TAG_NULL, None))]
    )
    gn_resp = ber.encode_message(
        1, "bench", ber.PDU_RESPONSE, 18, 0, 0, [("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))]
    )
    vectors.append(
        {
            "name": "v2c_getnext",
            "version": 1,
            "pdu_tag": ber.PDU_GETNEXT,
            "request_hex": gn_req.hex(),
            "response_hex": gn_resp.hex(),
        }
    )

    # 4. v2c GETBULK row-major (non_rep=0, max_rep=2, 2 repeaters)
    gb_req = ber.encode_message(
        1,
        "bench",
        ber.PDU_GETBULK,
        19,
        0,
        2,
        [
            ("1.3.6.1.4.1.99999.1", (ber.TAG_NULL, None)),
            ("1.3.6.1.4.1.99999.2", (ber.TAG_NULL, None)),
        ],
    )
    gb_resp = ber.encode_message(
        1,
        "bench",
        ber.PDU_RESPONSE,
        19,
        0,
        0,
        [
            ("1.3.6.1.4.1.99999.1.1", (ber.TAG_COUNTER32, 100)),
            ("1.3.6.1.4.1.99999.2.1", (ber.TAG_COUNTER32, 200)),
            ("1.3.6.1.4.1.99999.1.4", (ber.TAG_COUNTER32, 300)),
            ("1.3.6.1.4.1.99999.2.4", (ber.TAG_COUNTER32, 400)),
        ],
    )
    vectors.append(
        {
            "name": "v2c_getbulk_row_major",
            "version": 1,
            "pdu_tag": ber.PDU_GETBULK,
            "request_hex": gb_req.hex(),
            "response_hex": gb_resp.hex(),
        }
    )

    # 5. v2c SET
    set_req = ber.encode_message(
        1, "bench", ber.PDU_SET, 20, 0, 0, [("1.3.6.1.4.1.99999.10.1", (ber.TAG_INTEGER, 777))]
    )
    set_resp = ber.encode_message(
        1, "bench", ber.PDU_RESPONSE, 20, 0, 0, [("1.3.6.1.4.1.99999.10.1", (ber.TAG_INTEGER, 777))]
    )
    vectors.append(
        {
            "name": "v2c_set",
            "version": 1,
            "pdu_tag": ber.PDU_SET,
            "request_hex": set_req.hex(),
            "response_hex": set_resp.hex(),
        }
    )

    # 6. v1 Trap (0xA4)
    trap1 = ber.encode_trap_v1(
        "public",
        "1.3.6.1.4.1.99999",
        bytes((127, 0, 0, 1)),
        6,
        1,
        12345,
        [("1.3.6.1.4.1.99999.10.1", (ber.TAG_INTEGER, 1))],
    )
    vectors.append(
        {
            "name": "v1_trap",
            "version": 0,
            "pdu_tag": ber.PDU_TRAP_V1,
            "request_hex": trap1.hex(),
            "response_hex": "",
        }
    )

    # 7. v2c Trap (0xA7)
    trap2 = ber.encode_message(
        1,
        "public",
        ber.PDU_TRAP_V2,
        21,
        0,
        0,
        [
            ("1.3.6.1.2.1.1.3.0", (ber.TAG_TIMETICKS, 12345)),
            ("1.3.6.1.6.3.1.1.4.1.0", (ber.TAG_OID, "1.3.6.1.4.1.99999.0.1")),
        ],
    )
    vectors.append(
        {
            "name": "v2c_trap",
            "version": 1,
            "pdu_tag": ber.PDU_TRAP_V2,
            "request_hex": trap2.hex(),
            "response_hex": "",
        }
    )

    # 8. v2c Inform (0xA6) + ACK
    inf_req = ber.encode_message(
        1,
        "public",
        ber.PDU_INFORM,
        22,
        0,
        0,
        [
            ("1.3.6.1.2.1.1.3.0", (ber.TAG_TIMETICKS, 12345)),
            ("1.3.6.1.6.3.1.1.4.1.0", (ber.TAG_OID, "1.3.6.1.4.1.99999.0.2")),
        ],
    )
    inf_ack = ber.encode_message(
        1,
        "public",
        ber.PDU_RESPONSE,
        22,
        0,
        0,
        [
            ("1.3.6.1.2.1.1.3.0", (ber.TAG_TIMETICKS, 12345)),
            ("1.3.6.1.6.3.1.1.4.1.0", (ber.TAG_OID, "1.3.6.1.4.1.99999.0.2")),
        ],
    )
    vectors.append(
        {
            "name": "v2c_inform",
            "version": 1,
            "pdu_tag": ber.PDU_INFORM,
            "request_hex": inf_req.hex(),
            "response_hex": inf_ack.hex(),
        }
    )

    return vectors


GOLDEN_VECTORS = _build_vectors()


def verify_all_vectors() -> dict:
    """Round-trip decode and re-encode every golden vector; return SHA-256 summary."""
    req_lines: list[str] = []
    resp_lines: list[str] = []
    for vec in GOLDEN_VECTORS:
        req_bytes = bytes.fromhex(vec["request_hex"])
        decoded = ber.decode_message(req_bytes)
        if decoded["version"] != vec["version"] or decoded["pdu_tag"] != vec["pdu_tag"]:
            raise ValueError(f"vector {vec['name']!r} header mismatch")
        if vec["pdu_tag"] == ber.PDU_TRAP_V1:
            reencoded = ber.encode_trap_v1(
                decoded["community"],
                decoded["enterprise"],
                decoded["agent_addr"],
                decoded["generic_trap"],
                decoded["specific_trap"],
                decoded["timestamp"],
                decoded["varbinds"],
            )
        else:
            reencoded = ber.encode_message(
                decoded["version"],
                decoded["community"],
                decoded["pdu_tag"],
                decoded["req_id"],
                decoded["err_or_non_rep"],
                decoded["err_idx_or_max_rep"],
                decoded["varbinds"],
            )
        if reencoded != req_bytes:
            raise ValueError(f"vector {vec['name']!r} request round-trip mismatch")
        req_lines.append(vec["request_hex"])
        if vec["response_hex"]:
            resp_bytes = bytes.fromhex(vec["response_hex"])
            rdec = ber.decode_message(resp_bytes)
            rre = ber.encode_message(
                rdec["version"],
                rdec["community"],
                rdec["pdu_tag"],
                rdec["req_id"],
                rdec["err_or_non_rep"],
                rdec["err_idx_or_max_rep"],
                rdec["varbinds"],
            )
            if rre != resp_bytes:
                raise ValueError(f"vector {vec['name']!r} response round-trip mismatch")
            resp_lines.append(vec["response_hex"])

    req_blob = ("\n".join(req_lines) + "\n").encode("ascii")
    resp_blob = ("\n".join(resp_lines) + "\n").encode("ascii")
    return {
        "vector_count": len(GOLDEN_VECTORS),
        "requests_sha256": sha256(req_blob).hexdigest(),
        "responses_sha256": sha256(resp_blob).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(verify_all_vectors(), sort_keys=True))
