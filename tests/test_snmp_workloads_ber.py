import socket
import unittest

from suites.snmp import ber, workloads


def _udp_exchange(host: str, port: int, packet: bytes) -> dict:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.0)
        s.sendto(packet, (host, port))
        data, _ = s.recvfrom(65535)
    return ber.decode_message(data)


class SnmpWorkloadsBerTests(unittest.TestCase):
    def test_long_form_ber_and_all_application_types(self):
        vbs = [
            ("1.3.6.1.4.1.99999.1.1", (ber.TAG_INTEGER, -42)),
            ("1.3.6.1.4.1.99999.1.2", (ber.TAG_OCTET_STRING, b"x" * 350)),
            ("1.3.6.1.4.1.99999.1.3", (ber.TAG_COUNTER32, 0xFFFFFFFF)),
            ("1.3.6.1.4.1.99999.1.4", (ber.TAG_GAUGE32, 2_000_000)),
            ("1.3.6.1.4.1.99999.1.5", (ber.TAG_TIMETICKS, 987_654)),
            ("1.3.6.1.4.1.99999.1.6", (ber.TAG_COUNTER64, (1 << 63) + 77)),
            ("1.3.6.1.4.1.99999.1.7", (ber.TAG_IPADDRESS, bytes((192, 0, 2, 1)))),
            ("1.3.6.1.4.1.99999.1.8", (ber.TAG_OID, "1.3.6.1.2.1.1.1.0")),
            ("1.3.6.1.4.1.99999.1.9", (ber.TAG_NO_SUCH_OBJECT, None)),
            ("1.3.6.1.4.1.99999.1.10", (ber.TAG_END_OF_MIB_VIEW, None)),
        ]
        pkt = ber.encode_message(1, "public", ber.PDU_RESPONSE, 99, 0, 0, vbs)
        self.assertGreater(len(pkt), 300)
        decoded = ber.decode_message(pkt)
        self.assertEqual(decoded["version"], 1)
        self.assertEqual(decoded["community"], b"public")
        self.assertEqual(decoded["pdu_tag"], ber.PDU_RESPONSE)
        self.assertEqual(decoded["req_id"], 99)
        self.assertEqual(decoded["varbinds"], vbs)

    def test_batch20_get_loopback(self):
        fixture = workloads.build_batch20_fixture()
        req = ber.encode_message(
            1,
            "public",
            ber.PDU_GET,
            10,
            0,
            0,
            [(oid, (ber.TAG_NULL, None)) for oid in fixture],
        )
        self.assertGreater(len(req), 127)
        with workloads.LocalSnmpResponder(fixture) as srv:
            resp = _udp_exchange(srv.host, srv.port, req)
        self.assertEqual(resp["err_or_non_rep"], 0)
        self.assertEqual(dict(resp["varbinds"]), fixture)

    def test_bulk200_walk_and_completeness_verifier(self):
        fixture = workloads.build_bulk200_fixture()
        self.assertEqual(len(fixture), 200)
        collected: list[tuple[str, tuple[int, object]]] = []
        cursor = "1.3.6.1.4.1.99999"
        with workloads.LocalSnmpResponder(fixture) as srv:
            for req_id in range(1, 30):
                req = ber.encode_message(
                    1,
                    "public",
                    ber.PDU_GETBULK,
                    req_id,
                    0,
                    25,
                    [(cursor, (ber.TAG_NULL, None))],
                )
                resp = _udp_exchange(srv.host, srv.port, req)
                done = False
                for oid, val in resp["varbinds"]:
                    if val[0] == ber.TAG_END_OF_MIB_VIEW:
                        done = True
                        break
                    collected.append((oid, val))
                    cursor = oid
                if done:
                    break
        summary = workloads.verify_walk_completeness(list(fixture.keys()), collected)
        self.assertEqual(summary, {"count": 200, "complete": True, "ordered": True})
        with self.assertRaises(ValueError):
            workloads.verify_walk_completeness(list(fixture.keys()), collected + [collected[0]])

    def test_set_readback_and_toobig_and_v3_report_inform(self):
        oid = "1.3.6.1.4.1.99999.10.1"
        fixture = workloads.build_batch20_fixture()
        with workloads.LocalSnmpResponder(fixture) as srv:
            set_req = ber.encode_message(1, "private", ber.PDU_SET, 1, 0, 0, [(oid, (ber.TAG_INTEGER, 777))])
            set_resp = _udp_exchange(srv.host, srv.port, set_req)
            self.assertEqual(set_resp["varbinds"], [(oid, (ber.TAG_INTEGER, 777))])

            get_req = ber.encode_message(1, "public", ber.PDU_GET, 2, 0, 0, [(oid, (ber.TAG_NULL, None))])
            get_resp = _udp_exchange(srv.host, srv.port, get_req)
            self.assertEqual(get_resp["varbinds"], [(oid, (ber.TAG_INTEGER, 777))])

            inform_req = ber.encode_message(1, "public", ber.PDU_INFORM, 3, 0, 0, [(oid, (ber.TAG_INTEGER, 777))])
            inform_resp = _udp_exchange(srv.host, srv.port, inform_req)
            self.assertEqual(inform_resp["pdu_tag"], ber.PDU_RESPONSE)
            self.assertEqual(inform_resp["req_id"], 3)

        with workloads.LocalSnmpResponder(fixture, max_response_bytes=64) as small_srv:
            big_req = ber.encode_message(
                1,
                "public",
                ber.PDU_GET,
                4,
                0,
                0,
                [(k, (ber.TAG_NULL, None)) for k in fixture],
            )
            big_resp = _udp_exchange(small_srv.host, small_srv.port, big_req)
            self.assertEqual(big_resp["err_or_non_rep"], 1)

        v3_report = ber.encode_v3_report_frame(42, b"\x80\x00\x1f\x88\x80\x01", 3, 1200)
        tag, body, end = ber.decode_tlv(v3_report, 0)
        self.assertEqual(tag, ber.TAG_SEQUENCE)
        self.assertEqual(end, len(v3_report))
        vtag, vraw, _ = ber.decode_tlv(body, 0)
        self.assertEqual(vtag, ber.TAG_INTEGER)
        self.assertEqual(ber.decode_int(vraw), 3)

    def test_ber_strict_rejections(self):
        with self.assertRaises(ValueError):
            ber.encode_oid("1.-2")
        with self.assertRaises(ValueError):
            ber.encode_oid("-1.2")
        with self.assertRaisesRegex(ValueError, "0x80"):
            ber.decode_oid(b"\x80\x2b")
        for tag in (ber.TAG_NULL, ber.TAG_NO_SUCH_OBJECT, ber.TAG_NO_SUCH_INSTANCE, ber.TAG_END_OF_MIB_VIEW):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                ber.decode_value(ber.encode_tlv(tag, b"\x00"), 0)
        for bad_ip in (b"", b"\x01\x02\x03", b"\x01\x02\x03\x04\x05"):
            with self.subTest(ip=bad_ip), self.assertRaises(ValueError):
                ber.decode_value(ber.encode_tlv(ber.TAG_IPADDRESS, bad_ip), 0)

    def test_responder_survives_malformed_and_clamps_getbulk(self):
        fixture = workloads.build_batch20_fixture()
        target_oid = "1.3.6.1.4.1.99999.10.1"
        with workloads.LocalSnmpResponder(fixture) as srv:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(b"\x30\xff\x01\x02", (srv.host, srv.port))
            good_req = ber.encode_message(1, "public", ber.PDU_GET, 55, 0, 0, [(target_oid, (ber.TAG_NULL, None))])
            resp = _udp_exchange(srv.host, srv.port, good_req)
            self.assertEqual(resp["req_id"], 55)
            self.assertEqual(resp["varbinds"], [(target_oid, fixture[target_oid])])

            bulk_neg = ber.encode_message(1, "public", ber.PDU_GETBULK, 56, -2, -5, [(target_oid, (ber.TAG_NULL, None))])
            bulk_resp = _udp_exchange(srv.host, srv.port, bulk_neg)
            self.assertEqual(bulk_resp["req_id"], 56)
            self.assertEqual(bulk_resp["varbinds"], [])


if __name__ == "__main__":
    unittest.main()
