"""Unit tests for v0.2.0 SNMP operations, transports, traps, and steady-state timing."""
import socket
import sys
import unittest
from pathlib import Path

from suites.snmp import ber, suite, workloads

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = ROOT / "adapters" / "snmp"


class SnmpOpsV020Tests(unittest.TestCase):
    def _send_udp(self, host: str, port: int, packet: bytes, family=socket.AF_INET) -> dict:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            sock.sendto(packet, (host, port))
            data, _ = sock.recvfrom(65535)
            return ber.decode_message(data)

    def test_getnext_and_v1_nosuchname(self):
        store = {
            "1.3.6.1.4.1.99999.1.1": (ber.TAG_INTEGER, 11),
            "1.3.6.1.4.1.99999.1.2": (ber.TAG_INTEGER, 22),
        }
        with workloads.LocalSnmpResponder(store) as resp:
            # GETNEXT walks sequentially
            req1 = ber.encode_message(
                1, "bench", ber.PDU_GETNEXT, 1, 0, 0, [("1.3.6.1.4.1.99999.1", (ber.TAG_NULL, None))]
            )
            r1 = self._send_udp(resp.host, resp.port, req1)
            self.assertEqual(r1["varbinds"], [("1.3.6.1.4.1.99999.1.1", (ber.TAG_INTEGER, 11))])

            req2 = ber.encode_message(
                1, "bench", ber.PDU_GETNEXT, 2, 0, 0, [("1.3.6.1.4.1.99999.1.1", (ber.TAG_NULL, None))]
            )
            r2 = self._send_udp(resp.host, resp.port, req2)
            self.assertEqual(r2["varbinds"], [("1.3.6.1.4.1.99999.1.2", (ber.TAG_INTEGER, 22))])

            # End of MIB on v2c
            req3 = ber.encode_message(
                1, "bench", ber.PDU_GETNEXT, 3, 0, 0, [("1.3.6.1.4.1.99999.1.2", (ber.TAG_NULL, None))]
            )
            r3 = self._send_udp(resp.host, resp.port, req3)
            self.assertEqual(r3["varbinds"][0][1][0], ber.TAG_END_OF_MIB_VIEW)

            # SNMPv1 noSuchName (error_status == 2)
            req_v1_miss = ber.encode_message(
                0, "bench", ber.PDU_GET, 4, 0, 0, [("1.3.6.1.4.1.99999.9.9", (ber.TAG_NULL, None))]
            )
            r4 = self._send_udp(resp.host, resp.port, req_v1_miss)
            self.assertEqual(r4["err_or_non_rep"], 2)
            self.assertEqual(r4["err_idx_or_max_rep"], 1)

    def test_tcp_transport_get(self):
        store = {"1.3.6.1.2.1.1.7.0": (ber.TAG_INTEGER, 72)}
        with workloads.LocalSnmpResponder(store, transport="tcp") as resp:
            req = ber.encode_message(
                1, "bench", ber.PDU_GET, 7, 0, 0, [("1.3.6.1.2.1.1.7.0", (ber.TAG_NULL, None))]
            )
            with socket.create_connection((resp.host, resp.port), timeout=2.0) as sock:
                sock.sendall(req)
                data = sock.recv(65535)
            decoded = ber.decode_message(data)
            self.assertEqual(decoded["varbinds"], [("1.3.6.1.2.1.1.7.0", (ber.TAG_INTEGER, 72))])

    def test_trap_burst_and_agent_load(self):
        with workloads.TrapInformListener() as listener:
            burst = workloads.generate_trap_burst(listener.host, listener.port, count=3, community="bench")
            self.assertEqual(burst["sent"], 3)
            # Small poll for UDP delivery
            for _ in range(50):
                if len(listener.received) >= 3:
                    break
                import time
                time.sleep(0.01)
            self.assertEqual(len(listener.received), 3)

        store = {"1.3.6.1.2.1.1.7.0": (ber.TAG_INTEGER, 72)}
        with workloads.LocalSnmpResponder(store) as resp:
            load = workloads.run_agent_load(
                resp.host,
                resp.port,
                ["1.3.6.1.2.1.1.7.0"],
                count=5,
                community="bench",
            )
            self.assertEqual(load["sent"], 5)
            self.assertEqual(load["ok"], 5)

    def test_netsnmp_cli_steady_state_and_walk_getnext(self):
        sys.path.insert(0, str(ADAPTER_DIR))
        try:
            import netsnmp_cli
        finally:
            sys.path.remove(str(ADAPTER_DIR))

        calls = []

        def fake_runner(argv, timeout=25, extra_env=None):
            calls.append(argv)
            return 0, b".1.3.6.1.2.1.1.7.0 = INTEGER: 72\n", b""

        req = {
            "protocol": 1,
            "op": "run",
            "profile": {"id": "snmp.v2c.get.mixed-typed"},
            "context": {
                "host": "127.0.0.1",
                "port": 16100,
                "community": "bench",
                "oids": ["1.3.6.1.2.1.1.7.0"],
                "timing_scope": "steady-state",
                "warmup_ops": 1,
                "measure_ops": 2,
            },
        }
        res = netsnmp_cli.serve(req, which=lambda name: f"/usr/bin/{name}", runner=fake_runner)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(res["observed"]["replies"]), 2)
        timing = res["timing"]
        self.assertEqual(timing["scope"], "steady-state")
        self.assertEqual(timing["ops"], 2)
        self.assertEqual(len(timing["per_op_ns"]), 2)
        self.assertGreaterEqual(timing["elapsed_ns"], sum(timing["per_op_ns"]))

        walk_req = {
            "protocol": 1,
            "op": "probe",
            "profile": {"id": "snmp.v2c.walk.getnext"},
            "context": {},
        }
        walk_res = netsnmp_cli.serve(walk_req, which=lambda name: f"/usr/bin/{name}")
        self.assertEqual(walk_res["status"], "ok")
        self.assertEqual(walk_res["identity"]["name"], "snmpwalk")

    def test_suite_mixed_typed_and_values_verification(self):
        oracle_path = str(ROOT / "suites" / "snmp" / "oracle.json")
        profile_typed = {"id": "snmp.v2c.get.mixed-typed", "oracle": oracle_path, "params": {}}
        rows = suite.oracle(profile_typed)
        self.assertEqual(len(rows), 2)
        # Strict mixed-typed rejects python-int tags
        with suite.prepare(profile_typed, None) as session:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2.0)
                req = suite.packet(1, rows, False)
                sock.sendto(req, (session.context["host"], session.context["port"]))
                sock.recvfrom(65535)
                sock.sendto(suite.packet(2, rows, False), (session.context["host"], session.context["port"]))
                sock.recvfrom(65535)
            evidence = session.finish()
        with self.assertRaises(ValueError):
            suite.verify(
                profile_typed,
                evidence,
                {"replies": [[["1.3.6.1.2.1.1.7.0", "python-int", 72], ["1.3.6.1.2.1.1.5.0", "python-bytes", "62656e636800ff"]]] * 2},
            )
        verified = suite.verify(profile_typed, evidence, {"replies": [rows] * 2})
        self.assertEqual(verified["requests"], 2)


    def test_inform_send_receive_and_v3_verify(self):
        # 1. LocalSnmpResponder records PDU_INFORM in received_traps AND ACKs it
        with workloads.LocalSnmpResponder({}) as resp:
            inform_pkt = ber.encode_message(
                1, "public", ber.PDU_INFORM, 77, 0, 0,
                [("1.3.6.1.2.1.1.3.0", (ber.TAG_TIMETICKS, 100))],
            )
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1.0)
                s.sendto(inform_pkt, (resp.host, resp.port))
                ack, _ = s.recvfrom(65535)
                decoded = ber.decode_message(ack)
                self.assertEqual(decoded["pdu_tag"], ber.PDU_RESPONSE)
                self.assertEqual(decoded["req_id"], 77)
            fixture = {
                "exchanges": list(resp.exchanges),
                "errors": list(resp.errors),
                "received_traps": list(resp.received_traps),
            }
        self.assertEqual(len(fixture["received_traps"]), 1)
        prof_inf = {"id": "snmp.v2c.inform.send", "params": {}, "oracle": str(ROOT / "suites/snmp/oracle.json")}
        verified = suite.verify(prof_inf, fixture, {})
        self.assertEqual(verified["requests"], 1)

        # 2. Trap/Inform receive verify branches
        prof_tr = {"id": "snmp.v2c.trap.receive", "params": {}, "oracle": str(ROOT / "suites/snmp/oracle.json")}
        self.assertEqual(suite.verify(prof_tr, {"exchanges": [], "errors": []}, {"received_count": 5})["requests"], 5)
        prof_ir = {"id": "snmp.v2c.inform.receive", "params": {}, "oracle": str(ROOT / "suites/snmp/oracle.json")}
        self.assertEqual(
            suite.verify(prof_ir, {"exchanges": [], "errors": []}, {"received_count": 3, "acked_count": 3})["responses"],
            3,
        )

        # 3. SNMPv3 USM GET verify branch (real encoded authNoPriv SHA-256 packets)
        prof_v3 = {"id": "snmp.v3.usm.get", "params": {"count": 1}, "oracle": str(ROOT / "suites/snmp/oracle.json")}
        rows = suite.oracle(prof_v3)
        eid = bytes.fromhex("80001f888000000000000001")
        kul = ber.usm_localize_key("benchauthpass123", eid, "sha256")
        req_pkt = ber.encode_v3_message(
            msg_id=1, msg_flags=0x05, engine_id=eid, engine_boots=1, engine_time=10,
            username="benchuser", pdu_tag=ber.PDU_GET, req_id=1, err_or_non_rep=0, err_idx_or_max_rep=0,
            varbinds=[(rows[0][0], (ber.TAG_NULL, None))], auth_protocol="sha256", kul=kul,
        )
        resp_pkt = ber.encode_v3_message(
            msg_id=1, msg_flags=0x01, engine_id=eid, engine_boots=1, engine_time=10,
            username="benchuser", pdu_tag=ber.PDU_RESPONSE, req_id=1, err_or_non_rep=0, err_idx_or_max_rep=0,
            varbinds=[(rows[0][0], (ber.TAG_INTEGER, rows[0][2]))], auth_protocol="sha256", kul=kul,
        )
        res_v3 = suite.verify(prof_v3, {"exchanges": [[50000, req_pkt.hex(), resp_pkt.hex()]], "errors": []}, {"replies": [rows]})
        self.assertEqual(res_v3["requests"], 1)


if __name__ == "__main__":
    unittest.main()
