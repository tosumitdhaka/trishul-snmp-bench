"""Independent local v2c GET fixture. It handles only the two short-form pilot PDUs."""
from contextlib import contextmanager
import json
from pathlib import Path
import socket
from threading import Event, Thread

HOST = "127.0.0.1"
COUNT = 2
# Authored public test data, not a device credential.
COMMUNITY = "bench"
OID_BYTES = {"1.3.6.1.2.1.1.7.0": bytes.fromhex("2b06010201010700"),
             "1.3.6.1.2.1.1.5.0": bytes.fromhex("2b06010201010500")}


def tlv(tag, value):
    if len(value) >= 128:
        raise ValueError("pilot only supports short values")
    return bytes((tag, len(value))) + value


def packet(rid, rows, response):
    bindings = []
    for oid, tag, value in rows:
        v = (tlv(2, bytes([value])) if tag == "INTEGER" else tlv(4, bytes.fromhex(value)))
        bindings.append(tlv(0x30, tlv(6, OID_BYTES[oid]) + (v if response else tlv(5, b""))))
    body = rid + bytes.fromhex("020100020100") + tlv(0x30, b"".join(bindings))
    return tlv(0x30, bytes.fromhex("020101") + tlv(4, COMMUNITY.encode()) +
               tlv(0xa2 if response else 0xa0, body))


def request_id(data):
    # Version TLV, community TLV and PDU header have known lengths. All other
    # bytes, including PDU length, are checked by comparing the complete PDU.
    i = 2 + 3 + 2 + len(COMMUNITY) + 2
    if len(data) < i + 3 or data[i] != 2 or not 1 <= data[i + 1] <= 4:
        raise ValueError("unexpected request id")
    return data[i:i + 2 + data[i + 1]]


def oracle(profile):
    params = profile.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("profile params must be a mapping")
    if set(params) - {"allow_ephemeral_ports"}:
        raise ValueError("v1 pilot has no adjustable parameters")
    if "allow_ephemeral_ports" in params and type(params["allow_ephemeral_ports"]) is not bool:
        raise ValueError("allow_ephemeral_ports must be a boolean")
    return json.loads(Path(profile["oracle"]).read_text(encoding="utf-8"))[profile["id"]]


class Session:
    def __init__(self, rows):
        self.rows = rows
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((HOST, 0))
        self.sock.settimeout(.04)
        self.context = {"host": HOST, "port": self.sock.getsockname()[1], "community": COMMUNITY,
                        "oids": [r[0] for r in rows], "count": COUNT}
        self.exchanges = []
        self.errors = []
        self.stop = Event()
        self.thread = Thread(target=self.serve, daemon=True)

    def serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                if self.stop.is_set():
                    return
                continue
            try:
                rid = request_id(data)
                if (addr[0] != HOST or len(self.exchanges) >= COUNT or
                        data != packet(rid, self.rows, False)):
                    raise ValueError("unexpected request count, source, flags, type or OID")
                reply = packet(rid, self.rows, True)
                self.sock.sendto(reply, addr)
                self.exchanges.append([addr[1], data.hex(), reply.hex()])
            except (KeyError, ValueError, OSError) as e:
                self.errors.append(str(e))
                return

    def finish(self):
        self.stop.set()
        self.thread.join(1)
        if self.thread.is_alive():
            raise RuntimeError("fixture did not quiesce")
        return {"exchanges": list(self.exchanges), "errors": list(self.errors)}


@contextmanager
def prepare(profile, workdir):
    session = Session(oracle(profile))
    try:
        session.thread.start()
        yield session
    finally:
        try:
            session.finish()
        finally:
            session.sock.close()


def verify(profile, context_evidence, adapter_observed):
    rows = oracle(profile)
    allow_ephemeral = profile.get("params", {}).get("allow_ephemeral_ports", False)
    wire = context_evidence["exchanges"]
    if context_evidence["errors"] != [] or len(wire) != COUNT:
        raise ValueError("fixture errors or wrong exchange count")
    ports = set()
    for port, req, resp in wire:
        if type(port) is not int or not 0 < port < 65536:
            raise ValueError("invalid observed source")
        ports.add(port)
        req, resp = bytes.fromhex(req), bytes.fromhex(resp)
        rid = request_id(req)
        if req != packet(rid, rows, False) or resp != packet(rid, rows, True):
            raise ValueError("request/response does not match locked GET contract")
    if allow_ephemeral:
        if not 1 <= len(ports) <= COUNT:
            raise ValueError("unexpected source count for ephemeral port mode")
    elif len(ports) != 1:
        raise ValueError("expected one source for both GETs")
    # Scalar and mixed-values contracts require public values plus independent
    # wire tags. Strict mixed requires public ASN.1 tag evidence as well.
    replies = adapter_observed["replies"]
    if type(replies) is not list or len(replies) != COUNT:
        raise ValueError("wrong call count")
    for call in replies:
        if type(call) is not list or len(call) != len(rows):
            raise ValueError("wrong binding count")
        for (oid, tag, value), expected in zip(call, rows):
            allowed_tags = {expected[1]}
            if profile["id"] in {"snmp.v2c.get.integer", "snmp.v2c.get.mixed-values"}:
                allowed_tags.add({"INTEGER": "python-int", "OCTET STRING": "python-bytes"}[expected[1]])
            if (oid != expected[0] or tag not in allowed_tags or
                    type(value) is not type(expected[2]) or value != expected[2]):
                raise ValueError("public result differs from locked contract")
    return {"requests": COUNT, "responses": COUNT, "source_count": len(ports),
            "bindings_per_pdu": len(rows), "replies": [rows] * COUNT}
