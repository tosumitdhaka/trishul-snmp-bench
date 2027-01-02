"""Independent local SNMP loopback fixture wired to ber.py and workloads.py."""
import json
import socket
import sys
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread

if __package__:
    from . import ber, workloads
else:
    _ROOT = str(Path(__file__).resolve().parents[2])
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    from suites.snmp import ber, workloads

HOST = "127.0.0.1"
COUNT = 2
# Authored public test data, not a device credential.
COMMUNITY = "bench"
OID_BYTES = {
    "1.3.6.1.2.1.1.7.0": bytes.fromhex("2b06010201010700"),
    "1.3.6.1.2.1.1.5.0": bytes.fromhex("2b06010201010500"),
}

_TAG_BY_NAME = {
    "INTEGER": ber.TAG_INTEGER,
    "OCTET STRING": ber.TAG_OCTET_STRING,
    "Counter32": ber.TAG_COUNTER32,
    "Gauge32": ber.TAG_GAUGE32,
    "TimeTicks": ber.TAG_TIMETICKS,
    "Timeticks": ber.TAG_TIMETICKS,
    "Counter64": ber.TAG_COUNTER64,
    "IpAddress": ber.TAG_IPADDRESS,
    "OID": ber.TAG_OID,
    "STRING": ber.TAG_OCTET_STRING,
    "Hex-STRING": ber.TAG_OCTET_STRING,
}

_NAME_BY_TAG = {
    ber.TAG_INTEGER: "INTEGER",
    ber.TAG_OCTET_STRING: "OCTET STRING",
    ber.TAG_COUNTER32: "Counter32",
    ber.TAG_GAUGE32: "Gauge32",
    ber.TAG_TIMETICKS: "TimeTicks",
    ber.TAG_COUNTER64: "Counter64",
    ber.TAG_IPADDRESS: "IpAddress",
    ber.TAG_OID: "OID",
}

_VALUES_PROFILES = {
    "snmp.v1.get.integer",
    "snmp.v2c.get.integer",
    "snmp.v2c.get.mixed-values",
    "snmp.v2c.get.batch20",
}

_GET_PROFILES = {
    "snmp.v1.get.integer",
    "snmp.v2c.get.integer",
    "snmp.v2c.get.mixed",
    "snmp.v2c.get.mixed-typed",
    "snmp.v2c.get.mixed-values",
    "snmp.v2c.get.batch20",
    "snmp.v2c.get.concurrent32",
    "snmp.v2c.get.toobig",
    "snmp.v2c.agent.capacity",
}

_WALK_PROFILES = {
    "snmp.v2c.walk.getnext",
    "snmp.v2c.walk.bulk200",
}

_TRAP_SEND_PROFILES = {
    "snmp.v1.trap.send",
    "snmp.v2c.trap.send",
    "snmp.v2c.inform.send",
}


def tlv(tag: int, value: bytes) -> bytes:
    """BER TLV encoder delegating to ber.encode_tlv (supports long-form lengths)."""
    return ber.encode_tlv(tag, value)


def _rows_to_varbinds(rows: list, *, response: bool) -> list[tuple[str, tuple[int, object]]]:
    vbs: list[tuple[str, tuple[int, object]]] = []
    for oid, tag_name, val in rows:
        if not response:
            vbs.append((oid, (ber.TAG_NULL, None)))
            continue
        tag = _TAG_BY_NAME.get(tag_name)
        if tag is None:
            raise ValueError(f"unsupported oracle tag: {tag_name!r}")
        if tag == ber.TAG_OCTET_STRING and isinstance(val, str):
            vb_val: object = bytes.fromhex(val)
        elif tag == ber.TAG_IPADDRESS and isinstance(val, str):
            vb_val = bytes(int(p) for p in val.split("."))
        else:
            vb_val = val
        vbs.append((oid, (tag, vb_val)))
    return vbs


def _rows_to_store(rows: list) -> dict[str, tuple[int, object]]:
    return {oid: tv for oid, tv in _rows_to_varbinds(rows, response=True)}


def packet(rid: int | bytes, rows: list, response: bool, *, version: int = 1) -> bytes:
    """Encode an SNMP GET/Response packet via ber.encode_message."""
    if isinstance(rid, (bytes, bytearray)):
        if len(rid) >= 2 and rid[0] == ber.TAG_INTEGER:
            rid_int = int.from_bytes(rid[2:2 + rid[1]], "big", signed=True)
        else:
            rid_int = int.from_bytes(rid, "big", signed=True)
    else:
        rid_int = int(rid)
    pdu_tag = ber.PDU_RESPONSE if response else ber.PDU_GET
    vbs = _rows_to_varbinds(rows, response=response)
    return ber.encode_message(version, COMMUNITY, pdu_tag, rid_int, 0, 0, vbs)


def request_id(data: bytes) -> bytes:
    """Extract the raw request-id TLV bytes from a BER-encoded SNMP message."""
    decoded = ber.decode_message(data)
    if decoded.get("pdu_tag") == ber.PDU_TRAP_V1:
        raise ValueError("v1 trap has no request id")
    return ber.encode_tlv(ber.TAG_INTEGER, ber.encode_int(decoded["req_id"]))


def _validate_params(profile: dict) -> dict:
    params = profile.get("params", {})
    if not isinstance(params, dict):
        raise TypeError("profile params must be a mapping")
    allowed = {
        "allow_ephemeral_ports", "transport", "count", "timing_scope", "warmup_ops", "measure_ops",
        "security_level", "auth_protocol", "username", "auth_password", "engine_id",
    }
    extra = set(params) - allowed
    if extra:
        raise ValueError(f"unsupported profile params: {sorted(extra)}")
    if "allow_ephemeral_ports" in params and type(params["allow_ephemeral_ports"]) is not bool:
        raise ValueError("allow_ephemeral_ports must be a boolean")
    transport = params.get("transport", "udp")
    if transport not in {"udp", "udp6", "tcp"}:
        raise ValueError(f"unsupported transport: {transport!r}")
    if "count" in params and (type(params["count"]) is not int or params["count"] < 1):
        raise ValueError("count must be a positive integer")
    timing_scope = params.get("timing_scope", "startup-inclusive")
    if timing_scope not in {"startup-inclusive", "steady-state"}:
        raise ValueError(f"unsupported timing_scope: {timing_scope!r}")
    if "warmup_ops" in params and (type(params["warmup_ops"]) is not int or params["warmup_ops"] < 0):
        raise ValueError("warmup_ops must be a non-negative integer")
    if "measure_ops" in params and (type(params["measure_ops"]) is not int or params["measure_ops"] < 1):
        raise ValueError("measure_ops must be a positive integer")
    if "security_level" in params and params["security_level"] not in {"noAuthNoPriv", "authNoPriv"}:
        raise ValueError(f"unsupported security_level: {params['security_level']!r}")
    if "auth_protocol" in params and (
        not isinstance(params["auth_protocol"], str)
        or params["auth_protocol"].lower() not in {"none", "sha1", "sha256"}
    ):
        raise ValueError(f"unsupported auth_protocol: {params['auth_protocol']!r}")
    sec_level = params.get("security_level")
    auth_proto = params.get("auth_protocol")
    if sec_level == "noAuthNoPriv" and auth_proto is not None and auth_proto.lower() != "none":
        raise ValueError("noAuthNoPriv requires auth_protocol='none'")
    if sec_level == "authNoPriv" and auth_proto is not None and auth_proto.lower() == "none":
        raise ValueError("authNoPriv requires auth_protocol in {'sha1', 'sha256'}")
    if "username" in params and (not isinstance(params["username"], str) or (sec_level == "authNoPriv" and not params["username"])):
        raise ValueError("invalid SNMPv3 username")
    if "auth_password" in params and (not isinstance(params["auth_password"], str) or (sec_level == "authNoPriv" and not params["auth_password"])):
        raise ValueError("invalid SNMPv3 auth_password")
    if "engine_id" in params:
        eid = params["engine_id"]
        if not isinstance(eid, str) or not eid:
            raise ValueError("invalid SNMPv3 engine_id")
        try:
            bytes.fromhex(eid)
        except ValueError as exc:
            raise ValueError(f"invalid SNMPv3 engine_id hex: {eid!r}") from exc
    return params


def oracle(profile: dict) -> list:
    _validate_params(profile)
    pid = profile["id"]
    if pid in {"snmp.v2c.get.batch10", "snmp.v2c.get.batch20"}:
        store = workloads.build_batch20_fixture()
        items = list(store.items())[:10] if pid == "snmp.v2c.get.batch10" else list(store.items())
        return [
            [
                oid,
                _NAME_BY_TAG[tag],
                ".".join(str(b) for b in val)
                if tag == ber.TAG_IPADDRESS and isinstance(val, (bytes, bytearray))
                else (val.hex() if isinstance(val, bytes) else val),
            ]
            for oid, (tag, val) in items
        ]
    if pid in _WALK_PROFILES:
        store = workloads.build_bulk200_fixture()
        return [
            [oid, _NAME_BY_TAG[tag], val.hex() if isinstance(val, bytes) else val]
            for oid, (tag, val) in store.items()
        ]
    if pid in _TRAP_SEND_PROFILES or pid in {"snmp.v2c.trap.receive", "snmp.v2c.inform.receive"}:
        return []
    if pid == "snmp.v2c.get.toobig":
        return [["1.3.6.1.4.1.99999.10.1", "INTEGER", 10]]
    data = json.loads(Path(profile["oracle"]).read_text(encoding="utf-8"))
    if pid in data:
        return data[pid]
    if pid == "snmp.v2c.get.mixed-typed" and "snmp.v2c.get.mixed" in data:
        return data["snmp.v2c.get.mixed"]
    if pid in {"snmp.v3.usm.get", "snmp.v2c.get.serial500"} and "snmp.v2c.get.integer" in data:
        return data["snmp.v2c.get.integer"]
    raise KeyError(f"oracle missing profile id: {pid}")


def _expected_count(profile: dict) -> int:
    params = profile.get("params", {})
    if "count" in params:
        return params["count"]
    if profile["id"] == "snmp.v2c.get.concurrent32":
        return 32
    if profile["id"] == "snmp.v2c.get.serial500":
        return 500
    if profile["id"] in _WALK_PROFILES or profile["id"] == "snmp.v2c.set.readback":
        return 1
    return COUNT


class Session:
    def __init__(self, rows: list, profile: dict | None = None):
        profile = profile or {"id": "snmp.v2c.get.integer", "params": {}}
        params = _validate_params(profile)
        self.profile_id = profile["id"]
        self.params = params
        self.rows = rows
        self.version = 0 if self.profile_id.startswith("snmp.v1.") else 1
        self.expected_count = _expected_count(profile)
        self.transport = params.get("transport", "udp")
        self.allow_ephemeral = params.get("allow_ephemeral_ports", False)

        # Preserve strict short-form loopback socket behavior for classic UDP pilot profiles
        self._legacy_udp = (
            self.transport == "udp"
            and self.profile_id in {
                "snmp.v1.get.integer",
                "snmp.v2c.get.integer",
                "snmp.v2c.get.mixed",
                "snmp.v2c.get.mixed-typed",
                "snmp.v2c.get.mixed-values",
            }
            and "timing_scope" not in params
        )
        self.exchanges: list = []
        self.errors: list[str] = []
        self.stop = Event()

        if self._legacy_udp:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((HOST, 0))
            self.sock.settimeout(0.04)
            self.host = HOST
            self.port = self.sock.getsockname()[1]
            self.responder = None
            self.thread = Thread(target=self.serve, daemon=True)
        else:
            store = _rows_to_store(rows) if rows else {}
            if self.profile_id == "snmp.v2c.get.toobig":
                max_resp = 32
            else:
                max_resp = 65507
            v3_engine_id = None
            v3_users = None
            if self.profile_id == "snmp.v3.usm.get":
                sec_level = params.get("security_level", "authNoPriv")
                auth_proto = "none" if sec_level == "noAuthNoPriv" else params.get("auth_protocol", "sha256")
                uname = params.get("username", "benchuser")
                auth_pw = "" if auth_proto == "none" else params.get("auth_password", "benchauthpass123")
                eid_hex = params.get("engine_id", "80001f888000000000000001")
                v3_engine_id = bytes.fromhex(eid_hex)
                v3_users = {uname: {"auth_protocol": auth_proto, "auth_password": auth_pw}}
            self.responder = workloads.LocalSnmpResponder(
                store,
                transport=self.transport,
                max_response_bytes=max_resp,
                v3_engine_id=v3_engine_id,
                v3_users=v3_users,
            )
            self.sock = self.responder.sock
            self.host = self.responder.host
            self.port = self.responder.port
            self.thread = None

        ctx = {
            "host": self.host,
            "port": self.port,
            "community": COMMUNITY,
            "oids": [r[0] for r in rows] if rows else [],
            "count": self.expected_count,
            "transport": self.transport,
        }
        if self.profile_id in _WALK_PROFILES:
            ctx["roots"] = ["1.3.6.1.4.1.99999.1", "1.3.6.1.4.1.99999.2", "1.3.6.1.4.1.99999.3"]
            ctx["oids"] = ["1.3.6.1.4.1.99999"]
        if self.profile_id == "snmp.v2c.set.readback" and rows:
            oid, tag_name, val = rows[0]
            ctx["assignments"] = [oid, "i" if tag_name == "INTEGER" else "s", str(val)]
        if self.profile_id == "snmp.v3.usm.get":
            sec_level = params.get("security_level", "authNoPriv")
            auth_proto = "none" if sec_level == "noAuthNoPriv" else params.get("auth_protocol", "sha256")
            ctx["security_level"] = sec_level
            ctx["auth_protocol"] = auth_proto
            ctx["username"] = params.get("username", "benchuser")
            ctx["auth_password"] = "" if auth_proto == "none" else params.get("auth_password", "benchauthpass123")
            ctx["engine_id"] = params.get("engine_id", "80001f888000000000000001")
        if params.get("timing_scope"):
            ctx["timing_scope"] = params["timing_scope"]
            ctx["warmup_ops"] = params.get("warmup_ops", 0)
            ctx["measure_ops"] = params.get("measure_ops", self.expected_count)
        self.context = ctx

    def start(self) -> None:
        if self.responder is not None:
            self.responder.start()
        elif self.thread is not None:
            self.thread.start()

    def serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                if self.stop.is_set():
                    return
                continue
            try:
                rid = request_id(data)
                expected_req = packet(rid, self.rows, False, version=self.version)
                if addr[0] != HOST or len(self.exchanges) >= self.expected_count or data != expected_req:
                    raise ValueError("unexpected request count, source, flags, type or OID")
                reply = packet(rid, self.rows, True, version=self.version)
                self.sock.sendto(reply, addr)
                self.exchanges.append([addr[1], data.hex(), reply.hex()])
            except (KeyError, ValueError, OSError) as e:
                self.errors.append(str(e))
                return

    def finish(self) -> dict:
        if self.responder is not None:
            self.responder.stop()
            return {
                "exchanges": list(self.responder.exchanges),
                "errors": list(self.responder.errors),
                "received_traps": list(self.responder.received_traps),
            }
        self.stop.set()
        if self.thread is not None:
            self.thread.join(1)
            if self.thread.is_alive():
                raise RuntimeError("fixture did not quiesce")
        return {"exchanges": list(self.exchanges), "errors": list(self.errors)}


@contextmanager
def prepare(profile: dict, workdir):
    rows = oracle(profile)
    session = Session(rows, profile=profile)
    try:
        session.start()
        yield session
    finally:
        try:
            session.finish()
        finally:
            if session.responder is None:
                session.sock.close()


def _normalize_row_value(tag: str, value):
    if tag == "IpAddress" and isinstance(value, str):
        return value
    if tag == "OCTET STRING" and isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    return value


def _check_binding(oid, tag, value, expected, *, allow_python_primitives: bool) -> None:
    allowed_tags = {expected[1]}
    if expected[1] == "OCTET STRING":
        allowed_tags.add("STRING")
    if allow_python_primitives:
        mapped = {
            "INTEGER": "python-int",
            "OCTET STRING": "python-bytes",
            "Counter32": "python-int",
            "Gauge32": "python-int",
            "TimeTicks": "python-int",
            "Counter64": "python-int",
            "IpAddress": "python-str",
            "OID": "python-str",
        }.get(expected[1])
        if mapped:
            allowed_tags.add(mapped)
    norm_val = _normalize_row_value(tag, value)
    if tag == "STRING" and expected[1] == "OCTET STRING" and isinstance(value, str):
        norm_val = value.encode("utf-8").hex()
    exp_val = expected[2]
    if expected[1] == "IpAddress" and isinstance(exp_val, (bytes, bytearray)):
        exp_val = ".".join(str(b) for b in exp_val)
    if (
        oid != expected[0]
        or tag not in allowed_tags
        or type(norm_val) is not type(exp_val)
        or norm_val != exp_val
    ):
        raise ValueError(f"public result differs from locked contract: got {(oid, tag, norm_val)!r} expected {expected!r}")


def verify(profile: dict, context_evidence: dict, adapter_observed: dict) -> dict:
    rows = oracle(profile)
    params = _validate_params(profile)
    pid = profile["id"]
    allow_ephemeral = params.get("allow_ephemeral_ports", False)
    count = _expected_count(profile)
    version = 0 if pid.startswith("snmp.v1.") else 1

    wire = context_evidence.get("exchanges", [])
    errors = context_evidence.get("errors", [])
    if errors != []:
        raise ValueError(f"fixture errors: {errors}")

    ports: set[int] = set()
    if pid in _WALK_PROFILES:
        if not wire:
            raise ValueError("expected wire exchanges for walk")
        expected_pdu = ber.PDU_GETBULK if pid == "snmp.v2c.walk.bulk200" else ber.PDU_GETNEXT
        saw_expected_pdu = False
        saw_terminal = False
        expected_oids = [r[0] for r in rows]
        expected_by_oid = {r[0]: r[2] for r in rows}
        prefix = ".".join(expected_oids[0].split(".")[:-1]) + "." if expected_oids else ""
        for port, req_hex, resp_hex in wire:
            if type(port) is not int or not 0 < port < 65536:
                raise ValueError("invalid observed source")
            ports.add(port)
            req_dec = ber.decode_message(bytes.fromhex(req_hex))
            resp_dec = ber.decode_message(bytes.fromhex(resp_hex))
            if req_dec["pdu_tag"] == expected_pdu:
                if expected_pdu == ber.PDU_GETBULK and req_dec["err_idx_or_max_rep"] < 1:
                    raise ValueError("GETBULK request missing positive max_repetitions")
                saw_expected_pdu = True
            if resp_dec["pdu_tag"] != ber.PDU_RESPONSE or resp_dec["err_or_non_rep"] != 0:
                raise ValueError("walk response PDU error")
            for vb_oid, (vb_tag, _vb_val) in resp_dec["varbinds"]:
                if vb_tag == ber.TAG_END_OF_MIB_VIEW or (prefix and not vb_oid.startswith(prefix)):
                    saw_terminal = True
        if not saw_expected_pdu:
            raise ValueError(f"walk wire trace missing expected PDU for {pid}")
        if not saw_terminal:
            raise ValueError("walk wire trace missing terminal EndOfMibView or subtree exit")
        replies = adapter_observed.get("replies")
        if type(replies) is not list or len(replies) < 1:
            raise ValueError("missing walk replies")
        for call in replies:
            observed_vbs = []
            for oid, tag, val in call:
                if tag in {"EndOfMibView", "NoSuchObject", "NoSuchInstance"}:
                    continue
                if oid in expected_by_oid and val != expected_by_oid[oid]:
                    raise ValueError(f"walk value mismatch for {oid}: got {val!r}, expected {expected_by_oid[oid]!r}")
                t_int = _TAG_BY_NAME.get(tag, ber.TAG_COUNTER32)
                observed_vbs.append((oid, (t_int, val)))
            workloads.verify_walk_completeness(expected_oids, observed_vbs)
        return {
            "requests": len(wire),
            "responses": len(wire),
            "source_count": len(ports),
            "bindings_per_pdu": len(rows),
            "replies": [rows],
        }

    # Standard GET / mixed / batch10 / batch20 / serial500 / concurrent32
    expected_wire = count
    if params.get("timing_scope") == "steady-state":
        expected_wire = params.get("warmup_ops", 0) + params.get("measure_ops", count)

    if pid == "snmp.v2c.set.readback":
        if len(wire) < 2:
            raise ValueError("SET/readback requires both SET and correlated GET wire exchanges")
        saw_set = False
        saw_get_after_set = False
        expected_map = {r[0]: r[2] for r in rows}
        for port, req_hex, resp_hex in wire:
            if type(port) is not int or not 0 < port < 65536:
                raise ValueError("invalid observed source")
            ports.add(port)
            req_dec = ber.decode_message(bytes.fromhex(req_hex))
            resp_dec = ber.decode_message(bytes.fromhex(resp_hex))
            if resp_dec["pdu_tag"] != ber.PDU_RESPONSE or resp_dec["err_or_non_rep"] != 0:
                raise ValueError("SET/readback response PDU error")
            if req_dec["pdu_tag"] == ber.PDU_SET:
                saw_set = True
            elif req_dec["pdu_tag"] == ber.PDU_GET and saw_set:
                resp_vbs = {oid: val for oid, (_t, val) in resp_dec["varbinds"]}
                if all(resp_vbs.get(oid) == exp for oid, exp in expected_map.items()):
                    saw_get_after_set = True
        if not saw_set or not saw_get_after_set:
            raise ValueError("SET/readback missing verified SET followed by correlated GET readback")
        replies = adapter_observed.get("replies", [])
        if type(replies) is not list or len(replies) < 1:
            raise ValueError("missing SET readback replies")
        for call in replies:
            call_map = {oid: val for oid, _tag, val in call}
            for oid, exp in expected_map.items():
                if call_map.get(oid) != exp:
                    raise ValueError(f"SET readback value mismatch for {oid}: got {call_map.get(oid)!r}, expected {exp!r}")
        return {
            "requests": len(wire),
            "responses": len(wire),
            "source_count": len(ports),
            "bindings_per_pdu": len(rows),
            "replies": [rows],
        }

    if pid in _TRAP_SEND_PROFILES:
        traps = context_evidence.get("received_traps", [])
        if not traps:
            raise ValueError("no traps/informs received")
        return {"requests": len(traps), "responses": len(traps), "source_count": 1, "bindings_per_pdu": 0}

    if pid in {"snmp.v2c.trap.receive", "snmp.v2c.inform.receive"}:
        received = adapter_observed.get("received_count")
        if type(received) is not int or received < 1:
            items = adapter_observed.get("received", [])
            if type(items) is not list or len(items) < 1:
                raise ValueError("no received traps/informs reported by adapter")
            received = len(items)
        acked = adapter_observed.get("acked_count", received if pid == "snmp.v2c.inform.receive" else 0)
        if pid == "snmp.v2c.inform.receive" and (type(acked) is not int or acked < 1):
            raise ValueError("inform receive requires at least one acknowledged inform")
        return {"requests": received, "responses": acked, "source_count": 1, "bindings_per_pdu": 0}

    if pid == "snmp.v3.usm.get":
        expected_calls = params.get("measure_ops", count) if params.get("timing_scope") == "steady-state" else count
        sec_level = params.get("security_level", "authNoPriv")
        auth_proto = "none" if sec_level == "noAuthNoPriv" else params.get("auth_protocol", "sha256").lower()
        exp_user = params.get("username", "benchuser")
        exp_pw = "" if auth_proto == "none" else params.get("auth_password", "benchauthpass123")
        exp_eid = bytes.fromhex(params.get("engine_id", "80001f888000000000000001"))
        exp_auth = sec_level == "authNoPriv"
        kul = ber.usm_localize_key(exp_pw, exp_eid, auth_proto) if exp_auth else None
        exp_oids = [r[0] for r in rows]

        valid_gets = 0
        for port, req_hex, resp_hex in wire:
            if type(port) is not int or not 0 < port < 65536:
                raise ValueError("invalid observed source")
            ports.add(port)
            req_b, resp_b = bytes.fromhex(req_hex), bytes.fromhex(resp_hex)
            req_m = ber.decode_v3_message(req_b)
            resp_m = ber.decode_v3_message(resp_b)
            if resp_m["pdu_tag"] == ber.PDU_REPORT:
                continue
            if req_m["pdu_tag"] != ber.PDU_GET or resp_m["pdu_tag"] != ber.PDU_RESPONSE:
                raise ValueError("unexpected SNMPv3 PDU pair in v3.usm.get")
            if req_m["engine_id"] != exp_eid or resp_m["engine_id"] != exp_eid:
                raise ValueError("SNMPv3 engineID mismatch")
            if req_m["username"] != exp_user or resp_m["username"] != exp_user:
                raise ValueError("SNMPv3 username mismatch")
            if req_m["auth_flag"] != exp_auth or resp_m["auth_flag"] != exp_auth:
                raise ValueError("SNMPv3 security level mismatch")
            if exp_auth:
                if not ber.verify_v3_auth(req_b, req_m, kul, auth_proto):
                    raise ValueError("SNMPv3 request HMAC verification failed")
                if not ber.verify_v3_auth(resp_b, resp_m, kul, auth_proto):
                    raise ValueError("SNMPv3 response HMAC verification failed")
            if resp_m["err_or_non_rep"] != 0 or [vb[0] for vb in resp_m["varbinds"]] != exp_oids:
                raise ValueError("SNMPv3 wire response differs from locked contract")
            valid_gets += 1

        if valid_gets < expected_wire:
            raise ValueError(f"missing verified SNMPv3 GET exchanges: {valid_gets} < {expected_wire}")
        replies = adapter_observed.get("replies")
        if type(replies) is not list or len(replies) != expected_calls:
            raise ValueError(f"wrong SNMPv3 call count: {len(replies) if isinstance(replies, list) else type(replies)} != {expected_calls}")
        for call in replies:
            if type(call) is not list or len(call) != len(rows):
                raise ValueError("wrong SNMPv3 binding count")
            for (oid, tag, value), expected in zip(call, rows):
                _check_binding(oid, tag, value, expected, allow_python_primitives=True)
        return {
            "requests": valid_gets,
            "responses": valid_gets,
            "source_count": len(ports),
            "bindings_per_pdu": len(rows),
            "replies": [rows] * expected_calls,
        }

    if pid == "snmp.v2c.get.toobig":
        if not wire:
            raise ValueError("missing toobig wire exchange")
        return {"requests": len(wire), "responses": len(wire), "source_count": len({w[0] for w in wire}), "bindings_per_pdu": len(rows)}

    if len(wire) != expected_wire:
        raise ValueError(f"fixture wrong exchange count: {len(wire)} != {expected_wire}")

    for port, req, resp in wire:
        if type(port) is not int or not 0 < port < 65536:
            raise ValueError("invalid observed source")
        ports.add(port)
        req_b, resp_b = bytes.fromhex(req), bytes.fromhex(resp)
        rid = request_id(req_b)
        if req_b != packet(rid, rows, False, version=version) or resp_b != packet(rid, rows, True, version=version):
            raise ValueError("request/response does not match locked GET contract")

    if allow_ephemeral:
        if not 1 <= len(ports) <= expected_wire:
            raise ValueError("unexpected source count for ephemeral port mode")
    elif pid == "snmp.v2c.get.concurrent32":
        if not 1 <= len(ports) <= expected_wire:
            raise ValueError("unexpected source count for concurrent32")
    elif len(ports) != 1:
        raise ValueError("expected one source for both GETs")

    replies = adapter_observed["replies"]
    expected_calls = params.get("measure_ops", count) if params.get("timing_scope") == "steady-state" else count
    if type(replies) is not list or len(replies) != expected_calls:
        raise ValueError(f"wrong call count: {len(replies) if isinstance(replies, list) else type(replies)} != {expected_calls}")

    allow_py = pid in _VALUES_PROFILES
    for call in replies:
        if type(call) is not list or len(call) != len(rows):
            raise ValueError("wrong binding count")
        for (oid, tag, value), expected in zip(call, rows):
            _check_binding(oid, tag, value, expected, allow_python_primitives=allow_py)

    return {
        "requests": expected_wire,
        "responses": expected_wire,
        "source_count": len(ports),
        "bindings_per_pdu": len(rows),
        "replies": [rows] * expected_calls,
    }


__all__ = [
    "COMMUNITY",
    "COUNT",
    "HOST",
    "OID_BYTES",
    "Session",
    "oracle",
    "packet",
    "prepare",
    "request_id",
    "tlv",
    "verify",
]
