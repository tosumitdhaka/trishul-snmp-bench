"""Deterministic SNMP workload specs, verifiers, and loopback UDP responder."""
import socket
import threading
import time

from . import ber

WORKLOAD_SPECS = {
    "v1_get_integer": {"pdu": "GET", "version": 0},
    "v2c_get_integer": {"pdu": "GET", "version": 1},
    "v2c_get_mixed_typed": {"pdu": "GET", "version": 1, "oids": 2},
    "v2c_get_mixed_values": {"pdu": "GET", "version": 1, "oids": 2},
    "batch20_get": {"oids": 20, "pdu": "GET", "requires_long_form_ber": True},
    "getnext_walk": {"pdu": "GETNEXT"},
    "bulk200_walk": {"oids": 200, "pdu": "GETBULK", "roots": 3},
    "concurrent32_get": {"tasks": 32, "modes": ("32-sockets", "1-shared-socket")},
    "toobig_error": {"expected_error_status": 1},
    "set_readback": {"pdu": "SET+GET"},
    "v1_trap_send": {"pdu": "TRAP_V1", "version": 0},
    "v2c_trap_send": {"pdu": "TRAP_V2", "version": 1},
    "v2c_trap_receive": {"pdu": "TRAP_V2", "version": 1},
    "v2c_inform_send": {"pdu": "INFORM+ACK", "version": 1},
    "v2c_inform_receive": {"pdu": "INFORM+ACK", "version": 1},
    "v2c_agent_capacity": {"pdu": "GET", "role": "responder"},
    "v3_usm_get": {"pdu": "GET", "version": 3},
    "v3_usm_inform": {"pdu": "REPORT+INFORM_ACK"},
}


def oid_key(oid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in oid.strip(".").split("."))


def build_batch20_fixture() -> dict[str, tuple[int, object]]:
    base = "1.3.6.1.4.1.99999.10"
    types = [
        lambda i: (ber.TAG_INTEGER, i * 10),
        lambda i: (ber.TAG_OCTET_STRING, f"val-{i:02d}".encode()),
        lambda i: (ber.TAG_COUNTER32, 1000 + i),
        lambda i: (ber.TAG_GAUGE32, 50 + i),
        lambda i: (ber.TAG_TIMETICKS, 12345 + i),
        lambda i: (ber.TAG_COUNTER64, (1 << 40) + i),
        lambda i: (ber.TAG_IPADDRESS, bytes((10, 0, 0, i % 255))),
        lambda i: (ber.TAG_OID, f"1.3.6.1.4.1.99999.99.{i}"),
    ]
    return {f"{base}.{i}": types[(i - 1) % len(types)](i) for i in range(1, 21)}


def build_bulk200_fixture() -> dict[str, tuple[int, object]]:
    entries: dict[str, tuple[int, object]] = {}
    idx = 1
    counts = (70, 65, 65)
    for root_idx, count in enumerate(counts, start=1):
        for step in range(count):
            oid = f"1.3.6.1.4.1.99999.{root_idx}.{step * 3 + 1}"
            entries[oid] = (ber.TAG_COUNTER32, idx * 100)
            idx += 1
    return dict(sorted(entries.items(), key=lambda kv: oid_key(kv[0])))


def concurrent32_spec(mode: str = "32-sockets") -> dict:
    if mode not in ("32-sockets", "1-shared-socket"):
        raise ValueError("mode must be '32-sockets' or '1-shared-socket'")
    return {"tasks": 32, "mode": mode, "oid": "1.3.6.1.4.1.99999.10.1"}


def verify_walk_completeness(
    expected_oids: list[str],
    observed_varbinds: list[tuple[str, tuple[int, object]]],
) -> dict:
    seen: list[str] = []
    seen_set: set[str] = set()
    prev_key: tuple[int, ...] | None = None
    for oid, (tag, _val) in observed_varbinds:
        if tag == ber.TAG_END_OF_MIB_VIEW:
            break
        key = oid_key(oid)
        if oid in seen_set:
            raise ValueError(f"duplicate OID in walk: {oid}")
        if prev_key is not None and key <= prev_key:
            raise ValueError(f"out-of-order OID in walk: {oid}")
        seen_set.add(oid)
        seen.append(oid)
        prev_key = key

    expected_sorted = sorted(expected_oids, key=oid_key)
    missing = [o for o in expected_sorted if o not in seen_set]
    extra = [o for o in seen if o not in set(expected_sorted)]
    if missing or extra:
        raise ValueError(f"walk mismatch: missing={len(missing)}, extra={len(extra)}")
    return {"count": len(seen), "complete": True, "ordered": True}


def _resolve_transport(transport: str | None, ipv6: bool) -> tuple[str, int, str, int]:
    mode = transport if transport is not None else ("udp6" if ipv6 else "udp")
    if mode == "udp":
        return "udp", socket.AF_INET, "127.0.0.1", socket.SOCK_DGRAM
    if mode == "udp6":
        return "udp6", socket.AF_INET6, "::1", socket.SOCK_DGRAM
    if mode == "tcp":
        return "tcp", socket.AF_INET, "127.0.0.1", socket.SOCK_STREAM
    raise ValueError(f"unsupported transport: {mode!r}")


class LocalSnmpResponder:
    """In-process loopback SNMP responder supporting GET, GETNEXT, GETBULK, SET, INFORM, v1/v2c."""

    def __init__(
        self,
        store: dict[str, tuple[int, object]],
        *,
        ipv6: bool = False,
        transport: str | None = None,
        max_response_bytes: int = 65507,
        v3_engine_id: bytes | None = None,
        v3_engine_boots: int = 1,
        v3_users: dict[str, dict] | None = None,
    ):
        self.store = dict(store)
        self._sorted_cache: tuple[list[str], list[tuple[int, ...]]] | None = None
        self.transport, family, bind_host, sock_type = _resolve_transport(transport, ipv6)
        self.ipv6 = self.transport == "udp6"
        self.max_response_bytes = max_response_bytes
        self.v3_engine_id = (
            bytes(v3_engine_id)
            if v3_engine_id is not None
            else bytes.fromhex("80001f888000000000000001")
        )
        self.v3_engine_boots = int(v3_engine_boots)
        self._start_monotonic = time.monotonic()
        self._v3_users: dict[str, dict] = {}
        for uname, cfg in (v3_users or {}).items():
            proto = str(cfg.get("auth_protocol", "none")).lower()
            pw = cfg.get("auth_password", "")
            kul = (
                ber.usm_localize_key(pw, self.v3_engine_id, proto)
                if proto != "none" and pw
                else None
            )
            self._v3_users[uname] = {"auth_protocol": proto, "kul": kul}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._started = False
        self._closed = False
        self.exchanges: list = []
        self.errors: list[str] = []
        self.received_traps: list[dict] = []
        self.sock = socket.socket(family, sock_type)
        try:
            if self.transport == "tcp":
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((bind_host, 0))
            if self.transport == "tcp":
                self.sock.listen(16)
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.05)
        self.host, self.port = self.sock.getsockname()[:2]
        target = self._serve_tcp if self.transport == "tcp" else self._serve
        self._thread = threading.Thread(target=target, daemon=True)

    def start(self):
        if not self._started:
            self._started = True
            self._thread.start()
        return self

    def stop(self):
        if not self._closed:
            self._closed = True
            self._stop.set()
            if self._started:
                self._thread.join(timeout=2.0)
            self.sock.close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_exc):
        self.stop()

    def _sorted_oids_and_keys(self) -> tuple[list[str], list[tuple[int, ...]]]:
        if self._sorted_cache is None:
            ordered = sorted(self.store.keys(), key=oid_key)
            self._sorted_cache = (ordered, [oid_key(o) for o in ordered])
        return self._sorted_cache

    def _sorted_oids(self) -> list[str]:
        return self._sorted_oids_and_keys()[0]

    def _v3_engine_time(self) -> int:
        return max(1, int(time.monotonic() - self._start_monotonic) + 10)

    def _handle_v3(self, data: bytes) -> bytes | None:
        msg = ber.decode_v3_message(data)
        eng_time = self._v3_engine_time()
        req_id = msg["req_id"]
        msg_id = msg["msg_id"]
        context_name = msg["context_name"]

        # RFC 3414 §4 engine discovery
        if msg["engine_id"] != self.v3_engine_id:
            return ber.encode_v3_message(
                msg_id=msg_id,
                msg_flags=0x00,
                engine_id=self.v3_engine_id,
                engine_boots=self.v3_engine_boots,
                engine_time=eng_time,
                username="",
                pdu_tag=ber.PDU_REPORT,
                req_id=req_id,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[("1.3.6.1.6.3.15.1.1.4.0", (ber.TAG_COUNTER32, 1))],
                context_engine_id=self.v3_engine_id,
                context_name=b"",
            )

        user_cfg = self._v3_users.get(msg["username"])
        if user_cfg is None:
            return ber.encode_v3_message(
                msg_id=msg_id,
                msg_flags=0x00,
                engine_id=self.v3_engine_id,
                engine_boots=self.v3_engine_boots,
                engine_time=eng_time,
                username=msg["username"],
                pdu_tag=ber.PDU_REPORT,
                req_id=req_id,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[("1.3.6.1.6.3.15.1.1.3.0", (ber.TAG_COUNTER32, 1))],
                context_engine_id=self.v3_engine_id,
                context_name=context_name,
            )

        use_auth = msg["auth_flag"]
        proto = user_cfg["auth_protocol"]
        kul = user_cfg["kul"]
        if use_auth:
            if proto == "none" or kul is None or not ber.verify_v3_auth(data, msg, kul, proto):
                return ber.encode_v3_message(
                    msg_id=msg_id,
                    msg_flags=0x00,
                    engine_id=self.v3_engine_id,
                    engine_boots=self.v3_engine_boots,
                    engine_time=eng_time,
                    username=msg["username"],
                    pdu_tag=ber.PDU_REPORT,
                    req_id=req_id,
                    err_or_non_rep=0,
                    err_idx_or_max_rep=0,
                    varbinds=[("1.3.6.1.6.3.15.1.1.5.0", (ber.TAG_COUNTER32, 1))],
                    context_engine_id=self.v3_engine_id,
                    context_name=context_name,
                )
            if (
                msg["engine_boots"] != self.v3_engine_boots
                or abs(msg["engine_time"] - eng_time) > 150
            ):
                return ber.encode_v3_message(
                    msg_id=msg_id,
                    msg_flags=0x01,
                    engine_id=self.v3_engine_id,
                    engine_boots=self.v3_engine_boots,
                    engine_time=eng_time,
                    username=msg["username"],
                    pdu_tag=ber.PDU_REPORT,
                    req_id=req_id,
                    err_or_non_rep=0,
                    err_idx_or_max_rep=0,
                    varbinds=[("1.3.6.1.6.3.15.1.1.2.0", (ber.TAG_COUNTER32, 1))],
                    context_engine_id=self.v3_engine_id,
                    context_name=context_name,
                    auth_protocol=proto,
                    kul=kul,
                )
        elif proto != "none":
            return ber.encode_v3_message(
                msg_id=msg_id,
                msg_flags=0x00,
                engine_id=self.v3_engine_id,
                engine_boots=self.v3_engine_boots,
                engine_time=eng_time,
                username=msg["username"],
                pdu_tag=ber.PDU_REPORT,
                req_id=req_id,
                err_or_non_rep=0,
                err_idx_or_max_rep=0,
                varbinds=[("1.3.6.1.6.3.15.1.1.1.0", (ber.TAG_COUNTER32, 1))],
                context_engine_id=self.v3_engine_id,
                context_name=context_name,
            )

        pdu = msg["pdu_tag"]
        vbs = msg["varbinds"]
        out_vbs: list[tuple[str, tuple[int, object]]] = []
        with self._lock:
            if pdu == ber.PDU_GET:
                for oid, _ in vbs:
                    if oid in self.store:
                        out_vbs.append((oid, self.store[oid]))
                    else:
                        out_vbs.append((oid, (ber.TAG_NO_SUCH_OBJECT, None)))
            elif pdu == ber.PDU_GETNEXT:
                ordered, ordered_keys = self._sorted_oids_and_keys()
                for oid, _ in vbs:
                    k = oid_key(oid)
                    nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                    out_vbs.append(
                        (nxt, self.store[nxt]) if nxt else (oid, (ber.TAG_END_OF_MIB_VIEW, None))
                    )
            elif pdu == ber.PDU_GETBULK:
                non_rep = min(len(vbs), max(0, msg["err_or_non_rep"]))
                max_rep = max(0, msg["err_idx_or_max_rep"])
                ordered, ordered_keys = self._sorted_oids_and_keys()
                for oid, _ in vbs[:non_rep]:
                    k = oid_key(oid)
                    nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                    out_vbs.append(
                        (nxt, self.store[nxt]) if nxt else (oid, (ber.TAG_END_OF_MIB_VIEW, None))
                    )
                repeaters = vbs[non_rep:]
                cursors = [oid for oid, _ in repeaters]
                ended = [False] * len(repeaters)
                for _ in range(max_rep):
                    if all(ended):
                        break
                    for idx, cur in enumerate(cursors):
                        if ended[idx]:
                            out_vbs.append((cur, (ber.TAG_END_OF_MIB_VIEW, None)))
                            continue
                        k = oid_key(cur)
                        nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                        if nxt is not None:
                            out_vbs.append((nxt, self.store[nxt]))
                            cursors[idx] = nxt
                        else:
                            out_vbs.append((cur, (ber.TAG_END_OF_MIB_VIEW, None)))
                            ended[idx] = True
            elif pdu == ber.PDU_SET:
                for oid, val in vbs:
                    self.store[oid] = val
                    out_vbs.append((oid, val))
                self._sorted_cache = None
            else:
                raise ValueError(f"unsupported SNMPv3 PDU: {pdu:#x}")

        return ber.encode_v3_message(
            msg_id=msg_id,
            msg_flags=0x01 if use_auth else 0x00,
            engine_id=self.v3_engine_id,
            engine_boots=self.v3_engine_boots,
            engine_time=eng_time,
            username=msg["username"],
            pdu_tag=ber.PDU_RESPONSE,
            req_id=req_id,
            err_or_non_rep=0,
            err_idx_or_max_rep=0,
            varbinds=out_vbs,
            context_engine_id=self.v3_engine_id,
            context_name=context_name,
            auth_protocol=proto if use_auth else "none",
            kul=kul if use_auth else None,
        )

    def _handle(self, data: bytes) -> bytes | None:
        tag, body, end = ber.decode_tlv(data, 0)
        if tag == ber.TAG_SEQUENCE and end == len(data):
            vtag, vraw, _ = ber.decode_tlv(body, 0)
            if vtag == ber.TAG_INTEGER and ber.decode_int(vraw) == 3:
                return self._handle_v3(data)
        msg = ber.decode_message(data)
        version = msg["version"]
        pdu = msg["pdu_tag"]
        comm = msg["community"]
        vbs = msg["varbinds"]

        if pdu in (ber.PDU_TRAP_V1, ber.PDU_TRAP_V2):
            with self._lock:
                self.received_traps.append(msg)
            return None

        req_id = msg["req_id"]
        err_status = 0
        err_index = 0
        out_vbs: list[tuple[str, tuple[int, object]]] = []

        with self._lock:
            if pdu == ber.PDU_GET:
                for idx, (oid, _) in enumerate(vbs, start=1):
                    if oid in self.store:
                        out_vbs.append((oid, self.store[oid]))
                    elif version == 0:
                        err_status = 2  # RFC 1157 noSuchName
                        err_index = idx
                        out_vbs = list(vbs)
                        break
                    else:
                        out_vbs.append((oid, (ber.TAG_NO_SUCH_OBJECT, None)))
            elif pdu == ber.PDU_GETNEXT:
                ordered, ordered_keys = self._sorted_oids_and_keys()
                for idx, (oid, _) in enumerate(vbs, start=1):
                    k = oid_key(oid)
                    nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                    if nxt is not None:
                        out_vbs.append((nxt, self.store[nxt]))
                    elif version == 0:
                        err_status = 2  # RFC 1157 noSuchName
                        err_index = idx
                        out_vbs = list(vbs)
                        break
                    else:
                        out_vbs.append((oid, (ber.TAG_END_OF_MIB_VIEW, None)))
            elif pdu == ber.PDU_SET:
                for oid, val in vbs:
                    self.store[oid] = val
                    out_vbs.append((oid, val))
                self._sorted_cache = None
            elif pdu == ber.PDU_GETBULK:
                if version == 0:
                    err_status = 5  # genErr: GETBULK invalid in SNMPv1
                    err_index = 0
                    out_vbs = []
                else:
                    non_rep = min(len(vbs), max(0, msg["err_or_non_rep"]))
                    max_rep = max(0, msg["err_idx_or_max_rep"])
                    ordered, ordered_keys = self._sorted_oids_and_keys()
                    # Non-repeaters: single GETNEXT each.
                    for oid, _ in vbs[:non_rep]:
                        k = oid_key(oid)
                        nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                        out_vbs.append(
                            (nxt, self.store[nxt]) if nxt else (oid, (ber.TAG_END_OF_MIB_VIEW, None))
                        )
                    # Repeaters: RFC 3416 §4.2.3 row-major interleaving.
                    repeaters = vbs[non_rep:]
                    cursors = [oid for oid, _ in repeaters]
                    ended = [False] * len(repeaters)
                    for _ in range(max_rep):
                        if all(ended):
                            break
                        for idx, cur in enumerate(cursors):
                            if ended[idx]:
                                out_vbs.append((cur, (ber.TAG_END_OF_MIB_VIEW, None)))
                                continue
                            k = oid_key(cur)
                            nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                            if nxt is not None:
                                out_vbs.append((nxt, self.store[nxt]))
                                cursors[idx] = nxt
                            else:
                                out_vbs.append((cur, (ber.TAG_END_OF_MIB_VIEW, None)))
                                ended[idx] = True
            elif pdu == ber.PDU_INFORM:
                self.received_traps.append(msg)
                out_vbs = list(vbs)

        resp = ber.encode_message(version, comm, ber.PDU_RESPONSE, req_id, err_status, err_index, out_vbs)
        if len(resp) > self.max_response_bytes:
            resp = ber.encode_message(version, comm, ber.PDU_RESPONSE, req_id, 1, 0, [])
        return resp

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                resp = self._handle(data)
            except (ValueError, KeyError, IndexError) as exc:
                with self._lock:
                    self.errors.append(str(exc))
                continue
            if resp is None:
                continue
            try:
                self.sock.sendto(resp, addr)
            except OSError:
                break
            with self._lock:
                self.exchanges.append([addr[1], data.hex(), resp.hex()])

    def _serve_tcp(self):
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(0.5)
                try:
                    data = conn.recv(65535)
                    if not data:
                        continue
                    resp = self._handle(data)
                    if resp is not None:
                        conn.sendall(resp)
                        with self._lock:
                            self.exchanges.append([addr[1], data.hex(), resp.hex()])
                except (TimeoutError, ValueError, KeyError, IndexError, OSError) as exc:
                    with self._lock:
                        self.errors.append(str(exc))
                    continue


class TrapInformListener:
    """In-process UDP loopback listener capturing v1/v2c Traps and ACKing v2c Informs."""

    def __init__(self, *, ipv6: bool = False):
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        bind_host = "::1" if ipv6 else "127.0.0.1"
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            self.sock.bind((bind_host, 0))
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.05)
        self.host, self.port = self.sock.getsockname()[:2]
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.received: list[dict] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                msg = ber.decode_message(data)
            except (ValueError, KeyError, IndexError):
                continue
            pdu = msg["pdu_tag"]
            if pdu not in (ber.PDU_TRAP_V1, ber.PDU_TRAP_V2, ber.PDU_INFORM):
                continue
            with self._lock:
                self.received.append(msg)
            if pdu == ber.PDU_INFORM:
                ack = ber.encode_message(
                    msg["version"],
                    msg["community"],
                    ber.PDU_RESPONSE,
                    msg["req_id"],
                    0,
                    0,
                    msg["varbinds"],
                )
                try:
                    self.sock.sendto(ack, addr)
                except OSError:
                    break


def generate_trap_burst(
    host: str,
    port: int,
    *,
    count: int = 10,
    version: int = 2,
    community: str = "public",
    enterprise: str = "1.3.6.1.4.1.99999",
    agent_addr: bytes = b"\x7f\x00\x00\x01",
    inform: bool = False,
    timeout: float = 1.0,
) -> dict:
    """Send a deterministic burst of SNMPv1/v2c Traps or v2c Informs over loopback UDP."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    acked = 0
    sent = 0
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for idx in range(count):
            if version == 1:
                pkt = ber.encode_trap_v1(
                    community,
                    enterprise,
                    agent_addr,
                    6,
                    idx + 1,
                    1000 + idx,
                    [(f"{enterprise}.10.{idx + 1}", (ber.TAG_INTEGER, idx + 1))],
                )
            else:
                tag = ber.PDU_INFORM if inform else ber.PDU_TRAP_V2
                pkt = ber.encode_message(
                    1,
                    community,
                    tag,
                    idx + 1,
                    0,
                    0,
                    [
                        ("1.3.6.1.2.1.1.3.0", (ber.TAG_TIMETICKS, 1000 + idx)),
                        ("1.3.6.1.6.3.1.1.4.1.0", (ber.TAG_OID, f"{enterprise}.0.{idx + 1}")),
                    ],
                )
            sock.sendto(pkt, (host, port))
            sent += 1
            if inform and version != 1:
                resp_data, _ = sock.recvfrom(65535)
                resp = ber.decode_message(resp_data)
                if resp["pdu_tag"] == ber.PDU_RESPONSE and resp["req_id"] == idx + 1:
                    acked += 1
    return {"sent": sent, "acked": acked}


def run_agent_load(
    host: str,
    port: int,
    oids: list[str],
    *,
    count: int = 32,
    community: str = "public",
    timeout: float = 1.0,
) -> dict:
    """Drive sequential GET load against an SNMP agent/responder under test."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ok = 0
    errors = 0
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for req_id in range(1, count + 1):
            pkt = ber.encode_message(
                1,
                community,
                ber.PDU_GET,
                req_id,
                0,
                0,
                [(oid, (ber.TAG_NULL, None)) for oid in oids],
            )
            sock.sendto(pkt, (host, port))
            try:
                data, _ = sock.recvfrom(65535)
                resp = ber.decode_message(data)
                if (
                    resp["pdu_tag"] == ber.PDU_RESPONSE
                    and resp["req_id"] == req_id
                    and resp["err_or_non_rep"] == 0
                    and len(resp["varbinds"]) == len(oids)
                ):
                    ok += 1
                else:
                    errors += 1
            except (TimeoutError, ValueError, OSError):
                errors += 1
    return {"sent": count, "ok": ok, "errors": errors}
