"""Deterministic SNMP workload specs, verifiers, and loopback UDP responder."""
import socket
import threading

from . import ber

WORKLOAD_SPECS = {
    "batch20_get": {"oids": 20, "pdu": "GET", "requires_long_form_ber": True},
    "bulk200_walk": {"oids": 200, "pdu": "GETBULK", "roots": 3},
    "concurrent32_get": {"tasks": 32, "modes": ("32-sockets", "1-shared-socket")},
    "toobig_error": {"expected_error_status": 1},
    "set_readback": {"pdu": "SET+GET"},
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


class LocalSnmpResponder:
    """In-process UDP loopback SNMP responder for deterministic unit testing."""

    def __init__(
        self,
        store: dict[str, tuple[int, object]],
        *,
        ipv6: bool = False,
        max_response_bytes: int = 65507,
    ):
        self.store = dict(store)
        self.ipv6 = ipv6
        self.max_response_bytes = max_response_bytes
        self._lock = threading.Lock()
        self._stop = threading.Event()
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
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.sock.close()

    def _sorted_oids(self) -> list[str]:
        return sorted(self.store.keys(), key=oid_key)

    def _handle(self, data: bytes) -> bytes:
        msg = ber.decode_message(data)
        pdu = msg["pdu_tag"]
        req_id = msg["req_id"]
        comm = msg["community"]
        vbs = msg["varbinds"]
        err_status = 0
        err_index = 0
        out_vbs: list[tuple[str, tuple[int, object]]] = []

        with self._lock:
            if pdu == ber.PDU_GET:
                for oid, _ in vbs:
                    out_vbs.append((oid, self.store.get(oid, (ber.TAG_NO_SUCH_OBJECT, None))))
            elif pdu == ber.PDU_SET:
                for oid, val in vbs:
                    self.store[oid] = val
                    out_vbs.append((oid, val))
            elif pdu == ber.PDU_GETBULK:
                non_rep = max(0, msg["err_or_non_rep"])
                max_rep = max(0, msg["err_idx_or_max_rep"])
                ordered = self._sorted_oids()
                ordered_keys = [oid_key(o) for o in ordered]
                for oid, _ in vbs[:non_rep]:
                    k = oid_key(oid)
                    nxt = next((o for o, ok in zip(ordered, ordered_keys) if ok > k), None)
                    out_vbs.append(
                        (nxt, self.store[nxt]) if nxt else (oid, (ber.TAG_END_OF_MIB_VIEW, None))
                    )
                for oid, _ in vbs[non_rep:]:
                    k = oid_key(oid)
                    matches = [o for o, ok in zip(ordered, ordered_keys) if ok > k][:max_rep]
                    for m in matches:
                        out_vbs.append((m, self.store[m]))
                    if len(matches) < max_rep:
                        last_oid = matches[-1] if matches else oid
                        out_vbs.append((last_oid, (ber.TAG_END_OF_MIB_VIEW, None)))
            elif pdu == ber.PDU_INFORM:
                out_vbs = list(vbs)

        resp = ber.encode_message(msg["version"], comm, ber.PDU_RESPONSE, req_id, err_status, err_index, out_vbs)
        if len(resp) > self.max_response_bytes:
            resp = ber.encode_message(msg["version"], comm, ber.PDU_RESPONSE, req_id, 1, 0, [])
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
            except (ValueError, KeyError, IndexError):
                continue
            try:
                self.sock.sendto(resp, addr)
            except OSError:
                break
