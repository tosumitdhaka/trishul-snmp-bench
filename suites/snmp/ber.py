"""Pure-stdlib ASN.1/BER codec for SNMP v1/v2c messages and v3 REPORT frames."""

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30

TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_COUNTER64 = 0x46

TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_SET = 0xA3
PDU_TRAP_V1 = 0xA4
PDU_GETBULK = 0xA5
PDU_INFORM = 0xA6
PDU_TRAP_V2 = 0xA7
PDU_REPORT = 0xA8

_NULL_TAGS = frozenset({TAG_NULL, TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW})
_UINT_TAGS = frozenset({TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64})
_PDU_TAGS = frozenset(
    {PDU_GET, PDU_GETNEXT, PDU_RESPONSE, PDU_SET, PDU_GETBULK, PDU_INFORM, PDU_TRAP_V2, PDU_REPORT}
)


def encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("BER length must be non-negative")
    if length <= 127:
        return bytes((length,))
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(raw),)) + raw


def decode_length(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("truncated BER length")
    first = buf[pos]
    pos += 1
    if first <= 127:
        return first, pos
    nbytes = first & 0x7F
    if nbytes == 0 or pos + nbytes > len(buf):
        raise ValueError("invalid or truncated long-form BER length")
    return int.from_bytes(buf[pos : pos + nbytes], "big"), pos + nbytes


def encode_tlv(tag: int, payload: bytes) -> bytes:
    return bytes((tag,)) + encode_length(len(payload)) + payload


def decode_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(buf):
        raise ValueError("truncated BER TLV")
    tag = buf[pos]
    length, start = decode_length(buf, pos + 1)
    end = start + length
    if end > len(buf):
        raise ValueError("truncated BER TLV payload")
    return tag, buf[start:end], end


def encode_int(value: int) -> bytes:
    if type(value) is not int:
        raise ValueError("INTEGER must be int")
    nbytes = max(1, (value.bit_length() + 8) // 8)
    raw = value.to_bytes(nbytes, "big", signed=True)
    while len(raw) > 1 and (
        (raw[0] == 0x00 and not (raw[1] & 0x80)) or (raw[0] == 0xFF and (raw[1] & 0x80))
    ):
        raw = raw[1:]
    return raw


def decode_int(raw: bytes) -> int:
    if not raw:
        raise ValueError("empty INTEGER payload")
    return int.from_bytes(raw, "big", signed=True)


def encode_uint(value: int) -> bytes:
    if type(value) is not int or value < 0:
        raise ValueError("unsigned SNMP integer must be non-negative int")
    if value == 0:
        return b"\x00"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big", signed=False)
    return (b"\x00" + raw) if (raw[0] & 0x80) else raw


def decode_uint(raw: bytes) -> int:
    if not raw:
        raise ValueError("empty unsigned integer payload")
    return int.from_bytes(raw, "big", signed=False)


def _encode_subid(n: int) -> bytes:
    if n < 0:
        raise ValueError("OID arc must be non-negative")
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    return bytes(reversed(out))


def encode_oid(oid: str) -> bytes:
    arcs = [int(p) for p in oid.strip(".").split(".")]
    if (
        len(arcs) < 2
        or arcs[0] < 0
        or arcs[1] < 0
        or arcs[0] > 2
        or (arcs[0] < 2 and arcs[1] >= 40)
    ):
        raise ValueError(f"invalid OID: {oid!r}")
    body = bytearray(_encode_subid(40 * arcs[0] + arcs[1]))
    for arc in arcs[2:]:
        body.extend(_encode_subid(arc))
    return bytes(body)


def decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("empty OID payload")
    arcs: list[int] = []
    acc = 0
    in_subid = False
    for b in raw:
        if not in_subid and b == 0x80:
            raise ValueError("non-minimal leading 0x80 padding in OID subidentifier")
        in_subid = True
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
            in_subid = False
    if raw[-1] & 0x80:
        raise ValueError("truncated OID subidentifier")
    first = arcs[0]
    if first < 40:
        head = [0, first]
    elif first < 80:
        head = [1, first - 40]
    else:
        head = [2, first - 80]
    return ".".join(str(a) for a in (head + arcs[1:]))


def encode_value(tag: int, value) -> bytes:
    if tag in _NULL_TAGS:
        return encode_tlv(tag, b"")
    if tag == TAG_INTEGER:
        return encode_tlv(tag, encode_int(value))
    if tag in _UINT_TAGS:
        return encode_tlv(tag, encode_uint(value))
    if tag == TAG_OCTET_STRING:
        data = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        return encode_tlv(tag, data)
    if tag == TAG_IPADDRESS:
        data = bytes(value)
        if len(data) != 4:
            raise ValueError("IpAddress must be 4 bytes")
        return encode_tlv(tag, data)
    if tag == TAG_OID:
        return encode_tlv(tag, encode_oid(value))
    raise ValueError(f"unsupported SNMP value tag: {tag:#x}")


def decode_value(buf: bytes, pos: int) -> tuple[tuple[int, object], int]:
    tag, raw, end = decode_tlv(buf, pos)
    if tag in _NULL_TAGS:
        if raw != b"":
            raise ValueError(f"non-empty payload for NULL/exception tag {tag:#x}")
        return (tag, None), end
    if tag == TAG_INTEGER:
        return (tag, decode_int(raw)), end
    if tag in _UINT_TAGS:
        return (tag, decode_uint(raw)), end
    if tag == TAG_OCTET_STRING:
        return (tag, raw), end
    if tag == TAG_IPADDRESS:
        if len(raw) != 4:
            raise ValueError("IpAddress must be 4 bytes")
        return (tag, raw), end
    if tag == TAG_OID:
        return (tag, decode_oid(raw)), end
    raise ValueError(f"unsupported SNMP value tag: {tag:#x}")


def _encode_varbinds(varbinds: list[tuple[str, tuple[int, object]]]) -> bytes:
    items = bytearray()
    for oid, (vtag, vval) in varbinds:
        vb = encode_tlv(TAG_OID, encode_oid(oid)) + encode_value(vtag, vval)
        items.extend(encode_tlv(TAG_SEQUENCE, vb))
    return encode_tlv(TAG_SEQUENCE, bytes(items))


def _decode_varbinds(buf: bytes) -> list[tuple[str, tuple[int, object]]]:
    tag, seq, end = decode_tlv(buf, 0)
    if tag != TAG_SEQUENCE or end != len(buf):
        raise ValueError("expected VarBindList SEQUENCE")
    pos = 0
    out: list[tuple[str, tuple[int, object]]] = []
    while pos < len(seq):
        vb_tag, vb_raw, pos = decode_tlv(seq, pos)
        if vb_tag != TAG_SEQUENCE:
            raise ValueError("expected VarBind SEQUENCE")
        oid_tag, oid_raw, vpos = decode_tlv(vb_raw, 0)
        if oid_tag != TAG_OID:
            raise ValueError("expected OID in VarBind")
        val, vend = decode_value(vb_raw, vpos)
        if vend != len(vb_raw):
            raise ValueError("trailing bytes in VarBind")
        out.append((decode_oid(oid_raw), val))
    return out


def encode_message(
    version: int,
    community: bytes | str,
    pdu_tag: int,
    req_id: int,
    err_or_non_rep: int,
    err_idx_or_max_rep: int,
    varbinds: list[tuple[str, tuple[int, object]]],
) -> bytes:
    if version not in (0, 1):
        raise ValueError("version must be 0 (v1) or 1 (v2c)")
    if pdu_tag not in _PDU_TAGS:
        raise ValueError(f"unsupported PDU tag: {pdu_tag:#x}")
    comm = community.encode("utf-8") if isinstance(community, str) else bytes(community)
    pdu_body = (
        encode_tlv(TAG_INTEGER, encode_int(req_id))
        + encode_tlv(TAG_INTEGER, encode_int(err_or_non_rep))
        + encode_tlv(TAG_INTEGER, encode_int(err_idx_or_max_rep))
        + _encode_varbinds(varbinds)
    )
    msg_body = (
        encode_tlv(TAG_INTEGER, encode_int(version))
        + encode_tlv(TAG_OCTET_STRING, comm)
        + encode_tlv(pdu_tag, pdu_body)
    )
    return encode_tlv(TAG_SEQUENCE, msg_body)


def encode_trap_v1(
    community: bytes | str,
    enterprise: str,
    agent_addr: bytes,
    generic_trap: int,
    specific_trap: int,
    timestamp: int,
    varbinds: list[tuple[str, tuple[int, object]]],
) -> bytes:
    """Encode an RFC 1157 SNMPv1 Trap-PDU (tag 0xA4)."""
    comm = community.encode("utf-8") if isinstance(community, str) else bytes(community)
    addr = bytes(agent_addr)
    if len(addr) != 4:
        raise ValueError("SNMPv1 Trap agent_addr must be 4 bytes")
    pdu_body = (
        encode_tlv(TAG_OID, encode_oid(enterprise))
        + encode_tlv(TAG_IPADDRESS, addr)
        + encode_tlv(TAG_INTEGER, encode_int(generic_trap))
        + encode_tlv(TAG_INTEGER, encode_int(specific_trap))
        + encode_tlv(TAG_TIMETICKS, encode_uint(timestamp))
        + _encode_varbinds(varbinds)
    )
    msg_body = (
        encode_tlv(TAG_INTEGER, encode_int(0))
        + encode_tlv(TAG_OCTET_STRING, comm)
        + encode_tlv(PDU_TRAP_V1, pdu_body)
    )
    return encode_tlv(TAG_SEQUENCE, msg_body)


def _decode_trap_v1_pdu(praw: bytes) -> dict:
    etag, eraw, ppos = decode_tlv(praw, 0)
    atag, araw, ppos = decode_tlv(praw, ppos)
    gtag, graw, ppos = decode_tlv(praw, ppos)
    stag, sraw, ppos = decode_tlv(praw, ppos)
    ttag, traw, ppos = decode_tlv(praw, ppos)
    if (
        etag != TAG_OID
        or atag != TAG_IPADDRESS
        or len(araw) != 4
        or gtag != TAG_INTEGER
        or stag != TAG_INTEGER
        or ttag != TAG_TIMETICKS
    ):
        raise ValueError("malformed SNMPv1 Trap-PDU header")
    return {
        "enterprise": decode_oid(eraw),
        "agent_addr": araw,
        "generic_trap": decode_int(graw),
        "specific_trap": decode_int(sraw),
        "timestamp": decode_uint(traw),
        "varbinds": _decode_varbinds(praw[ppos:]),
    }


def decode_trap_v1(packet: bytes) -> dict:
    """Decode an RFC 1157 SNMPv1 Trap-PDU message."""
    decoded = decode_message(packet)
    if decoded["pdu_tag"] != PDU_TRAP_V1:
        raise ValueError(f"expected SNMPv1 Trap PDU (0xA4), got {decoded['pdu_tag']:#x}")
    return decoded


def decode_message(packet: bytes) -> dict:
    tag, msg, end = decode_tlv(packet, 0)
    if tag != TAG_SEQUENCE or end != len(packet):
        raise ValueError("expected SNMP message SEQUENCE")
    vtag, vraw, pos = decode_tlv(msg, 0)
    ctag, craw, pos = decode_tlv(msg, pos)
    ptag, praw, pos = decode_tlv(msg, pos)
    if vtag != TAG_INTEGER or ctag != TAG_OCTET_STRING or pos != len(msg):
        raise ValueError("malformed SNMP message envelope")
    version = decode_int(vraw)
    if ptag == PDU_TRAP_V1:
        if version != 0:
            raise ValueError("SNMPv1 Trap-PDU requires version 0")
        return {
            "version": version,
            "community": craw,
            "pdu_tag": ptag,
            **_decode_trap_v1_pdu(praw),
        }
    if ptag not in _PDU_TAGS:
        raise ValueError("malformed SNMP message envelope")
    rtag, rraw, ppos = decode_tlv(praw, 0)
    etag, eraw, ppos = decode_tlv(praw, ppos)
    itag, iraw, ppos = decode_tlv(praw, ppos)
    if not (rtag == etag == itag == TAG_INTEGER):
        raise ValueError("malformed SNMP PDU header")
    return {
        "version": version,
        "community": craw,
        "pdu_tag": ptag,
        "req_id": decode_int(rraw),
        "err_or_non_rep": decode_int(eraw),
        "err_idx_or_max_rep": decode_int(iraw),
        "varbinds": _decode_varbinds(praw[ppos:]),
    }


def encode_v3_report_frame(
    msg_id: int,
    engine_id: bytes,
    boots: int,
    time_s: int,
    req_id: int = 1,
    varbinds: list[tuple[str, tuple[int, object]]] | None = None,
) -> bytes:
    """Encode a minimal SNMPv3 USM REPORT wire frame for discovery/INFORM ACK flows."""
    header = encode_tlv(
        TAG_SEQUENCE,
        encode_tlv(TAG_INTEGER, encode_int(msg_id))
        + encode_tlv(TAG_INTEGER, encode_int(65507))
        + encode_tlv(TAG_OCTET_STRING, b"\x00")
        + encode_tlv(TAG_INTEGER, encode_int(3)),
    )
    usm_params = encode_tlv(
        TAG_SEQUENCE,
        encode_tlv(TAG_OCTET_STRING, bytes(engine_id))
        + encode_tlv(TAG_INTEGER, encode_int(boots))
        + encode_tlv(TAG_INTEGER, encode_int(time_s))
        + encode_tlv(TAG_OCTET_STRING, b"")
        + encode_tlv(TAG_OCTET_STRING, b"")
        + encode_tlv(TAG_OCTET_STRING, b""),
    )
    pdu = encode_tlv(
        PDU_REPORT,
        encode_tlv(TAG_INTEGER, encode_int(req_id))
        + encode_tlv(TAG_INTEGER, encode_int(0))
        + encode_tlv(TAG_INTEGER, encode_int(0))
        + _encode_varbinds(varbinds or [("1.3.6.1.6.3.15.1.1.4.0", (TAG_COUNTER32, 1))]),
    )
    scoped_pdu = encode_tlv(
        TAG_SEQUENCE,
        encode_tlv(TAG_OCTET_STRING, bytes(engine_id))
        + encode_tlv(TAG_OCTET_STRING, b"")
        + pdu,
    )
    return encode_tlv(
        TAG_SEQUENCE,
        encode_tlv(TAG_INTEGER, encode_int(3))
        + header
        + encode_tlv(TAG_OCTET_STRING, usm_params)
        + scoped_pdu,
    )


# --- Pure-stdlib SNMPv3 USM (RFC 3412 / RFC 3414 / RFC 7860) ---
import hashlib as _hashlib
import hmac as _hmac

USM_AUTH_PARAMS = {
    "sha1": (_hashlib.sha1, 12),
    "sha256": (_hashlib.sha256, 24),
}


def usm_password_to_key(password: str | bytes, auth_protocol: str) -> bytes:
    """RFC 3414 / RFC 7860 password-to-key (1 MiB hash expansion)."""
    proto = auth_protocol.lower()
    if proto not in USM_AUTH_PARAMS:
        raise ValueError(f"unsupported USM auth_protocol: {auth_protocol!r}")
    hash_fn, _ = USM_AUTH_PARAMS[proto]
    pw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if not pw:
        raise ValueError("USM auth password must be non-empty")
    h = hash_fn()
    target = 1048576
    # Build a >= 64 KiB repeating chunk for fast pure-stdlib hashing
    chunk = pw * max(1, (65536 // len(pw)) + 1)
    remaining = target
    while remaining > 0:
        take = min(remaining, len(chunk))
        h.update(chunk[:take])
        remaining -= take
    return h.digest()


def usm_localize_key(password: str | bytes, engine_id: bytes, auth_protocol: str) -> bytes:
    """Localize a USM auth key to an authoritative engineID."""
    proto = auth_protocol.lower()
    if proto not in USM_AUTH_PARAMS:
        raise ValueError(f"unsupported USM auth_protocol: {auth_protocol!r}")
    hash_fn, _ = USM_AUTH_PARAMS[proto]
    ku = usm_password_to_key(password, proto)
    return hash_fn(ku + bytes(engine_id) + ku).digest()


def _usm_compute_mac(packet_zeroed: bytes, kul: bytes, auth_protocol: str) -> bytes:
    proto = auth_protocol.lower()
    hash_fn, trunc_len = USM_AUTH_PARAMS[proto]
    return _hmac.new(kul, packet_zeroed, hash_fn).digest()[:trunc_len]


def decode_v3_message(packet: bytes) -> dict:
    """Decode an SNMPv3 USM message (noAuthNoPriv or authNoPriv), tracking auth_params byte span."""
    tag, msg, end = decode_tlv(packet, 0)
    if tag != TAG_SEQUENCE or end != len(packet):
        raise ValueError("expected SNMPv3 message SEQUENCE")
    msg_start = end - len(msg)

    vtag, vraw, pos = decode_tlv(msg, 0)
    if vtag != TAG_INTEGER or decode_int(vraw) != 3:
        raise ValueError("expected SNMPv3 version 3")

    htag, hraw, pos = decode_tlv(msg, pos)
    if htag != TAG_SEQUENCE:
        raise ValueError("expected SNMPv3 msgGlobalData SEQUENCE")
    mid_t, mid_r, hpos = decode_tlv(hraw, 0)
    mms_t, mms_r, hpos = decode_tlv(hraw, hpos)
    flg_t, flg_r, hpos = decode_tlv(hraw, hpos)
    sm_t, sm_r, hpos = decode_tlv(hraw, hpos)
    if not (mid_t == mms_t == sm_t == TAG_INTEGER and flg_t == TAG_OCTET_STRING and len(flg_r) == 1):
        raise ValueError("malformed SNMPv3 msgGlobalData")
    msg_flags = flg_r[0]
    if decode_int(sm_r) != 3:
        raise ValueError("only USM security model (3) is supported")

    sp_pos_in_msg = pos
    sptag, spraw, pos = decode_tlv(msg, pos)
    if sptag != TAG_OCTET_STRING:
        raise ValueError("expected SNMPv3 msgSecurityParameters OCTET STRING")
    sp_val_offset = msg_start + sp_pos_in_msg + (pos - sp_pos_in_msg - len(spraw))

    usm_t, usm_raw, usm_end = decode_tlv(spraw, 0)
    if usm_t != TAG_SEQUENCE or usm_end != len(spraw):
        raise ValueError("expected UsmSecurityParameters SEQUENCE")
    usm_val_offset = sp_val_offset + (usm_end - len(usm_raw))

    eid_t, eid_r, upos = decode_tlv(usm_raw, 0)
    boots_t, boots_r, upos = decode_tlv(usm_raw, upos)
    time_t, time_r, upos = decode_tlv(usm_raw, upos)
    user_t, user_r, upos = decode_tlv(usm_raw, upos)
    auth_tlv_start = upos
    auth_t, auth_r, upos = decode_tlv(usm_raw, upos)
    auth_val_start = usm_val_offset + upos - len(auth_r)
    auth_val_end = usm_val_offset + upos
    priv_t, priv_r, upos = decode_tlv(usm_raw, upos)
    if not (
        eid_t == user_t == auth_t == priv_t == TAG_OCTET_STRING
        and boots_t == time_t == TAG_INTEGER
        and upos == len(usm_raw)
    ):
        raise ValueError("malformed UsmSecurityParameters")
    _ = auth_tlv_start

    if msg_flags & 0x02:
        raise ValueError("SNMPv3 privacy (authPriv) not supported by pure-stdlib responder")

    sc_t, sc_raw, pos = decode_tlv(msg, pos)
    if sc_t != TAG_SEQUENCE or pos != len(msg):
        raise ValueError("expected plaintext ScopedPDU SEQUENCE")
    ceid_t, ceid_r, spos = decode_tlv(sc_raw, 0)
    cname_t, cname_r, spos = decode_tlv(sc_raw, spos)
    ptag, praw, spos = decode_tlv(sc_raw, spos)
    if ceid_t != TAG_OCTET_STRING or cname_t != TAG_OCTET_STRING or spos != len(sc_raw):
        raise ValueError("malformed ScopedPDU")
    if ptag not in _PDU_TAGS:
        raise ValueError(f"unsupported SNMPv3 PDU tag: {ptag:#x}")

    rtag, rraw, ppos = decode_tlv(praw, 0)
    etag, eraw, ppos = decode_tlv(praw, ppos)
    itag, iraw, ppos = decode_tlv(praw, ppos)
    if not (rtag == etag == itag == TAG_INTEGER):
        raise ValueError("malformed SNMPv3 PDU header")

    return {
        "version": 3,
        "msg_id": decode_int(mid_r),
        "msg_max_size": decode_int(mms_r),
        "msg_flags": msg_flags,
        "auth_flag": bool(msg_flags & 0x01),
        "priv_flag": bool(msg_flags & 0x02),
        "reportable_flag": bool(msg_flags & 0x04),
        "engine_id": eid_r,
        "engine_boots": decode_int(boots_r),
        "engine_time": decode_int(time_r),
        "username": user_r.decode("utf-8", errors="strict"),
        "auth_params": auth_r,
        "auth_span": (auth_val_start, auth_val_end),
        "priv_params": priv_r,
        "context_engine_id": ceid_r,
        "context_name": cname_r,
        "pdu_tag": ptag,
        "req_id": decode_int(rraw),
        "err_or_non_rep": decode_int(eraw),
        "err_idx_or_max_rep": decode_int(iraw),
        "varbinds": _decode_varbinds(praw[ppos:]),
    }


def verify_v3_auth(packet: bytes, decoded: dict, kul: bytes, auth_protocol: str) -> bool:
    """Verify HMAC authentication on a decoded SNMPv3 authNoPriv packet."""
    proto = auth_protocol.lower()
    if proto not in USM_AUTH_PARAMS:
        return False
    _, trunc_len = USM_AUTH_PARAMS[proto]
    auth_params = decoded["auth_params"]
    if len(auth_params) != trunc_len:
        return False
    start, end = decoded["auth_span"]
    zeroed = packet[:start] + (b"\x00" * trunc_len) + packet[end:]
    expected = _usm_compute_mac(zeroed, kul, proto)
    return _hmac.compare_digest(auth_params, expected)


def encode_v3_message(
    *,
    msg_id: int,
    msg_flags: int,
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    username: str | bytes,
    pdu_tag: int,
    req_id: int,
    err_or_non_rep: int,
    err_idx_or_max_rep: int,
    varbinds: list[tuple[str, tuple[int, object]]],
    context_engine_id: bytes | None = None,
    context_name: bytes = b"",
    auth_protocol: str = "none",
    kul: bytes | None = None,
    msg_max_size: int = 65507,
) -> bytes:
    """Encode an SNMPv3 USM message (noAuthNoPriv or authNoPriv with HMAC-SHA-1/SHA-256)."""
    if pdu_tag not in _PDU_TAGS:
        raise ValueError(f"unsupported PDU tag: {pdu_tag:#x}")
    user_b = username.encode("utf-8") if isinstance(username, str) else bytes(username)
    proto = (auth_protocol or "none").lower()
    use_auth = bool(msg_flags & 0x01)
    if use_auth:
        if proto not in USM_AUTH_PARAMS or not kul:
            raise ValueError("authNoPriv requires valid auth_protocol and localized key")
        _, trunc_len = USM_AUTH_PARAMS[proto]
        auth_placeholder = b"\x00" * trunc_len
    else:
        auth_placeholder = b""

    header = encode_tlv(
        TAG_SEQUENCE,
        encode_tlv(TAG_INTEGER, encode_int(msg_id))
        + encode_tlv(TAG_INTEGER, encode_int(msg_max_size))
        + encode_tlv(TAG_OCTET_STRING, bytes((msg_flags,)))
        + encode_tlv(TAG_INTEGER, encode_int(3)),
    )
    usm_prefix = (
        encode_tlv(TAG_OCTET_STRING, bytes(engine_id))
        + encode_tlv(TAG_INTEGER, encode_int(engine_boots))
        + encode_tlv(TAG_INTEGER, encode_int(engine_time))
        + encode_tlv(TAG_OCTET_STRING, user_b)
    )
    auth_tlv = encode_tlv(TAG_OCTET_STRING, auth_placeholder)
    priv_tlv = encode_tlv(TAG_OCTET_STRING, b"")
    usm_params = encode_tlv(TAG_SEQUENCE, usm_prefix + auth_tlv + priv_tlv)

    pdu = encode_tlv(
        pdu_tag,
        encode_tlv(TAG_INTEGER, encode_int(req_id))
        + encode_tlv(TAG_INTEGER, encode_int(err_or_non_rep))
        + encode_tlv(TAG_INTEGER, encode_int(err_idx_or_max_rep))
        + _encode_varbinds(varbinds),
    )
    ceid = bytes(engine_id if context_engine_id is None else context_engine_id)
    scoped_pdu = encode_tlv(
        TAG_SEQUENCE,
        encode_tlv(TAG_OCTET_STRING, ceid)
        + encode_tlv(TAG_OCTET_STRING, bytes(context_name))
        + pdu,
    )
    sp_tlv = encode_tlv(TAG_OCTET_STRING, usm_params)
    msg_body = encode_tlv(TAG_INTEGER, encode_int(3)) + header + sp_tlv + scoped_pdu
    packet = encode_tlv(TAG_SEQUENCE, msg_body)

    if use_auth:
        decoded = decode_v3_message(packet)
        start, end = decoded["auth_span"]
        mac = _usm_compute_mac(packet, kul, proto)
        packet = packet[:start] + mac + packet[end:]
    return packet
