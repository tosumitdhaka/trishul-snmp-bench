"""Finite loopback-only v2 contracts. All profile IDs describe public work/topology explicitly."""

import bisect

from bridge import (
    BATCH,
    COMMUNITY,
    ROOT,
    Wire,
    decode_oid,
    need,
    number,
    oidbytes,
    oracle,
    pieces,
    table,
    tlv,
    workload,
)
from bridge import respond as old_response

MIX = (*ROOT, 10)
TAGS = (
    "INTEGER",
    "OCTET STRING",
    "Counter32",
    "Counter64",
    "Gauge32",
    "TimeTicks",
    "OBJECT IDENTIFIER",
)


def typed(i):
    tag = TAGS[(i - 1) % len(TAGS)]
    val = {
        "INTEGER": -i,
        "OCTET STRING": bytes([0, 255, i]),
        "Counter32": (1 << 32) - i,
        "Counter64": (1 << 63) + i,
        "Gauge32": (1 << 31) + i,
        "TimeTicks": 1234567 + i,
        "OBJECT IDENTIFIER": (*ROOT, 99, 128 + i),
    }[tag]
    return ((*MIX, i), tag, val)


def jsonrow(row):
    oid, tag, value = row
    return (
        oid,
        tag,
        value.hex() if tag == "OCTET STRING" else str(value) if tag == "Counter64" else value,
    )


MIX_ROWS = [typed(i) for i in range(1, 26)]
BEYOND = [((*ROOT, 11, i), "INTEGER", -999) for i in range(1, 26)]
ALL_MIX = MIX_ROWS + BEYOND
MIX_KEYS = [r[0] for r in ALL_MIX]


def valbytes(tag, v):
    if tag == "INTEGER":
        return number(v)
    if tag == "OCTET STRING":
        return tlv(4, v)
    if tag == "OBJECT IDENTIFIER":
        return oidbytes(v)
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(
        {"Counter32": 65, "Counter64": 70, "Gauge32": 66, "TimeTicks": 67}[tag],
        v.to_bytes(n, "big"),
    )


def respond(packet):
    # Same v1 neutral wire handling unless the request selects the NEW REP25 subtree.
    ((outer, body),) = pieces(packet)
    (vt, ver), (ct, comm), (pt, pdu) = pieces(body)
    if pt != 165:
        return old_response(packet)
    (it, rid), (nt, nr), (rt, rep), (bt, vbs) = pieces(pdu)
    if rep != b"\x19":
        return old_response(packet)
    need(
        (outer, vt, ver, ct, comm, it, nt, nr, rt, bt)
        == (48, 2, b"\1", 4, COMMUNITY.encode(), 2, 2, b"\0", 2, 48),
        "mixed envelope",
    )
    ((st, vb),) = pieces(vbs)
    ((ot, ob), (zt, z)) = pieces(vb)
    need((st, ot, zt, z) == (48, 6, 5, b""), "mixed varbind")
    oid = decode_oid(ob)
    need(oid == MIX or oid in MIX_KEYS[:25], "mixed cursor")
    idx = bisect.bisect_right(MIX_KEYS, oid)
    rows = ALL_MIX[idx : idx + 25]
    v = b"".join(tlv(48, oidbytes(o) + valbytes(t, x)) for o, t, x in rows)
    payload = tlv(2, rid) + number(0) + number(0) + tlv(48, v)
    return tlv(48, number(1) + tlv(4, comm) + tlv(162, payload)), [
        "bulk",
        0,
        25,
        [oid],
        [jsonrow(r) for r in rows],
    ]


def design(case):
    """spec plus per-chain calls (task,step), each with independent owned return rows."""
    if case in BATCH or case == "topology-4x4":
        base = "async32x20" if case == "topology-4x4" else case
        spec, targets = workload(base)
        width, depth = BATCH[base]
        w, d = (4, 4) if case == "topology-4x4" else (width, depth)
        return [
            [
                (dict(spec, oids=[targets[k * depth + j][0]]), [targets[k * depth + j]])
                for j in range(d)
            ]
            for k in range(w)
        ]
    if case == "stock-values4":
        spec, rows = workload("warm-get10")
        return [[(dict(spec, oids=[row[0]]), [(None, row[1], row[2])]) for row in rows[:4]]]
    if case == "mixed-rep25":
        return [[({"op": "bulk", "repetitions": 25, "oids": [MIX]}, MIX_ROWS)]]
    spec, rows = workload(case)
    return [[(spec, rows)]]


def events(case):
    if case == "mixed-rep25":
        return [
            ["bulk", 0, 25, [o], [jsonrow(x) for x in rows]]
            for o, rows in ((MIX, MIX_ROWS), (MIX_ROWS[-1][0], BEYOND))
        ]
    if case == "stock-values4":
        return [["get", 0, 0, [o], [row]] for row in table("dense")[1][:4] for o in [row[0]]]
    if case == "topology-4x4":
        return [["get", 0, 0, s["oids"], r] for chain in design(case) for s, r in chain]
    return oracle(case)


def proof(case, repeats):
    w = Wire()
    for _ in range(repeats):
        for e in events(case):
            w.add(e)
    return w.result()
