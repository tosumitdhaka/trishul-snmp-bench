"""Own every public value before stopping the duration clock. No oracle code in that boundary."""

import time


def clocks():
    return time.monotonic_ns(), time.process_time_ns()


def freeze(row):
    """Adapter produces semantic rows: OID arcs or None for genuinely value-only APIs."""
    oid, tag, val = row
    if oid is not None:
        oid = tuple(oid)
        if not oid or any(type(i) is not int or i < 0 for i in oid):
            raise ValueError("non-numeric OID")
    if tag in {"INTEGER", "Counter32", "Counter64", "Gauge32", "TimeTicks"}:
        if type(val) is not int:
            raise ValueError("typed integer lost")
    elif tag == "OCTET STRING":
        if type(val) is not bytes:
            raise ValueError("typed bytes lost")
    elif tag == "OBJECT IDENTIFIER":
        val = tuple(val)
        if not val or any(type(i) is not int or i < 0 for i in val):
            raise ValueError("typed OID lost")
    else:
        raise ValueError("unknown return type")
    return oid, tag, val


async def timed(call, rows, clock=clocks):
    start = clock()
    raw = await call()
    result = tuple(freeze(row) for row in rows(raw))
    stop = clock()
    return result, start, stop
