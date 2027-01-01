"""Valid native SNMP BER codec workload; no network, invalid input, or cryptographic work."""

import hashlib
import json
import sys
from pathlib import Path
from time import perf_counter_ns, process_time_ns

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parent))
import protocol as base  # noqa: E402

NAME = "codec"
PROFILES = ("codec",)
ARMS = "TP"
CASES = (
    "get1",
    "get25",
    "response1",
    "response25",
    "trap_small",
    "trap_large",
    "v1_small",
    "v1_large",
)
PREFIX = (1, 3, 6, 1, 4, 1, 32473, 5)
UP = (1, 3, 6, 1, 2, 1, 1, 3, 0)
NO = (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)
NOTIF = PREFIX + (99, 0, 1)
COMM = base.COMMUNITY
REQUEST = 314159
TIMESTAMP = 123456
TWO = (("TT", "TP", "PT", "PP", "TP", "PT"), ("PP", "PT", "TP", "TT", "PT", "TP"))


def schedule(profile, placement, smoke):
    return ["TP"] if smoke else list(TWO[placement])


def files():
    return {
        n: hashlib.sha256((HERE / n).read_bytes()).hexdigest()
        for n in (
            "spec.py",
            "worker.py",
            "run.py",
            "native.py",
            "vectors.json",
            "../protocol.py",
            "../wheels.lock",
        )
        if (HERE / n).is_file()
    }


def amount(case, smoke):
    # Even case names ending in '25' return full 25 payload rows.
    return (
        (0, 1, 2)
        if smoke
        else (4, 24, 64 if case in ("get1", "response1", "trap_small", "v1_small") else 32)
    )


def clock():
    return perf_counter_ns(), process_time_ns()


def elapsed(t):
    e = clock()
    return [e[i] - t[i] for i in (0, 1)]


def payload(large, counter64=False):
    p = [(PREFIX + (1, 0), "integer", 73)]
    if large:
        types = [
            ("octet-string", b"benign synthetic BER sample".hex()),
            ("object-identifier", PREFIX + (8, 0)),
            ("counter32", 0xF1234567),
            ("gauge32", 1234567),
            ("timeticks", 4567),
            ("ip-address", "192.0.2.2"),
            ("integer", -17),
        ]
        p.extend((PREFIX + (i + 2, 0), *types[i % len(types)]) for i in range(23))
        if counter64:
            p.append((PREFIX + (25, 0), "counter64", 1 << 42))
    return tuple(p)


def expected(case):
    version = 1
    header = (REQUEST, 0, 0)
    if case.startswith("get"):
        name = "GET"
        rows = tuple((PREFIX + (i + 1, 0), "null", None) for i in range(int(case[3:])))
    elif case.startswith("response"):
        name = "RESPONSE"
        rows = payload(case == "response25", counter64=True)
    elif case.startswith("v1"):
        version = 0
        name = "TRAP"
        header = (PREFIX, "192.0.2.3", 6, 7, TIMESTAMP)
        rows = payload(case.endswith("large"))
    else:
        name = "SNMPV2_TRAP"
        rows = ((UP, "timeticks", TIMESTAMP), (NO, "object-identifier", NOTIF)) + payload(
            case.endswith("large")
        )
    return (version, COMM, name, header, rows)


def loaded_vectors():
    p = HERE / "vectors.json"
    if not p.is_file():
        return None
    return json.loads(p.read_bytes())
