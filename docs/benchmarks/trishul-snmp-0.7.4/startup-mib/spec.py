"""Cold process and synthetic symbolic MIB diagnostic workload contract."""

import hashlib
import sys
from pathlib import Path
from time import perf_counter_ns, process_time_ns

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parent))
import protocol as base  # noqa: E402,F401 - public re-export for local profile

PROFILES = ("startup", "mib")
THREE = (
    (
        "TT",
        "TDE",
        "TED",
        "DTE",
        "DET",
        "DD",
        "ETD",
        "EDT",
        "TDE",
        "TED",
        "EE",
        "DTE",
        "DET",
        "ETD",
        "EDT",
        "TT",
        "TDE",
        "TED",
        "DTE",
        "DET",
        "DD",
        "ETD",
        "EDT",
        "TDE",
        "TED",
        "EE",
        "DTE",
        "DET",
        "ETD",
        "EDT",
    ),
    (
        "TDE",
        "DTE",
        "TED",
        "ETD",
        "EE",
        "DET",
        "EDT",
        "TDE",
        "DTE",
        "DD",
        "TED",
        "ETD",
        "DET",
        "EDT",
        "TT",
        "TDE",
        "DTE",
        "TED",
        "ETD",
        "EE",
        "DET",
        "EDT",
        "TDE",
        "DTE",
        "DD",
        "TED",
        "ETD",
        "DET",
        "EDT",
        "TT",
    ),
)
TWO = (("TT", "TP", "PT", "PP", "TP", "PT"), ("PP", "PT", "TP", "TT", "PT", "TP"))
MODULES = 8
SYMBOLS = 256
PREFIX = (1, 3, 6, 1, 4, 1, 32473, 6)
FIRST = (0, 137)
HOT = (0, 32)
PHASES = ("root_import", "api_import", "construct", "ready")


def schedule(profile, place, smoke):
    if smoke:
        return ["TDE" if profile == "startup" else "TP"]
    return list(THREE[place] if profile == "startup" else TWO[place])


def files():
    return {
        n: hashlib.sha256((HERE / n).read_bytes()).hexdigest()
        for n in (
            "spec.py",
            "worker.py",
            "run.py",
            "fixture.py",
            "mib.py",
            "../protocol.py",
            "../wheels.lock",
        )
    }


def oid(m, s):
    return PREFIX + (m + 1, s + 1, 0)


def module(m):
    return f"BENCH-{m:02d}-MIB"


def symbol(s):
    return f"item{s:03d}"


def target(m, s):
    return f"{module(m)}::{symbol(s)}.0"


def clock():
    return perf_counter_ns(), process_time_ns()


def elapsed(t):
    e = clock()
    return [e[i] - t[i] for i in (0, 1)]


def hot_shape(smoke):
    return (0, 1, 2) if smoke else (4, 24, 32)
