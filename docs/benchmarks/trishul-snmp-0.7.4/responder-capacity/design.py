"""Matched v2c GET-only application sources. No SNMP library imports."""

from support import p

ROOT = (1, 3, 6, 1, 4, 1, 32473, 70, 1)
SIZES = [128, 4096, 65536]
MODES = ["preloaded", "generated"]
LEVELS = [1, 8, 32]
SECONDS = 5
SCHEDULE = [["TP", "PT"], ["PT", "TP"]]


def key(i):
    return (*ROOT, i + 1)


def value(i):
    return (i * 257 + 11) % 2147483647


def target(ordinal, n):
    return (ordinal * 16381 + 7) % n  # odd, therefore visits every power-of-two table


def manifest():
    return {
        "contract": "trishul-benchmark-v1",
        "profile": "responder-capacity",
        "cases": [
            {
                "id": f"{m}-{n}-c{c}",
                "protocol": "SNMPv2c",
                "operation": "GET",
                "fixture_parameters": {"source": m, "accessible_leaves": n, "type": "Integer32"},
                "offered_work": {
                    "closed_loop_concurrency": c,
                    "admission_seconds": SECONDS,
                    "timeout_s": 2,
                    "retries": 0,
                    "key_sequence": "(ordinal*16381+7)%size; ordinal=lane+j*concurrency",
                },
                "expected_result": {
                    "bindings_per_valid_reply": 1,
                    "type": "INTEGER",
                    "ordered_value_rule": "(index*257+11) mod 2147483647",
                },
                "measurement_units": [
                    "validated requests/s",
                    "request latency ns",
                    "responder setup ns",
                    "resident KiB",
                ],
            }
            for m in MODES
            for n in SIZES
            for c in LEVELS
        ],
        "arms": {
            "T": "V2cResponder/source",
            "P": "PySNMP GetCommandResponder / registered read_variables instrumentation",
        },
        "fixed_poller": "Trishul V2cManager, one reused UDP4 socket and identical arguments",
        "resources": {
            "cpu_per_process": 1,
            "address_space_hard_soft_bytes": p.CAP,
            "fixture_on_separate_cpu": True,
        },
        "schedule": SCHEDULE,
        "validations": [
            "wheel RECORD",
            "thread affinity",
            "ENOMEM mapping",
            "per-result tag/OID/value",
            "replay all samples by lane and typed receipt",
            "count timeouts/errors separately",
        ],
    }
