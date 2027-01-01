# ruff: noqa: E501  # literal independent wire vectors
"""Offline golden parity for the finite compiled Rust peer. No socket is opened."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from bridge import limit, need, number, oidbytes, oracle, respond, sha, tlv


def check(binary, cpu):
    lines = []
    expected = []
    for case in (
        "first-get1",
        "warm-get10",
        "walk",
        "bulkwalk",
        "sparse-walk",
        "sparse-bulkwalk",
        "scaled-bulkwalk",
        "sustained-get500",
        "async32x20",
    ):
        for op, nr, rep, oids, rows in oracle(case):
            vb = tlv(48, b"".join(tlv(48, oidbytes(o) + tlv(5, b"")) for o in oids))
            pid = 17 + len(lines)
            req = tlv(
                48,
                number(1)
                + tlv(4, b"fixture")
                + tlv(
                    {"get": 160, "next": 161, "bulk": 165}[op],
                    number(pid) + number(nr) + number(rep) + vb,
                ),
            )
            resp, event = respond(req)
            need(event == [op, nr, rep, oids, rows], "typed golden disagrees with wire")
            lines.append(req.hex())
            expected.append(resp.hex())
    need(
        lines[0]
        == "302a020101040766697874757265a01c0201110201000201003011300f060b2b0601040181fd590b01010500",
        "literal request",
    )
    need(
        expected[0]
        == "302b020101040766697874757265a21d02011102010002010030123010060b2b0601040181fd590b01010201f8",
        "literal response",
    )
    p = subprocess.run(  # noqa: S603 - known local compiled fixture
        [binary, "--vectors"],
        input=("\n".join(lines) + "\n").encode(),
        capture_output=True,
        timeout=20,
        preexec_fn=lambda: limit(cpu),
        check=True,
    )
    need(not p.stderr and p.stdout.decode().splitlines() == expected, "native bytes differ")
    return {
        "request_vectors": len(lines),
        "requests_sha256": sha(("\n".join(lines) + "\n").encode()),
        "responses_sha256": sha(p.stdout),
        "binary_sha256": sha(binary.read_bytes()),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("native_binary", type=Path)
    a = p.parse_args()
    print(
        json.dumps(check(a.native_binary.resolve(), min(os.sched_getaffinity(0))), sort_keys=True)
    )
