"""Control proxy only: the Rust process owns the UDP socket and all timed response work."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from bridge import CAP, Pipes, emit, need, resources, respond, sha, ticks
from process import memory
from profiles import events
from quiet import check as empty


def native_guard(pid, cpu):
    path = Path(f"/proc/{pid}")
    hard = next(
        s for s in (path / "limits").read_text().splitlines() if s.startswith("Max address space")
    )
    limits = list(map(int, hard.split()[3:5]))
    threads = list((path / "task").iterdir())
    need(
        len(threads) == 1
        and all(os.sched_getaffinity(int(t.name)) == {cpu} for t in threads)
        and limits == [CAP, CAP],
        "native process resources",
    )
    return {"threads": 1, "cpu": cpu, "limits": limits, "reserve_1g_failed": True}


def sample(pid, cpu):
    # Native responder single-thread execution time from Linux schedstat, not proxy RUSAGE.
    cpu_ns = int(Path(f"/proc/{pid}/schedstat").read_text().split()[0])
    return {
        "wall_ns": time.monotonic_ns(),
        "cpu_ns": cpu_ns,
        "memory_kib": memory(pid),
        "tick": ticks(cpu),
    }


def serve(cpu, case, phases, binary, expected_hash):
    from peer import Witness

    need(sha(Path(binary).read_bytes()) == expected_hash, "native binary identity")
    io = Pipes()
    child = subprocess.Popen(  # noqa: S603 - explicit local argv, no shell
        [binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0
    )
    io.register(child)
    try:
        hello = io.read(child)
        need(hello["reserve_1g_failed"] is True, "native cap negative")
        native = native_guard(child.pid, cpu)
        emit(
            {
                "port": hello["port"],
                "guard": resources(cpu),
                "entry_kib": memory(child.pid),
                "native_guard": native,
                "native_binary_sha256": expected_hash,
                "cpu_source": "single-thread proc schedstat",
            }
        )
        ids = {}
        for reps in phases:
            n = len(events(case)) * reps
            need(json.loads(sys.stdin.readline()) == "begin", "phase order")
            io.send(child, f"begin:{n}")
            q0 = empty(io.read(child))
            before = sample(child.pid, cpu)
            emit({"begin": before})
            need(json.loads(sys.stdin.readline()) == "end", "native phase order")
            io.send(child, "end")
            need(io.read(child) == "stop-clock", "native end marker")
            after = sample(child.pid, cpu)  # BEFORE dumping/serializing transcript
            io.send(child, "dump")
            q1 = io.read(child)
            witness = Witness("immediate", respond, ids)
            for _ in range(n):
                port, r, q = io.read(child)
                r, q = bytes.fromhex(r), bytes.fromhex(q)
                expected, e = respond(r)
                need(q == expected, "native result differs from Python wire vector")
                witness.add(r, q, port, e)
            need(io.read(child) == "done", "native extra/missing transcript")
            emit(
                {
                    "before": before,
                    "after": after,
                    "quiet": [q0, q1],
                    "proof": witness.finish(),
                    "after_validation_kib": memory(child.pid),
                    "guard": resources(cpu),
                    "native_guard": native_guard(child.pid, cpu),
                }
            )
        need(json.loads(sys.stdin.readline()) == "stop", "stop barrier")
        na = native_guard(child.pid, cpu)
        io.send(child, "stop")
        qs = io.read(child)
        need(io.wait(child, 5) == 0, "native exit")
    finally:
        diag = io.finish(child)
    need(not diag["bytes"], "native diagnostic")
    emit({"stopped": True, "guard": resources(cpu), "native_guard": na, "quiet": qs})
