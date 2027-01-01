"""Standalone Linux functional-smoke resource and installed-wheel identity helpers."""
from __future__ import annotations

import base64
import errno
import hashlib
import importlib.metadata as md
import json
import mmap
import os
import resource
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAP = 1 << 30
ARMS = ("python", "rust")
TARGET = "BENCH-LEAF-MIB"
MODULES = ("BENCH-LEAF-MIB", "BENCH-ROOT-MIB")
PRODUCERS = {"python": "0.6.3", "rust": "0.1.2"}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def pack(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(o):
    return hashlib.sha256(pack(o).encode()).hexdigest()


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def lock():
    return json.loads((HERE / "wheels.lock.json").read_bytes())


def fixture_ids():
    return {p.name: sha(p) for p in sorted((HERE / "fixtures").glob("*.mib"))}


def sources():
    return {n: sha(HERE / n) for n in ("runtime.py", "worker.py", "run.py", "wheels.lock.json", "workloads.json")}


def limit(cpu):
    os.sched_setaffinity(0, {cpu})
    resource.setrlimit(resource.RLIMIT_AS, (CAP, CAP))


def proof(cpu):
    threads = list(Path("/proc/self/task").iterdir())
    need(all(os.sched_getaffinity(int(t.name)) == {cpu} for t in threads), "thread affinity")
    need(resource.getrlimit(resource.RLIMIT_AS) == (CAP, CAP), "hard/soft AS cap")
    return {"cpu": cpu, "threads": len(threads), "as_bytes": [CAP, CAP]}


def negative_cap():
    try:
        with mmap.mmap(-1, CAP, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=0):
            raise ValueError("additional inaccessible 1 GiB mapping admitted")
    except OSError as e:
        need(e.errno == errno.ENOMEM, "unexpected mmap error")
    return "ENOMEM"


def usage():
    u = resource.getrusage(resource.RUSAGE_SELF)
    return {"cpu_ns": round((u.ru_utime + u.ru_stime) * 1e9), "peak_rss_kib": u.ru_maxrss}


def clock():
    return time.perf_counter_ns(), time.process_time_ns()


def elapsed(t):
    e = clock()
    return {"wall_ns": e[0] - t[0], "process_cpu_ns": e[1] - t[1], "usage": usage()}


def ticks(cpu):
    for row in Path("/proc/stat").read_text().splitlines():
        a = row.split()
        if a[0] == f"cpu{cpu}":
            v = list(map(int, a[1:9]))
            return [sum(v), v[7]]
    raise ValueError("missing CPU tick row")


def installed(arm):
    expected = {r["name"]: r for r in lock()["archives"] if r["role"] == arm}
    all_dists = {x.metadata["Name"].lower().replace("_", "-"): x for x in md.distributions()}
    need(set(all_dists) == set(expected), "unexpected installed distributions")
    out = {}
    for n, item in expected.items():
        d = all_dists[n]
        need(d.version == item["version"], "version mismatch")
        rows = []
        for f in d.files or ():
            if not f.hash or str(f).startswith("..") or ".dist-info/" in str(f):
                continue
            p = Path(d.locate_file(f)).resolve()
            need(p.is_relative_to(Path(sys.prefix).resolve()), "package origin outside supplied venv")
            h = hashlib.sha256(p.read_bytes()).digest()
            need(f.hash.mode == "sha256" and base64.urlsafe_b64encode(h).decode().rstrip("=") == f.hash.value,
                 "installed RECORD mismatch")
            rows.append([str(f), h.hex()])
        got = {"version": d.version, "payload_files": len(rows), "payload_sha256": digest(sorted(rows))}
        need(got == {k: item[k] for k in got}, "installed package differs from official wheel")
        out[n] = got
    return out

