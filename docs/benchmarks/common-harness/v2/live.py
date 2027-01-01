"""Single sequential lane. One slot in memory; all earlier/failed/interrupted slots stay visible."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from functools import partial
from itertools import pairwise
from pathlib import Path

from bridge import (
    IO,
    digest,
    host,
    limit,
    need,
    prepare,
    resources,
    sha,
    valid_diag,
    valid_resources,
)
from integrity import COMMON
from journal import Journal
from process import role
from profiles import design, events, jsonrow, proof
from quiet import check as empty_queue

child = partial(role, io=IO)
HERE = Path(__file__).resolve().parent
CASES = {
    "first-get1",
    "sustained-get500",
    "async32x20",
    "topology-4x4",
    "stock-values4",
    "bulkwalk",
    "sparse-bulkwalk",
    "scaled-bulkwalk",
    "mixed-rep25",
}


def source():
    names = [
        "configuration.py",
        "contract.py",
        "fixture.py",
        "install.py",
        "supervisor.py",
        "run.py",
        "adapters/trishul.py",
        "adapters/pysnmp.py",
    ]
    return {
        str(p.relative_to(COMMON)): sha(p.read_bytes())
        for p in sorted(
            [
                *(COMMON / n for n in names),
                *(
                    HERE / n
                    for n in (
                        "bridge.py",
                        "integrity.py",
                        "journal.py",
                        "process.py",
                        "owned.py",
                        "profiles.py",
                        "peer.py",
                        "clients.py",
                        "client_v2.py",
                        "live.py",
                        "native_proxy.py",
                        "peer.rs",
                        "quiet.py",
                    )
                ),
            ]
        )
    }


def guarded_mem(m):
    need(
        set(m) == {"VmRSS", "VmHWM"}
        and all(type(x) is int for x in m.values())
        and 0 < m["VmRSS"] <= m["VmHWM"] <= 1 << 20,
        "resident memory",
    )


def pairs(a, b):
    need(len(a) == len(b) == 2 and all(type(v) is int and v >= 0 for v in (*a, *b)), "clocks")
    need(b[0] > a[0] and b[1] >= a[1], "clock order")
    return [v - u for u, v in zip(a, b, strict=True)]


def verify_phase(slot, participant, w, expected_reps):
    spec = design(slot["case"])
    width = len(spec)
    k = slot["case"]
    sig = digest([jsonrow(row) for chain in spec for _, rows in chain for row in rows])
    stop = w["stop"]
    client = w["client"]
    peer = w["fixture"]
    pairs(stop["start"], stop["end"])
    before, after = peer["before"], peer["after"]
    need(len(peer["quiet"]) == 2, "missing queue audit")
    for q in peer["quiet"]:
        empty_queue(q)
    need(
        before["wall_ns"] <= stop["start"][0] < stop["end"][0] <= after["wall_ns"]
        and after["cpu_ns"] >= before["cpu_ns"],
        "fixture not bracketing client",
    )
    need(
        client["sessions"] == (width if slot["topology"] == "per-task" else 1),
        "public session count",
    )
    need(
        client["endpoint_creations"] == (4 if k == "stock-values4" else None),
        "stock endpoint creation count",
    )
    expected_wire = proof(k, expected_reps)
    pw = peer["proof"]
    need(
        pw["wire"] == expected_wire
        and pw["exchanges"] == expected_wire["exchanges"]
        and pw["wire_rows"] == expected_wire["wire_rows"]
        and pw["byte_count"] > 0,
        "actual typed wire transcript",
    )
    ports = dict(pw["source_counts"])
    chains = dict(pw["chain_sources"])
    need(
        len(ports) == len(pw["source_counts"])
        and sum(ports.values()) == expected_wire["exchanges"],
        "peer source accounting",
    )
    if slot["topology"] == "per-exchange":
        # Four real endpoint creations; the OS could reuse an ephemeral port.
        need(k == "stock-values4" and 1 <= len(ports) <= 4, "stock transport")
    elif slot["topology"] == "per-task":
        need(
            len(ports) == width
            and set(chains) == set(range(1, width + 1))
            and all(len(q) == 1 for q in chains.values())
            and {q[0] for q in chains.values()} == set(ports),
            "unstable per-chain transport",
        )
    else:
        need(
            len(ports) == 1 and all(q == list(ports) for q in chains.values()), "not single-source"
        )
    need(len(client["batches"]) == expected_reps, "batch count")
    last = stop["setup_end"]
    need(stop["start"][0] <= last[0] and stop["start"][1] <= last[1], "setup duration")
    for b in client["batches"]:
        lo, hi = b["window"]
        wall, cpu = pairs(lo, hi)
        need(all(last[i] <= lo[i] <= hi[i] <= stop["end"][i] for i in (0, 1)), "non-nested batch")
        last = hi
        need(
            b["output_sha256"] == sig and b["rows"] == sum(len(r) for c in spec for _, r in c),
            "owned result",
        )
        need(
            len(b["chain_cpu_ns"]) == width
            and 0 < b["max_call_cpu_ns"] <= max(b["chain_cpu_ns"]) <= cpu
            and all(type(x) is int and 0 < x <= cpu for x in b["chain_cpu_ns"]),
            "batch or chain CPU",
        )
        waves = b["first_wave_ns"]
        need(
            len(waves) == width
            and all(0 <= a < z <= wall for a, z in waves)
            and max(a for a, _ in waves) < min(z for _, z in waves),
            "public overlap witness",
        )
    for m in (
        stop["before_kib"],
        stop["after_kib"],
        client["after_validation_kib"],
        before["memory_kib"],
        after["memory_kib"],
        peer["after_validation_kib"],
    ):
        guarded_mem(m)
    for a, b in (stop["ticks"], (before["tick"], after["tick"])):
        need(len(a) == len(b) == 2 and 0 <= b[1] - a[1] <= b[0] - a[0], "per-role CPU ticks")


def settings(plan, lock):
    allowed = {"placement", "block", "kind", "arm", "case", "topology", "capture", "phases"}
    for s in plan["slots"]:
        need(
            set(s) == allowed
            and s["arm"] in lock
            and s["case"] in CASES
            and s["placement"] in (0, 1)
            and s["capture"] in ("immediate", "deferred", "native")
            and s["topology"] in ("shared", "per-task", "per-exchange"),
            "unsupported config",
        )
        need(
            len(s["phases"]) in (1, 2) and all(type(n) is int and 0 < n <= 12 for n in s["phases"]),
            "bounded phases",
        )
        need(all(len(events(s["case"])) * n <= 8192 for n in s["phases"]), "bounded wire events")
        k = s["case"]
        b = lock[s["arm"]]["backend"]
        need(
            (b == "pure") == (s["topology"] == "per-exchange") == (k == "stock-values4"),
            "stock profile",
        )
        need(s["topology"] != "per-task" or k == "topology-4x4", "per-task profile")
        need(
            not (
                b == "rust"
                and k
                not in {
                    "bulkwalk",
                    "sparse-bulkwalk",
                    "scaled-bulkwalk",
                    "first-get1",
                    "sustained-get500",
                }
            ),
            "no native substitutions",
        )
        if k == "first-get1":
            need(s["phases"] == [1], "cold performed once")
    return {
        "native_binary_sha256": plan.get("native_binary_sha256"),
        "study": plan["study"],
        "slots": plan["slots"],
        "wheel_lock_sha256": digest(lock),
        "sources": source(),
    }


def check(slot, record, lock, native_sha=None):
    p = record["payload"]
    if record["status"] == "failed":
        need(
            p.get("reason") in ("stderr-output", "deadline", "process-or-proof"), "missing failure"
        )
        return
    need(record["status"] == "ok", "unexpected exclusion")
    cc, fc, oc = p["role_cpus"]
    need(len(set((cc, fc, oc))) == 3, "separate roles")
    need(
        valid_resources(p["controller_guard"], oc)
        and valid_resources(p["fixture_start"]["guard"], fc)
        and valid_resources(p["start"]["guard"], cc)
        and valid_resources(p["ready"]["guard"], cc)
        and valid_resources(p["end"]["guard"], cc)
        and valid_resources(p["fixture_end"]["guard"], fc),
        "resource guard",
    )
    if slot["capture"] == "native":
        need(
            native_sha and p["fixture_start"]["native_binary_sha256"] == native_sha,
            "native executable",
        )
        for q in [p["fixture_start"], p["fixture_end"], *(w["fixture"] for w in p["phases"])]:
            need(
                q["native_guard"]
                == {"cpu": fc, "threads": 1, "limits": [1 << 30] * 2, "reserve_1g_failed": True},
                "native resources",
            )
    need(
        set(p["diag"]) == {"v2/peer.py", "v2/client_v2.py"}
        and all(valid_diag(d) and d["bytes"] == 0 for d in p["diag"].values()),
        "child stderr",
    )
    arm = lock[slot["arm"]]
    expected = {r["package"]: [r["version"], *r["payload"]] for r in arm["wheels"]}
    need(p["start"]["installed"] == expected, "installed metadata/payload identity")
    empty_queue(p["fixture_end"]["quiet"])
    need(p["end"]["done"] is True and p["fixture_end"]["stopped"] is True, "unfinished roles")
    need(
        p["start"]["interpreter_sha256"] == p["host"]["interpreter_sha256"],
        "unexpected interpreter",
    )
    for stage, key in (
        (p["start"], "entry_kib"),
        (p["ready"], "ready_kib"),
        (p["end"], "end_kib"),
        (p["fixture_start"], "entry_kib"),
    ):
        guarded_mem(stage[key])
    need(len(p["phases"]) == len(slot["phases"]), "missing phase")
    prev = None
    for w, n in zip(p["phases"], slot["phases"], strict=True):
        need(
            valid_resources(w["client"]["guard"], cc)
            and valid_resources(w["fixture"]["guard"], fc),
            "phase guard",
        )
        verify_phase(slot, arm, w, n)
        ports = {x[0] for x in w["fixture"]["proof"]["source_counts"]}
        if prev and slot["topology"] != "per-exchange":
            need(prev == ports, "lifetime source changed")
        prev = ports
    cstages = [p["start"]["entry_kib"], p["ready"]["ready_kib"]]
    fstages = [p["fixture_start"]["entry_kib"]]
    for w in p["phases"]:
        cstages.extend(
            [w["stop"]["before_kib"], w["stop"]["after_kib"], w["client"]["after_validation_kib"]]
        )
        fstages.extend(
            [
                w["fixture"]["before"]["memory_kib"],
                w["fixture"]["after"]["memory_kib"],
                w["fixture"]["after_validation_kib"],
            ]
        )
    cstages.append(p["end"]["end_kib"])
    for stages in (cstages, fstages):
        need(
            all(a["VmHWM"] <= b["VmHWM"] for a, b in pairwise(stages)),
            "nonmonotone post-exec high-water",
        )


def one(slot, arm, env, cpus, work, binary=None, native_sha=None):
    cc, fc = (cpus[0], cpus[1]) if slot["placement"] == 0 else (cpus[1], cpus[0])
    p = {
        "diag": {},
        "role_cpus": [cc, fc, cpus[2]],
        "phases": [],
        "host": host(),
        "controller_guard": resources(cpus[2]),
    }
    py, payload = env
    try:
        args = [str(fc), slot["capture"], slot["case"]]
        if slot["capture"] == "native":
            need(binary and sha(binary.read_bytes()) == native_sha, "pinned native binary required")
            args.extend([json.dumps(slot["phases"]), str(binary.resolve()), native_sha])
        with child(sys.executable, "v2/peer.py", fc, work / "peer", p["diag"], args=args) as f:
            greeting = IO.read(f)
            port = greeting.pop("port")
            p["fixture_start"] = greeting
            with child(py, "v2/client_v2.py", cc, work / "client", p["diag"]) as c:
                IO.send(
                    c,
                    {
                        **slot,
                        "arm": {"wheels": arm["wheels"]},
                        "backend": arm["backend"],
                        "payload": payload,
                        "cpu": cc,
                        "port": port,
                    },
                )
                p["start"] = IO.read(c)
                IO.send(c, "setup")
                p["ready"] = IO.read(c)
                for _ in slot["phases"]:
                    IO.send(f, "begin")
                    before = IO.read(f)["begin"]
                    IO.send(c, "go")
                    stop = IO.read(c)
                    need(stop["stopped"] is True, "client stop marker")
                    IO.send(f, "end")
                    peer = IO.read(f)
                    need(before == peer["before"], "start marker")
                    IO.send(c, "validate")
                    p["phases"].append({"stop": stop, "fixture": peer, "client": IO.read(c)})
                IO.send(c, "stop")
                p["end"] = IO.read(c)
                need(IO.wait(c, 5) == 0, "client exit")
            IO.send(f, "stop")
            p["fixture_end"] = IO.read(f)
            need(IO.wait(f, 5) == 0, "peer exit")
        need(not any(v["bytes"] for v in p["diag"].values()), "stderr")
        check(slot, {"status": "ok", "payload": p}, {slot["arm"]: arm}, native_sha)
        return "ok", p
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        TimeoutError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as ex:
        p["reason"] = (
            "stderr-output"
            if any(d["bytes"] for d in p["diag"].values())
            else (
                "deadline"
                if isinstance(ex, (TimeoutError, subprocess.TimeoutExpired))
                else "process-or-proof"
            )
        )
        return "failed", p


def main():
    pa = argparse.ArgumentParser(description=__doc__)
    pa.add_argument("mode", choices=["run", "replay", "status"])
    pa.add_argument("plan", type=Path)
    pa.add_argument("lock", type=Path)
    pa.add_argument("run", type=Path)
    pa.add_argument("--wheelhouse", type=Path)
    pa.add_argument("--native-bin", type=Path)
    pa.add_argument("--cpus")
    a = pa.parse_args()
    plan = json.loads(a.plan.read_bytes())
    lock = json.loads(a.lock.read_bytes())
    trusted = settings(plan, lock)
    j = Journal(a.run, trusted, create=a.mode == "run")

    def checker(s, r):
        return check(s, r, lock, plan.get("native_binary_sha256"))

    if a.mode == "run":
        cpus = list(map(int, a.cpus.split(","))) if a.cpus else sorted(os.sched_getaffinity(0))[:3]
        need(len(set(cpus)) == len(cpus) == 3 and set(cpus) <= os.sched_getaffinity(0), "3 CPUs")
        limit(cpus[2])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            arms = [
                {"id": name, "wheels": arm["wheels"]}
                for name, arm in lock.items()
                if name in {s["arm"] for s in plan["slots"]}
            ]
            env = prepare({"participants": arms}, root, a.wheelhouse.resolve(), False)
            for i, slot in enumerate(plan["slots"]):
                j.start(i)
                folder = root / str(i)
                folder.mkdir()
                status, p = one(
                    slot,
                    lock[slot["arm"]],
                    env[slot["arm"]],
                    cpus,
                    folder,
                    a.native_bin,
                    plan.get("native_binary_sha256"),
                )
                j.finish(i, status, p)
                print(f"slot {i}: {status}", flush=True)
            j.seal(checker)
    receipt = j.scan(checker) if a.mode == "status" else j.verify(checker)
    from collections import Counter

    print(
        json.dumps(
            {"states": dict(Counter(receipt["states"])), "slots": len(receipt["states"])},
            sort_keys=True,
        )
    )
    return int(set(receipt["states"]) != {"ok"})


if __name__ == "__main__":
    raise SystemExit(main())
