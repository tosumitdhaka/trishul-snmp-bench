"""Verify role swaps, disjoint measured windows and exact chain/source accounting."""

import argparse
import copy
import json
from collections import Counter
from pathlib import Path

from bridge import ROOT, need
from journal import Journal, read
from live import check, settings
from profiles import events


def topology(slot, pw, reps):
    counts = Counter()
    for e in events(slot["case"]):
        oid = e[3][0]
        counts[oid[-2] if tuple(oid[:-2]) == (*ROOT, 9) else 0] += reps
    ports = dict(pw["source_counts"])
    chains = dict(pw["chain_sources"])
    need(set(chains) == set(counts) and len(chains) == len(pw["chain_sources"]), "chain inventory")
    need(
        all(type(p) is int and p > 0 and type(n) is int and n > 0 for p, n in ports.items()),
        "source counters",
    )
    need(
        all(len(q) == len(set(q)) and q and set(q) <= set(ports) for q in chains.values()),
        "chain sources",
    )
    if slot["topology"] == "per-task":
        need(all(ports[chains[k][0]] == v for k, v in counts.items()), "per-task source call count")
    elif slot["topology"] == "per-exchange":
        need(set(chains[0]) == set(ports), "stock source list")
    else:
        need(set(next(iter(chains.values()))) == set(ports), "shared source inventory")


def verify_run(plan, lock, path, *, negative=False):
    j = Journal(path, settings(plan, lock), create=False)
    receipt = j.verify(lambda s, r: check(s, r, lock, plan.get("native_binary_sha256")))
    need(set(receipt["states"]) == {"ok"}, "failed or incomplete schedule")
    normalized = None
    last = -1
    mutants = 0
    for i, s in enumerate(plan["slots"]):
        rec = json.loads(read(j.file(i, "json")))
        p = rec["payload"]
        x, y, z = p["role_cpus"]
        base = (x, y, z) if not s["placement"] else (y, x, z)
        need(normalized is None or normalized == base, "changed placement or missing swap")
        normalized = base
        for w, n in zip(p["phases"], s["phases"], strict=True):
            f = w["fixture"]
            need(last < f["before"]["wall_ns"] < f["after"]["wall_ns"], "trials not serial")
            last = f["after"]["wall_ns"]
            topology(s, f["proof"], n)
        if negative and not mutants:

            def mutate(op, rec=rec, s=s):
                r = copy.deepcopy(rec)
                op(r["payload"]["phases"][0])
                try:
                    check(s, r, lock, plan.get("native_binary_sha256"))
                    topology(s, r["payload"]["phases"][0]["fixture"]["proof"], s["phases"][0])
                except (ValueError, KeyError):
                    return 1
                raise ValueError("accepted adulterated measurement proof")

            def batch_end(w):
                w["client"]["batches"][0]["window"][1][0] = w["stop"]["end"][0] + 1

            def chain_cpu(w):
                w["client"]["batches"][0]["chain_cpu_ns"][0] = 1 << 60

            def source(w):
                w["fixture"]["proof"]["chain_sources"] = []

            def late(w):
                w["fixture"]["quiet"][1]["extra"] = 1

            def digest(w):
                w["client"]["batches"][0]["output_sha256"] = "0" * 64

            def bracket(w):
                w["fixture"]["before"]["wall_ns"] = w["stop"]["end"][0]

            mutants = sum(
                mutate(fn) for fn in (batch_end, chain_cpu, source, late, digest, bracket)
            )
    return {
        "slots": len(receipt["states"]),
        "real_record_corruptions_rejected": mutants,
        "base_role_cpus": normalized,
        "plan_sha256": receipt["plan_sha256"],
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("plan", type=Path)
    p.add_argument("lock", type=Path)
    p.add_argument("run", type=Path)
    p.add_argument("--negative", action="store_true")
    a = p.parse_args()
    print(
        json.dumps(
            verify_run(
                json.loads(a.plan.read_bytes()),
                json.loads(a.lock.read_bytes()),
                a.run,
                negative=a.negative,
            ),
            sort_keys=True,
        )
    )
