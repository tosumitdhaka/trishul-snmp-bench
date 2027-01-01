"""Replay first. Divide whole groups by exact work, not overlapping call durations."""

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path

from journal import Journal, read
from live import check, settings
from profiles import design


def spread(xs):
    q = statistics.quantiles(xs, n=4, method="inclusive") if len(xs) > 1 else [xs[0]] * 3
    return {
        "n": len(xs),
        "median": statistics.median(xs),
        "q1": q[0],
        "q3": q[2],
        "min": min(xs),
        "max": max(xs),
    }


def steal(a, b):
    dt = b[0] - a[0]
    return round(100 * (b[1] - a[1]) / dt, 2) if dt else None


def report(plan, lock, path):
    j = Journal(path, settings(plan, lock), create=False)
    receipt = j.verify(lambda s, r: check(s, r, lock, plan.get("native_binary_sha256")))
    results = []
    groups = defaultdict(list)
    for i, slot in enumerate(j.plan["slots"]):
        r = json.loads(read(j.file(i, "json")))
        if r["status"] != "ok":
            results.append({**slot, "status": r["status"]})
            continue
        p = r["payload"]
        w = p["phases"][-1]
        s = w["stop"]
        f = w["fixture"]
        n = len(w["client"]["batches"])
        dt = s["end"][0] - s["start"][0]
        cpu = s["end"][1] - s["start"][1]
        pc = f["after"]["cpu_ns"] - f["before"]["cpu_ns"]
        span = f["after"]["wall_ns"] - f["before"]["wall_ns"]
        total = sum(len(chain) for chain in design(slot["case"])) * n
        cs = steal(*s["ticks"])
        fs = steal(f["before"]["tick"], f["after"]["tick"])
        result = {k: v for k, v in slot.items() if k != "phases"}
        result.update(
            status="ok",
            completions=total,
            batches=n,
            wall_ns=dt,
            client_cpu_ns=cpu,
            fixture_cpu_ns=pc,
            fixture_window_ns=span,
            client_ns_per_completion=cpu / total,
            wall_us_per_batch=dt / n / 1000,
            client_cpu_pct=cpu * 100 / dt,
            fixture_cpu_pct=pc * 100 / span,
            client_steal_pct=cs,
            fixture_steal_pct=fs,
            high_steal=(cs is not None and cs >= 10) or (fs is not None and fs >= 10),
            short_window=dt < 200_000_000,
            client_entry_kib=p["start"]["entry_kib"]["VmRSS"],
            client_ready_kib=p["ready"]["ready_kib"]["VmRSS"],
            client_hwm_kib=s["after_kib"]["VmHWM"],
            fixture_ready_kib=f["before"]["memory_kib"]["VmRSS"],
            fixture_hwm_kib=f["after"]["memory_kib"]["VmHWM"],
        )
        results.append(result)
        if slot["kind"] == "block":
            key = tuple(slot[k] for k in ("placement", "arm", "case", "topology", "capture"))
            groups[key].append(result)
    return {
        "identity": receipt["plan_sha256"],
        "slots": results,
        "block_spreads": [
            {
                "group": key,
                **{
                    name: spread([x[name] for x in vals])
                    for name in (
                        "wall_us_per_batch",
                        "client_ns_per_completion",
                        "client_cpu_pct",
                        "fixture_cpu_pct",
                    )
                },
            }
            for key, vals in sorted(groups.items())
        ],
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("plan", type=Path)
    p.add_argument("lock", type=Path)
    p.add_argument("run", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    d = report(json.loads(a.plan.read_bytes()), json.loads(a.lock.read_bytes()), a.run)
    with a.output.open("x") as f:
        json.dump(d, f, indent=1)
        f.write("\n")
