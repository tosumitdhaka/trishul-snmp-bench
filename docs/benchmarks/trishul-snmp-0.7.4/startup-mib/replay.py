"""Strict offline startup and MIB responsiveness replay, only stdlib."""

import argparse
import csv
import hashlib
import io
import json
import tempfile
from collections import Counter
from pathlib import Path
from statistics import median

from fixture import generate
from spec import FIRST, HERE, MODULES, PHASES, SYMBOLS, base, files, hot_shape, oid, schedule


def pos(n):
    return type(n) is int and n > 0


def usage(x, old=(0, 0)):
    base.need(
        len(x) == 2
        and all(pos(n) for n in x)
        and x[1] <= base.CAP // 1024
        and all(b >= a for a, b in zip(old, x, strict=True)),
        "CPU/RSS bounds",
    )


def guard(g, c):
    base.need(
        g["cpu"] == c and g["as_bytes"] == [base.CAP, base.CAP] and pos(g["threads"]),
        "CPU/address-space cap",
    )


def stage(x, old):
    usage(x["before"], old)
    usage(x["after"], x["before"])
    base.need(len(x["ns"]) == 2 and all(pos(n) for n in x["ns"]), "stage clocks")
    return x["after"]


def steady(x, old, smoke):
    warm, n, count = hot_shape(smoke)
    base.need(
        x["count"] == count
        and x["warm"] == warm
        and len(x["samples"]) == n
        and all(len(r) == 2 and all(pos(v) for v in r) for r in x["samples"]),
        "steady sample count",
    )
    base.need(
        x["semantic_sha256"] == base.digest([oid(0, s) for s in range(count)]),
        "steady semantic result",
    )
    usage(x["before"], old)
    usage(x["after"], x["before"])
    return x["after"]


def io_rows(rows):
    valid = {
        "audit-open",
        "path-read_bytes-success",
        "path-read_text-success",
        "mib-source-read-success",
        "runpy-module-execution-success",
    }
    base.need(isinstance(rows, list), "I/O census shape")
    unique = set()
    for r in rows:
        key = (r["mechanism"], r["artifact"], r["thread"])
        base.need(key not in unique, "duplicate census cell")
        unique.add(key)
        base.need(
            r["mechanism"] in valid
            and ":" in r["artifact"]
            and r["artifact"].split(":")[0] in ("fixture", "pysnmp-mib")
            and all(ch not in r["artifact"] for ch in "/\\")
            and (r["thread"] == "loop" or r["thread"].startswith("worker-"))
            and pos(r["count"]),
            "census record",
        )


def lag(record):
    base.need(
        len(record["wall_cpu_ns"]) == 2 and all(pos(q) for q in record["wall_cpu_ns"]),
        "lag interval",
    )
    xs = record["callback_lateness_ns"]
    base.need(
        len(xs) == record["scheduled_callbacks"] and all(type(x) is int and x >= 0 for x in xs),
        "heartbeat data",
    )
    base.need(
        record["max_late_ns"] == (max(xs) if xs else None)
        and record["missed_1ms_deadlines"] == sum(v // 1000000 for v in xs),
        "heartbeat recompute",
    )
    io_rows(record["io"])


def successful(rows, thread=None, fixture_only=False):
    return sum(
        r["count"]
        for r in rows
        if r["mechanism"]
        in ("path-read_bytes-success", "path-read_text-success", "mib-source-read-success")
        and (
            thread is None or (r["thread"] == "loop" if thread == "loop" else r["thread"] != "loop")
        )
        and (not fixture_only or r["artifact"].startswith("fixture:"))
    )


def validate(d):
    smoke = d["smoke"]
    profile = d["profile"]
    base.need(
        profile in ("startup", "mib")
        and type(smoke) is bool
        and d["schema"] == 1
        and d["files"] == files()
        and d["base"] == base.BASE
        and d["tree"] == base.TREE,
        "profile/source",
    )
    lock = json.loads((HERE.parent / "wheels.lock").read_bytes())
    base.need(d["wheels"] == {r["file"]: r["sha256"] for r in lock}, "wheel lock")
    want = {
        a: {
            r["package"]: [r["version"], *r["payload"]]
            for r in lock
            if r["role"] == ("local" if a == "T" else "runtime")
        }
        for a in "TPDE"
    }
    ctrl = d["controller"]
    cc = ctrl["guard"]["cpu"]
    guard(ctrl["guard"], cc)
    guard(ctrl["guard_end"], cc)
    base.need(ctrl["negative_cap"] == "ENOMEM", "controller cap")
    usage(ctrl["usage"])
    base.need(
        len(d["placements"]) == (1 if smoke else 2) and d["host"]["system"] == "Linux",
        "placements/host",
    )
    py = list(map(int, d["host"]["python"].split(".")))
    assets = None
    if profile == "mib":
        with tempfile.TemporaryDirectory() as td:
            assets = generate(Path(td) / "fixture")
    cpus = []
    counts = Counter()
    for i, p in enumerate(d["placements"]):
        c = p["cpu"]
        cpus.append(c)
        base.need(c != cc and len(set(cpus)) == len(cpus), "CPU swap")
        seqs = schedule(profile, i, smoke)
        base.need([b["order"] for b in p["blocks"]] == seqs, "schedule")
        for k, b in enumerate(p["blocks"]):
            base.need("".join(w["arm"] for w in b["workers"]) == seqs[k], "worker order")
            for w in b["workers"]:
                a = w["arm"]
                h = w["initial"]
                z = w["result"]
                guard(h["guard"], c)
                guard(z["end_guard"], c)
                base.need(
                    h["ready"]
                    and h["negative_cap"] == "ENOMEM"
                    and z["done"]
                    and z["packages"] == want[a]
                    and z["python"] == py,
                    "worker identity",
                )
                base.need(
                    pos(w["launch_wall_ns"])
                    and len(w["ticks"]) == 2
                    and pos(w["ticks"][0])
                    and 0 <= w["ticks"][1] <= w["ticks"][0],
                    "worker wall/ticks",
                )
                usage(h["usage"])
                old = h["usage"]
                if profile == "startup":
                    base.need(
                        z["root_version"] == ("0.7.4" if a == "T" else "7.1.38"), "imported version"
                    )
                    for n in PHASES:
                        old = stage(z[n], old)
                        counts["startup_phases"] += 1
                else:
                    u = z["uninst"]
                    cen = z["census"]
                    expected = list(oid(*FIRST))
                    base.need(
                        z["fixture"] == assets
                        and u["first_oid"] == u["preloaded_oid"] == expected
                        and cen["resolved"] == [expected] * 3
                        and u["preloaded_symbols"] == cen["preloaded_symbols"] == MODULES * SYMBOLS,
                        "synthetic lookup/materialization",
                    )
                    for n in (
                        "setup",
                        "first",
                        "steady",
                        "preload_setup",
                        "preload",
                        "preloaded_first",
                        "preloaded_steady",
                    ):
                        old = (
                            steady(u[n], old, smoke)
                            if n in ("steady", "preloaded_steady")
                            else stage(u[n], old)
                        )
                    for n in (
                        "positive_control",
                        "negative_control",
                        "cold_sync",
                        "preload",
                        "preloaded_lookup",
                        "cold_thread",
                    ):
                        lag(cen[n])
                    for n in ("cold_setup_io", "preload_setup_io", "thread_setup_io"):
                        io_rows(cen[n])
                    base.need(
                        successful(cen["cold_sync"]["io"], "loop", True) > 0
                        and successful(cen["cold_thread"]["io"], "worker", True) > 0,
                        "cold read thread proof",
                    )
                    base.need(
                        cen["positive_control"]["wall_cpu_ns"][0] >= 20000000
                        and cen["negative_control"]["wall_cpu_ns"][0] >= 20000000,
                        "lag control duration",
                    )
                    warm, n, k = hot_shape(smoke)
                    counts["steady_timed_resolutions"] += 2 * n * k
                    counts["cold_or_preloaded_lookup_proofs"] += 5
                    counts["preloaded_symbols"] += MODULES * SYMBOLS * 2
                    counts["census_probes"] += 6
                usage(z["usage"], old)
                counts["workers"] += 1
    return dict(counts)


def startup_rows(d):
    rows = []
    for place, p in enumerate(d["placements"], 1):
        paired = [b["workers"] for b in p["blocks"] if len(set(b["order"])) == 3]
        ctrl = [b["workers"] for b in p["blocks"] if len(set(b["order"])) == 1]
        for name in ("launch", *PHASES, "import_construct_total"):
            for metric, j in (("wall", 0), ("cpu", 1)):
                if name == "launch" and metric == "cpu":
                    continue

                def val(w):
                    if name == "launch":
                        return w["launch_wall_ns"]
                    if name == "import_construct_total":
                        return sum(w["result"][x]["ns"][j] for x in PHASES[:3])
                    return w["result"][name]["ns"][j]

                for a in "TDE":
                    xs = [val(next(w for w in b if w["arm"] == a)) for b in paired]
                    c = [
                        max(v) / min(v)
                        for v in ([val(w) for w in b] for b in ctrl if b[0]["arm"] == a)
                    ]
                    rows.append(
                        dict(
                            placement=place,
                            arm=a,
                            phase=name,
                            metric=metric,
                            n=len(xs),
                            median_ns=round(median(xs), 1),
                            p95_ns=base.q95(xs),
                            min_ns=min(xs),
                            max_ns=max(xs),
                            same_build_max=round(max(c), 5),
                        )
                    )
    return rows


def mib_rows(d):
    rows = []
    for place, p in enumerate(d["placements"], 1):
        for b in p["blocks"]:
            for w in b["workers"]:
                z = w["result"]
                u = z["uninst"]
                cen = z["census"]
                for n in (
                    "setup",
                    "first",
                    "steady",
                    "preload_setup",
                    "preload",
                    "preloaded_first",
                    "preloaded_steady",
                ):
                    r = u[n]
                    if n in ("steady", "preloaded_steady"):
                        wall = median(x[0] for x in r["samples"]) / r["count"]
                        cpu = median(x[1] for x in r["samples"]) / r["count"]
                        p95 = base.q95([x[0] for x in r["samples"]]) / r["count"]
                    else:
                        wall, cpu = r["ns"]
                        p95 = ""
                    rows.append(
                        dict(
                            placement=place,
                            order=b["order"],
                            arm=w["arm"],
                            phase=n,
                            wall_ns=round(wall, 2),
                            cpu_ns=round(cpu, 2),
                            p95_wall_ns=p95,
                            peak_rss_kib=r["after"][1],
                            heartbeat_callbacks="",
                            max_lag_ns="",
                            successful_loop_reads="",
                            successful_worker_reads="",
                            audit_opens="",
                            runpy_success="",
                            missed_deadlines="",
                        )
                    )
                for n in (
                    "positive_control",
                    "negative_control",
                    "cold_sync",
                    "preload",
                    "preloaded_lookup",
                    "cold_thread",
                ):
                    r = cen[n]
                    rows.append(
                        dict(
                            placement=place,
                            order=b["order"],
                            arm=w["arm"],
                            phase="census_" + n,
                            wall_ns=r["wall_cpu_ns"][0],
                            cpu_ns=r["wall_cpu_ns"][1],
                            p95_wall_ns="",
                            peak_rss_kib="",
                            heartbeat_callbacks=r["scheduled_callbacks"],
                            max_lag_ns=r["max_late_ns"],
                            successful_loop_reads=successful(r["io"], "loop"),
                            successful_worker_reads=successful(r["io"], "worker"),
                            audit_opens=sum(
                                q["count"] for q in r["io"] if q["mechanism"] == "audit-open"
                            ),
                            runpy_success=sum(
                                q["count"]
                                for q in r["io"]
                                if q["mechanism"] == "runpy-module-execution-success"
                            ),
                            missed_deadlines=r["missed_1ms_deadlines"],
                        )
                    )
    return rows


def csvtext(d):
    rows = startup_rows(d) if d["profile"] == "startup" else mib_rows(d)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference", action="store_true")
    p.add_argument("--write-csv", action="store_true")
    a = p.parse_args()
    if a.reference:
        h = json.loads((HERE / "evidence.sha256.json").read_bytes())
        base.need(
            set(h)
            == {
                "startup-smoke.json",
                "mib-smoke.json",
                "startup.json",
                "mib.json",
                "startup.csv",
                "mib.csv",
                "workloads.json",
            },
            "manifest completeness",
        )
        for n, v in h.items():
            base.need(hashlib.sha256((HERE / n).read_bytes()).hexdigest() == v, "hash " + n)
    for profile in ("startup", "mib"):
        s = json.loads((HERE / f"{profile}-smoke.json").read_bytes())
        base.need(s["smoke"] and s["profile"] == profile, "invalid smoke")
        print(profile + " smoke", json.dumps(validate(s), sort_keys=True))
        d = json.loads((HERE / f"{profile}.json").read_bytes())
        base.need(not d["smoke"] and d["profile"] == profile, "invalid full")
        print(profile, json.dumps(validate(d), sort_keys=True))
        csv = csvtext(d)
        out = HERE / f"{profile}.csv"
        if a.write_csv:
            with out.open("x", newline="") as f:
                f.write(csv)
        if a.reference:
            base.need(out.read_bytes() == csv.encode(), "CSV replay")


if __name__ == "__main__":
    main()
