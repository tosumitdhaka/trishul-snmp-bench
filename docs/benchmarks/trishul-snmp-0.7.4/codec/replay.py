"""Strict offline native BER codec replay; no SNMP packages imported."""

import argparse
import csv
import hashlib
import io
import json
from collections import Counter
from statistics import median

from spec import CASES, HERE, amount, base, expected, files, loaded_vectors, schedule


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


def validate(d):
    smoke = d["smoke"]
    base.need(
        d["profile"] == "codec"
        and type(smoke) is bool
        and d["schema"] == 1
        and d["files"] == files()
        and d["base"] == base.BASE
        and d["tree"] == base.TREE,
        "source/profile",
    )
    lock = json.loads((HERE.parent / "wheels.lock").read_bytes())
    base.need(d["wheels"] == {r["file"]: r["sha256"] for r in lock}, "wheel lock")
    want = {
        a: {
            r["package"]: [r["version"], *r["payload"]]
            for r in lock
            if r["role"] == ("local" if a == "T" else "runtime")
        }
        for a in "TP"
    }
    vectors = loaded_vectors()
    base.need(vectors is not None and set(vectors) == set(CASES), "fixed vectors")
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
    cpus = []
    counter = Counter()
    for p, place in enumerate(d["placements"]):
        cpu = place["cpu"]
        cpus.append(cpu)
        base.need(cpu != cc and len(set(cpus)) == len(cpus), "CPU swap")
        seqs = schedule("codec", p, smoke)
        base.need([b["order"] for b in place["blocks"]] == seqs, "schedule")
        for k, b in enumerate(place["blocks"]):
            base.need("".join(w["arm"] for w in b["workers"]) == seqs[k], "worker order")
            for w in b["workers"]:
                a = w["arm"]
                h = w["initial"]
                z = w["result"]
                guard(h["guard"], cpu)
                guard(z["end_guard"], cpu)
                base.need(
                    h["ready"]
                    and h["negative_cap"] == "ENOMEM"
                    and z["done"]
                    and z["packages"] == want[a]
                    and z["python"] == py,
                    "worker identity",
                )
                usage(h["usage"])
                usage(z["setup_usage"], h["usage"])
                old = z["setup_usage"]
                base.need(z["vectors"] == vectors, "native encoded bytes differ")
                base.need(
                    pos(w["launch_wall_ns"])
                    and len(w["ticks"]) == 2
                    and pos(w["ticks"][0])
                    and 0 <= w["ticks"][1] <= w["ticks"][0],
                    "wall/ticks",
                )
                order = CASES[k % len(CASES) :] + CASES[: k % len(CASES)]
                base.need(
                    [(x["case"], x["op"]) for x in z["rows"]]
                    == [(n, op) for n in order for op in ("encode", "decode")],
                    "missing/reordered case",
                )
                for x in z["rows"]:
                    n = x["case"]
                    raw = bytes.fromhex(vectors[n])
                    warm, count, batch = amount(n, smoke)
                    base.need(
                        x["count"] == batch
                        and x["warm"] == warm
                        and len(x["samples"]) == count
                        and all(len(v) == 2 and all(pos(q) for q in v) for v in x["samples"]),
                        "sample shape",
                    )
                    base.need(
                        x["wire_bytes"] == len(raw)
                        and x["sha256"] == base.digest(raw.hex())
                        and x["semantic_sha256"] == base.digest(expected(n))
                        and x["verified_messages"] == (warm + count) * batch,
                        "native semantic/byte proof",
                    )
                    usage(x["before"], old)
                    usage(x["after"], x["before"])
                    old = x["after"]
                    counter[x["op"] + "_messages"] += count * batch
                    counter["warm_messages"] += warm * batch
                    counter["timed_batches"] += count
                usage(z["usage"], old)
                counter["workers"] += 1
    return dict(counter)


def cell(w, n, op):
    return next(x for x in w["result"]["rows"] if x["case"] == n and x["op"] == op)


def summary(d):
    rows = []
    for i, p in enumerate(d["placements"], 1):
        pairs = [b["workers"] for b in p["blocks"] if len(set(b["order"])) == 2]
        controls = [b["workers"] for b in p["blocks"] if len(set(b["order"])) == 1]
        for n in CASES:
            for op in ("encode", "decode"):
                for metric, j in (("wall", 0), ("cpu", 1)):
                    for stat, fn in (("p50", median), ("p95", base.q95)):

                        def value(w):
                            r = cell(w, n, op)
                            return fn([x[j] for x in r["samples"]]) / r["count"]

                        pvals = [{w["arm"]: value(w) for w in b} for b in pairs]
                        for a in "TP":
                            rr = [x[a] / x["T"] for x in pvals]
                            drift = max(
                                max(v[0] / v[1], v[1] / v[0])
                                for v in (
                                    [value(w) for w in b] for b in controls if b[0]["arm"] == a
                                )
                            )
                            rows.append(
                                dict(
                                    placement=i,
                                    case=n,
                                    op=op,
                                    metric=metric,
                                    stat=stat,
                                    arm=a,
                                    ns_per_message=round(median(x[a] for x in pvals), 2),
                                    paired_over_T=round(median(rr), 5),
                                    min_ratio=round(min(rr), 5),
                                    max_ratio=round(max(rr), 5),
                                    slower=sum(x > 1 for x in rr),
                                    pairs=len(rr),
                                    same_build_max=round(drift, 5),
                                    messages_per_second=round(1e9 / median(x[a] for x in pvals), 2)
                                    if metric == "wall" and stat == "p50"
                                    else "",
                                )
                            )
    return rows


def csvtext(d):
    rows = summary(d)
    b = io.StringIO()
    w = csv.DictWriter(b, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return b.getvalue()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference", action="store_true")
    p.add_argument("--write-csv", action="store_true")
    a = p.parse_args()
    if a.reference:
        h = json.loads((HERE / "evidence.sha256.json").read_bytes())
        base.need(
            set(h)
            == {"preflight.json", "results.json", "summary.csv", "vectors.json", "workloads.json"},
            "manifest completeness",
        )
        for n, v in h.items():
            base.need(hashlib.sha256((HERE / n).read_bytes()).hexdigest() == v, "hash " + n)
    s = json.loads((HERE / "preflight.json").read_bytes())
    base.need(s["smoke"], "not smoke")
    print("smoke", json.dumps(validate(s), sort_keys=True))
    d = json.loads((HERE / "results.json").read_bytes())
    base.need(not d["smoke"], "not full")
    print("measured", json.dumps(validate(d), sort_keys=True))
    csv = csvtext(d)
    if a.write_csv:
        with (HERE / "summary.csv").open("x", newline="") as f:
            f.write(csv)
    if a.reference:
        base.need((HERE / "summary.csv").read_bytes() == csv.encode(), "CSV replay")


if __name__ == "__main__":
    main()
