"""Public human-readable receipts from validated private request-level samples."""

import bisect
import hashlib
import math
import struct
from pathlib import Path

from design import SECONDS, target, value
from support import p


def histogram(xs):
    if not xs:
        return []
    ordered = sorted(xs)
    exact = [ordered[(len(xs) + 1) // 2 - 1], ordered[(95 * len(xs) + 99) // 100 - 1]]
    edges = sorted(
        {
            max(xs),
            *(1 << k for k in range(max(xs).bit_length())),
            *(x for q in exact for x in (q - 1, q) if x > 0),
        }
    )
    counts = [0] * len(edges)
    for x in xs:
        counts[bisect.bisect_left(edges, x)] += 1
    return [
        [(edges[i - 1] + 1 if i else 1), edge, counts[i]]
        for i, edge in enumerate(edges)
        if counts[i]
    ]


def summarize(sample, n, c, secs, num):
    p.need(len(sample["lanes"]) == c, "lane count")
    result = {k: sample[k] for k in ("span_ns", "kib", "guard", "usage")}
    result["representation"] = "typed-lanes-and-ns-hist-v1"
    all_valid = []
    lanes = []
    for i, one in enumerate(sample["lanes"]):
        xs = one["samples"]
        p.need(xs and (len(xs) == num if num else True), "raw lane count")
        prev = 0
        failures = []
        sha = hashlib.sha256()
        for j, (s, dt, status) in enumerate(xs):
            p.need(
                type(s) is type(dt) is int
                and dt > 0
                and s >= prev
                and s + dt <= sample["span_ns"][0],
                "raw per-request wall order",
            )
            p.need(num or s < secs * 10**9, "admission after deadline")
            prev = s + dt
            if status == "V":
                idx = target(i + j * c, n)
                sha.update(struct.pack(">IIII", j, idx + 1, 2, value(idx)))
                all_valid.append(dt)
            else:
                p.need(
                    status in ("T", "S", "B")
                    or (status.startswith("E:") and status[2:].isidentifier()),
                    "failure code",
                )
                failures.append([j, status])
        p.need(sha.hexdigest() == one["typed_receipt"], "raw typed receipt")
        lanes.append(
            {
                "admitted": len(xs),
                "first_start_ns": xs[0][0],
                "last_start_ns": xs[-1][0],
                "last_return_ns": prev,
                "failures": failures,
                "typed_receipt": one["typed_receipt"],
            }
        )
    result["lanes"] = lanes
    result["valid_latency_hist_ns"] = histogram(all_valid)
    result["raw_sample_sha256"] = p.digest(sample)
    return result


def cell_stats(sample, n, c, secs, num):
    if "representation" not in sample:
        sample = summarize(sample, n, c, secs, num)
    p.need(
        sample["representation"] == "typed-lanes-and-ns-hist-v1" and len(sample["lanes"]) == c,
        "aggregate shape",
    )
    rawhash = sample["raw_sample_sha256"]
    p.need(
        isinstance(rawhash, str) and len(rawhash) == 64 and set(rawhash) <= set("0123456789abcdef"),
        "raw checksum",
    )
    span, cpu = sample["span_ns"]
    p.need(cpu > 0 and (span >= secs * 10**9 if not num else span > 0), "clock/window")
    counts = {"V": 0, "T": 0, "S": 0, "B": 0, "E": 0}
    last = 0
    unique = 0
    for lane, x in enumerate(sample["lanes"]):
        amt = x["admitted"]
        p.need(type(amt) is int and amt > 0 and (not num or amt == num), "offered count")
        p.need(
            0 <= x["first_start_ns"] <= x["last_start_ns"] < x["last_return_ns"] <= span,
            "recorded boundaries",
        )
        p.need(num or x["last_start_ns"] < secs * 10**9, "post-deadline start")
        errs = dict(x["failures"])
        p.need(
            len(errs) == len(x["failures"]) and all(type(j) is int and 0 <= j < amt for j in errs),
            "duplicate/out-of-domain error",
        )
        sha = hashlib.sha256()
        for j in range(amt):
            status = errs.get(j, "V")
            if status == "V":
                p.need(j not in errs, "invalid success in failure ledger")
                idx = target(lane + j * c, n)
                sha.update(struct.pack(">IIII", j, idx + 1, 2, value(idx)))
                counts["V"] += 1
            else:
                p.need(
                    status in ("T", "S", "B")
                    or (status.startswith("E:") and status[2:].isidentifier()),
                    "failure category",
                )
                counts[status[0]] += 1
        p.need(sha.hexdigest() == x["typed_receipt"], "typed lane receipt")
        last = max(last, x["last_return_ns"])
        unique += min(amt, n // c)
    n_valid = counts["V"]
    ranks = [max(1, (n_valid + 1) // 2), max(1, math.ceil(95 * n_valid / 100))]
    ans = [None, None]
    cumul = 0
    prev = 0
    for lo, hi, qty in sample["valid_latency_hist_ns"]:
        p.need(
            all(type(x) is int for x in (lo, hi, qty)) and prev < lo <= hi <= span and qty > 0,
            "histogram domain/order",
        )
        prev = hi
        for i, rank in enumerate(ranks):
            if cumul < rank <= cumul + qty:
                p.need(lo == hi, "quantile not an exact preserved order statistic")
                ans[i] = lo
        cumul += qty
    p.need(
        cumul == n_valid and (not n_valid or all(x is not None for x in ans)), "latency population"
    )
    return counts, ans[0], ans[1], span, cpu, last, unique


def projection(header, trials):
    public = []
    for trial in trials:
        for cell in trial["cases"]:
            c = cell["concurrency"]
            for k, secs, num in (
                ("warm", 0, 2),
                ("sample", SECONDS, 2 if header["mode"] == "smoke" else 0),
            ):
                cell[k] = summarize(cell[k], trial["size"], c, secs, num)
        public.append(trial)
    return {**header, "representation": "compact-public-v1", "trials": public}


def file_hash(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
