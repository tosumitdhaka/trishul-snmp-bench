"""Generate descriptive Markdown exclusively from validated public full-run receipts."""
# ruff: noqa: E501, RUF001 -- generated Markdown prose and wide table rows

import argparse
import statistics
from collections import defaultdict
from pathlib import Path

from design import LEVELS, MODES, SIZES
from quarantine import audit, verify_strict_rejection
from support import load_raw, p


def fmt(xs, digits=1):
    return f"{statistics.median(xs):,.{digits}f}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("--output", required=True)
    a = parser.parse_args()
    data = load_raw(a.input)
    p.need(data["mode"] == "full", "not a full study")
    verify_strict_rejection(data)
    allrows = audit(data, iter(data["trials"]))
    rows = [r for r in allrows if r["comparison_status"] == "eligible"]
    grouped = defaultdict(list)
    for r in rows:
        grouped[r["source"], r["accessible"], r["concurrency"], r["arm"]].append(r)
    lines = [
        "# Responder capacity: original strict study failed",
        "",
        "**Do not treat the original 144-cell schedule as a passed benchmark.** Every one of its 2,354,064 admitted requests returned the expected typed value; there were zero timeouts, SNMP errors, incorrect replies, or other client exceptions. Separately, the fixed poller for trial 27 failed a resource-evidence gate. Its final Linux VmHWM snapshot changed from 25,232 to 25,188 KiB, while sampled rusage maxrss remained 28,800 KiB. No cause is inferred. All recorded hard/soft limits were 1 GiB, individual sampled footprints were within that bound, and cumulative CPU/rusage peak were monotonic. Those other checks do not undo the failed gate.",
        "",
        "**Post-hoc diagnostic below:** the three cells in trial 27 (P, swapped placement, preloaded 65,536 leaves) are resource-rejected. Trial 33 (T) is their matched counterpart and is excluded from comparisons. This leaves 141/144 individually resource-valid cells and 138/144 comparison-eligible cells. The original strict replay still rejects the entire schedule. No replacement or follow-up measurement is pooled. The CSV retains all 144 status rows, with no comparative score for either excluded trial.",
        "",
        f"The clean diagnostic pairs contain {sum(r['valid'] for r in rows):,} checked GETs. T = Trishul responder, P = PySNMP engine GET responder; identical fixed single-core poller. Rates are medians of the eligible cells per arm; p95 is the median of their within-cell nearest-rank p95 latencies, not a pooled percentile. T/P gives the range of matched block rate ratios. One block contains other table/level windows between matching arm measurements.",
        "",
        "| Source | Accessible | In flight | Pairs | T valid req/s | P valid req/s | Matched T/P range | T p95 ms | P p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    control = []
    for m in MODES:
        for n in SIZES:
            for c in LEVELS:
                t = sorted(grouped[m, n, c, "T"], key=lambda z: (z["place"], z["block"]))
                q = sorted(grouped[m, n, c, "P"], key=lambda z: (z["place"], z["block"]))
                p.need(
                    [(r["place"], r["block"]) for r in t] == [(r["place"], r["block"]) for r in q],
                    "orphaned comparison",
                )
                ratios = [
                    x["valid_req_per_s"] / y["valid_req_per_s"] for x, y in zip(t, q, strict=True)
                ]
                for armcells in (t, q):
                    for place in (0, 1):
                        v = [r["valid_req_per_s"] for r in armcells if r["place"] == place]
                        if len(v) == 2:
                            control.append(max(v) / min(v))
                lines.append(
                    f"| {m} | {n:,} | {c} | {len(t)} | {fmt([x['valid_req_per_s'] for x in t])} | {fmt([x['valid_req_per_s'] for x in q])} | {min(ratios):.2f}–{max(ratios):.2f} | {fmt([x['valid_latency_p95_ns'] / 1e6 for x in t], 3)} | {fmt([x['valid_latency_p95_ns'] / 1e6 for x in q], 3)} |"
                )
    lines += [
        "",
        "## Startup and memory in the eligible paired subset",
        "",
        "Median setup (from import to bound/ready; not process launch), median ready RSS and maximum observed Linux high-water RSS. Startup and readiness are recorded once per process; values are not tripled across concurrency levels.",
        "",
        "| Source | Accessible | T/P setup ms | T/P ready RSS MiB | T/P peak RSS MiB |",
        "|---|---:|---:|---:|---:|",
    ]
    for m in MODES:
        for n in SIZES:
            vals = []
            for arm in ("T", "P"):
                same = grouped[m, n, 1, arm]
                allr = [r for c in LEVELS for r in grouped[m, n, c, arm]]
                vals.append(
                    (
                        fmt([x["server_setup_ns"] / 1e6 for x in same]),
                        fmt([x["server_ready_rss_kib"] / 1024 for x in same]),
                        f"{max(x['server_hwm_kib'] for x in allr) / 1024:.1f}",
                    )
                )
            lines.append(
                f"| {m} | {n:,} | {vals[0][0]} / {vals[1][0]} | {vals[0][1]} / {vals[1][1]} | {vals[0][2]} / {vals[1][2]} |"
            )
    steals = [
        100 * r[f"{role}_steal_ticks"] / r[f"{role}_ticks"]
        for r in rows
        for role in ("poller", "server")
        if r[f"{role}_ticks"]
    ]
    lines += [
        "",
        "## Interpretation",
        "",
        f"Repeated same-build/same-placement rates differed by a median factor of {statistics.median(control):.3f}× and up to {max(control):.3f}× (larger/smaller). Guest per-CPU steal ranged {min(steals):.1f}–{max(steals):.1f}% across eligible cells. Only 1, 8 and 32 in-flight requests were tested. A flat response between two points is not a proven saturation knee or device capacity: the common poller/validation, responder, datagram path and host scheduler all contribute.",
        "",
        "See [summary.csv](summary.csv) for all observations, including keys actually touched, drain, errors, CPU and RSS, and [README.md](README.md) for the fixture/workload and private-vs-public evidence boundary.",
    ]
    with Path(a.output).open("x") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
