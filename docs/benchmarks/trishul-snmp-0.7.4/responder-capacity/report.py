"""Generate descriptive Markdown exclusively from validated public full-run receipts."""
# ruff: noqa: E501, RUF001 -- generated Markdown prose and wide table rows

import argparse
import statistics
from collections import defaultdict
from pathlib import Path

from design import LEVELS, MODES, SIZES
from replay import replay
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
    rows = replay(data, iter(data["trials"]))
    grouped = defaultdict(list)
    for r in rows:
        grouped[r["source"], r["accessible"], r["concurrency"], r["arm"]].append(r)
    lines = [
        "# Responder-capacity results",
        "",
        f"{len(rows):,} measured cells, {sum(r['admitted'] for r in rows):,} admitted GETs, "
        f"{sum(r['valid'] for r in rows):,} typed-valid replies; {sum(r['timeouts'] for r in rows):,} timeouts, "
        f"{sum(r['snmp_errors'] + r['invalid'] + r['other_errors'] for r in rows):,} other unsuccessful replies/calls. Warmups and boundary probes excluded.",
        "",
        "T is the Trishul public responder; P is the PySNMP engine GET responder. Both get the same single-core poller, key-selection rule, offer concurrency and five-second admission window. Each number below is the median of four complete cells (two per placement); p95 is the median of four *within-cell* nearest-rank p95 latencies, not a pooled percentile. The T/P interval is the range of the four matched adjacent valid-request-rate ratios. Absolute rates and their ratios are local to this closed loop.",
        "",
        "| Source | Accessible | In flight | T valid req/s | P valid req/s | Matched T/P range | T p95 ms | P p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    control = []
    for m in MODES:
        for n in SIZES:
            for c in LEVELS:
                t = sorted(grouped[m, n, c, "T"], key=lambda z: (z["place"], z["block"]))
                q = sorted(grouped[m, n, c, "P"], key=lambda z: (z["place"], z["block"]))
                ratios = [
                    x["valid_req_per_s"] / y["valid_req_per_s"] for x, y in zip(t, q, strict=True)
                ]
                for armcells in (t, q):
                    for i in (0, 2):
                        v = [r["valid_req_per_s"] for r in armcells[i : i + 2]]
                        control.append(max(v) / min(v))
                lines.append(
                    f"| {m} | {n:,} | {c} | {fmt([x['valid_req_per_s'] for x in t])} | {fmt([x['valid_req_per_s'] for x in q])} | {min(ratios):.2f}–{max(ratios):.2f} | {fmt([x['valid_latency_p95_ns'] / 1e6 for x in t], 3)} | {fmt([x['valid_latency_p95_ns'] / 1e6 for x in q], 3)} |"
                )
    lines += [
        "",
        "## Startup and memory",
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
        f"Repeated same-build/same-placement rates differed by a median factor of {statistics.median(control):.3f}× and up to {max(control):.3f}× (larger/smaller). Guest per-CPU steal ranged {min(steals):.1f}–{max(steals):.1f}% across cells. Only 1, 8 and 32 in-flight requests were tested. A flat response between two points is not a proven saturation knee or device capacity: the common poller/validation, responder, datagram path and host scheduler all contribute.",
        "",
        "See [summary.csv](summary.csv) for all observations, including keys actually touched, drain, errors, CPU and RSS, and [README.md](README.md) for the fixture/workload and private-vs-public evidence boundary.",
    ]
    with Path(a.output).open("x") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
