"""Generate exact native codec tables from frozen offline evidence."""

import argparse
import json
from statistics import median

from replay import summary, validate
from spec import CASES, HERE, base


def tab(h, body):
    return "\n".join(
        [
            "| " + " | ".join(h) + " |",
            "|" + "|".join(["---"] * len(h)) + "|",
            *["| " + " | ".join(map(str, r)) + " |" for r in body],
        ]
    )


def render(d):
    c = validate(d)
    o = [
        f"{c['workers']} fresh workers; {c['encode_messages']:,} timed native encodes, {c['decode_messages']:,} timed native decodes; {c['timed_batches']:,} timed batches, {c['warm_messages']:,} verified warmup messages excluded. Every encode matched the fixed wire bytes; every decode native result matched the typed semantic oracle. Collection {d['begin']} – {d['end']} UTC.",
        "All cells are placement 1 / placement 2. Native batch elapsed or CPU time divided by the number of operations, in microseconds/message. P95 is a normalized **batch** p95, not individual-message latency. Ratios use paired worker medians, above 1 means T took less time.",
    ]
    rr = {
        (x["placement"], x["case"], x["op"], x["metric"], x["stat"], x["arm"]): x
        for x in summary(d)
    }

    def cell(n, op, m, stat, a, which="ns_per_message"):
        v = [rr[p, n, op, m, stat, a][which] for p in (1, 2)]
        return " / ".join(f"{x / 1e3:.3f}" if which == "ns_per_message" else f"{x:.2f}" for x in v)

    for op in ("encode", "decode"):
        o.append("### Native " + op)
        rows = []
        for n in CASES:
            rows.append(
                [
                    n,
                    cell(n, op, "wall", "p50", "T"),
                    cell(n, op, "wall", "p50", "P"),
                    cell(n, op, "wall", "p95", "T"),
                    cell(n, op, "wall", "p95", "P"),
                    cell(n, op, "cpu", "p50", "T"),
                    cell(n, op, "cpu", "p50", "P"),
                    cell(n, op, "wall", "p50", "P", "paired_over_T"),
                    " / ".join(
                        f"{rr[p, n, op, 'wall', 'p50', 'P']['slower']}/{rr[p, n, op, 'wall', 'p50', 'P']['pairs']}"
                        for p in (1, 2)
                    ),
                ]
            )
        o.append(
            tab(
                [
                    "Vector",
                    "T wall p50",
                    "P wall p50",
                    "T wall p95",
                    "P wall p95",
                    "T CPU p50",
                    "P CPU p50",
                    "P/T p50",
                    "P slower",
                ],
                rows,
            )
        )
        o.append(
            tab(
                ["Vector", "T/T same-build max", "P/P same-build max", "T CPU p95", "P CPU p95"],
                [
                    [
                        n,
                        cell(n, op, "wall", "p50", "T", "same_build_max"),
                        cell(n, op, "wall", "p50", "P", "same_build_max"),
                        cell(n, op, "cpu", "p95", "T"),
                        cell(n, op, "cpu", "p95", "P"),
                    ]
                    for n in CASES
                ],
            )
        )
    rows = []
    for a in "TP":
        cs = []
        for p in d["placements"]:
            ws = [w for b in p["blocks"] for w in b["workers"] if w["arm"] == a]
            cs.append(
                [
                    median(w["initial"]["usage"][1] / 1024 for w in ws),
                    median(w["result"]["setup_usage"][1] / 1024 for w in ws),
                    median(w["result"]["usage"][1] / 1024 for w in ws),
                    median(w["result"]["usage"][0] / 1e6 for w in ws),
                ]
            )
        rows.append([a, *[" / ".join(f"{v:.2f}" for v in x) for x in zip(*cs)]])
    o.append(
        "Process high-water RSS at baseline, post-native API import and completed workload, MiB. CPU s includes harness, warmup and output verification, not just native calls."
    )
    o.append(tab(["Arm", "Baseline RSS", "API-setup RSS", "Active RSS", "Process CPU s"], rows))
    for i, p in enumerate(d["placements"], 1):
        w = [w for b in p["blocks"] for w in b["workers"]]
        steal = [100 * x["ticks"][1] / x["ticks"][0] for x in w]
        o.append(
            f"Placement {i}: client CPU {p['cpu']}, per-worker guest steal {min(steal):.1f}–{max(steal):.1f}%."
        )
    return "\n\n".join(o)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    text = render(json.loads((HERE / "results.json").read_bytes()))
    if a.check:
        report = (HERE / "README.md").read_text()
        base.need(
            report.split("<!-- tables:start -->\n")[1].split("\n<!-- tables:end -->")[0] == text,
            "report table mismatch",
        )
        print("Native codec report matches replay")
    else:
        print(text)
