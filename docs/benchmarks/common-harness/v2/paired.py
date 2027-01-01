"""Block-matched, same-work ratios, plus adjacent same-build drift. No cross-topology ratios."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from bridge import need
from summary import report, spread


def conditions(slots):
    modes = defaultdict(set)
    for r in slots:
        if r["kind"] == "block":
            modes[r["arm"]].add(r["capture"])
    need(len(modes) == 2, "two locked participants required")
    (candidate,) = [
        arm for arm, values in modes.items() if values == {"immediate", "deferred", "native"}
    ]
    (base,) = [arm for arm, values in modes.items() if values == {"deferred"}]
    return {
        (candidate, "immediate"): "A",
        (candidate, "deferred"): "B",
        (candidate, "native"): "C",
        (base, "deferred"): "D",
    }


def calculate(summary):
    labels = conditions(summary["slots"])
    grouped = defaultdict(lambda: defaultdict(dict))
    cont = defaultdict(lambda: defaultdict(list))
    for r in summary["slots"]:
        need(r["status"] == "ok", "incomplete matched suite")
        if r["kind"] == "cold":
            continue
        key = (r["case"], r["placement"])
        label = labels[r["arm"], r["capture"]]
        if r["kind"] == "control":
            cont[key][r["block"]].append(r)
        else:
            b = grouped[key][r["block"]]
            need(label not in b, "duplicate condition")
            b[label] = r
    ans = []
    for (case, p), blocks in sorted(grouped.items()):
        need(
            len(blocks) == 4 and all(set(b) == set("ABCD") for b in blocks.values()),
            "missing matched block",
        )
        cc = cont[case, p]
        need(len(cc) == 2 and all(len(v) == 2 for v in cc.values()), "missing drift controls")

        def fixture_unit(r):
            return r["fixture_cpu_ns"] / r["completions"]

        funcs = {
            "wall_us_per_batch": lambda r: r["wall_us_per_batch"],
            "client_ns_per_completion": lambda r: r["client_ns_per_completion"],
            "fixture_ns_per_completion": fixture_unit,
        }
        metrics = {}
        for name, fn in funcs.items():
            control = [fn(c[1]) / fn(c[0]) for _, c in sorted(cc.items())]
            metrics[name] = {
                "controls_second_over_first": control,
                "max_control_sym": max(max(x, 1 / x) for x in control),
                "paired": {},
                "conditions": {i: spread([fn(b[i]) for b in blocks.values()]) for i in "ABCD"},
            }
            for hi, lo in (("B", "A"), ("C", "B"), ("B", "D")):
                ratios = [fn(b[hi]) / fn(b[lo]) for _, b in sorted(blocks.items())]
                metrics[name]["paired"][hi + "/" + lo] = {
                    "ratios": ratios,
                    **spread(ratios),
                    "below_one": sum(x < 1 for x in ratios),
                }
        role = {
            i: {
                "client_pct": spread([b[i]["client_cpu_pct"] for b in blocks.values()]),
                "fixture_pct": spread([b[i]["fixture_cpu_pct"] for b in blocks.values()]),
                "high_steal_groups": sum(b[i]["high_steal"] for b in blocks.values()),
                "short_groups": sum(b[i]["short_window"] for b in blocks.values()),
            }
            for i in "ABCD"
        }
        ans.append({"case": case, "placement": p, "metrics": metrics, "roles": role})
    return {
        "condition_labels": {
            label: (
                arm
                + " / "
                + ("Rust" if capture == "native" else "Python")
                + " "
                + ("deferred" if capture == "native" else capture)
            )
            for (arm, capture), label in labels.items()
        },
        "matched": ans,
    }


def csv_file(out, rows):
    with out.open("x", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for n in ("plan", "lock", "run", "new_results", "new_csv"):
        p.add_argument(n, type=Path)
    a = p.parse_args()
    summary = report(json.loads(a.plan.read_bytes()), json.loads(a.lock.read_bytes()), a.run)
    result = calculate(summary)
    with a.new_results.open("x") as f:
        json.dump(result, f, indent=1)
        f.write("\n")
    csv_file(a.new_csv, summary["slots"])
