"""Generate exact startup and MIB diagnostic report tables from offline evidence."""

import argparse
import json
from statistics import median

from replay import startup_rows, successful, validate
from spec import HERE, PHASES, base


def table(h, body):
    return "\n".join(
        [
            "| " + " | ".join(h) + " |",
            "|" + "|".join(["---"] * len(h)) + "|",
            *["| " + " | ".join(map(str, r)) + " |" for r in body],
        ]
    )


def render(s, m):
    sc = validate(s)
    mc = validate(m)
    out = [
        f"Startup: {sc['workers']} fresh short processes, {sc['startup_phases']} timed phases, {s['begin']} to {s['end']} UTC. "
        f"MIB: {mc['workers']} independent fresh processes, {mc['steady_timed_resolutions']:,} hot verified symbolic lookups, "
        f"{mc['census_probes']} separate instrumented heartbeat probes, {m['begin']} to {m['end']} UTC.",
        "### Fresh startup wall time",
        "Cells show placement 1 / placement 2; milliseconds. p50 and nearest-rank p95 are across independent comparison processes, not repeated calls in one warm process. The ready row does different API work (Trishul opens a UDP client; PySNMP creates its first numeric target while its dispatcher can still configure transport lazily). No packets are sent. Do not treat this row or the API-root import as equivalent feature work.",
    ]
    rr = {(v["placement"], v["arm"], v["phase"], v["metric"]): v for v in startup_rows(s)}

    def sv(a, n, m, k):
        return " / ".join(f"{rr[i, a, n, m][k] / 1e6:.3f}" for i in (1, 2))

    ns = ("launch", *PHASES, "import_construct_total")
    out.append(
        table(
            ["Phase", "T p50", "D p50", "E p50", "T p95", "D p95", "E p95"],
            [
                [
                    n,
                    *[sv(a, n, "wall", "median_ns") for a in "TDE"],
                    *[sv(a, n, "wall", "p95_ns") for a in "TDE"],
                ]
                for n in ns
            ],
        )
    )
    out.append("### Startup process CPU and high-water RSS")
    out.append(
        table(
            ["Phase", "T CPU p50", "D CPU p50", "E CPU p50", "T CPU p95", "D CPU p95", "E CPU p95"],
            [
                [
                    n,
                    *[sv(a, n, "cpu", "median_ns") for a in "TDE"],
                    *[sv(a, n, "cpu", "p95_ns") for a in "TDE"],
                ]
                for n in ns[1:]
            ],
        )
    )
    rows = []
    for n in ("baseline", *PHASES):
        vals = []
        for a in "TDE":
            fields = []
            for p in s["placements"]:
                w = [
                    w
                    for b in p["blocks"]
                    if len(set(b["order"])) == 3
                    for w in b["workers"]
                    if w["arm"] == a
                ]
                v = [
                    (x["initial"]["usage"][1] if n == "baseline" else x["result"][n]["after"][1])
                    / 1024
                    for x in w
                ]
                fields.append(f"{median(v):.2f}")
            vals.append(" / ".join(fields))
        rows.append([n, *vals])
    out.append(
        "Independent worker median high-water RSS (MiB), no claimed additive per-phase allocation."
    )
    out.append(table(["Boundary", "T RSS", "D RSS", "E RSS"], rows))
    out.append(
        table(
            ["Phase", "T same-build wall max", "D same-build wall max", "E same-build wall max"],
            [
                [
                    n,
                    *[
                        " / ".join(f"{rr[i, a, n, 'wall']['same_build_max']:.2f}" for i in (1, 2))
                        for a in "TDE"
                    ],
                ]
                for n in ns
            ],
        )
    )
    out.extend(
        [
            "### Symbolic MIB phase diagnostics",
            "Each cell gives placement 1 / 2. Times in ms for single cold/preload stages and median per-message normalized hot batches. "
            "Single-observation stages also show independent-process ranges, not invented per-worker cold-tail percentiles. "
            "Logical scalar OIDs match, but compiled JSON vs executable PySNMP modules, sidecar/support-module loading, symbol/view construction and namespace setup differ. These rows are diagnostic measurements, **not matched speedup ratios**.",
        ]
    )
    rows = []
    for n in (
        "setup",
        "first",
        "steady",
        "preload_setup",
        "preload",
        "preloaded_first",
        "preloaded_steady",
    ):
        vals = []
        for a in "TP":
            for metric, j in (("wall", 0), ("cpu", 1)):
                fields = []
                for p in m["placements"]:
                    w = [
                        w
                        for b in p["blocks"]
                        if len(set(b["order"])) == 2
                        for w in b["workers"]
                        if w["arm"] == a
                    ]
                    r = [x["result"]["uninst"][n] for x in w]
                    if n in ("steady", "preloaded_steady"):
                        v = [median(q[j] for q in x["samples"]) / x["count"] / 1e6 for x in r]
                        tails = [
                            base.q95([q[j] for q in x["samples"]]) / x["count"] / 1e6 for x in r
                        ]
                        fields.append(f"{median(v):.5f} (p95 {median(tails):.5f})")
                    else:
                        v = [x["ns"][j] / 1e6 for x in r]
                        fields.append(f"{median(v):.3f} [{min(v):.3f}–{max(v):.3f}]")
                vals.append(" / ".join(fields))
        rows.append([n, *vals])
    out.append(table(["Phase", "T wall", "T CPU", "P wall", "P CPU"], rows))
    out.append("### Independent heartbeat and successful-read census")
    out.append(
        "These separately instrumented probes run in a warm interpreter with **fresh MIB catalog instances** where stated. "
        "A 1 ms scheduled heartbeat measures lateness while the operation runs; no callback due during a very short interval is reported as N/A, not zero lag. "
        "Positive control blocks the loop with a deliberate 25 ms sleep; negative control awaits a 25 ms async sleep. "
        "Worker-thread lookup is awaited with no concurrent use of that catalog. Read counts refer only to the documented instrumented scope."
    )
    rows = []
    for a in "TP":
        for n in (
            "positive_control",
            "negative_control",
            "cold_sync",
            "preload",
            "preloaded_lookup",
            "cold_thread",
        ):
            fields = []
            for p in m["placements"]:
                w = [
                    w
                    for b in p["blocks"]
                    if len(set(b["order"])) == 2
                    for w in b["workers"]
                    if w["arm"] == a
                ]
                rr = [x["result"]["census"][n] for x in w]
                lateness = [q["max_late_ns"] / 1e6 for q in rr if q["max_late_ns"] is not None]

                def rng(xs):
                    return f"{min(xs)}–{max(xs)}"

                fields.append(
                    f"{median(lateness):.3f} ({len(lateness)}/{len(rr)} probes)"
                    if lateness
                    else "N/A"
                )
                fields.append(rng([successful(q["io"], "loop") for q in rr]))
                fields.append(rng([successful(q["io"], "worker") for q in rr]))
            rows.append([a, n, *fields])
    out.append(
        table(
            [
                "Arm",
                "Probe",
                "P1 lag med ms",
                "P1 loop reads",
                "P1 worker reads",
                "P2 lag med ms",
                "P2 loop reads",
                "P2 worker reads",
            ],
            rows,
        )
    )
    rows = []
    for a in "TP":
        vals = []
        for p in m["placements"]:
            w = [
                w
                for b in p["blocks"]
                if len(set(b["order"])) == 2
                for w in b["workers"]
                if w["arm"] == a
            ]
            vals.append(
                [
                    median(x["initial"]["usage"][1] / 1024 for x in w),
                    median(x["result"]["uninst"]["first"]["after"][1] / 1024 for x in w),
                    median(x["result"]["uninst"]["preload"]["after"][1] / 1024 for x in w),
                    median(x["result"]["usage"][1] / 1024 for x in w),
                ]
            )
        rows.append([a, *[" / ".join(f"{v:.2f}" for v in x) for x in zip(*vals)]])
    out.append(
        table(
            ["Arm", "Initial peak RSS MiB", "After cold first", "After preload", "After census"],
            rows,
        )
    )
    for d in (s, m):
        for i, p in enumerate(d["placements"], 1):
            w = [w for b in p["blocks"] for w in b["workers"]]
            steal = [100 * x["ticks"][1] / x["ticks"][0] for x in w]
            out.append(
                f"{d['profile']}, placement {i}, client CPU {p['cpu']}: guest steal {min(steal):.1f}–{max(steal):.1f}%."
            )
    return "\n\n".join(out)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    text = render(*(json.loads((HERE / f"{n}.json").read_bytes()) for n in ("startup", "mib")))
    if a.check:
        doc = (HERE / "README.md").read_text()
        base.need(
            doc.split("<!-- tables:start -->\n")[1].split("\n<!-- tables:end -->")[0] == text,
            "report table mismatch",
        )
        print("Startup/MIB report matches offline evidence")
    else:
        print(text)
