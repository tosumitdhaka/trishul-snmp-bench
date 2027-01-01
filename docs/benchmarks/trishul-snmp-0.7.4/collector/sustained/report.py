"""Generate the descriptive 180s matched-pair report from validated evidence."""

# ruff: noqa: E501, RUF001 - generated Markdown tables
import argparse
import json
from pathlib import Path

import sustain


def render(evidence):
    rows = sustain.rows(evidence)
    c = evidence["configuration"]
    if (c["seconds"], c["order"], c["placements"]) != (180, "TE", ["TE"]):
        raise ValueError("the recorded 180s T→E matched pair is required")
    matrix = evidence["matrix"]
    whole = {r["arm"]: r for r in rows if r["scope"] == "whole"}
    lines = [
        "# One 180-second mixed pair (descriptive)",
        "",
        f"One predeclared T→E comparison; {matrix['begin']} to {matrix['end']}.",
        "Each worker opened once and completed a one-second mixed warm-up before one uninterrupted measured 180-second window. One distinct CPU per worker, fixed independent fixture and controller, each ≤1 GiB address space. Both used the same CPU placement; there was no swapped or same-build control in this separate run. The four-trap-per-second workload is intentionally moderate.",
        "",
        "## Full measured window",
        "",
        "| Measure | T | E |",
        "|---|---:|---:|",
    ]
    metrics = (
        ("GETs scheduled", "poll_scheduled", 0),
        ("Peer GETs received/replied", "poll_wire", 0),
        ("Typed successful public GETs", "poll_eventually_completed", 0),
        ("Completed within clock window", "poll_actual_completions_in_bucket", 0),
        ("Completion deadline misses", "completion_deadline_misses", 0),
        ("Dispatch slot misses", "dispatch_slot_misses", 0),
        ("Traps scheduled", "trap_scheduled", 0),
        ("Traps sent", "trap_sent", 0),
        ("Typed public traps delivered", "trap_eventually_delivered", 0),
        ("Traps delivered within clock window", "trap_actual_receipts_in_bucket", 0),
        ("Traps missing", "trap_missing", 0),
        ("Duplicate traps", "trap_duplicates", 0),
        ("Out-of-order traps", "trap_reorders", 0),
        ("T public drop counter", "whole_t_drop_counter", 0),
        ("T UDP queue drops", "whole_t_udp_queue_drops", 0),
        ("Poll wall p50 (µs)", "poll_wall_p50_us", 1),
        ("Poll wall p95 (µs)", "poll_wall_p95_us", 1),
        ("Poll process CPU p50 (µs)", "poll_process_cpu_p50_us", 1),
        ("Poll process CPU p95 (µs)", "poll_process_cpu_p95_us", 1),
        ("Poll dispatch lateness p95 (µs)", "poll_dispatch_late_p95_us", 1),
        ("Trap delivery p50 (µs)", "trap_delivery_p50_us", 1),
        ("Trap delivery p95 (µs)", "trap_delivery_p95_us", 1),
        ("Trap offer lateness p95 (µs)", "trap_offer_late_p95_us", 1),
        ("Trap delivery windows intersecting a poll", "overlap_count", 0),
        ("Observed elapsed (ms)", "whole_elapsed_ms", 1),
        ("Whole process CPU (ms)", "whole_process_cpu_ms", 1),
        ("Current RSS start (KiB)", "rss_start_kib", 0),
        ("Current RSS end (KiB)", "rss_end_kib", 0),
        ("Sampled RSS maximum (KiB)", "rss_sample_max_kib", 0),
        ("Lifetime peak RSS (KiB)", "whole_lifetime_peak_kib", 0),
        ("RSS samples", "rss_samples", 0),
        ("Worker-core steal (%)", "whole_worker_steal_pct", 2),
        ("Peer-core steal (%)", "whole_peer_steal_pct", 2),
        ("Controller-core steal (%)", "whole_controller_steal_pct", 2),
    )

    def cell(v, d):
        return "N/A" if v is None else f"{v:,.{d}f}"

    for label, key, d in metrics:
        lines.append(f"| {label} | {cell(whole['T'][key], d)} | {cell(whole['E'][key], d)} |")
    lines.extend(
        [
            "",
            "E does not expose the T public drop counters; N/A is not zero. Exact typed public notification sequence and independent sent sequence are validated for both. Reported CPU is process CPU, including concurrent callbacks during public calls; not request-exclusive CPU. Percentiles are within each trial, not pooled across engines or placements.",
            "",
            "## One-minute scheduled cohorts",
            "",
            "Each interval groups work by its scheduled slots and preserves late completions. Actual completion/receipt clock-bucket counts and scheduling jitter are separate fields in the CSV.",
            "",
            "| Arm / window (s) | Typed GETs | Typed trap deliveries | Deadline misses | Poll p50 / p95 (µs) | Trap p50 / p95 (µs) | RSS start / end / max (KiB) |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for r in rows:
        if r["scope"] == "whole":
            continue
        poll = " / ".join(cell(r[f"poll_wall_p{p}_us"], 1) for p in (50, 95))
        trap = " / ".join(cell(r[f"trap_delivery_p{p}_us"], 1) for p in (50, 95))
        rss = " / ".join(cell(r[f"rss_{k}_kib"], 0) for k in ("start", "end", "sample_max"))
        lines.append(
            f"| {r['arm']} {r['start_s']}–{r['end_s']} | {r['poll_eventually_completed']} | {r['trap_eventually_delivered']} | {r['completion_deadline_misses']} | {poll} | {trap} | {rss} |"
        )
    lines.extend(
        [
            "",
            "## Every completed request that missed its next slot",
            "",
            "| Arm | GET sequence | Dispatch lateness (ms) | Public wall (ms) | Completion lateness (ms) |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    missed = 0
    period = sustain.MANIFEST["schedule"]["period_ns"]
    for w in matrix["runs"]:
        for i, begin, end, _cpu in w["phases"][1]["worker"]["polls"]:
            if end > i * period:
                missed += 1
                lines.append(
                    f"| {w['arm']} | {i} | {(begin - (i - 1) * period) / 1e6:.3f} | {(end - begin) / 1e6:.3f} | {(end - i * period) / 1e6:.3f} |"
                )
    if not missed:
        lines.append("| Neither | N/A | N/A | N/A | N/A |")
    lines.extend(
        [
            "",
            "No causal explanation for a rare deadline miss or tail outlier is inferred from this run. Both arms receive identical offered work; equal offered-rate completion is not evidence of equal or maximum throughput.",
            "",
            "## Limits",
            "",
            "One sequential pair is descriptive only. It does not independently measure order effects, run-to-run variation, a latency SLA, overload recovery, memory leaks, long-run steady state, or endurance. RSS includes input preallocation and retained observation buffers; current RSS samples and lifetime peak are measured separately. Do not fit a leak rate to these three minutes. There is no new isolated polling control; refer to the unchanged [short, swapped and controlled collector study](../RESULTS.md), including T's one missed deadline in that separate study. Do not pool those samples with this run.",
            "",
            "The [configurable method and smoke](README.md), [raw matrix](full-180-te.json), [per-trial and minute CSV](full-180-te.csv), and [checksums](evidence.sha256.json) support offline exact replay.",
        ]
    )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path)
    a = p.parse_args()
    print(render(json.loads(a.evidence.read_text())), end="")
