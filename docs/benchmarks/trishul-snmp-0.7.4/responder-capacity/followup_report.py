"""Generate the separate, strict 65,536-leaf follow-up report."""

# ruff: noqa: E501, RUF001 -- Markdown table/prose output
import argparse
from pathlib import Path

from followup_replay import replay
from support import load_raw, p


def main():
    pa = argparse.ArgumentParser(description=__doc__)
    pa.add_argument("input")
    pa.add_argument("--output", required=True)
    a = pa.parse_args()
    obj = load_raw(a.input)
    p.need(obj["mode"] == "full", "not full follow-up")
    r = replay(obj, iter(obj["trials"]))
    lines = [
        "# Separate follow-up: preloaded 65,536-leaf responders",
        "",
        f"Strict replay passed for this follow-up only: {len(r)} cells, {sum(x['valid'] for x in r):,} validated requests out of {sum(x['admitted'] for x in r):,} admitted. Zero timeouts, SNMP errors, other call failures or mistyped replies. The [original full schedule](RESULTS.md) still failed its resource proof; none of its cells is replaced by these results.",
        "",
        "Four freshly launched responder/poller pairs on the original swapped placement only (poller guest CPU 1, responder 0). Fixed T poller. The first pair of arm passes ran P then T at ascending concurrency, the second T then P at descending concurrency. Each cell has a new 5 s admission window plus complete drain. Both repeats are printed rather than masking drift in a pooled median.",
        "",
        "| Block | In flight | T valid req/s | P valid req/s | T p95 ms | P p95 ms |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for block in (0, 1):
        for c in [1, 8, 32] if block == 0 else [32, 8, 1]:
            t, q = [
                next(
                    x
                    for x in r
                    if x["block"] == block and x["concurrency"] == c and x["arm"] == arm
                )
                for arm in ("T", "P")
            ]
            lines.append(
                f"| {block + 1} | {c} | {t['valid_req_per_s']:,.1f} | {q['valid_req_per_s']:,.1f} | {t['valid_latency_p95_ns'] / 1e6:.3f} | {q['valid_latency_p95_ns'] / 1e6:.3f} |"
            )
    steal = [
        100 * x[f"{role}_steal_ticks"] / x[f"{role}_ticks"]
        for x in r
        for role in ("poller", "server")
        if x[f"{role}_ticks"]
    ]
    lines += [
        "",
        f"Same-host guest CPU steal ranged {min(steal):.1f}–{max(steal):.1f}% across these cells. Only this table size, mode, guest placement and local poller are represented. Two blocks do not establish general throughput, a maximum-capacity knee or a tail distribution across environments.",
        "",
        "[Follow-up manifest](followup-manifest.json) · [Raw aggregate](followup.json) · [Per-cell CSV](followup.csv).",
    ]
    with Path(a.output).open("x") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
