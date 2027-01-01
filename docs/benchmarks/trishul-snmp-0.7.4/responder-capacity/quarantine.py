"""Post-hoc diagnostic for ONE immutable failed full study. This is not a passing replay.

All original gates remain, except we record the *specific* failing observation as
a rejection, so the other trials can be checked. No raw measurement is adjusted.
"""

import argparse
import csv
import json
from pathlib import Path

from archive import replay_stream
from compact import cell_stats, file_hash, projection
from design import LEVELS, MODES, SCHEDULE, SECONDS, SIZES, manifest, value
from run import HERE, files
from support import ResourceSeries, check_common_resources, guard, header_check, p, provenance

ARCHIVE_SHA = "8b83fad116653b665a7c929ae11fca5ea0520b4a7c7480ea96408b4948ca6bc3"
REJECT = 27
PARTNER = 33


def audit(data, trials):  # noqa: C901 - explicit historical quarantine and original gates
    mode = data["mode"]
    p.need(
        data["revision"] == 1 and mode == "full" and data["profile"] == "responder-capacity",
        "header",
    )
    p.need(
        data["files"] == provenance(files())
        and json.loads((HERE / "manifest.json").read_bytes()) == manifest(),
        "code stamp",
    )
    check_common_resources(data)
    cpus = data["cpus"]
    p.need(len(set(cpus)) == len(cpus) == 3 and data["negative_cap"] == "ENOMEM", "resources")
    for a in ("guard", "guard_end"):
        guard(data[a], cpus[2])
    schedule = [["TP"]] if mode == "smoke" else SCHEDULE
    rows = []
    it = iter(trials)
    tid = 0
    rejected = []
    for place, blocks in enumerate(schedule):
        client_cpu, serv_cpu = cpus[:2] if place == 0 else cpus[1::-1]
        for block, seq in enumerate(blocks):
            for pos, arm in enumerate(seq):
                combos = [(m, n) for m in MODES for n in SIZES]
                for source, n in reversed(combos) if block else combos:
                    trial = next(it)
                    tid += 1
                    p.need(
                        [trial[k] for k in ("place", "block", "position", "arm", "source", "size")]
                        == [place, block, pos, arm, source, n],
                        "trial identity",
                    )
                    header_check(trial["server"]["header"], serv_cpu, arm)
                    header_check(trial["client"]["header"], client_cpu, "T")
                    p.need(
                        trial["client"]["boundary_probes"] == [[1, value(0)], [n, value(n - 1)]],
                        "boundary GET proof",
                    )
                    for o, cpu in (
                        (trial["server"], serv_cpu),
                        (trial["server_end"], serv_cpu),
                        (trial["client_end"], client_cpu),
                    ):
                        guard(o["guard"], cpu)
                    p.need(
                        len(trial["cases"]) == len(LEVELS)
                        and all(x > 0 for x in trial["server"]["setup_ns"]),
                        "case count/setup",
                    )
                    srv, cli = ResourceSeries(), ResourceSeries()
                    for peer, series in (("server", srv), ("client", cli)):
                        series.observe(trial[peer]["header"], "memory_kib")
                        series.observe(trial[peer], "ready_kib")
                    for c, cell in zip(
                        reversed(LEVELS) if block else LEVELS, trial["cases"], strict=True
                    ):
                        p.need(c == cell["concurrency"], "concurrency")
                        for k, cpu in (
                            ("before", serv_cpu),
                            ("after", serv_cpu),
                            ("sample", client_cpu),
                            ("warm", client_cpu),
                        ):
                            guard(cell[k]["guard"], cpu)
                        srv.observe(cell["before"])
                        srv.observe(cell["after"])
                        cli.observe(cell["warm"])
                        cli.observe(cell["sample"])
                        warm = cell_stats(cell["warm"], n, c, 0, 2)[0]
                        p.need(warm["V"] == 2 * c, "warm-up incomplete")
                        counts, p50, p95, span, cpu, last, distinct = cell_stats(
                            cell["sample"], n, c, SECONDS, 2 if mode == "smoke" else 0
                        )
                        p.need(all(0 <= steal <= total for total, steal in cell["ticks"]), "ticks")
                        rows.append(
                            dict(
                                trial=tid,
                                resource_status="REJECTED" if tid == REJECT else "accepted",
                                comparison_status=(
                                    "excluded: resource rejection"
                                    if tid == REJECT
                                    else "excluded: matched counterpart"
                                    if tid == PARTNER
                                    else "eligible"
                                ),
                                place=place,
                                block=block,
                                position=pos,
                                arm=arm,
                                source=source,
                                accessible=n,
                                concurrency=c,
                                admitted=sum(counts.values()),
                                valid=counts["V"],
                                timeouts=counts["T"],
                                other_errors=counts["E"],
                                distinct_offered_oids=distinct,
                                snmp_errors=counts["S"],
                                invalid=counts["B"],
                                wall_ns=span,
                                poller_cpu_ns=cpu,
                                drain_ns=max(last - SECONDS * 10**9, 0) if mode == "full" else 0,
                                valid_req_per_s=counts["V"] * 1e9 / span,
                                valid_latency_p50_ns=p50,
                                valid_latency_p95_ns=p95,
                                server_setup_ns=trial["server"]["setup_ns"][0],
                                server_setup_cpu_ns=trial["server"]["setup_ns"][1],
                                server_ready_rss_kib=trial["server"]["ready_kib"]["VmRSS"],
                                server_end_rss_kib=cell["after"]["kib"]["VmRSS"],
                                server_hwm_kib=cell["after"]["kib"]["VmHWM"],
                                poller_hwm_kib=cell["sample"]["kib"]["VmHWM"],
                                server_cpu_us=cell["after"]["usage"][0]
                                - cell["before"]["usage"][0],
                                poller_ticks=cell["ticks"][0][0],
                                poller_steal_ticks=cell["ticks"][0][1],
                                server_ticks=cell["ticks"][1][0],
                                server_steal_ticks=cell["ticks"][1][1],
                            )
                        )
                    srv.observe(trial["server_end"])
                    if tid == REJECT:
                        last = trial["cases"][-1]["sample"]
                        end = trial["client_end"]
                        p.need(
                            (place, block, pos, arm, source, n)
                            == (1, 0, 0, "P", "preloaded", 65536)
                            and trial["cases"][-1]["concurrency"] == 32,
                            "rejection identity",
                        )
                        p.need(
                            last["kib"] == {"VmHWM": 25232, "VmRSS": 25232, "VmSize": 120756}
                            and last["usage"] == [4070518, 28800]
                            and end["kib"] == {"VmHWM": 25188, "VmRSS": 25136, "VmSize": 120652}
                            and end["usage"] == [4075813, 28800],
                            "unexpected rejection state",
                        )
                        # End snapshot itself still has to pass the original absolute
                        # bounds. Preserve both original values; never clamp/repair them.
                        ResourceSeries().observe(end)
                        p.need(
                            cli.last == (25232, 4070518, 28800)
                            and end["usage"][0] >= cli.last[1]
                            and end["usage"][1] >= cli.last[2],
                            "unexpected other cumulative gate",
                        )
                        try:
                            cli.observe(end)
                        except ValueError as ex:
                            p.need(
                                str(ex) == "nonmonotone per-process HWM/CPU/peak", "wrong rejection"
                            )
                            rejected.append(tid)
                        else:
                            raise ValueError("original rejection disappeared")
                    else:
                        cli.observe(trial["client_end"])
    p.need(next(it, None) is None, "extra trial")
    p.need(tid == 48 and rejected == [27] and len(rows) == 144, "not the original failed schedule")
    p.need(
        sum(r["comparison_status"] == "eligible" for r in rows) == 138
        and sum(r["resource_status"] == "accepted" for r in rows) == 141,
        "quarantine mismatch",
    )
    # Counts, raw clocks, and resources remain visible; no comparable rate or
    # percentile is assigned to either half of the dropped pair.
    for row in rows:
        if row["comparison_status"] != "eligible":
            for field in ("valid_req_per_s", "valid_latency_p50_ns", "valid_latency_p95_ns"):
                row[field] = None
    return rows


def verify_strict_rejection(obj):
    from replay import replay

    try:
        replay(obj, iter(obj["trials"]))
    except ValueError as ex:
        p.need(str(ex) == "nonmonotone per-process HWM/CPU/peak", "different strict failure")
    else:
        raise ValueError("full study unexpectedly passed")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("input")
    args.add_argument("--public")
    args.add_argument("--csv")
    a = args.parse_args()
    if a.input.endswith(".gz"):
        p.need(file_hash(a.input) == ARCHIVE_SHA, "private original archive identity")
        rows = replay_stream(a.input, audit)
        obj = replay_stream(a.input, projection)
        obj["private_archive_sha256"] = ARCHIVE_SHA
        obj["study_status"] = "STRICT FULL REPLAY FAILED; post-hoc quarantined diagnostic only"
        p.need(rows == audit(obj, iter(obj["trials"])), "private/compact audit mismatch")
        verify_strict_rejection(obj)
        if a.public:
            with Path(a.public).open("x") as f:
                json.dump(obj, f, sort_keys=True, indent=1)
                f.write("\n")
    else:
        obj = json.loads(Path(a.input).read_bytes())
        p.need(
            obj["private_archive_sha256"] == ARCHIVE_SHA
            and obj["representation"] == "compact-public-v1"
            and obj["study_status"]
            == "STRICT FULL REPLAY FAILED; post-hoc quarantined diagnostic only",
            "archive provenance",
        )
        verify_strict_rejection(obj)
        rows = audit(obj, iter(obj["trials"]))
    if a.csv:
        with Path(a.csv).open("x", newline="") as f:
            out = csv.DictWriter(f, fieldnames=rows[0])
            out.writeheader()
            out.writerows(rows)
    print(
        "STRICT FAIL preserved; 144 cells, 141 resource-valid, 138 comparison-eligible; "
        f"{sum(x['valid'] for x in rows):,} typed-valid calls in all attempted cells."
    )


if __name__ == "__main__":
    main()
