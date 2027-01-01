"""Strict follow-up-only replay. Does not accept or alter the original study."""

import argparse
import csv
import json
import sys
from pathlib import Path

from archive import replay_stream
from compact import cell_stats, file_hash, projection
from design import LEVELS, SECONDS, value
from followup_design import manifest
from followup_run import HERE, files
from support import ResourceSeries, check_common_resources, guard, header_check, p, provenance


def replay(data, trials):
    mode = data["mode"]
    p.need(
        data["revision"] == 1
        and mode in ("smoke", "full")
        and data["profile"] == "responder-capacity-followup",
        "header",
    )
    p.need(
        data["files"] == provenance(files())
        and json.loads((HERE / "followup-manifest.json").read_bytes()) == manifest(),
        "code stamp",
    )
    check_common_resources(data)
    cpus = data["cpus"]
    p.need(len(set(cpus)) == len(cpus) == 3 and data["negative_cap"] == "ENOMEM", "resources")
    for a in ("guard", "guard_end"):
        guard(data[a], cpus[2])
    p.need(cpus == [0, 1, 2], "unexpected guest placements")
    schedule = [[], ["PT"]] if mode == "smoke" else [[], ["PT", "TP"]]
    rows = []
    it = iter(trials)
    for place, blocks in enumerate(schedule):
        client_cpu, serv_cpu = cpus[:2] if place == 0 else cpus[1::-1]
        for block, seq in enumerate(blocks):
            for pos, arm in enumerate(seq):
                combos = [("preloaded", 65536)]
                for source, n in reversed(combos) if block else combos:
                    trial = next(it)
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
                    cli.observe(trial["client_end"])
    p.need(next(it, None) is None, "extra trial")
    return rows


def main():
    pa = argparse.ArgumentParser(description=__doc__)
    pa.add_argument("input")
    pa.add_argument("--csv")
    pa.add_argument(
        "--public", help="write compact readable JSON after exact private raw validation"
    )
    args = pa.parse_args()
    if str(args.input).endswith(".gz"):
        rows = replay_stream(args.input, replay)
        if args.public:
            obj = replay_stream(args.input, projection)
            obj["private_archive_sha256"] = file_hash(args.input)
            p.need(
                rows == replay(obj, iter(obj["trials"])),
                "compact summary differs from private replay",
            )
            with Path(args.public).open("x") as f:
                json.dump(obj, f, sort_keys=True, indent=1)
                f.write("\n")
    else:
        p.need(not args.public, "input already public")
        obj = json.loads(Path(args.input).read_bytes())
        p.need(obj["representation"] == "compact-public-v1", "bad public format")
        rows = replay(obj, iter(obj["trials"]))
    if args.csv:
        with Path(args.csv).open("x", newline="") as f:
            wr = csv.DictWriter(f, fieldnames=rows[0])
            wr.writeheader()
            wr.writerows(rows)
    print(
        f"{len(rows)} validated cells; {sum(x['valid'] for x in rows)} valid replies",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
