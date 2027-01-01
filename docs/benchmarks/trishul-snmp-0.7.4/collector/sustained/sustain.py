"""Sustained mixed collector: use original hash-pinned code with a bounded schedule overlay."""

import argparse
import csv
import hashlib
import importlib
import itertools
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
MANIFEST = json.loads((HERE / "workload.json").read_text())


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def pack(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def own_files():
    return {n: digest((HERE / n).read_bytes()) for n in ("sustain.py", "workload.json")}


def configuration(seconds, order):
    sched = MANIFEST["schedule"]
    is_smoke = seconds == sched["smoke_seconds"]
    need(
        type(seconds) is int
        and (is_smoke or sched["full_seconds_min"] <= seconds <= sched["full_seconds_max"]),
        "duration must be 2s smoke or 180..300s continuous",
    )
    need(order in sched["orders"] and (not is_smoke or order != "swapped"), "unsupported order")
    return {
        "mode": "smoke" if is_smoke else "full",
        "seconds": seconds,
        "order": order,
        "placements": sched["orders"][order],
    }


@contextmanager
def stage(config):
    """Stage immutable harness bytes and overlay the manifest; never alter the repository."""
    need(config == configuration(config["seconds"], config["order"]), "invalid configuration")
    paths = list(sys.path)
    module_names = ("protocol", "common", "run", "replay")
    need(not any(n in sys.modules for n in module_names), "use dedicated adapter process")
    with tempfile.TemporaryDirectory(prefix="sustained-collector-") as t:
        root = Path(t) / "collector"
        root.mkdir()
        for name, sha in MANIFEST["source_files"].items():
            data = (SOURCE / name).read_bytes()
            need(digest(data) == sha, f"frozen source hash differs: {name}")
            if name != "workload.json":
                (root / name).write_bytes(data)
            else:
                m = json.loads(data)
        m["profile"] = MANIFEST["profile"]
        m["cases"] = [v for v in m["cases"] if v["id"] == "mixed"]
        d = {"seconds": config["seconds"], "placements": config["placements"]}
        m["schedule"].update(full=d, smoke=d, phase_orders=[["mixed"], ["mixed"]])
        (root / "workload.json").write_text(pack(m) + "\n")
        try:
            sys.path.insert(0, str(root))
            original = importlib.import_module("run")
            replay = importlib.import_module("replay")
            yield SimpleNamespace(original=original, replay=replay, workload=m)
        finally:
            sys.path[:] = paths
            for n in module_names:
                sys.modules.pop(n, None)


def verify(evidence, adapter):
    c = evidence["configuration"]
    need(c == configuration(c["seconds"], c["order"]), "configuration mismatch")
    need(
        evidence["schema"] == 1
        and evidence["contract"] == MANIFEST["contract"]
        and evidence["profile"] == MANIFEST["profile"]
        and evidence["adapter_files"] == own_files()
        and evidence["original_source_files"] == MANIFEST["source_files"]
        and evidence["effective_workload"] == adapter.workload,
        "sustained provenance",
    )
    d = evidence["matrix"]
    need(d["profile"] == c["mode"], "mode mismatch")
    adapter.replay.validate(d)
    for w in d["runs"]:
        need(
            len(w["phases"]) == 2
            and w["phases"][1]["seconds"] == c["seconds"]
            and w["phases"][1]["mode"] == "mixed",
            "not one continuous measured phase per worker",
        )
    return d


def execute(a):
    c = configuration(a.seconds, a.order)
    path = a.output.absolute()
    journal = path.with_suffix(".attempt.jsonl")
    need(not path.exists() and not journal.exists(), "refuse overwrite")
    with stage(c) as x, journal.open("x") as log:
        original = x.original
        available = sorted(os.sched_getaffinity(0))
        cores = list(map(int, a.cpus.split(",")))
        topology = [original.phys(k) for k in cores]
        need(
            len(cores) == len(set(cores)) == 3
            and set(cores) <= set(available)
            and (all(v is None for v in topology) or len({tuple(v or ()) for v in topology}) == 3),
            "need distinct allowed logical CPUs; avoid siblings where topology is exposed",
        )
        outer = {
            "schema": 1,
            "contract": MANIFEST["contract"],
            "profile": MANIFEST["profile"],
            "configuration": c,
            "adapter_files": own_files(),
            "original_source_files": MANIFEST["source_files"],
            "effective_workload": x.workload,
        }
        # This adapter is itself the controller: no auxiliary controller process. The
        # frozen run() pins/caps and externally verifies this process before child launch.
        log.write(pack(outer) + "\n")
        log.flush()
        args = SimpleNamespace(
            profile=c["mode"],
            trishul=a.trishul.absolute(),
            pysnmp=a.pysnmp.absolute(),
            wheels=a.wheels.absolute(),
        )
        try:
            outer["matrix"] = original.run(args, cores, len(available), log)
            verify(outer, x)
            with path.open("x") as f:
                f.write(pack(outer) + "\n")
        except BaseException as exc:
            log.write(pack({"aborted": type(exc).__name__, "utc": original.utc()}) + "\n")
            log.flush()
            raise


def stats(w, ph, begin, end, quant, sched, total=False):
    """Group requests by offered slot, plus actual completion/receipt clock buckets."""
    sec_ns = 1_000_000_000
    per = sched["period_ns"]
    per_sec = sec_ns // per
    burst = sched["burst_size"]
    lo, hi = begin * sec_ns, end * sec_ns
    x, y = ph["worker"], ph["peer"]
    polls = [v for v in x["polls"] if begin * per_sec < v[0] <= end * per_sec]
    offers = [v for v in y["sent"] if begin * burst < v[0] <= end * burst]
    receipts = [v for v in x["received"] if begin * burst < v[0] <= end * burst]
    starts = x["rss"][begin : end + 1]
    d = {
        "placement": w["placement"] + 1,
        "trial": w["index"] + 1,
        "arm": w["arm"],
        "scope": "whole" if total else "scheduled-minute",
        "start_s": begin,
        "end_s": end,
        "poll_scheduled": (end - begin) * per_sec,
        "poll_wire": sum(begin * per_sec < v[0] <= end * per_sec for v in y["polls"]),
        "poll_eventually_completed": len(polls),
        "poll_actual_completions_in_bucket": sum(lo <= v[2] < hi for v in x["polls"]),
        "poll_cohort_completed_after_bucket": sum(v[2] >= hi for v in polls),
        "completion_deadline_misses": sum(v[2] > v[0] * per for v in polls),
        "dispatch_slot_misses": sum(v[1] > v[0] * per for v in polls),
        "trap_scheduled": (end - begin) * burst,
        "trap_sent": len(offers),
        "trap_eventually_delivered": len(receipts),
        "trap_actual_receipts_in_bucket": sum(lo <= v[1] < hi for v in x["received"]),
        "trap_cohort_delivered_after_bucket": sum(v[1] >= hi for v in receipts),
        "trap_missing": len(
            set(range(begin * burst + 1, end * burst + 1)) - {v[0] for v in receipts}
        ),
        "trap_duplicates": len(receipts) - len({v[0] for v in receipts}),
        "trap_reorders": sum(a[0] > b[0] for a, b in itertools.pairwise(receipts)),
        "rss_start_kib": starts[0][1],
        "rss_end_kib": starts[-1][1],
        "rss_delta_kib": starts[-1][1] - starts[0][1],
        "rss_sample_max_kib": max(v[1] for v in starts),
        "rss_samples": len(starts),
        "rss_sample_late_max_us": max(v[0] - (begin + i) * sec_ns for i, v in enumerate(starts))
        / 1000,
        "whole_elapsed_ms": (x["window"][1] - x["window"][0]) / 1e6 if total else None,
        "whole_process_cpu_ms": x["window"][2] / 1e6 if total else None,
        "whole_lifetime_peak_kib": x["peak_rss_kib"] if total else None,
        "whole_worker_steal_pct": 100 * ph["ticks"][0][1] / ph["ticks"][0][0] if total else None,
        "whole_peer_steal_pct": 100 * ph["ticks"][1][1] / ph["ticks"][1][0] if total else None,
        "whole_controller_steal_pct": 100 * ph["ticks"][2][1] / ph["ticks"][2][0]
        if total
        else None,
        "whole_t_drop_counter": x["public_drops"][0] if total and w["arm"] == "T" else None,
        "whole_t_udp_queue_drops": x["public_drops"][1] if total and w["arm"] == "T" else None,
    }
    vals = {
        "poll_wall": [v[2] - v[1] for v in polls],
        "poll_process_cpu": [v[3] for v in polls],
        "poll_dispatch_late": [v[1] - (v[0] - 1) * per for v in polls],
        "trap_delivery": [b[1] - a[1] for a, b in zip(offers, receipts, strict=True)],
        "trap_offer_late": [
            v[1]
            - (((v[0] - 1) // burst) * sched["burst_period_slots"] + sched["burst_offset_slots"])
            * per
            for v in offers
        ],
    }
    d["overlap_count"] = sum(
        any(z[1] <= r[1] and q[1] <= z[2] for z in x["polls"])
        for q, r in zip(offers, receipts, strict=True)
    )
    for label, values in vals.items():
        for p in (50, 95):
            d[f"{label}_p{p}_us"] = quant(values, p) / 1000
    return d


def rows(evidence):
    c = evidence["configuration"]
    with stage(c) as x:
        m = verify(evidence, x)
        n = c["seconds"]
        sch = MANIFEST["schedule"]
        step = sch["report_block_seconds"]
        result = []
        for w in m["runs"]:
            ph = w["phases"][1]
            result.append(stats(w, ph, 0, n, x.replay.quant, sch, total=True))
            result.extend(
                stats(w, ph, lo, min(n, lo + step), x.replay.quant, sch) for lo in range(0, n, step)
            )
        return result


def cli():
    p = argparse.ArgumentParser(description=__doc__)
    cmd = p.add_subparsers(dest="command", required=True)
    go = cmd.add_parser("run", help="run a fresh bounded comparison")
    for key in ("trishul", "pysnmp", "wheels", "output"):
        go.add_argument("--" + key, type=Path, required=True)
    go.add_argument("--cpus", required=True, help="worker,peer,controller logical CPUs")
    go.add_argument("--seconds", type=int, required=True, help="2 smoke or 180..300 full")
    go.add_argument("--order", choices=["TE", "ET", "swapped"], required=True)
    replay = cmd.add_parser("replay", help="validate raw evidence and emit CSV")
    replay.add_argument("evidence", type=Path)
    replay.add_argument("--csv", type=Path)
    a = p.parse_args()
    if a.command == "run":
        execute(a)
    else:
        out = rows(json.loads(a.evidence.read_text()))
        f = a.csv.open("x", newline="") if a.csv else sys.stdout
        try:
            writer = csv.DictWriter(f, fieldnames=out[0], lineterminator="\n")
            writer.writeheader()
            writer.writerows(out)
        finally:
            if a.csv:
                f.close()


if __name__ == "__main__":
    cli()
