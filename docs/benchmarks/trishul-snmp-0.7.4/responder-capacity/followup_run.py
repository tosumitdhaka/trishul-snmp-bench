"""Separate predeclared 65,536-leaf follow-up, not a replacement for failed original data."""

import argparse
import json
import tempfile
from pathlib import Path

from archive import finish_archive
from design import LEVELS, SECONDS
from followup_design import manifest
from run import files as original_files
from support import (
    Child,
    cpu_args,
    header_check,
    host,
    mem,
    p,
    provenance,
    tick_delta,
    ticks2,
    write_raw,
)

HERE = Path(__file__).resolve().parent


def files():
    return [
        *original_files(),
        *(HERE / n for n in ("followup_run.py", "followup_design.py", "followup-manifest.json")),
    ]


def run(a):
    cpus = cpu_args(a)
    p.need(
        json.loads((HERE / "followup-manifest.json").read_bytes()) == manifest(), "stale manifest"
    )
    p.need(cpus == [0, 1, 2], "follow-up must match original guest placement IDs")
    h = {
        "profile": "responder-capacity-followup",
        "mode": "smoke" if a.smoke else "full",
        "revision": 1,
        "files": provenance(files()),
        "host": host(),
        "controller_start": {"kib": mem(), "usage": p.usage()},
        "cpus": cpus,
        "guard": p.proof(cpus[2]),
        "negative_cap": p.negative_cap(),
    }
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        paths = []
        schedule = [[], ["PT"]] if a.smoke else [[], ["PT", "TP"]]
        for pl, blocks in enumerate(schedule):
            c, f = cpus[:2] if pl == 0 else cpus[1::-1]
            for block, seq in enumerate(blocks):
                for position, arm in enumerate(seq):
                    combos = [("preloaded", 65536)]
                    # Identical case order for both neighbors; reverse in second block.
                    if block:
                        combos.reverse()
                    for mode, n in combos:
                        index = len(paths)
                        s = Child(
                            a.trishul if arm == "T" else a.pysnmp,
                            HERE / "worker.py",
                            f,
                            ["serve", arm, mode, n],
                            root / f"s{index}",
                        )
                        client = None
                        try:
                            ready = s.read()
                            header_check(ready["header"], f, arm)
                            port = ready.pop("port")
                            client = Child(
                                a.trishul,
                                HERE / "worker.py",
                                c,
                                ["poll", port, n],
                                root / f"p{index}",
                            )
                            pollready = client.read()
                            header_check(pollready["header"], c, "T")
                            row = {
                                "place": pl,
                                "block": block,
                                "position": position,
                                "arm": arm,
                                "source": mode,
                                "size": n,
                                "server": ready,
                                "client": pollready,
                                "cases": [],
                            }
                            for k in list(reversed(LEVELS)) if block else LEVELS:
                                warm = client.cmd([k, 0, 2])
                                p.need(
                                    all(
                                        x[2] == "V"
                                        for lane in warm["lanes"]
                                        for x in lane["samples"]
                                    ),
                                    "warm-up failed",
                                )
                                bef = s.cmd("snap")
                                ticks = ticks2([c, f])
                                raw = client.cmd([k, SECONDS, 2 if a.smoke else 0], 20)
                                after = tick_delta(ticks, ticks2([c, f]))
                                end = s.cmd("snap")
                                row["cases"].append(
                                    {
                                        "concurrency": k,
                                        "warm": warm,
                                        "sample": raw,
                                        "before": bef,
                                        "after": end,
                                        "ticks": after,
                                    }
                                )
                            row["client_end"] = client.stop()
                            row["server_end"] = s.stop()
                            path = (
                                Path(a.journal) if a.journal else root
                            ) / f"trial-{index:03d}.json.gz"
                            write_raw(path, row)
                            paths.append(path)
                            print(f"{index + 1}: place={pl} {arm}/{mode}/{n}", flush=True)
                        finally:
                            if client:
                                client.clean()
                            s.clean()
        h["controller_end"] = {"kib": mem(), "usage": p.usage()}
        h["guard_end"] = p.proof(cpus[2])
        finish_archive(a.output, h, paths)


if __name__ == "__main__":
    pa = argparse.ArgumentParser(description=__doc__)
    pa.add_argument("--trishul", required=True)
    pa.add_argument("--pysnmp", required=True)
    pa.add_argument("--cpus")
    pa.add_argument("--output", required=True)
    pa.add_argument(
        "--journal", help="optional existing empty directory for write-once per-trial checkpoints"
    )
    pa.add_argument("--smoke", action="store_true")
    a = pa.parse_args()
    p.need(not Path(a.output).exists(), "will not overwrite")
    run(a)
