"""Derive fixed work from functional and calibration runs, never from measured outcomes."""

import argparse
import json
import math
from pathlib import Path

from bridge import need
from extended_replay import verify_run
from journal import Journal, read
from live import settings


def calibrated(functional, calibration, matched, lock):
    windows = {}
    for plan, path in (functional, calibration):
        verify_run(plan, lock, path)
        j = Journal(path, settings(plan, lock), create=False)
        for i, s in enumerate(plan["slots"]):
            if s["case"] not in ("sustained-get500", "async32x20"):
                continue
            need(s["phases"] == [1], "pilot must be one batch")
            obs = json.loads(read(j.file(i, "json")))["payload"]["phases"][0]["client"]["batches"][
                0
            ]
            key = s["arm"] + "/" + s["capture"]
            cells = windows.setdefault(s["case"], {})
            need(key not in cells, "duplicate pilot")
            lo, hi = obs["window"]
            cells[key] = hi[0] - lo[0]
    n = {}
    for case, cells in windows.items():
        conditions = {
            s["arm"] + "/" + s["capture"]
            for s in matched["slots"]
            if s["kind"] == "block" and s["case"] == case
        }
        need(set(cells) == conditions and len(conditions) == 4, "incomplete calibration design")
        n[case] = min(12, max(8, math.ceil(250_000_000 / min(cells.values()))))
    out = {
        **matched,
        "slots": [
            {**s, "phases": [1, n[s["case"]]]} if s["case"] in n else s for s in matched["slots"]
        ],
    }
    return out, {"single_batch_wall_ns": windows, "fixed_repeats": n}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("evidence", "functional_run", "calibration_run", "new_plan", "new_proof"):
        p.add_argument(k, type=Path)
    a = p.parse_args()

    def load(n):
        return json.loads((a.evidence / n).read_bytes())

    result, proof = calibrated(
        (load("functional-plan.json"), a.functional_run),
        (load("calibration-plan.json"), a.calibration_run),
        load("matched-plan.json"),
        load("wheels.json"),
    )
    for path, obj in ((a.new_plan, result), (a.new_proof, proof)):
        with path.open("x") as f:
            json.dump(obj, f, indent=1)
            f.write("\n")
