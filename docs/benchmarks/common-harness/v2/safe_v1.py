"""Conservative preflight for the immutable v1 in-memory runner. Prefer v2 journals for scale."""

import json
import sys
from pathlib import Path

from bridge import BATCH, load_config, need, schedule


def budget(c):
    jobs = len(schedule([a["id"] for a in c["participants"]], c["placements"]))
    n = sum(
        BATCH[k][0] * BATCH[k][1] if k in BATCH else (1 if k == "first-get1" else c["samples"] + 1)
        for k in c["cases"]
    )
    # Admission policy deliberately pessimistic, not a universal Python allocator bound:
    # room for object graph + simultaneous JSON encodings and fixed controller reserve.
    cells = jobs * len(c["cases"])
    samples = jobs * n
    est = (256 << 20) + jobs * (256 << 10) + cells * (64 << 10) + samples * 4096
    return {
        "jobs": jobs,
        "cells": cells,
        "potential_samples": samples,
        "conservative_bytes": est,
        "policy_ceiling_bytes": 768 << 20,
        "admitted": est <= 768 << 20,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("safe_v1.py CONFIG [unchanged run.py args] | CONFIG --estimate-only")
    out = budget(load_config(Path(sys.argv[1])))
    print(json.dumps(out, sort_keys=True), flush=True)
    if sys.argv[2:] == ["--estimate-only"]:
        raise SystemExit(0 if out["admitted"] else 2)
    need(
        out["admitted"],
        "in-memory legacy collection exceeds admission policy; use v2 journal or reduce scope",
    )
    import run

    run.main()
