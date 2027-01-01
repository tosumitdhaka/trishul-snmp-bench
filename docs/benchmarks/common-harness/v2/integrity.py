"""Versioned integrity overlay. Keep the measured v1 runner and source stamps immutable."""

import argparse
import json
import sys
from pathlib import Path

COMMON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMMON))
from contract import BATCH, need  # noqa: E402


def nested(job):
    """Disjoint *cells* and serial chains only. Process CPU need not be <= elapsed wall."""
    lo, hi = job["window_ns"]
    job_wall = hi - lo
    wall_sum = 0
    batches = 0
    for cell in job["cells"]:
        batch = cell["batch"]
        if batch is None:
            # v1 non-batch samples are synchronous with respect to each other. Cold includes
            # import/session setup, which also occurred inside this enclosing job, exactly once.
            wall_sum += sum(x["ns"][0] for x in cell["samples"])
            continue
        width, depth = BATCH[cell["case"]]
        wall, cpu = batch["ns"]
        need(0 < wall <= job_wall and cpu > 0, "batch outside containing job")
        wall_sum += wall
        chain = [0] * width
        for x in cell["samples"]:
            delta = x["ns"][1]
            need(0 < delta <= cpu, "call CPU outside containing batch")
            chain[x["slot"] // depth] += delta
        # Async process-time windows on different chains may overlap and must not be added.
        need(all(x <= cpu for x in chain), "serial-chain CPU outside containing batch")
        batches += 1
    need(wall_sum <= job_wall, "disjoint cells exceed containing job")
    return batches


def historical(config, raw):
    from configuration import load_config
    from replay import verify

    record = json.loads(raw.read_bytes())
    result = verify(load_config(config), record)  # all v1 identity, shape, wire and timing checks
    need(not result["unexpected"], "incomplete historical reference")
    return {**result, "nested_batches": sum(nested(job) for job in record["jobs"])}


def capacity(proof):
    """A measurement replay can validate observed errors; a functional PASS cannot."""
    need(set(proof) == {"cells", "admitted", "valid"}, "capacity proof fields")
    need(all(type(v) is int for v in proof.values()), "capacity counter type")
    need(proof == {"cells": 36, "admitted": 984, "valid": 984}, "functional capacity 36/984/984")
    return proof


def specialists():
    """Use historical staging and reconstruction, gate its freshly replayed result *before* PASS."""
    sys.path.insert(0, str(COMMON / "specialists"))
    import launch

    base = launch.oracle

    def strict(profile, stage, raw):
        proof = base(profile, stage, raw)
        return capacity(proof) if profile == "capacity" else proof

    launch.oracle = strict
    launch.main()


if __name__ == "__main__":
    if sys.argv[1:2] == ["specialists"]:
        del sys.argv[1]
        specialists()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("config", type=Path)
        parser.add_argument("raw", type=Path)
        args = parser.parse_args()
        print(json.dumps(historical(args.config, args.raw), sort_keys=True))
