"""Mutation witnesses on REAL measured records. Never rewrites the original evidence."""

import argparse
import copy
import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from bridge import need, pack
from integrity import capacity, nested


def legacy(config, path):
    from configuration import load_config
    from replay import verify, verify_batch

    data = json.loads(path.read_bytes())
    checks = verify(load_config(config), data)
    need(not checks["unexpected"], "old data invalid")
    checks["nested_batches"] = sum(nested(job) for job in data["jobs"])
    orig = next(job for job in data["jobs"] if any(x["batch"] for x in job["cells"]))
    for mutation, msg in (
        ("wall", "containing job"),
        ("cpu", "call CPU"),
        ("chain", "serial-chain CPU"),
    ):
        job = copy.deepcopy(orig)
        cell = next(x for x in job["cells"] if x["case"] == "sustained-get500")
        ns = cell["batch"]["ns"]
        if mutation == "wall":
            ns[0] = (job["window_ns"][1] - job["window_ns"][0]) * 1001
        else:
            ns[1] = 1 if mutation == "cpu" else sum(x["ns"][1] for x in cell["samples"]) - 1
        verify_batch(cell["case"], cell["samples"], cell["batch"])  # old checker accepted
        try:
            nested(job)
        except ValueError as e:
            need(msg in str(e), "unexpected negative")
        else:
            raise ValueError("accepted impossible real record")
    return {**checks, "mutated_real_batches_rejected": 3}


def mutate_two(src, dst):
    # Transform two valid replies into typed invalid outcomes in one measured lane.
    # Preserve all windows, recompute typed receipts and the archive footer independently.
    h = hashlib.sha256()
    with gzip.open(src, "rb") as reader, gzip.open(dst, "wb") as writer:
        writer.write(next(reader))
        for i, line in enumerate(reader):
            obj = json.loads(line)
            if "complete" in obj:
                writer.write((pack({"complete": i, "trial_sha256": h.hexdigest()}) + "\n").encode())
                need(not reader.read(1), "trailing raw")
                return
            if i == 0:
                lane = obj["cases"][0]["sample"]["lanes"][0]
                need(
                    len(lane["samples"]) == 2 and all(x[2] == "V" for x in lane["samples"]),
                    "expected 2 valid",
                )
                for x in lane["samples"]:
                    x[2] = "B"
                lane["typed_receipt"] = hashlib.sha256(b"").hexdigest()
                line = (pack(obj) + "\n").encode()
            h.update(line)
            writer.write(line)
        raise ValueError("missing footer")


def capacity_mutation(study, raw):
    # Only use a locally known, independently verified historical derivative source tree.
    code = (
        "import sys,json;sys.path.insert(0,sys.argv[1]);import replay;"
        "from archive import replay_stream;c=replay_stream(sys.argv[2],replay.replay);"
        "print(json.dumps([len(c),sum(x['admitted'] for x in c),sum(x['valid'] for x in c),"
        "sum(x['invalid'] for x in c)]))"
    )

    def replay(path):
        p = subprocess.run(  # noqa: S603 - explicit local argv, no shell
            [sys.executable, "-I", "-B", "-c", code, str(study), str(path)],
            capture_output=True,
            timeout=60,
            check=True,
        )
        need(not p.stderr, "derivative base replay diagnostic")
        n, a, v, e = json.loads(p.stdout)
        return {"cells": n, "admitted": a, "valid": v}, e

    good, errors = replay(raw)
    capacity(good)
    need(errors == 0, "unexpected reference failure")
    with tempfile.TemporaryDirectory() as temp:
        altered = Path(temp) / "invalid.json.gz"
        mutate_two(raw, altered)
        bad, errors = replay(altered)
        need(
            (bad, errors) == ({"cells": 36, "admitted": 984, "valid": 982}, 2),
            "not genuine admitted errors",
        )
        try:
            capacity(bad)
        except ValueError:
            return {
                "actual": good,
                "mutant_base_replay": bad,
                "mutant_invalid": errors,
                "functional_gate": "rejected mutant",
            }
        raise ValueError("incorrectly passed two invalids")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="kind", required=True)
    q = subs.add_parser("legacy")
    q.add_argument("config", type=Path)
    q.add_argument("raw", type=Path)
    q = subs.add_parser("capacity")
    q.add_argument("verified_stage", type=Path)
    q.add_argument("raw", type=Path)
    a = p.parse_args()
    print(
        json.dumps(
            legacy(a.config, a.raw)
            if a.kind == "legacy"
            else capacity_mutation(a.verified_stage, a.raw),
            sort_keys=True,
        )
    )
