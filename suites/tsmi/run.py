"""Independent functional starter runner; serial real compilers, no ranking."""
import argparse
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from runtime import HERE, ARMS, MODULES, fixture_ids, limit, lock, need, negative_cap, pack, proof, sha, sources, ticks, usage

SCHEDULE = (("python", "rust"), ("rust", "python"))


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def collect(a):
    allowed = sorted(os.sched_getaffinity(0))
    cpus = [int(v) for v in a.cpus.split(",")] if a.cpus else allowed[:2]
    need(len(cpus) == len(set(cpus)) == 2 and set(cpus) <= set(allowed), "two distinct allowed CPUs required")
    worker_cpu, controller_cpu = cpus
    root = a.output.resolve()
    root.mkdir(parents=True)
    exes = {"python": str(Path(a.python).absolute()), "rust": str(Path(a.rust).absolute())}
    limit(controller_cpu)
    doc = {"schema": 1, "contract": "trishul-benchmark-v1", "suite": "tsmi",
           "profile": "synthetic-smiv2-functional-starter", "begin": utc(),
           "source_files": sources(), "fixture_hashes": fixture_ids(),
           "wheel_hashes": {r["file"]: r["sha256"] for r in lock()["archives"]},
           "controller": {"guard": proof(controller_cpu), "negative_cap": negative_cap()},
           "worker_cpu": worker_cpu,
           "host": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version(),
                    "kernel": platform.release(), "allowed_cpus": len(allowed),
                    "cgroup_mounted": any(" - cgroup" in v for v in Path("/proc/self/mountinfo").read_text().splitlines())},
           "rounds": []}
    with (root / "journal.jsonl").open("x") as journal:
        def record(o):
            journal.write(pack(o) + "\n")
            journal.flush()
        record({"event": "begin", "header": doc})
        for k, seq in enumerate(SCHEDULE, 1):
            rd = {"round": k, "order": list(seq), "workers": []}
            doc["rounds"].append(rd)
            for arm in seq:
                home = root / f"round-{k}" / arm
                home.mkdir(parents=True)
                env = {"HOME": str(home), "TMPDIR": str(home), "PATH": os.defpath,
                       "LANG": "C.UTF-8", "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1",
                       "PYTHONNOUSERSITE": "1", "TZ": "UTC", "SOURCE_DATE_EPOCH": "0",
                       "RAYON_NUM_THREADS": "1"}
                before = ticks(worker_cpu)
                record({"event": "worker_start", "round": k, "arm": arm, "utc": utc()})
                try:
                    p = subprocess.run([exes[arm], "-s", str(HERE / "worker.py"), arm, str(worker_cpu), str(home / "artifacts")],
                                       cwd=home, env=env, preexec_fn=lambda: limit(worker_cpu),
                                       text=True, capture_output=True, timeout=45, check=False)
                    # Private stdout/stderr and emitted original artifacts remain
                    # available for diagnosing any compiler failure.
                    (home / "stdout.txt").write_text(p.stdout)
                    (home / "stderr.txt").write_text(p.stderr)
                    if p.returncode != 0:
                        row = {"arm": arm, "status": "worker_failed", "exit_code": p.returncode}
                    else:
                        try:
                            z = json.loads(p.stdout)
                            row = {"arm": arm, "status": "returned", "result": z}
                        except json.JSONDecodeError:
                            row = {"arm": arm, "status": "invalid_worker_output", "exit_code": p.returncode}
                except subprocess.TimeoutExpired:
                    row = {"arm": arm, "status": "worker_timeout"}
                after = ticks(worker_cpu)
                row["ticks"] = [v - u for u, v in zip(before, after, strict=True)]
                arts = home / "artifacts"
                row["original_artifact_hashes"] = {p.name: sha(p) for p in sorted(arts.glob("*.json"))}
                rd["workers"].append(row)
                record({"event": "worker_result", "round": k, "row": row})
                print(f"round {k} {arm} {row['status']}", flush=True)
        doc["end"] = utc()
        doc["controller"].update(end_guard=proof(controller_cpu), usage=usage())
        doc["complete"] = all(w["status"] == "returned" for rd in doc["rounds"] for w in rd["workers"])
        record({"event": "complete", "completed_workers": sum(w["status"] == "returned" for rd in doc["rounds"] for w in rd["workers"])})
    # Stored private, with original artifact files retained alongside.
    (root / "collection.json").write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
    return root, doc


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--python", required=True, help="isolated pure-Python wheel venv interpreter")
    p.add_argument("--rust", required=True, help="isolated native wheel venv interpreter")
    p.add_argument("--output", type=Path, required=True, help="new run directory; never overwritten")
    p.add_argument("--cpus", help="worker CPU, controller CPU")
    a = p.parse_args()
    root, result = collect(a)
    if not result["complete"]:
        print("Some workers failed. Original attempt journal and artifacts retained.", file=sys.stderr)
        sys.exit(1)
    print("Compiler processes returned; use replay.py --run-dir to check semantic proof.")

