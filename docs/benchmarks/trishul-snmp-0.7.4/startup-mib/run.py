"""Fresh constrained serial diagnostic workers; no external traffic or responder process."""

import argparse
import json
import os
import platform
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from spec import HERE, base, files, schedule


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def finish(p):
    if p.poll() is None:
        p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    for f in (p.stdin, p.stdout):
        f.close()


def run(a, cpus, ledger):
    ca, cb, ctrl = cpus
    base.limit(ctrl)
    guard = base.proof(ctrl)
    neg = base.negative_cap()
    lock = json.loads((HERE.parent / "wheels.lock").read_bytes())
    want = {
        k: {
            r["package"]: [r["version"], *r["payload"]]
            for r in lock
            if r["role"] == ("local" if k == "T" else "runtime")
        }
        for k in "TPDE"
    }
    doc = {
        "schema": 1,
        "profile": a.profile,
        "smoke": a.smoke,
        "begin": utc(),
        "base": base.BASE,
        "tree": base.TREE,
        "files": files(),
        "wheels": {r["file"]: r["sha256"] for r in lock},
        "controller": {"guard": guard, "negative_cap": neg},
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "kernel": platform.release(),
            "cpu_model": next(
                (
                    s.partition(":")[2].strip()
                    for s in Path("/proc/cpuinfo").read_text().splitlines()
                    if s.startswith("model name")
                ),
                "unknown",
            ),
            "allowed_cpus": a.available,
            "tick_hz": os.sysconf("SC_CLK_TCK"),
            "cgroup_mounted": any(
                " - cgroup" in s for s in Path("/proc/self/mountinfo").read_text().splitlines()
            ),
        },
        "placements": [],
    }

    def rec(x):
        ledger.write(base.pack(x) + "\n")
        ledger.flush()

    rec(doc)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for place in range(1 if a.smoke else 2):
            cpu = ca if place == 0 else cb
            blocks = []
            doc["placements"].append({"cpu": cpu, "blocks": blocks})
            for k, seq in enumerate(schedule(a.profile, place, a.smoke)):
                block = {"order": seq, "workers": []}
                blocks.append(block)
                for j, arm in enumerate(seq):
                    exe = str(Path(a.trishul if arm == "T" else a.pysnmp).absolute())
                    home = root / f"w{place}-{k}-{j}"
                    home.mkdir()
                    env = {
                        "HOME": str(home),
                        "TMPDIR": str(home),
                        "PATH": os.defpath,
                        "LANG": "C.UTF-8",
                        "PYTHONHASHSEED": "0",
                        "PYTHONDONTWRITEBYTECODE": "1",
                        "PYTHONNOUSERSITE": "1",
                    }
                    ts = base.ticks(cpu)
                    start = time.perf_counter_ns()
                    w = subprocess.Popen(
                        [
                            exe,
                            "-s",
                            str(HERE / "worker.py"),
                            a.profile,
                            arm,
                            str(cpu),
                            str(int(a.smoke)),
                            str(k),
                        ],
                        text=True,
                        cwd=home,
                        env=env,
                        preexec_fn=lambda: base.limit(cpu),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                    )
                    try:
                        h = base.line(w.stdout)
                        launch = time.perf_counter_ns() - start
                        base.need(h["ready"], "worker readiness")
                        w.stdin.write('"go"\n')
                        w.stdin.flush()
                        body = base.line(w.stdout)
                        base.need(
                            body["done"]
                            and body["packages"] == want[arm]
                            and w.wait(timeout=15) == 0,
                            "worker identity/exit",
                        )
                    finally:
                        finish(w)
                    end = base.ticks(cpu)
                    r = {
                        "arm": arm,
                        "initial": h,
                        "launch_wall_ns": launch,
                        "ticks": [y - x for x, y in zip(ts, end, strict=True)],
                        "result": body,
                    }
                    block["workers"].append(r)
                    rec({"placement": place, "block": k, "worker": r})
                print(f"{a.profile} placement {place + 1}, block {k + 1}: {seq}", flush=True)
    doc["end"] = utc()
    doc["controller"].update(guard_end=base.proof(ctrl), usage=base.usage())
    return doc


if __name__ == "__main__":
    from spec import PROFILES

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--trishul", required=True)
    p.add_argument("--pysnmp", required=True)
    p.add_argument("--profile", choices=PROFILES, required=True)
    p.add_argument("--smoke", action="store_true")
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--cpus", help="two controller-swapped client CPUs and controller CPU")
    a = p.parse_args()
    allowed = sorted(os.sched_getaffinity(0))
    a.available = len(allowed)
    cpus = list(map(int, a.cpus.split(","))) if a.cpus else allowed[:3]
    base.need(
        len(cpus) == len(set(cpus)) == 3 and set(cpus) <= set(allowed), "three allowed logical CPUs"
    )
    lp = a.output.with_suffix(".attempt.jsonl")
    base.need(not a.output.exists() and not lp.exists(), "will not overwrite")
    with lp.open("x") as ledger:
        try:
            d = run(a, cpus, ledger)
            with a.output.open("x") as f:
                f.write(base.pack(d).replace('{"arm":', '\n{"arm":') + "\n")
        except BaseException as e:
            ledger.write(base.pack({"aborted": type(e).__name__, "utc": utc()}) + "\n")
            ledger.flush()
            raise
