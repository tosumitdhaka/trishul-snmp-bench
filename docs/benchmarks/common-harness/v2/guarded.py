"""Operator entrypoints: strict admission and analysis around frozen measurement sources."""

import argparse
import json
import runpy
import sys
from collections import defaultdict
from pathlib import Path

import live
from bridge import load_config, need
from integrity import historical, nested
from paired import calculate, conditions, csv_file
from profiles import design
from summary import report

HERE = Path(__file__).resolve().parent
BACKENDS = {"trishul": "trishul-snmp", "pure": "puresnmp", "rust": "trishul-snmp-rust", "pysnmp": "pysnmp"}
original_settings = live.settings
BLOCK_LIMITS = {"functional": 0, "calibration": 0, "block": 3, "control": 1, "cold": 0}
TIMED_KINDS = {"block", "control", "cold"}


def admission(slots):
    need(type(slots) is list and bool(slots), "empty plan")
    for s in slots:
        kind = s.get("kind")
        need(type(kind) is str and kind in BLOCK_LIMITS, "unregistered slot kind")
        need(type(s.get("block")) is int and 0 <= s["block"] <= BLOCK_LIMITS[kind],
             "invalid block index")
        need(type(s.get("placement")) is int and s["placement"] in (0, 1),
             "invalid placement index")
    kinds = {s["kind"] for s in slots}
    need(kinds <= TIMED_KINDS or kinds in ({"functional"}, {"calibration"}),
         "mixed functional/calibration/timed kinds")
    return kinds <= TIMED_KINDS


def settings(plan, lock):
    timed = admission(plan["slots"])
    need(isinstance(lock, dict) and bool(lock), "empty participant lock")
    for arm in lock.values():
        backend = arm.get("backend")
        need(isinstance(backend, str) and backend in BACKENDS, "unregistered backend")
        need(BACKENDS[backend] in {w["package"] for w in arm["wheels"]},
             "backend/package mismatch")
    trusted = original_settings(plan, lock)
    if timed:
        rows = [{**s, "status":"ok", "batches":s["phases"][-1],
                 "completions":s["phases"][-1]*sum(map(len,design(s["case"])))} for s in plan["slots"]]
        matched_rows(rows, plan)
    return trusted


def matched_rows(rows, plan):
    """Check actual schedule order, adjacency, conditions, equal work and raw-derived rows."""
    slots = plan["slots"]
    need(admission(slots) and len(slots) == len(rows) == 84, "matched 84-slot schedule")
    labels = conditions(slots)
    warm = defaultdict(list)
    cold = defaultdict(list)
    repeats = {}
    for i, (slot, row) in enumerate(zip(slots, rows, strict=True)):
        need(type(row["block"]) is int and type(row["placement"]) is int, "row index types")
        need(all(row[k] == v for k, v in slot.items() if k != "phases"), "row/plan mismatch")
        kind = slot["kind"]
        key = slot["case"], slot["placement"]
        need(row["status"] == "ok" and slot["topology"] == "shared", "matched topology/status")
        need(row["batches"] == slot["phases"][-1] and
             row["completions"] == row["batches"] * sum(map(len, design(slot["case"]))),
             "matched workload/repetitions")
        label = labels[slot["arm"], slot["capture"]]
        if kind == "cold":
            need(key[0] == "first-get1" and slot["phases"] == [1] and slot["block"] == 0,
                 "cold work")
            cold[key[1]].append((i, label))
        else:
            need(kind in {"block", "control"} and key[0] in {"sustained-get500", "async32x20"},
                 "matched kind/workload")
            need(len(slot["phases"]) == 2 and slot["phases"][0] == 1, "warm phases")
            phases = tuple(slot["phases"])
            need(repeats.setdefault(key[0], phases) == phases, "unequal warm work")
            warm[key].append((i, kind, slot["block"], label))
    need(set(warm) == {(c,p) for c in ("sustained-get500","async32x20") for p in (0,1)}
         and set(cold) == {0,1}, "matched inventory")
    # Every workload/place runs four consecutive Williams blocks, then two B/B pairs.
    order = ["ABDC", "BCAD", "CDBA", "DACB"]
    for (_, placement), cell in warm.items():
        need(len(cell) == 20 and [r[0] for r in cell] == list(range(cell[0][0],cell[0][0]+20)),
             "nonadjacent warm block or control")
        for b in range(4):
            actual = cell[b*4:b*4+4]
            need([(k,n,l) for _,k,n,l in actual] ==
                 [("block", b, l) for l in order[b if placement == 0 else 3-b]], "matched block order/conditions")
        need([(k,n,l) for _,k,n,l in cell[16:]] ==
             [("control", b, "B") for b in range(2) for _ in range(2)], "non-B/B drift control")
    for cell in cold.values():
        need(len(cell) == 2 and cell[1][0] == cell[0][0]+1 and
             "".join(l for _,l in cell) == "DB", "cold order/conditions")


def guard_report(plan, lock, attempt, *, matched=False):
    settings(plan, lock)
    from extended_replay import verify_run

    verify_run(plan, lock, attempt)
    result = report(plan, lock, attempt)
    if matched or any(s["kind"] in {"block", "control", "cold"} for s in plan["slots"]):
        matched_rows(result["slots"], plan)
    return result


def strict_legacy():
    import replay

    original = replay.verify

    def verified(c, raw):
        got = original(c, raw)
        need(not got["unexpected"], "unexpected legacy failures")
        return {**got, "nested_batches": sum(nested(j) for j in raw["jobs"])}

    replay.verify = verified
    return replay


def legacy_run():
    strict_legacy()
    if sys.argv[1:] in (["-h"], ["--help"]):
        import run

        print("Guarded legacy collection; CONFIG --estimate-only requires no wheelhouse.")
        run.main()
    runpy.run_path(str(HERE / "safe_v1.py"), run_name="__main__")


def legacy_report():
    from report import write

    p = argparse.ArgumentParser(description="Strict legacy replay before CSV report")
    p.add_argument("config", type=Path)
    p.add_argument("raw", type=Path)
    p.add_argument("--relative-to")
    a = p.parse_args()
    historical(a.config, a.raw)
    write(load_config(a.config), json.loads(a.raw.read_bytes()), sys.stdout, a.relative_to)


def main():
    if len(sys.argv) < 2:
        raise SystemExit("guarded.py live|legacy-run|legacy-report|summary|matched|extended-replay|calibrate [ARGS]")
    choice = sys.argv.pop(1)
    # All fresh run/status/replay commands use the same lock validator before Journal/prepare.
    live.settings = settings
    if choice == "live":
        return live.main()
    if choice == "legacy-run":
        return legacy_run()
    if choice == "legacy-report":
        return legacy_report()
    if choice in {"extended-replay", "calibrate"}:
        script = "extended_replay.py" if choice == "extended-replay" else "calibrate.py"
        runpy.run_path(str(HERE / script), run_name="__main__")
        return 0
    if choice not in {"summary", "matched"}:
        raise SystemExit("unknown guarded action")
    p = argparse.ArgumentParser(description=__doc__)
    for n in ("plan", "lock", "run", "new_results"):
        p.add_argument(n, type=Path)
    if choice == "matched":
        p.add_argument("new_csv", type=Path)
    a = p.parse_args()
    plan, lock = (json.loads(x.read_bytes()) for x in (a.plan, a.lock))
    result = guard_report(plan, lock, a.run, matched=choice == "matched")
    if choice == "matched":
        need(not a.new_csv.exists() and not a.new_results.exists(), "output exists")
        csv_file(a.new_csv, result["slots"])
        result = calculate(result)
    with a.new_results.open("x") as f:
        json.dump(result, f, indent=1)
        f.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
