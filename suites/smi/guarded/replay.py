"""Recompute exported paired metrics without executing any candidate code.

This verifies the recorded observations, not their authenticity or a new run.
An intact historical HOLD is preserved as HOLD, never resampled.
"""

import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import stat
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_core import (
    ARMS,
    FIELDS,
    KPIS,
    RSS_GUARD,
    TIME_GUARD,
    BenchmarkHoldError,
    enforce_limits,
    jd,
)
from bench_host import assess, order, sentinel
from protocol import PROTOCOL, REPS, SENTINEL, panels


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(root, filename, size):
    fd = os.open(root / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= size, "unsupported_receipt_file")
        data = f.read(size + 1)
        require(len(data) == st.st_size, "changed_receipt_file")
        return data


def strict(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate_receipt_key")
        return result
    result = json.loads(data, object_pairs_hook=unique)
    jd(result)  # Reject NaN/Infinity, including overflow.
    return result


def same_work(rows):
    witnesses = {}
    for r in rows:
        require(
            r["rc"] == 0 and r["reps"] == REPS
            and all(type(r[k]) is int and r[k] > 0 for k in (*KPIS, "units"))
            and r["native_wall_ns"] <= r["whole_wall_ns"]
            and r["peak_rss_bytes"] <= 8 << 30
            and re.fullmatch("[0-9a-f]{64}", r["semantic_sha256"]),
            "invalid_sample",
        )
        witness = (r["units"], r["semantic_sha256"])
        require(witnesses.setdefault(r["case"], witness) == witness, "unequal_work")
    return witnesses


def check_host(delta, cpus, *, idle=False):
    """Cross-check the exported deltas behind the observed host decision."""
    require(delta["reasons"] == [] and set(delta["cpus"]) == set(cpus), "recorded_host_hold")
    elapsed = delta["elapsed_us"]
    require(type(elapsed) is int and elapsed > 0, "invalid_host_window")
    for row in delta["cpus"].values():
        require(row["total_ticks"] > 0 and row["steal_ticks"] >= 0
                and row["steal_ticks"] / row["total_ticks"] <= 0.02
                and 0 <= row["busy"] <= 1
                and (not idle or row["busy"] <= 0.10), "host_cpu_gate")
    leaf = delta["cgroup"][0]
    pressure = leaf["pressure_delta_us"]
    # Host.delta stores rounded elapsed microseconds. Use the lower bound
    # of the original interval: borderline observations remain HOLD.
    elapsed_lower = elapsed - 0.5
    require(0 <= pressure["some"] <= 0.10 * elapsed_lower
            and 0 <= pressure["full"] <= 0.02 * elapsed_lower, "host_leaf_pressure_gate")
    require(leaf["throttle_counter_visible"] is True
            and set(leaf["memory_events"]) == {"oom", "oom_kill", "max", "high"}, "host_leaf_counters")
    for row in delta["cgroup"]:
        require(0 <= row["throttled_us"] <= 0.01 * elapsed_lower
                and not any(row["memory_events"].values())
                and all(v >= 0 for v in row["pressure_delta_us"].values()), "host_resource_gate")


def audit(root, *, live=False, profile=None, env=None):
    workflow = strict(read(root, "workflow.json", 65536))
    if workflow.get("status") == "SKIP":
        require(workflow["exit_code"] == 0 and not (root / "summary.json").exists(), "invalid_skip")
        return {"recorded_status": "SKIP", "numeric_replay": "NOT_RUN", "samples": 0}
    summary = strict(read(root, "summary.json", 1 << 20))
    raw = read(root, "events.jsonl", 16 << 20)
    events = [strict(line) for line in raw.splitlines()]
    require(len(events) == summary["events"] <= 4000
            and hashlib.sha256(raw).hexdigest() == summary["events_sha256"]
            and [e["index"] for e in events] == list(range(len(events))), "event_commitment")
    require(events[-1]["kind"] == "terminal"
            and events[-1]["status"] == summary["status"]
            and events[-1]["reason"] == summary["reason"], "terminal_mismatch")
    if workflow.get("status") != "COMPLETED" or summary["status"] not in {"PASS", "DESCRIPTIVE", "CONTROL"}:
        return {"recorded_status": "HOLD", "controller_status": summary["status"],
                "numeric_replay": "NOT_QUALIFIED", "events": len(events)}
    require(workflow["exit_code"] == 0 and summary["protocol"] == PROTOCOL, "workflow_mismatch")
    if live:
        from provenance import verify_live
        verify_live(root, summary, profile, env=env if env is not None else os.environ)
    require(summary["profile"] in {"smoke", "full"}, "unknown_profile")
    profile = summary["profile"]
    schedule = panels() if profile == "full" else [
        {**p, "kind": "descriptive", "blocks": 6} for p in panels() if p["smoke"]
    ]
    start = events[0]
    require(start["kind"] == "start" and start["schedule"] == schedule
            and start["profile"] == profile and start["sentinel"] == SENTINEL
            and start["calls_per_child"] == REPS
            and start["manifest_sha256"] == summary["manifest_sha256"]
            and start["comparison_kind"] == summary["comparison_kind"], "schedule_mismatch")
    proof = read(root, "correctness.json", 2 << 20)
    checks = strict(proof)
    require(set(checks) == {"A", "B"} and jd(checks["A"]) == jd(checks["B"])
            and hashlib.sha256(proof).hexdigest() == summary["provenance"]["correctness_sha256"]
            and checks["A"][SENTINEL] == start["sentinel_witness"], "installed_semantic_witness")
    require(strict(read(root, "refs.json", 65536)) == summary["provenance"]["refs"], "refs_mismatch")
    host = summary["host"]
    cpus = [host["worker_cpu"], host["supervisor_cpu"]]
    require(host["architecture"] == "x86_64" and host["memory_budget_bytes"] == 8 << 30,
            "host_profile_mismatch")
    enforce_limits(host, cpus)
    require(events[1]["kind"] == "host"
            and {k: v for k, v in events[1].items() if k not in {"kind", "index"}} == host,
            "host_receipt_mismatch")
    observed = [e for e in events if e["kind"] == "sample"]
    expected = [("correctness", case, -1, arm)
                for case in dict.fromkeys([SENTINEL, *[p["case"] for p in schedule]]) for arm in ARMS]
    expected += [("sentinel", SENTINEL, i, arm) for i in range(12)
                 for arm in (("A0", "A1") if i % 2 == 0 else ("A1", "A0"))]
    expected += [("measure", p["case"], i, "B" if arm == "C" else arm)
                 for p in schedule for i in range(p["blocks"]) for arm in order(i)]
    key = lambda row: (row["phase"], row["case"], row["block"], row["arm"])
    require([key(r) for r in observed] == expected, "missing_or_unexpected_samples")
    witnesses = same_work(observed)
    require(witnesses[SENTINEL] == (start["sentinel_witness"]["units"], start["sentinel_witness"]["semantic_sha256"]),
            "sentinel_witness_mismatch")
    for case, (units, semantic) in witnesses.items():
        proof_case = checks["A"][case]
        require(proof_case["case"] == case and proof_case["semantic_sha256"] == semantic
                and proof_case["units"] == (1 if case == "enum-format-strict" else units),
                "installed_witness_vs_observed_work")
    # Bind both independently exported representations, including sample order.
    csv_rows = csv.DictReader(io.StringIO(read(root, "rows.csv", 2 << 20).decode()))
    require(csv_rows.fieldnames == list(FIELDS)
            and [{k: str(r[k]) for k in FIELDS} for r in observed] == list(csv_rows), "sample_csv_mismatch")
    exits = [e for e in events if e["kind"] == "child_exit"]
    starts = [e for e in events if e["kind"] == "child_start"]
    require([key(e) for e in starts] == expected == [key(e) for e in exits]
            and not any(e["kind"] == "child_abort" for e in events), "child_records_mismatch")
    previous = -1
    for row, begin, end in zip(observed, starts, exits, strict=True):
        require(previous < begin["index"] < end["index"] < row["index"]
                and end["rc"] == row["rc"] and end["whole_wall_ns"] == row["whole_wall_ns"]
                and row["native_cpu_ns"] <= int((end["cpu_sys_s"] + end["cpu_user_s"]) * 1e9) + 1_000_000,
                "child_accounting_mismatch")
        previous = row["index"]
        if row["phase"] != "correctness":
            check_host(end["host"], map(str, cpus))
    idle = [e for e in events if e["kind"] == "idle"]
    require([e["i"] for e in idle] == list(range(5)), "missing_idle_control")
    for e in idle:
        check_host(e["host"], map(str, cpus), idle=True)
    control = { (r["block"], r["arm"]): r for r in observed if r["phase"] == "sentinel"}
    require(all(r["native_wall_ns"] >= 250_000_000 for r in control.values())
            and all(sentinel([(control[(i, "A0")][k], control[(i, "A1")][k]) for i in range(12)])
                    for k in ("native_wall_ns", "native_cpu_ns", "whole_wall_ns")),
            "active_AA_gate")
    active = [e for e in events if e["kind"] == "active_AA_passed"]
    parity = [e for e in events if e["kind"] == "parity_preflight_passed"]
    require(len(active) == len(parity) == 1
            and max(r["index"] for r in observed if r["phase"] == "correctness")
            < parity[0]["index"] < idle[0]["index"] <= idle[-1]["index"]
            < min(r["index"] for r in starts if r["phase"] == "sentinel")
            and max(r["index"] for r in control.values()) < active[0]["index"]
            < min(r["index"] for r in starts if r["phase"] == "measure"),
            "control_receipt_missing_or_out_of_order")
    measured = {(r["case"], r["block"], r["arm"]): r for r in observed if r["phase"] == "measure"}
    short_rows = {(e["case"], e["block"]): e for e in events if e["kind"] == "short_block"}
    expected_short = set()
    recalculated = {}
    for p in schedule:
        case, n = p["case"], p["blocks"]
        primary = p["kind"] == "primary"
        blocks = [[measured[(case, i, arm)] for arm in ARMS] for i in range(n)]
        for i, rows in enumerate(blocks):
            if any(r["whole_wall_ns"] < 250_000_000 for r in rows):
                expected_short.add((case, i))
                e = short_rows[case, i]
                check_host(e["host"], map(str, cpus))
                duty = sum(r["whole_wall_ns"] for r in rows) / (1000 * e["host"]["elapsed_us"])
                require(e["host"]["elapsed_us"] >= 250_000 and duty >= 0.5
                        and math.isclose(e["duty"], duty, rel_tol=1e-12), "short_block_gate")
        metrics = {
            k: assess([tuple(row[k] for row in block) for block in blocks],
                      RSS_GUARD if k == "peak_rss_bytes" else TIME_GUARD, primary=primary)
            for k in KPIS
        }
        require(not primary or all(v["gate"] == "pass" for v in metrics.values()), "performance_gate_hold")
        rates = {arm: statistics.median(block[i]["units"] * 1e9 / block[i]["native_wall_ns"] for block in blocks)
                 for i, arm in enumerate(ARMS)}
        recalculated[case] = {"n": n, "reps_per_fresh_worker": p["reps"], "primary": primary,
                              "units_per_sample": blocks[0][0]["units"],
                              "median_units_per_second": rates, "metrics": metrics}
    require(set(short_rows) == expected_short
            and len(short_rows) == sum(e["kind"] == "short_block" for e in events), "short_block_receipt_mismatch")
    require(jd(recalculated) == jd(summary["panels"]), "panel_summary_mismatch")
    panel_events = {e["case"]: {k: v for k, v in e.items() if k not in {"kind", "case", "index"}}
                    for e in events if e["kind"] == "panel"}
    require(jd(panel_events) == jd(recalculated), "panel_event_mismatch")
    expected_status = ("CONTROL" if summary["comparison_kind"] == "manual_same_runtime_control"
                       else "PASS" if profile == "full" else "DESCRIPTIVE")
    require(summary["status"] == expected_status, "qualification_mismatch")
    return {"recorded_status": summary["status"], "numeric_replay": "MATCH",
            "triplets": len(measured) // 3, "primary_gates": sum(len(KPIS) for p in schedule if p["kind"] == "primary"),
            "samples": len(observed), "events": len(events)}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--historical", action="store_true", help="numeric consistency only; no current provenance attestation")
    mode.add_argument("--live", action="store_true", help="require current workflow and independent premeasurement commitment")
    p.add_argument("--profile", choices=("smoke", "full"))
    a = p.parse_args(argv)
    if a.live and a.profile is None:
        p.error("--live requires the trusted workflow profile")
    try:
        result = audit(a.directory, live=a.live, profile=a.profile)
    except (OSError, ValueError, KeyError, IndexError, TypeError, RuntimeError, AttributeError, BenchmarkHoldError):
        # Do not publish untrusted raw diagnostics. The original receipts remain.
        result = {"recorded_status": "HOLD", "numeric_replay": "INCOMPLETE_OR_MISMATCH"}
    result["mode"] = "live" if a.live else "historical_numeric_only"
    result["provenance_bound"] = a.live and result.get("numeric_replay") == "MATCH"
    print(jd(result))
    return 3 if result["recorded_status"] == "HOLD" else 0


if __name__ == "__main__":
    raise SystemExit(main())
