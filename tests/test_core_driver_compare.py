"""Tests for schema-2 receipts, balanced repeat scheduling, and per-cohort comparison."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import test_core

from core import artifacts, cohort, controls, proof, schedule


def _verify(row):
    if row["raw"] != {"count": 1, "value": 17} or row["fixture"] != {"seen": 1}:
        raise ValueError("unexpected proof input")
    return {"valid_rows": 1}


def _make_row(lock_sha, arm_id="A"):
    with tempfile.TemporaryDirectory() as work:
        pre = Path(work, "pre.json")
        policy = {"mode": "functional"}
        with controls.slot(policy) as usage:
            usage.mark("fixture_ready")
            code = "import os,json;print(json.dumps({'count':1,'value':17,'pid':os.getpid()}))"
            proc = subprocess.run(controls.wrap([sys.executable, "-I", "-c", code], policy, pre),
                                  capture_output=True, text=True, check=True, timeout=10)
            usage.mark("participant_returned")
            raw = json.loads(proc.stdout)
            obs = usage.observations([pre])
            raw.pop("pid")
            metrics = usage.metrics()
    target = {"id": arm_id, "arm": arm_id, "identity": {"interface": "isolated", "lock_sha256": lock_sha},
              "eligible": True}
    row = {**{k: target[k] for k in ("id", "arm", "identity")}, "status": "functional_ok",
           "reason": "", "raw": raw, "fixture": {"seen": 1}, "metrics": metrics, "controls": obs}
    row["proof"] = _verify(row)
    return row, target


class ProofV2Tests(unittest.TestCase):
    lock = "5" * 64

    def test_schema_v2_replay_and_tampered_distribution(self):
        policy = {"mode": "functional"}
        row, target = _make_row(self.lock)
        w = row["metrics"]["wall_ns"]
        row["samples_ns"] = [w]
        row["timing_distribution"] = schedule.summarize_ns(row["samples_ns"])
        with tempfile.TemporaryDirectory() as adir:
            art = artifacts.put_artifact(Path(adir), "trace.json", b'{"ok":true}\n')
            row["aux_proofs"] = [art]
            rec = proof.receipt_v2(self.lock, [row], schedule=[{"arm_id": "A", "phase": "measured"}])
            res = proof.replay(rec, self.lock, [target], _verify, policy, artifact_dir=Path(adir))
            self.assertEqual(res, {"valid": True, "slots": 1, "successful": 1, "excluded": 0})
            bad_row = copy.deepcopy(row)
            bad_row["timing_distribution"]["p95_ns"] = bad_row["timing_distribution"]["p50_ns"] - 1
            with self.assertRaisesRegex(ValueError, "monotonic"):
                proof.replay(proof.receipt_v2(self.lock, [bad_row]), self.lock, [target], _verify, policy)
            Path(adir, art["name"]).write_bytes(b"corrupted")
            with self.assertRaises(ValueError):
                proof.replay(rec, self.lock, [target], _verify, policy, artifact_dir=Path(adir))
            with self.assertRaisesRegex(ValueError, "artifact_dir"):
                proof.replay(rec, self.lock, [target], _verify, policy)


@unittest.skipUnless(os.name == "posix", "POSIX pilot")
class DriverScheduleCompareTests(unittest.TestCase):
    def test_run_scheduled_and_compare_separates_cohorts(self):
        case = test_core.Controller()
        self.addCleanup(case.doCleanups)
        case.setUp()
        arm1 = copy.deepcopy(case.plan["arms"][0])
        arm1["id"] = "arm-typed-1"
        arm1["cohort"] = cohort.SNMP_PYTHON_TYPED
        arm2 = copy.deepcopy(case.plan["arms"][0])
        arm2["id"] = "arm-typed-2"
        arm2["cohort"] = cohort.SNMP_PYTHON_TYPED
        arm3 = copy.deepcopy(case.plan["arms"][0])
        arm3["id"] = "arm-values-1"
        arm3["cohort"] = cohort.SNMP_PYTHON_VALUES
        case.plan["arms"] = [arm1, arm2, arm3]
        manifest = case.d / "multi_cohort.json"
        manifest.write_text(json.dumps(case.plan), encoding="utf-8")
        out = case.d / "receipt_v2.json"
        test_core.cli("run", str(manifest), "--out", str(out),
                      "--warmup", "1", "--repeats", "2", "--order", "balanced-serial")
        rec = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rec["schema"], 3)
        self.assertIn("schedule", rec)
        self.assertEqual(len(rec["slots"]), 3)
        for slot in rec["slots"]:
            self.assertEqual(slot["timing_distribution"]["count"], 2)
        rep_res = test_core.cli("replay", str(manifest), str(out))
        self.assertTrue(rep_res["valid"])
        report = test_core.cli("compare", str(manifest), str(out))
        self.assertTrue(report["valid"])
        self.assertEqual(set(report["cohorts"].keys()), {
            f"{cohort.SNMP_PYTHON_TYPED}::startup-inclusive",
            f"{cohort.SNMP_PYTHON_VALUES}::startup-inclusive",
        })
        typed_arms = report["cohorts"][f"{cohort.SNMP_PYTHON_TYPED}::startup-inclusive"]["arms"]
        values_arms = report["cohorts"][f"{cohort.SNMP_PYTHON_VALUES}::startup-inclusive"]["arms"]
        self.assertEqual(len(typed_arms), 2)
        self.assertEqual(len(values_arms), 1)
        for arm in (*typed_arms, *values_arms):
            self.assertEqual(arm["count"], 2)
            self.assertLessEqual(arm["min_ns"], arm["median_ns"])
            self.assertLessEqual(arm["median_ns"], arm["max_ns"])
        from tools import render_summary
        md = render_summary.render_markdown(report)
        self.assertIn("_p95/p99 suppressed for arms with n < 20._", md)
        self.assertIn("| 2 |", md)
        self.assertNotIn("| — |", md.split("### snmp-python-typed")[1].splitlines()[2])

