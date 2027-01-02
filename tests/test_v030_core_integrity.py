"""v0.3.0 Child PR #1: Core integrity, ops units, required-arm verdicts, drift & evidence pack tests."""
import copy
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import test_core

from core import cohort, manifest, quiet, schedule

ROOT = Path(__file__).resolve().parents[1]


class CoreIntegrityV030Tests(unittest.TestCase):
    def test_ops_per_sample_units_4_ops_in_4ms_is_1000_ops_per_sec(self):
        # SMI Agent repro: 4 operations in 4 ms must report 1,000 ops/s (250 batches/s), not 250 ops/s.
        dist = schedule.summarize_ns([4_000_000, 4_000_000, 4_000_000], ops_per_sample=4)
        self.assertEqual(dist["ops_per_sample"], 4)
        self.assertEqual(dist["median_ops_per_sec"], 1000.0)
        self.assertEqual(dist["median_batches_per_sec"], 250.0)

    def test_compare_by_cohort_enforces_eligibility_and_verdicts(self):
        fast = {
            "arm_id": "candidate",
            "cohort": "snmp-python",
            "timing_scope": "steady-state",
            "count": 5,
            "min_ns": 900_000,
            "median_ns": 1_000_000,
            "p95_ns": 1_100_000,
            "p99_ns": 1_100_000,
            "max_ns": 1_100_000,
            "median_ops_per_sec": 20_000.0,
        }
        slow = {
            "arm_id": "baseline",
            "cohort": "snmp-python",
            "timing_scope": "steady-state",
            "count": 5,
            "min_ns": 1_900_000,
            "median_ns": 2_000_000,
            "p95_ns": 2_100_000,
            "p99_ns": 2_100_000,
            "max_ns": 2_100_000,
            "median_ops_per_sec": 10_000.0,
        }
        # Controlled + 2 arms + non-overlapping ranges -> PASS
        passed = schedule.compare_by_cohort([fast, slow], mode="controlled", enforce_eligibility=True)
        bucket = passed["snmp-python::steady-state"]
        self.assertEqual(bucket["verdict"], "PASS")
        self.assertTrue(bucket["ranking_eligible"])
        self.assertEqual(bucket["fastest_arm_id"], "candidate")

        # Functional mode -> DESCRIPTIVE, no rank
        func = schedule.compare_by_cohort([fast, slow], mode="functional", enforce_eligibility=True)
        fb = func["snmp-python::steady-state"]
        self.assertEqual(fb["verdict"], "DESCRIPTIVE")
        self.assertFalse(fb["ranking_eligible"])
        self.assertIsNone(fb["fastest_arm_id"])
        self.assertIsNone(fb["arms"][0]["relative_to_fastest"])

        # Single surviving arm -> DESCRIPTIVE, never crowned fastest
        single = schedule.compare_by_cohort([fast], mode="controlled", enforce_eligibility=True)
        sb = single["snmp-python::steady-state"]
        self.assertEqual(sb["verdict"], "DESCRIPTIVE")
        self.assertFalse(sb["ranking_eligible"])
        self.assertIsNone(sb["fastest_arm_id"])

        # Missing required arm -> HOLD
        held = schedule.compare_by_cohort(
            [fast],
            mode="controlled",
            enforce_eligibility=True,
            missing_required_by_cohort={"snmp-python": ["baseline"]},
        )
        hb = held["snmp-python::steady-state"]
        self.assertEqual(hb["verdict"], "HOLD")
        self.assertFalse(hb["ranking_eligible"])

        # Overlapping ranges -> INCONCLUSIVE
        overlap_slow = {**slow, "min_ns": 950_000, "median_ns": 1_050_000, "p95_ns": 1_150_000, "p99_ns": 1_150_000, "max_ns": 1_150_000}
        inc = schedule.compare_by_cohort([fast, overlap_slow], mode="controlled", enforce_eligibility=True)
        self.assertEqual(inc["snmp-python::steady-state"]["verdict"], "INCONCLUSIVE")

    def test_transitive_suite_helpers_are_pinned_in_plan(self):
        _, pin = manifest.descriptor(ROOT / "suites" / "snmp" / "suite.json", True)
        names = {name for name, _ in pin["files"]}
        self.assertIn("ber.py", names)
        self.assertIn("workloads.py", names)

        _, smi_pin = manifest.descriptor(ROOT / "suites" / "smi" / "suite.json", True)
        smi_names = {name for name, _ in smi_pin["files"]}
        self.assertIn("accounting.py", smi_names)
        self.assertIn("corpus.py", smi_names)

    def test_host_telemetry_honest_control_mechanism(self):
        tel = quiet.collect_host_telemetry((0, 1000), (1, 2000), max_steal_fraction=0.02)
        self.assertTrue(tel["available"])
        self.assertEqual(tel["control_mechanism"], "rlimit_as+sched_setaffinity")
        noisy = quiet.collect_host_telemetry((0, 1000), (50, 2000), max_steal_fraction=0.02)
        self.assertFalse(noisy["quiet"])


@unittest.skipUnless(os.name == "posix", "POSIX CLI tests")
class DriverRequiredArmsAndPackTests(unittest.TestCase):
    def test_missing_required_arm_causes_hold_and_nonzero_compare_exit(self):
        case = test_core.Controller()
        self.addCleanup(case.doCleanups)
        case.setUp()
        good = copy.deepcopy(case.plan["arms"][0])
        good["id"] = "candidate"
        good["cohort"] = cohort.SNMP_PYTHON
        bad = copy.deepcopy(case.plan["arms"][0])
        bad["id"] = "baseline"
        bad["cohort"] = cohort.SNMP_PYTHON
        bad["identity"]["runtime"] = str(case.d / "missing-python-bin")
        case.plan["arms"] = [good, bad]
        case.plan["required_arms"] = ["candidate", "baseline"]
        mpath = case.d / "req_manifest.json"
        mpath.write_text(json.dumps(case.plan), encoding="utf-8")
        rpath = case.d / "req_receipt.json"

        # run must exit non-zero because required arm 'baseline' is unavailable
        run_proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "bench.py"), "run", str(mpath), "--out", str(rpath)],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_proc.returncode, 1)
        run_out = json.loads(run_proc.stdout)
        self.assertEqual(run_out["required_arms_failed"], ["baseline"])

        # compare must exit non-zero and emit HOLD (never rank lone survivor fastest)
        cmp_proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "bench.py"), "compare", str(mpath), str(rpath)],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(cmp_proc.returncode, 1)
        cmp_out = json.loads(cmp_proc.stdout)
        self.assertEqual(cmp_out["verdict"], "HOLD")
        self.assertFalse(cmp_out["valid"])
        self.assertEqual(cmp_out["required_arms_missing"], ["baseline"])

    def test_drift_control_persisted_and_evidence_pack_created(self):
        case = test_core.Controller()
        self.addCleanup(case.doCleanups)
        case.setUp()
        mpath = case.d / "drift_manifest.json"
        mpath.write_text(json.dumps(case.plan), encoding="utf-8")
        rpath = case.d / "drift_receipt.json"
        arm_id = case.plan["arms"][0]["id"]
        test_core.cli(
            "run", str(mpath), "--out", str(rpath),
            "--warmup", "0", "--repeats", "2", "--drift-control", arm_id,
        )
        rec = json.loads(rpath.read_text(encoding="utf-8"))
        self.assertIn("drift_control", rec)
        self.assertEqual(rec["drift_control"]["arm_id"], arm_id)
        self.assertIn("host_telemetry", rec)
        rep = test_core.cli("replay", str(mpath), str(rpath))
        self.assertTrue(rep["valid"])

        with tempfile.TemporaryDirectory() as td:
            pack_path = Path(td) / "evidence.tar.gz"
            packed = test_core.cli("pack", str(mpath), str(rpath), "--out", str(pack_path))
            self.assertTrue(packed["packed"])
            with tarfile.open(pack_path, "r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("evidence-pack/manifest.json", names)
            self.assertIn("evidence-pack/receipt.json", names)
            self.assertIn("evidence-pack/checksums.sha256", names)
            self.assertIn("evidence-pack/REPLAY.txt", names)
