"""Regression controls for the benchmark result boundary."""
import copy
import json
import os
import unittest

import test_core

from core import proof


@unittest.skipUnless(os.name == "posix", "POSIX pilot")
class ComparisonQualificationTests(unittest.TestCase):
    def setUp(self):
        self.case = test_core.Controller()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()

    def _steady(self):
        c = self.case
        c.plan["controls"] = {
            "mode": "controlled", "cpu": min(os.sched_getaffinity(0)),
            "timing_scope": "steady-state", "measure_ops": 4, "warmup_ops": 0,
        }
        adapter = test_core.ADAPTER.replace(
            '"observed": {"value":quadrant.run()}',
            '"timing":{"scope":"steady-state","ops":4,"elapsed_ns":4000000},'
            '"observed": {"value":quadrant.run()}',
        )
        (c.d / "bridge.py").write_text(adapter)
        test_core.dump(c.manifest, c.plan)

    @unittest.skipUnless(hasattr(os, "sched_getaffinity"), "Linux affinity")
    def test_four_operations_are_not_one(self):
        self._steady()
        c = self.case
        for repeats in (1, 2):
            with self.subTest(repeats=repeats):
                out = c.d / f"steady-{repeats}.json"
                test_core.cli("run", c.manifest, "--out", out, "--repeats", repeats)
                result = test_core.cli("compare", c.manifest, out)
                arms = next(iter(result["cohorts"].values()))["arms"]
                self.assertEqual([r["median_ops_per_sec"] for r in arms], [1000.0, 1000.0])
                self.assertEqual([r["median_ns"] for r in arms], [4000000, 4000000])
                self.assertEqual([r["ops_per_sample"] for r in arms], [4, 4])
                self.assertEqual([r["sample_unit"] for r in arms], ["operation-batch"] * 2)
                self.assertTrue(result["receipt_valid"])
                self.assertFalse(result["qualified"])
                self.assertEqual(result["qualification"], "DESCRIPTIVE")
                self.assertTrue(test_core.cli("replay", c.manifest, out)["valid"])

    def test_all_required_arms_unavailable_is_hold(self):
        c = self.case
        for arm in c.plan["arms"]:
            arm["identity"]["runtime"] = "missing"
        test_core.dump(c.manifest, c.plan)
        test_core.cli("run", c.manifest, "--out", c.trace, code=1)
        result = test_core.cli("compare", c.manifest, c.trace, code=1)
        self.assertTrue(result["valid"])
        self.assertTrue(result["receipt_valid"])
        self.assertFalse(result["qualified"])
        self.assertEqual(result["qualification"], "HOLD")
        self.assertEqual(len(result["excluded"]), 2)
        self.assertEqual(result["cohorts"], {})
        test_core.cli("compare", c.manifest, c.trace, "--require-qualified", code=1)

    def test_raw_schedule_observations_survive_and_replay(self):
        c = self.case
        test_core.cli("run", c.manifest, "--out", c.trace, "--warmup", 1,
                      "--repeats", 2, "--drift-control", c.plan["arms"][0]["id"])
        rec = json.loads(c.trace.read_text())
        self.assertEqual(len(rec["observations"]), len(rec["schedule"]))
        self.assertEqual([o["step"] for o in rec["observations"]], rec["schedule"])
        self.assertEqual([o["step"]["phase"] for o in rec["observations"]],
                         ["warmup"] * 2 + ["measured"] * 4 + ["drift-control"])
        bad = copy.deepcopy(rec)
        bad["observations"].pop()
        bad["record_sha256"] = proof.digest({k: v for k, v in bad.items() if k != "record_sha256"})
        bad_path = c.d / "bad.json"
        test_core.dump(bad_path, bad)
        test_core.cli("replay", c.manifest, bad_path, code=1)

    @unittest.skipUnless(hasattr(os, "sched_getaffinity"), "Linux affinity")
    def test_pair_policy_mismatch_is_rejected(self):
        self._steady()
        c = self.case
        # Different logical treatments may never be ranked together,
        # even if both participants report correct output.
        names = ("warmup_ops", "memory_limit_bytes")
        values = (11, 2 << 30)
        for field, value in zip(names, values):
            with self.subTest(field=field):
                first, second = copy.deepcopy(c.plan), copy.deepcopy(c.plan)
                first["arms"] = first["arms"][:1]
                second["arms"] = second["arms"][1:]
                second["controls"][field] = value
                paths = [c.d / (field + "-manifest-" + str(i)) for i in range(2)]
                receipts = [c.d / (field + "-receipt-" + str(i)) for i in range(2)]
                for plan, manifest, out in zip((first, second), paths, receipts):
                    test_core.dump(manifest, plan)
                    test_core.cli("run", manifest, "--out", out)
                test_core.cli("compare", paths[0], receipts[0], "--pair", paths[1], receipts[1], code=1)

    def test_separate_same_cohort_runs_are_held_and_unranked(self):
        c = self.case
        manifests = [c.d / f"manifest-{i}" for i in range(2)]
        receipts = [c.d / f"receipt-{i}" for i in range(2)]
        for i, (manifest, out) in enumerate(zip(manifests, receipts)):
            plan = copy.deepcopy(c.plan)
            plan["arms"] = [plan["arms"][i]]
            test_core.dump(manifest, plan)
            test_core.cli("run", manifest, "--out", out)
        result = test_core.cli("compare", manifests[0], receipts[0], "--pair",
                               manifests[1], receipts[1], code=1)
        self.assertEqual(result["qualification"], "HOLD")
        self.assertEqual(result["cohorts"], {})
        self.assertEqual(len(result["unranked"]), 2)
        self.assertTrue(any(r.startswith("unpaired_runs:") for r in result["qualification_reasons"]))

    def test_required_capability_absence_vs_optional_arm(self):
        c = self.case
        c.plan["arms"][0]["identity"]["runtime"] = "missing"
        c.plan["arms"][0]["required"] = False
        test_core.dump(c.manifest, c.plan)
        test_core.cli("run", c.manifest, "--out", c.trace)
        result = test_core.cli("compare", c.manifest, c.trace)
        self.assertEqual(result["qualification"], "DESCRIPTIVE")
        self.assertEqual(result["excluded"][0]["required"], False)
        test_core.cli("compare", c.manifest, c.trace, "--require-qualified", code=1)
        c.plan["arms"][0]["required"] = True
        test_core.dump(c.manifest, c.plan)
        next_receipt = c.d / "required-receipt"
        test_core.cli("run", c.manifest, "--out", next_receipt)
        result = test_core.cli("compare", c.manifest, next_receipt, code=1)
        self.assertEqual(result["qualification"], "HOLD")
        self.assertEqual(result["excluded"][0]["required"], True)
        self.assertEqual(len(result["unranked"]), 1)

    def test_drift_failure_cannot_be_discarded(self):
        from argparse import Namespace
        from unittest.mock import patch

        from core import driver

        c = self.case
        original = driver.execute
        observed = 0

        def flaky(*args):
            nonlocal observed
            observed += 1
            row = original(*args)
            if observed == 5:
                for key in ("raw", "proof", "fixture", "metrics", "controls"):
                    row[key] = {}
                row.update(status="mismatch", reason="synthetic drift failure")
            return row

        args = Namespace(cmd="run", file=c.manifest, out=c.trace,
                         warmup=0, repeats=2, order="balanced-serial",
                         drift_control=c.plan["arms"][0]["id"])
        with patch.object(driver, "execute", side_effect=flaky):
            driver.dispatch(args)
        rec = json.loads(c.trace.read_text())
        self.assertEqual(rec["observations"][-1]["step"]["phase"], "drift-control")
        self.assertEqual(rec["observations"][-1]["slot"]["status"], "mismatch")
        self.assertEqual(rec["slots"][0]["status"], "mismatch")
        result = test_core.cli("compare", c.manifest, c.trace, code=1)
        self.assertEqual(result["qualification"], "HOLD")

    def test_untimed_profile_and_mixed_metric_scope(self):
        c = self.case
        suite = c.d / "third.py"
        suite.write_text(test_core.SUITE.replace(
            'return {"checked": expected}',
            'return {"checked": expected, "comparison":"coverage-only", "qualification":"GO"}',
        ) + '\nUNTIMED_PROFILES = frozenset({"answer"})\n')
        test_core.cli("run", c.manifest, "--out", c.trace, "--repeats", 2, code=1)
        self.assertFalse(c.trace.exists())
        test_core.cli("run", c.manifest, "--out", c.trace)
        report = test_core.cli("compare", c.manifest, c.trace)
        self.assertEqual(report["cohorts"], {})
        self.assertEqual(report["qualification"], "DESCRIPTIVE")
        self.assertEqual(len(report["functional_results"]), 2)
        # Rehashing a different receipt schema must not bypass the trusted
        # untimed declaration. It would otherwise replay valid individual slots.
        receipt = json.loads(c.trace.read_text())
        receipt["schema"] = 2
        receipt["record_sha256"] = proof.digest({k: v for k, v in receipt.items() if k != "record_sha256"})
        altered = c.d / "scheduled-coverage.json"
        test_core.dump(altered, receipt)
        test_core.cli("replay", c.manifest, altered, code=1)
        test_core.cli("compare", c.manifest, altered, code=1)

        suite.write_text(test_core.SUITE.replace(
            'return {"checked": expected}',
            'return {"checked": expected, "comparison":"coverage-only"} if observed.get("value") == 42 else {"checked": expected}',
        ).replace('observed != expected', 'observed.get("value") not in (42, 43)'))
        (c.d / "bridge.py").write_text(test_core.ADAPTER.replace(
            '{"value":quadrant.run()}',
            '{"value":42 if ident["version"]=="2.2" else 43}',
        ))
        out = c.d / "mixed.json"
        test_core.cli("run", c.manifest, "--out", out)
        report = test_core.cli("compare", c.manifest, out, code=1)
        self.assertEqual(report["qualification"], "HOLD")
        self.assertEqual(report["cohorts"], {})
        self.assertEqual(len(report["unranked"]), 1)
        self.assertEqual(len(report["functional_results"]), 1)
