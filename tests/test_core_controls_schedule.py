import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from core import controls, schedule


class ControlsParameterizedTests(unittest.TestCase):
    def test_backward_compatible_policies(self):
        self.assertEqual(controls.policy_mode({"mode": "functional"}), "functional")
        self.assertEqual(controls.policy_mode({"mode": "controlled", "cpu": 0}), "controlled")

    def test_optional_parameters_accepted(self):
        self.assertEqual(
            controls.policy_mode(
                {
                    "mode": "controlled",
                    "cpu": 0,
                    "memory_limit_bytes": 512 * 1024 * 1024,
                    "cpu_set": [1, 0],
                    "timing_scope": "steady-state",
                }
            ),
            "controlled",
        )
        self.assertEqual(
            controls.policy_mode(
                {
                    "mode": "controlled",
                    "cpu": 0,
                    "timing_scope": "startup-inclusive",
                }
            ),
            "controlled",
        )

    def test_rejects_invalid_and_bool_parameters(self):
        bad_policies = [
            {"mode": "controlled", "cpu": 0, "memory_limit_bytes": True},
            {"mode": "controlled", "cpu": 0, "memory_limit_bytes": 0},
            {"mode": "controlled", "cpu": 0, "memory_limit_bytes": -1024},
            {"mode": "controlled", "cpu": 0, "memory_limit_bytes": 1.5},
            {"mode": "controlled", "cpu": 0, "cpu_set": []},
            {"mode": "controlled", "cpu": 0, "cpu_set": [True]},
            {"mode": "controlled", "cpu": 0, "cpu_set": [-1]},
            {"mode": "controlled", "cpu": 0, "cpu_set": [0, 0]},
            {"mode": "controlled", "cpu": 0, "cpu_set": "0"},
            {"mode": "controlled", "cpu": 0, "timing_scope": "warm"},
            {"mode": "controlled", "cpu": 0, "timing_scope": 123},
            {"mode": "controlled", "cpu": 0, "unknown": 1},
            {"mode": "functional", "timing_scope": "steady-state"},
        ]
        for policy in bad_policies:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                controls.policy_mode(policy)

    @unittest.skipUnless(
        hasattr(os, "sched_setaffinity") and controls.resource is not None,
        "requires sched_setaffinity and resource",
    )
    def test_slot_restores_affinity_even_if_setrlimit_raises(self):
        original_cpus = {0, 1}
        original_limits = (controls.resource.RLIM_INFINITY, controls.resource.RLIM_INFINITY)
        restored_affinities = []

        def fake_setaffinity(pid, cpus):
            restored_affinities.append((pid, set(cpus)))

        def fake_setrlimit(kind, values):
            if values == original_limits:
                raise OSError("simulated setrlimit restore failure")

        policy = {"mode": "controlled", "cpu": 0, "memory_limit_bytes": 256 * 1024 * 1024}
        with (
            patch.object(os, "sched_getaffinity", return_value=original_cpus),
            patch.object(os, "sched_setaffinity", side_effect=fake_setaffinity),
            patch.object(controls.resource, "getrlimit", return_value=original_limits),
            patch.object(controls.resource, "setrlimit", side_effect=fake_setrlimit),
        ):
            with self.assertRaisesRegex(OSError, "simulated setrlimit restore failure"):
                with controls.slot(policy):
                    pass

        self.assertEqual(restored_affinities[0], (0, {0}))
        self.assertEqual(restored_affinities[-1], (0, original_cpus))

    def test_validate_controls_honors_custom_cpu_set_and_memory_limit(self):
        mem = 512 * 1024 * 1024
        policy = {
            "mode": "controlled",
            "cpu": 0,
            "cpu_set": [0],
            "memory_limit_bytes": mem,
            "timing_scope": "steady-state",
        }
        obs = {
            "fixture_host_start": {"pid": 100, "affinity": [0], "as_limit_bytes": [mem, None]},
            "fixture_host_end": {"pid": 100, "affinity": [0], "as_limit_bytes": [mem, None]},
            "participant_pre_exec": {"pid": 200, "affinity": [0], "as_limit_bytes": [mem, mem]},
            "process_tree_cap": "not-verified",
        }
        controls.validate_controls(obs, policy)

        tampered_cap = copy.deepcopy(obs)
        tampered_cap["process_tree_cap"] = "verified"
        with self.assertRaises(ValueError):
            controls.validate_controls(tampered_cap, policy)

        wrong_mem = copy.deepcopy(obs)
        wrong_mem["participant_pre_exec"]["as_limit_bytes"] = [controls.GIB, controls.GIB]
        with self.assertRaises(ValueError):
            controls.validate_controls(wrong_mem, policy)

        wrong_cpu = copy.deepcopy(obs)
        wrong_cpu["participant_pre_exec"]["affinity"] = [1]
        with self.assertRaises(ValueError):
            controls.validate_controls(wrong_cpu, policy)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux per-process resource controls")
    def test_linux_custom_memory_limit_and_cpu_set_restore(self):
        import resource

        cpus = os.sched_getaffinity(0)
        limits = resource.getrlimit(resource.RLIMIT_AS)
        cpu = min(cpus)
        mem = 512 * 1024 * 1024
        policy = {
            "mode": "controlled",
            "cpu": cpu,
            "cpu_set": [cpu],
            "memory_limit_bytes": mem,
            "timing_scope": "steady-state",
        }
        with tempfile.TemporaryDirectory() as work, controls.slot(policy) as sample:
            path = Path(work, "worker.json")
            cmd = [
                sys.executable,
                "-I",
                "-c",
                "import resource,os,json; print(json.dumps([list(os.sched_getaffinity(0)),"
                "list(resource.getrlimit(resource.RLIMIT_AS)),os.getpid()]))",
            ]
            out = subprocess.check_output(controls.wrap(cmd, policy, path), timeout=10)
            seen = sample.observations([path])
            self.assertEqual(
                json.loads(out),
                [[cpu], [mem, mem], seen["participant_pre_exec"]["pid"]],
            )
            self.assertEqual(seen["process_tree_cap"], "not-verified")
            controls.validate_controls(seen, policy)
        self.assertEqual(os.sched_getaffinity(0), cpus)
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), limits)


class ScheduleTests(unittest.TestCase):
    def test_balanced_serial_ab_ba_and_drift_control(self):
        sched = schedule.build_schedule(
            ["A", "B", "C"],
            warmup_runs=1,
            measured_repeats=3,
            order="balanced-serial",
            drift_control_id="A",
        )
        self.assertEqual([item["index"] for item in sched], list(range(len(sched))))
        warmup = [item for item in sched if item["phase"] == "warmup"]
        measured_r0 = [item["arm_id"] for item in sched if item["phase"] == "measured" and item["repeat"] == 0]
        measured_r1 = [item["arm_id"] for item in sched if item["phase"] == "measured" and item["repeat"] == 1]
        measured_r2 = [item["arm_id"] for item in sched if item["phase"] == "measured" and item["repeat"] == 2]
        self.assertEqual([item["arm_id"] for item in warmup], ["A", "B", "C"])
        self.assertEqual(measured_r0, ["A", "B", "C"])
        self.assertEqual(measured_r1, ["C", "B", "A"])
        self.assertEqual(measured_r2, ["A", "B", "C"])
        self.assertEqual(sched[-1], {"index": 12, "arm_id": "A", "phase": "drift-control", "repeat": 0})

    def test_serial_order_and_zero_warmup(self):
        sched = schedule.build_schedule(["A", "B"], warmup_runs=0, measured_repeats=2, order="serial")
        self.assertEqual(
            sched,
            [
                {"index": 0, "arm_id": "A", "phase": "measured", "repeat": 0},
                {"index": 1, "arm_id": "B", "phase": "measured", "repeat": 0},
                {"index": 2, "arm_id": "A", "phase": "measured", "repeat": 1},
                {"index": 3, "arm_id": "B", "phase": "measured", "repeat": 1},
            ],
        )

    def test_build_schedule_validation(self):
        cases = [
            ([], 1, 3, "balanced-serial", None),
            (["A", "A"], 1, 3, "balanced-serial", None),
            (["A", ""], 1, 3, "balanced-serial", None),
            (["A"], -1, 3, "balanced-serial", None),
            (["A"], True, 3, "balanced-serial", None),
            (["A"], 1, 0, "balanced-serial", None),
            (["A"], 1, True, "balanced-serial", None),
            (["A"], 1, 3, "random", None),
            (["A"], 1, 3, "balanced-serial", "Z"),
        ]
        for args in cases:
            with self.subTest(args=args), self.assertRaises(ValueError):
                schedule.build_schedule(*args)

    def test_summarize_ns_quantiles_monotonic_and_ops(self):
        samples = [i * 1_000 for i in range(100, 0, -1)]
        summary = schedule.summarize_ns(samples, ops_per_sample=2)
        self.assertEqual(summary["count"], 100)
        self.assertEqual(summary["min_ns"], 1_000)
        self.assertEqual(summary["p50_ns"], 50_000)
        self.assertEqual(summary["p95_ns"], 95_000)
        self.assertEqual(summary["p99_ns"], 99_000)
        self.assertEqual(summary["max_ns"], 100_000)
        self.assertEqual(summary["median_ops_per_sec"], round((2 * 1_000_000_000) / 50_000, 6))
        self.assertLessEqual(summary["min_ns"], summary["p50_ns"])
        self.assertLessEqual(summary["p50_ns"], summary["p95_ns"])
        self.assertLessEqual(summary["p95_ns"], summary["p99_ns"])
        self.assertLessEqual(summary["p99_ns"], summary["max_ns"])

        single = schedule.summarize_ns([250])
        self.assertEqual(
            single,
            {
                "count": 1,
                "min_ns": 250,
                "p50_ns": 250,
                "p95_ns": 250,
                "p99_ns": 250,
                "max_ns": 250,
                "median_ops_per_sec": 4_000_000.0,
            },
        )

    def test_summarize_ns_rejects_bad_inputs(self):
        for bad in ([], [0], [-5], [True], [10, False], [1.5], "10"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                schedule.summarize_ns(bad)
        for bad_ops in (0, -1, True, 1.5):
            with self.subTest(bad_ops=bad_ops), self.assertRaises(ValueError):
                schedule.summarize_ns([100], ops_per_sample=bad_ops)

    def test_compare_by_cohort_strict_separation_and_ranking(self):
        entries = [
            {
                "arm_id": "py-slow",
                "cohort": "python",
                "timing_scope": "steady-state",
                "median_ns": 2_000,
                "p95_ns": 2_500,
                "p99_ns": 3_000,
                "median_ops_per_sec": 500_000.0,
            },
            {
                "arm_id": "py-fast",
                "cohort": "python",
                "timing_scope": "steady-state",
                "median_ns": 1_000,
                "p95_ns": 1_200,
                "p99_ns": 1_500,
                "median_ops_per_sec": 1_000_000.0,
            },
            {
                "arm_id": "py-startup",
                "cohort": "python",
                "timing_scope": "startup-inclusive",
                "median_ns": 50_000,
                "p95_ns": 55_000,
                "p99_ns": 60_000,
                "median_ops_per_sec": 20_000.0,
            },
            {
                "arm_id": "rs-native",
                "cohort": "rust-native",
                "timing_scope": "steady-state",
                "median_ns": 200,
                "p95_ns": 250,
                "p99_ns": 300,
                "median_ops_per_sec": 5_000_000.0,
            },
        ]
        report = schedule.compare_by_cohort(entries)
        self.assertEqual(
            list(report.keys()),
            [
                "python::startup-inclusive",
                "python::steady-state",
                "rust-native::steady-state",
            ],
        )

        py_steady = report["python::steady-state"]
        self.assertEqual(py_steady["fastest_arm_id"], "py-fast")
        self.assertEqual([a["arm_id"] for a in py_steady["arms"]], ["py-fast", "py-slow"])
        self.assertEqual([a["relative_to_fastest"] for a in py_steady["arms"]], [1.0, 2.0])

        py_startup = report["python::startup-inclusive"]
        self.assertEqual(py_startup["fastest_arm_id"], "py-startup")
        self.assertEqual(py_startup["arms"][0]["relative_to_fastest"], 1.0)

        rs_steady = report["rust-native::steady-state"]
        self.assertEqual(rs_steady["fastest_arm_id"], "rs-native")
        self.assertEqual(len(rs_steady["arms"]), 1)

    def test_compare_by_cohort_validation(self):
        base = {
            "arm_id": "A",
            "cohort": "python",
            "timing_scope": "steady-state",
            "median_ns": 100,
            "p95_ns": 120,
            "p99_ns": 150,
            "median_ops_per_sec": 10_000_000.0,
        }
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([base, copy.deepcopy(base)])
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([{**base, "timing_scope": "invalid"}])
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([{**base, "median_ns": True}])
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([{**base, "median_ops_per_sec": float("inf")}])
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([{k: v for k, v in base.items() if k != "p99_ns"}])


if __name__ == "__main__":
    unittest.main()


class TestCriticHardening(unittest.TestCase):
    def test_cpu_must_be_in_cpu_set(self):
        with self.assertRaises(ValueError):
            controls.policy_mode({"mode": "controlled", "cpu": 0, "cpu_set": [1, 2]})
        self.assertEqual(
            controls.policy_mode({"mode": "controlled", "cpu": 1, "cpu_set": [1, 2]}),
            "controlled",
        )

    def test_compare_by_cohort_rejects_inverted_quantiles(self):
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([
                {
                    "arm_id": "bad",
                    "cohort": "python.snmp.typed",
                    "timing_scope": "steady-state",
                    "median_ns": 200,
                    "p95_ns": 150,
                    "p99_ns": 300,
                    "median_ops_per_sec": 5_000_000.0,
                }
            ])
        with self.assertRaises(ValueError):
            schedule.compare_by_cohort([
                {
                    "arm_id": "bad2",
                    "cohort": "python.snmp.typed",
                    "timing_scope": "steady-state",
                    "median_ns": 100,
                    "p95_ns": 300,
                    "p99_ns": 250,
                    "median_ops_per_sec": 10_000_000.0,
                }
            ])

    def test_compare_by_cohort_forwards_and_validates_count_min_max(self):
        base = {
            "arm_id": "a1",
            "cohort": "python-snmp-typed",
            "timing_scope": "startup-inclusive",
            "count": 5,
            "min_ns": 90,
            "median_ns": 100,
            "p95_ns": 120,
            "p99_ns": 150,
            "max_ns": 160,
            "median_ops_per_sec": 10_000_000.0,
        }
        report = schedule.compare_by_cohort([base])
        arm = report["python-snmp-typed::startup-inclusive"]["arms"][0]
        self.assertEqual(arm["count"], 5)
        self.assertEqual(arm["min_ns"], 90)
        self.assertEqual(arm["max_ns"], 160)

        for bad in (
            {**base, "count": 0},
            {**base, "count": -1},
            {**base, "count": True},
            {**base, "min_ns": -1},
            {**base, "min_ns": True},
            {**base, "min_ns": 101},
            {**base, "max_ns": -1},
            {**base, "max_ns": False},
            {**base, "max_ns": 149},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                schedule.compare_by_cohort([bad])

