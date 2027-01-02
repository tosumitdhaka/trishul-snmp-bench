"""Unit tests for v0.2.0 core rigor: steady-state timing, memory_floor, quiet, common helpers, and bench.py lock."""
import subprocess
import sys
import unittest
from pathlib import Path

from core import common, controls, memory_floor, proof, quiet

ROOT = Path(__file__).resolve().parents[1]


class CommonHelpersTests(unittest.TestCase):
    def test_parse_strict_json_accepts_str_and_bytes_and_rejects_bad(self):
        self.assertEqual(common.parse_strict_json('{"a": 1}'), {"a": 1})
        self.assertEqual(common.parse_strict_json(b'{"a": 1}'), {"a": 1})
        for bad in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}', 123):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                common.parse_strict_json(bad)

    def test_detect_cli_version_stdout_stderr_and_rejections(self):
        ver = common.detect_cli_version(
            [sys.executable, "-c", "import sys; print('TOOL version 2.4.1', file=sys.stderr)"],
            r"version\s+(?P<version>[0-9.]+)",
        )
        self.assertEqual(ver, "2.4.1")
        with self.assertRaises(ValueError):
            common.detect_cli_version(
                [sys.executable, "-c", "import sys; print('TOOL version 1.0'); sys.exit(1)"],
                r"version\s+(?P<version>[0-9.]+)",
            )
        with self.assertRaises(ValueError):
            common.detect_cli_version(["-bad-exe"], r"(?P<version>[0-9.]+)")
        with self.assertRaises(ValueError):
            common.detect_cli_version([sys.executable, "-c", "print('ok')"], r"([0-9.]+)")
        with self.assertRaises(ValueError):
            common.detect_cli_version([sys.executable, "-c", "print('no match')"], r"(?P<version>[0-9.]+)")


class SteadyStateTimingTests(unittest.TestCase):
    def test_validate_steady_state_timing_invariants(self):
        valid = {"scope": "steady-state", "elapsed_ns": 1000, "ops": 3, "per_op_ns": [300, 300, 350]}
        self.assertEqual(controls.validate_steady_state_timing(valid, 3), valid)
        no_per_op = {"scope": "steady-state", "elapsed_ns": 500, "ops": 2}
        self.assertEqual(controls.validate_steady_state_timing(no_per_op, 2), no_per_op)

        bad_cases = [
            None,
            {"scope": "startup-inclusive", "elapsed_ns": 100, "ops": 1},
            {"scope": "steady-state", "elapsed_ns": 100, "ops": 2},
            {"scope": "steady-state", "elapsed_ns": True, "ops": 3},
            {"scope": "steady-state", "elapsed_ns": 0, "ops": 3},
            {"scope": "steady-state", "elapsed_ns": 100, "ops": 3, "per_op_ns": [50, 50]},
            {"scope": "steady-state", "elapsed_ns": 100, "ops": 3, "per_op_ns": [40, 40, 40]},
            {"scope": "steady-state", "elapsed_ns": 100, "ops": 3, "per_op_ns": [10, 0, 10]},
        ]
        for case in bad_cases:
            with self.subTest(case=case), self.assertRaises(controls.ControlError):
                controls.validate_steady_state_timing(case, 3)

    def test_policy_mode_accepts_steady_state_ops(self):
        pol = {"mode": "controlled", "cpu": 0, "timing_scope": "steady-state", "warmup_ops": 5, "measure_ops": 50}
        self.assertEqual(controls.policy_mode(pol), "controlled")
        with self.assertRaises(controls.ControlError):
            controls.policy_mode({**pol, "measure_ops": 0})
        with self.assertRaises(controls.ControlError):
            controls.policy_mode({**pol, "warmup_ops": True})

    def test_replay_requires_timing_on_steady_state(self):
        pol = {"mode": "controlled", "cpu": 0, "timing_scope": "steady-state", "measure_ops": 2}
        row = {
            "id": "a",
            "arm": "a",
            "identity": {"name": "x"},
            "status": "controlled_ok",
            "reason": "",
            "raw": {"v": 1},
            "fixture": {"f": 1},
            "proof": {"p": 1},
            "metrics": {
                "scope": proof.SCOPE,
                "wall_ns": 1000,
                "controller_cpu_ns": 10,
                "waited_children_cpu_ns": 20,
                "controller_lifetime_peak_rss_bytes": 100,
                "waited_child_lifetime_max_peak_rss_bytes": 200,
                "phase_wall_ns": {
                    "fixture_setup": 200,
                    "whole_participant_invocation": 600,
                    "finish_and_teardown": 200,
                },
            },
            "controls": {
                "fixture_host_start": {"pid": 1, "affinity": [0], "as_limit_bytes": [controls.GIB, None]},
                "fixture_host_end": {"pid": 1, "affinity": [0], "as_limit_bytes": [controls.GIB, None]},
                "participant_pre_exec": {"pid": 2, "affinity": [0], "as_limit_bytes": [controls.GIB, controls.GIB]},
                "process_tree_cap": "not-verified",
            },
        }
        plan_sha = "0" * 64
        expected = [{"id": "a", "arm": "a", "identity": {"name": "x"}, "eligible": True}]
        rec_missing = proof.receipt_v2(plan_sha, [row])
        with self.assertRaisesRegex(ValueError, "missing required timing"):
            proof.replay(rec_missing, plan_sha, expected, lambda r: r["proof"], pol)

        row_ok = {
            **row,
            "timing": {"scope": "steady-state", "elapsed_ns": 400, "ops": 2, "per_op_ns": [150, 200]},
            "samples_ns": [400],
            "timing_distribution": {
                "count": 1,
                "min_ns": 400,
                "p50_ns": 400,
                "p95_ns": 400,
                "p99_ns": 400,
                "max_ns": 400,
                "median_ops_per_sec": 2_500_000.0,
            },
        }
        rec_ok = proof.receipt_v2(plan_sha, [row_ok])
        out = proof.replay(rec_ok, plan_sha, expected, lambda r: r["proof"], pol)
        self.assertEqual(out["successful"], 1)


class MemoryFloorAndQuietTests(unittest.TestCase):
    def test_memory_floor_parsing_and_measurement(self):
        sample = "Name:\tpython3\nVmPeak:\t   54321 kB\nVmHWM:\t   12345 kB\nVmRSS:\t    9999 kB\n"
        self.assertEqual(memory_floor.parse_proc_status(sample), {"VmPeak": 54321, "VmHWM": 12345, "VmRSS": 9999})
        res = memory_floor.measure_child_peak_rss_bytes(pid=None)
        self.assertIn(res["source"], ("proc-vmhwm", "rusage-children-fallback", "unavailable"))

    def test_quiet_host_stat_parsing_and_udp_audit(self):
        before = quiet.parse_proc_stat_cpu("cpu  100 0 100 790 0 0 0 10 0 0\n")
        after = quiet.parse_proc_stat_cpu("cpu  110 0 110 860 0 0 0 20 0 0\n")
        self.assertEqual(before, (10, 1000))
        self.assertEqual(after, (20, 1100))
        ev = quiet.evaluate_host_quiet(before, after, max_steal_fraction=0.05)
        self.assertTrue(ev["available"])
        self.assertFalse(ev["quiet"])
        self.assertAlmostEqual(ev["steal_fraction"], 0.1)

        ev_none = quiet.evaluate_host_quiet(None, None)
        self.assertFalse(ev_none["available"])
        self.assertTrue(ev_none["quiet"])

        obs = quiet.observe(lambda _rem: False)
        self.assertEqual(quiet.check(obs), obs)
        with self.assertRaises(ValueError):
            quiet.check({"window_ms": quiet.MS, "extra": 1, "limited": False})


class BenchCliAliasTests(unittest.TestCase):
    def test_bench_lock_alias_and_drift_control_flag_in_help(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "bench.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("lock", proc.stdout)

        run_help = subprocess.run(
            [sys.executable, "-B", str(ROOT / "bench.py"), "run", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run_help.returncode, 0)
        self.assertIn("--drift-control", run_help.stdout)


if __name__ == "__main__":
    unittest.main()
