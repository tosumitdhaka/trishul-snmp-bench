"""Deterministic controls for the reusable wrapper and offline replay."""

import json
import tempfile
import time
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import bench_core as core
import controller_identity as identity
import replay
from protocol import PROTOCOL, REPS, SENTINEL, panels


class IdentityTests(unittest.TestCase):
    def test_exact_controller_and_caller_or_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            here = root / ".trishul-bench-controller/suites/smi/guarded"
            here.mkdir(parents=True)
            sha = "a" * 40
            env = {
                "GITHUB_WORKSPACE": temp, "GITHUB_REPOSITORY": identity.CALLER,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_WORKFLOW_REF": identity.CALLER + "/.github/workflows/benchmark.yml@refs/heads/main",
                "BENCH_CONTROLLER_REPO": identity.REPO, "BENCH_CONTROLLER_SHA": sha,
                "BENCH_CONTROLLER_REF": identity.REPO + "/" + identity.FILE + "@" + sha,
            }
            values = {
                ("remote", "get-url", "origin"): "https://github.com/" + identity.REPO,
                ("rev-parse", "--verify", "HEAD^{commit}"): sha,
                ("status", "--porcelain", "--untracked-files=all", "--",
                 "suites/smi/guarded", identity.FILE): "",
            }

            def getter(_root, *args):
                return values[args]

            self.assertEqual(identity.verify(here, env, getter), sha)
            for field, wrong in (
                ("BENCH_CONTROLLER_SHA", ""), ("BENCH_CONTROLLER_SHA", "b" * 40),
                ("BENCH_CONTROLLER_REPO", "someone/fork"),
                ("GITHUB_REPOSITORY", "someone/fork"), ("GITHUB_REF", "refs/pull/1/merge"),
                ("GITHUB_WORKFLOW_REF", "other"),
            ):
                with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                    identity.verify(here, {**env, field: wrong}, getter)
            values["status", "--porcelain", "--untracked-files=all", "--",
                   "suites/smi/guarded", identity.FILE] = " M suites/smi/guarded/run.sh"
            with self.assertRaises(ValueError):
                identity.verify(here, env, getter)

    def test_workflow_uses_actual_called_sha_before_executing_any_controller_script(self):
        wf = (Path(__file__).resolve().parents[3] / identity.FILE).read_text()
        self.assertIn("workflow_call:", wf)
        self.assertIn("ref: ${{ job.workflow_sha }}", wf)
        self.assertIn("BENCH_CONTROLLER_REPO: ${{ job.workflow_repository }}", wf)
        self.assertLess(wf.index("Require immutable called-workflow context"), wf.index("Checkout the actual called"))
        self.assertLess(wf.index("Verify checked-out controller"), wf.index("run.sh preflight"))
        self.assertIn("runs-on: ubuntu-24.04", wf)
        self.assertNotIn("pull_request_target", wf)
        self.assertNotIn("secrets: inherit", wf)


def quiet():
    return {
        "reasons": [], "elapsed_us": 1_000_000,
        "cpus": {s: {"busy": 0.0, "total_ticks": 100, "steal_ticks": 0} for s in ("0", "1")},
        "cgroup": [{
            "pressure_delta_us": {"some": 0, "full": 0}, "throttled_us": 0,
            "throttle_counter_visible": True,
            "memory_events": {k: 0 for k in ("oom", "oom_kill", "max", "high")},
        }],
    }


def mock_receipt(root):
    """Generate synthetic timestamps/metrics only; never execute a real workload."""
    refs = {"repo": "tosumitdhaka/trishul-smi", "baseline": {"sha": "a" * 40}, "candidate": {"sha": "b" * 40}}
    witness = {"case": SENTINEL, "units": 16, "semantic_sha256": "f" * 64}
    schedule = [{**p, "kind": "descriptive", "blocks": 6} for p in panels() if p["smoke"]]
    proof = {case: {"case": case, "units": 16 if case == SENTINEL else 1, "semantic_sha256": "f" * 64}
             for case in [SENTINEL, *[p["case"] for p in schedule]]}
    checks = core.jd({arm: proof for arm in ("A", "B")}).encode()
    # Report writes the same receipt shapes as a real guarded run.
    folder = root / "export"
    report = core.Report(folder)
    (folder / "correctness.json").write_bytes(checks)
    (folder / "refs.json").write_text(core.jd(refs))
    (folder / "workflow.json").write_text(core.jd({"status": "COMPLETED", "exit_code": 0}))
    host = {"worker_cpu": 0, "supervisor_cpu": 1, "architecture": "x86_64",
            "memory_budget_bytes": 8 << 30,
            "visible_limits": [{"effective_cpus": "0-1", "memory_max": str(8 << 30)}]}
    report.summary.update(profile="smoke", comparison_kind="distinct_runtime_inputs",
                          manifest_sha256="0" * 64, provenance={"correctness_sha256": sha256(checks).hexdigest(),
                          "refs": refs}, host=host)
    report.event("start", profile="smoke", comparison_kind="distinct_runtime_inputs",
                 manifest_sha256="0" * 64, sentinel=SENTINEL, calls_per_child=REPS,
                 sentinel_witness=witness, schedule=schedule)
    report.event("host", **host)
    controller = core.Controller.__new__(core.Controller)
    controller.m = {"protocol": PROTOCOL, "cohort": "smoke", "sentinel": SENTINEL,
                    "sentinel_reps": REPS, "panels": panels(), "sentinel_witness": witness}
    controller.profile = "smoke"
    controller.report = report
    controller.deadline = time.monotonic() + 20
    controller.expected = {}

    class Host:
        def snap(self):
            return {}
        def delta(self, _a, _b, **_kwargs):
            return quiet()

    controller.host = Host()

    def one(arm, case, reps, phase, block):
        row = {"arm": arm, "case": case, "reps": reps, "phase": phase, "block": block}
        report.event("child_start", **row)
        report.event("child_exit", **row, rc=0, whole_wall_ns=500_000_000,
                     cpu_user_s=0.3, cpu_sys_s=0.0, host=quiet())
        units = 16 if case == SENTINEL else 1
        data = {**row, "rc": 0, "units": units, "native_wall_ns": 300_000_000,
                "native_cpu_ns": 250_000_000, "whole_wall_ns": 500_000_000,
                "peak_rss_bytes": 40 * 1024**2, "semantic_sha256": "f" * 64}
        report.row(data)
        report.event("sample", **data)
        controller.expected[case] = ("f" * 64, units)
        return data

    controller.one = one
    with patch.object(core.time, "sleep"):
        controller.execute()
    report.finish("DESCRIPTIVE", "smoke_not_a_release_gate")
    return folder


class ReplayTests(unittest.TestCase):
    def test_synthetic_smoke_replayed_and_mutations_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = mock_receipt(Path(temp))
            good = replay.audit(folder)
            self.assertEqual(good["recorded_status"], "DESCRIPTIVE")
            self.assertEqual((good["triplets"], good["primary_gates"]), (12, 0))
            p = folder / "summary.json"
            original = p.read_bytes()
            data = json.loads(original)
            first = next(iter(data["panels"].values()))
            first["median_units_per_second"]["B"] *= 2
            p.write_text(core.jd(data))
            with self.assertRaisesRegex(ValueError, "panel_summary_mismatch"):
                replay.audit(folder)
            p.write_bytes(original)
            raw = (folder / "rows.csv").read_bytes()
            (folder / "rows.csv").write_bytes(raw.replace(b"300000000", b"400000000", 1))
            with self.assertRaisesRegex(ValueError, "sample_csv_mismatch"):
                replay.audit(folder)

    def test_high_pressure_or_missing_counters_cannot_become_green(self):
        receipt = quiet()
        replay.check_host(receipt, ["0", "1"])
        receipt["cgroup"][0]["pressure_delta_us"]["some"] = 110_000
        with self.assertRaisesRegex(ValueError, "pressure"):
            replay.check_host(receipt, ["0", "1"])
        receipt = quiet()
        receipt["cgroup"][0]["memory_events"].pop("oom")
        with self.assertRaisesRegex(ValueError, "counters"):
            replay.check_host(receipt, ["0", "1"])
