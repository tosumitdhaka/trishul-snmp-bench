"""Tests for premeasurement artifact and current-workflow provenance binding."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import export
import provenance as p
import replay
import test_reusable_guarded as mocks


def synthetic_context(_env):
    return {
        "harness_sha": "a" * 40, "caller_sha": "b" * 40,
        "controller_workflow_ref": p.REPO + "/" + p.FILE + "@" + "a" * 40,
        "controller_repository": p.REPO, "workflow_ref": p.CALLER + "/.github/workflows/benchmark.yml@refs/heads/main",
        "workflow_sha": "b" * 40, "job": "compare", "run_id": "12345", "run_attempt": "1",
        "runner_environment": "github-hosted", "runner_arch": "X64", "runner_os": "ubuntu24",
        "runner_image": "20270101.1.1", "kernel": "test-only", "ubuntu_release": "24.04", "toolchain": sys.version,
    }


def write(folder, filename, value):
    (folder / filename).write_text(p.canonical(value) + "\n")


def live_fixture(folder):
    """Convert deterministic mock rows to a test-only premeasurement envelope."""
    context = synthetic_context({})
    lock = (p.HERE / "inputs.lock.json").read_bytes()
    refs = {"schema": 1, "repo": p.CALLER, "baseline": {"sha": "c" * 40, "tag": "v0.6.3"},
            "candidate": {"sha": "d" * 40, "tag": "v0.6.4"}}
    write(folder, "refs.json", refs)
    stage = {"format": 1, "refs": refs, "comparison_kind": "distinct_runtime_inputs",
             "trees": {"A": "e" * 40, "B": "f" * 40}, "profile": p.parse(lock)["profile"],
             "inputs_lock_sha256": p.sha(lock), **context}
    write(folder, "stage-provenance.json", stage)
    for arm, key in (("A", "baseline"), ("B", "candidate")):
        wheel, sdist = p.sha((arm + "wheel").encode()), p.sha((arm + "sdist").encode())
        build = {"version": refs[key]["tag"][1:], "wheel_sha256": wheel, "sdist_sha256": sdist,
                 "runtime_files": 45, "python_sha256": p.sha(Path(sys.executable).read_bytes()),
                 "common_dependency_lock": p.sha(lock), "source_sha": refs[key]["sha"]}
        write(folder, "build-" + arm + ".json", {"build": build,
              "verified_artifacts": {"wheel_sha256": wheel, "sdist_sha256": sdist,
                                     "wheel_bytes": 100, "sdist_bytes": 200}})
    (folder / "correctness-before.json").write_bytes((folder / "correctness.json").read_bytes())
    wanted = p.expected_provenance(folder, "smoke", env={}, runtime_context=synthetic_context)
    raw = p.canonical({"cohort": "smoke", "provenance": wanted}).encode()
    write(folder, "expected.json", p.prepare(folder, raw, "smoke", env={}, runtime_context=synthetic_context))
    summary = json.loads((folder / "summary.json").read_bytes())
    summary["provenance"] = wanted
    summary["manifest_sha256"] = p.sha(raw)
    events = [json.loads(line) for line in (folder / "events.jsonl").read_bytes().splitlines()]
    events[0]["manifest_sha256"] = summary["manifest_sha256"]
    event_bytes = "".join(p.canonical(e) + "\n" for e in events).encode()
    (folder / "events.jsonl").write_bytes(event_bytes)
    summary["events_sha256"] = p.sha(event_bytes)
    write(folder, "summary.json", summary)
    return summary


class LiveProvenanceTests(unittest.TestCase):
    def test_live_summary_only_provenance_mutations_hold(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = mocks.mock_receipt(Path(temp))
            summary = live_fixture(folder)
            original = p.verify_live

            def verify(folder, summary, profile, *, env):
                return original(folder, summary, profile, env=env, runtime_context=synthetic_context)

            with patch.object(p, "verify_live", side_effect=verify):
                self.assertEqual(replay.audit(folder, live=True, profile="smoke")["numeric_replay"], "MATCH")
                for field, wrong in (
                    ("harness_sha", "incorrect-controller"), ("caller_sha", "incorrect-caller"),
                    ("runner_environment", "self-hosted"), ("run_attempt", "999"),
                    ("artifact_sha256", {"A": "b" * 64, "B": "a" * 64}),
                    ("toolchain", {"python": "wrong", "python_binary_sha256": "a" * 64, "common_wheel_lock": "b" * 64}),
                ):
                    mutated = {**summary, "provenance": {**summary["provenance"], field: wrong}}
                    write(folder, "summary.json", mutated)
                    with self.subTest(field=field), self.assertRaisesRegex(ValueError, "provenance_mismatch"):
                        replay.audit(folder, live=True, profile="smoke")
                    # Historical numerical replay is explicitly not provenance authentication.
                    self.assertEqual(replay.audit(folder)["numeric_replay"], "MATCH")
                write(folder, "summary.json", summary)
                h = json.loads((folder / "build-A.json").read_bytes())
                h["verified_artifacts"]["wheel_sha256"] = "7" * 64
                write(folder, "build-A.json", h)
                with self.assertRaisesRegex(ValueError, "build_artifact_mismatch"):
                    replay.audit(folder, live=True, profile="smoke")

    def test_context_rejects_wrong_runner_or_retry_before_provenance_binding(self):
        expected = synthetic_context({})
        env = {
            "GITHUB_REPOSITORY": p.CALLER, "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": expected["workflow_ref"], "GITHUB_WORKFLOW_SHA": expected["workflow_sha"],
            "GITHUB_SHA": expected["caller_sha"], "BENCH_CONTROLLER_REPO": p.REPO,
            "BENCH_CONTROLLER_REF": expected["controller_workflow_ref"], "BENCH_CONTROLLER_SHA": expected["harness_sha"],
            "GITHUB_RUN_ID": "12345", "GITHUB_RUN_ATTEMPT": "1", "BENCH_RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "ImageOS": "ubuntu24",
            "ImageVersion": expected["runner_image"], "GITHUB_JOB": "compare",
        }
        with patch.object(p.platform, "freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), \
             patch.object(p.sys, "version_info", (3, 12, 16)):
            self.assertEqual(p.context(env)["caller_sha"], expected["caller_sha"])
            for field, bad in (("GITHUB_RUN_ATTEMPT", "2"), ("BENCH_RUNNER_ENVIRONMENT", "self-hosted"),
                               ("BENCH_CONTROLLER_SHA", ""), ("GITHUB_WORKFLOW_SHA", "incorrect")):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    p.context({**env, field: bad})

    def test_exporter_hashes_actual_wheel_and_sdist_not_just_claims(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            wd = root / "build-A"
            (wd / "dist").mkdir(parents=True)
            wheel, sdist = wd / "dist/model.whl", wd / "dist/model.tar.gz"
            wheel.write_bytes(b"synthetic wheel")
            sdist.write_bytes(b"synthetic sdist")
            receipt = {"version": "0.6.3", "wheel_sha256": p.sha(wheel.read_bytes()),
                       "sdist_sha256": p.sha(sdist.read_bytes()), "runtime_files": 45, "python_sha256": "a" * 64,
                       "common_dependency_lock": "b" * 64, "source_sha": "c" * 40}
            write(wd, "build.json", receipt)
            self.assertEqual(export.verified_build(root, "A")["verified_artifacts"]["wheel_sha256"], receipt["wheel_sha256"])
            wheel.write_bytes(b"other valid-sized bytes")
            with self.assertRaisesRegex(ValueError, "artifact hash differs"):
                export.verified_build(root, "A")

    def test_workflow_renders_only_after_live_replay(self):
        wf = (p.HERE.parents[2] / p.FILE).read_text()
        launcher = (p.HERE / "run.sh").read_text()
        self.assertIn("--live --profile", wf)
        self.assertLess(wf.index("replay.py"), wf.index("render.py"))
        self.assertIn("trusted provenance or numerical replay did not qualify", wf)
        self.assertNotIn("render.py", launcher)
        self.assertLess(launcher.index("stage=measurement_commitment"), launcher.index("stage=measurement\n"))
