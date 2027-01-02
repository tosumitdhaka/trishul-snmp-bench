"""Unit tests for v0.1.4 core controls, replay, identity, attest, and compare hardening."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_core
import test_core_driver_compare as tdc

from core import (
    artifacts,
    attest,
    common,
    controls,
    driver,
    identity,
    manifest,
    proof,
    schedule,
)


class ControlsAndManifestTests(unittest.TestCase):
    def test_manifest_accepts_parameterized_controls_and_rejects_bad(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "suite.py").write_text("pass\n", encoding="utf-8")
            (d / "suite.json").write_text(json.dumps({
                "id": "s", "protocol": 1, "capabilities": ["p"], "entry": "suite.py",
            }), encoding="utf-8")
            (d / "adapter.py").write_text("pass\n", encoding="utf-8")
            (d / "adapter.json").write_text(json.dumps({
                "id": "a", "protocol": 1, "capabilities": ["p"],
                "interface": "python-api", "argv": ["{runtime}", "-I", "-B", "adapter.py"],
            }), encoding="utf-8")
            (d / "oracle.json").write_text("{}", encoding="utf-8")
            ident = {
                "runtime": "adapter.py",
                "runtime_sha256": "a" * 64,
                "environment_sha256": "b" * 64,
                "packages": [{"distribution": "pkg", "module": "pkg", "version": "1.0", "tree_sha256": "c" * 64}],
            }
            plan = {
                "schema": 1,
                "profile": {"suite": "suite.json", "id": "p", "params": {}, "oracle": "oracle.json"},
                "controls": {
                    "mode": "controlled",
                    "cpu": 0,
                    "cpu_set": [0],
                    "memory_limit_bytes": 512 * 1024 * 1024,
                    "timing_scope": "steady-state",
                },
                "arms": [{"id": "arm1", "adapter": "adapter.json", "cohort": "snmp-python-typed", "identity": ident}],
            }
            mpath = d / "manifest.json"
            mpath.write_text(json.dumps(plan), encoding="utf-8")
            loaded = manifest.load(mpath)
            self.assertEqual(loaded[4]["timing_scope"], "steady-state")

            for bad_ctrl in (
                {"mode": "controlled", "cpu": 0, "unknown": 1},
                {"mode": "controlled", "cpu": 0, "timing_scope": "bogus"},
                {"mode": "controlled", "cpu": 0, "memory_limit_bytes": 0},
                {"mode": "functional", "timing_scope": "steady-state"},
            ):
                plan["controls"] = bad_ctrl
                mpath.write_text(json.dumps(plan), encoding="utf-8")
                with self.subTest(bad_ctrl=bad_ctrl), self.assertRaises(controls.ControlError):
                    manifest.load(mpath)

    def test_native_executable_resolves_and_hashes_wrapper_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            wrapper = d / "wrap_cli.py"
            wrapper.write_text("print('{}')\n", encoding="utf-8")
            desc = d / "cli.json"
            desc.write_text(json.dumps({
                "id": "cli", "protocol": 1, "capabilities": ["p"],
                "interface": "native-executable",
                "argv": ["{runtime}", "-I", "-B", "wrap_cli.py", "tool"],
            }), encoding="utf-8")
            data, lock = manifest.descriptor(desc, False)
            self.assertEqual(Path(data["argv"][3]), wrapper.absolute())
            self.assertEqual(lock["files"], [("wrap_cli.py", common.filehash(wrapper))])

            desc.write_text(json.dumps({
                "id": "cli", "protocol": 1, "capabilities": ["p"],
                "interface": "native-executable",
                "argv": ["{runtime}", "wrap_cli.py"],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "isolated"):
                manifest.descriptor(desc, False)


class IdentityAndStderrTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX wrapper")
    def test_wrapper_origin_is_target_and_regex_requires_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            target = d / "tool-bin"
            target.write_bytes(b"bin")
            wrap = d / "wrap.sh"
            wrap.write_text('#!/bin/sh\nprintf \'{"name":"tool","version":"1.2"}\\n\'\n', encoding="utf-8")
            wrap.chmod(0o755)
            _, origin = identity.inspect({
                "runtime": "wrap.sh",
                "executable": {
                    "name": "tool", "version": "1.2", "version_args": ["--version-json"],
                    "version_mode": "wrapper", "target": "tool-bin",
                },
            }, d)
            self.assertEqual(origin, str(target.resolve()))

            fail_sh = d / "fail.sh"
            fail_sh.write_text('#!/bin/sh\nprintf "tool 1.2\\n"\nexit 2\n', encoding="utf-8")
            fail_sh.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "failed"):
                identity._check_regex_version([str(fail_sh)], r"tool (?P<version>[0-9.]+)", "1.2")

    def test_protocol_rejects_non_empty_stderr(self):
        cmd = [sys.executable, "-I", "-c", "import sys; sys.stderr.write('warn\\n'); print('{}')"]
        with self.assertRaisesRegex(ValueError, "stderr"):
            common.protocol(cmd, {})

    def test_driver_control_error_classification_no_substring_hack(self):
        fake_slot = {"id": "a", "arm": "a", "identity": {"interface": "x", "lock_sha256": "0" * 64}}
        a = {"id": "a", "identity": {"runtime": "x", "packages": []}}
        adapter = {"capabilities": ["p"], "interface": "python-api", "argv": ["{runtime}"]}
        profile = {"id": "p"}
        with patch.object(driver, "inspect", side_effect=ValueError("unexpected CPU word in output limit")):
            row = driver.execute(a, adapter, fake_slot["identity"], Path("."), None, profile, {"mode": "functional"}, controls)
            self.assertEqual(row["status"], "mismatch")
        with patch.object(driver, "inspect", side_effect=controls.ControlError("affinity rejected")):
            row = driver.execute(a, adapter, fake_slot["identity"], Path("."), None, profile, {"mode": "functional"}, controls)
            self.assertEqual(row["status"], "blocked")


class AttestAndReplayHardeningTests(unittest.TestCase):
    def test_attest_rejects_untracked_site_packages_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            env_info = test_core.isolated_wheel(d, "1.0")
            exe = env_info["runtime"]
            purelib = Path(subprocess.check_output(
                [exe, "-I", "-c", 'import sysconfig;print(sysconfig.get_path("purelib"))'],
                text=True,
            ).strip())
            (purelib / "evil.pth").write_text("import os\n", encoding="utf-8")
            items = [{**env_info["packages"][0], "wheel": {"path": str(d / env_info["packages"][0]["wheel"]["path"])}}]
            res = common.protocol([exe, "-I", "-B", str(Path(attest.__file__).resolve())], items)
            self.assertIn("error", res)
            self.assertIn("untracked file in site-packages", res["error"])

    def test_replay_verifies_samples_ns_schedule_count_and_wall_bounds(self):
        policy = {"mode": "functional"}
        lock = "7" * 64
        row, target = tdc._make_row(lock)
        w = row["metrics"]["wall_ns"]
        samples = [max(1, w - 10), w, w + 10]
        row["samples_ns"] = samples
        row["timing_distribution"] = schedule.summarize_ns(samples)
        sched = [
            {"index": 0, "arm_id": "A", "phase": "measured", "repeat": 0},
            {"index": 1, "arm_id": "A", "phase": "measured", "repeat": 1},
            {"index": 2, "arm_id": "A", "phase": "measured", "repeat": 2},
        ]
        rec = proof.receipt_v2(lock, [row], schedule=sched)
        self.assertTrue(proof.replay(rec, lock, [target], tdc._verify, policy)["valid"])

        # Schedule count mismatch
        bad_sched = sched[:2]
        with self.assertRaisesRegex(ValueError, "count"):
            proof.replay(proof.receipt_v2(lock, [row], schedule=bad_sched), lock, [target], tdc._verify, policy)

        # wall_ns outside min/max
        bad_dist = copy.deepcopy(row)
        del bad_dist["samples_ns"]
        bad_dist["timing_distribution"] = schedule.summarize_ns([100, 200, 300])
        with self.assertRaisesRegex(ValueError, "outside"):
            proof.replay(proof.receipt_v2(lock, [bad_dist], schedule=sched), lock, [target], tdc._verify, policy)

        # Tampered timing_distribution vs samples_ns
        tampered = copy.deepcopy(row)
        tampered["timing_distribution"]["p50_ns"] = tampered["timing_distribution"]["min_ns"]
        with self.assertRaisesRegex(ValueError, "does not match samples_ns"):
            proof.replay(proof.receipt_v2(lock, [tampered], schedule=sched), lock, [target], tdc._verify, policy)

        # Excluded slot must not carry samples_ns
        excl = {
            "id": "A", "arm": "A", "identity": target["identity"], "status": "unsupported",
            "reason": "absent", "raw": {}, "fixture": {}, "proof": {}, "metrics": {}, "controls": {},
            "samples_ns": [100],
        }
        with self.assertRaisesRegex(ValueError, "exclusion"):
            proof.replay(proof.receipt_v2(lock, [excl]), lock, [{**target, "eligible": False}], tdc._verify, policy)

    @unittest.skipUnless(os.name == "posix", "POSIX pilot")
    def test_scheduled_repeat_failure_fails_closed_and_compare_checks_parity(self):
        case = test_core.Controller()
        self.addCleanup(case.doCleanups)
        case.setUp()
        arm = case.plan["arms"][0]
        calls = {"n": 0}
        real_exec = driver.execute

        def flaky(*args, **kwargs):
            row = real_exec(*args, **kwargs)
            calls["n"] += 1
            if calls["n"] == 1:
                empty = {k: {} for k in ("raw", "proof", "fixture", "metrics", "controls")}
                return {"id": row["id"], "arm": row["arm"], "identity": row["identity"],
                        **empty, "status": "mismatch", "reason": "simulated repeat 0 failure"}
            return row

        case.plan["arms"] = [arm]
        m1 = case.d / "m1.json"
        m1.write_text(json.dumps(case.plan), encoding="utf-8")
        out1 = case.d / "r1.json"
        import argparse
        ns = argparse.Namespace(cmd="run", file=m1, out=out1, warmup=0, repeats=2, order="serial", artifact_dir=None)
        with patch.object(driver, "execute", side_effect=flaky):
            driver.dispatch(ns)
        rec1 = json.loads(out1.read_text(encoding="utf-8"))
        self.assertEqual(rec1["slots"][0]["status"], "mismatch")
        self.assertNotIn("timing_distribution", rec1["slots"][0])
        self.assertNotIn("samples_ns", rec1["slots"][0])

        # compare() rejects mismatched oracle_sha256
        out_ok1 = case.d / "ok1.json"
        test_core.cli("run", str(m1), "--out", str(out_ok1))
        o2 = case.d / "expected2.json"
        o2.write_text(json.dumps({"value": 99}), encoding="utf-8")
        plan2 = copy.deepcopy(case.plan)
        plan2["profile"]["oracle"] = "expected2.json"
        m2 = case.d / "m2.json"
        m2.write_text(json.dumps(plan2), encoding="utf-8")
        out_ok2 = case.d / "ok2.json"
        test_core.cli("run", str(m2), "--out", str(out_ok2), code=1)
        with self.assertRaisesRegex(ValueError, "mismatched"):
            driver.compare([(m1, out_ok1), (m2, out_ok2)])

        # CLI --artifact-dir wiring works on replay and compare
        with tempfile.TemporaryDirectory() as adir:
            art = artifacts.put_artifact(Path(adir), "note.txt", b"ok\n")
            data = json.loads(out_ok1.read_text(encoding="utf-8"))
            data["schema"] = 2
            data["slots"][0]["aux_proofs"] = [art]
            data.pop("record_sha256")
            data["record_sha256"] = proof.digest(data)
            r_art = case.d / "r_art.json"
            r_art.write_text(json.dumps(data), encoding="utf-8")
            test_core.cli("replay", str(m1), str(r_art), code=1)
            self.assertTrue(test_core.cli("replay", str(m1), str(r_art), "--artifact-dir", adir)["valid"])
            self.assertTrue(test_core.cli("compare", str(m1), str(r_art), "--artifact-dir", adir)["valid"])


if __name__ == "__main__":
    unittest.main()
