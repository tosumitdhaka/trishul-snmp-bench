import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from core import controls, proof


def verify(row):
    if row["raw"] != {"count": 1, "value": 17} or row["fixture"] != {"seen": 1}:
        raise ValueError("independent expected result or work count failed")
    return {"valid_rows": 1}


class EvidenceTests(unittest.TestCase):
    lock = "3" * 64

    def build(self, policy):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "pre-exec.json")
            with controls.slot(policy) as usage:
                usage.mark("fixture_ready")
                # Read inside the actual exec target, not just in the controller.
                code = "import os,json;print(json.dumps({'count':1,'value':17,'pid':os.getpid()}))"
                argv = controls.wrap([sys.executable, "-I", "-c", code], policy, path)
                proc = subprocess.run(argv, capture_output=True, text=True, check=True, timeout=10)
                usage.mark("participant_returned")
                raw = json.loads(proc.stdout)
                observations = usage.observations([path])
                self.assertEqual(raw.pop("pid"), observations["participant_pre_exec"]["pid"])
                metrics = usage.metrics()
        wanted = {"id": "A", "arm": "A", "identity": {"interface": "isolated", "lock_sha256": self.lock}}
        row = {**wanted, "status": policy["mode"] + "_ok", "reason": "", "raw": raw,
               "fixture": {"seen": 1}, "metrics": metrics, "controls": observations}
        row["proof"] = verify(row)
        return row, dict(wanted, eligible=True)

    def test_functional_roundtrip_and_phase_fences(self):
        policy = {"mode": "functional"}
        row, target = self.build(policy)
        metrics = row["metrics"]
        self.assertEqual(sum(metrics["phase_wall_ns"].values()), metrics["wall_ns"])
        record = proof.receipt(self.lock, [row])
        self.assertEqual(proof.replay(record, self.lock, [target], verify, policy),
                         {"valid": True, "slots": 1, "successful": 1, "excluded": 0})

    def test_membership_integrity_and_real_negative_replay(self):
        policy = {"mode": "functional"}
        row, target = self.build(policy)
        record = proof.receipt(self.lock, [row])
        bad = copy.deepcopy(record)
        bad["slots"][0]["metrics"]["wall_ns"] += 1
        with self.assertRaisesRegex(ValueError, "checksum"):
            proof.replay(bad, self.lock, [target], verify, policy)
        with self.assertRaisesRegex(ValueError, "current plan"):
            proof.replay(record, "4"*64, [target], verify, policy)
        with self.assertRaisesRegex(ValueError, "count"):
            proof.replay(record, self.lock, [target, target], verify, policy)
        with self.assertRaisesRegex(ValueError, "order"):
            proof.replay(proof.receipt(self.lock, [row, row]), self.lock, [target, target], verify, policy)
        mutations = [(("raw", "value"), 99), (("fixture", "seen"), 7), (("proof", "valid_rows"), 0),
                     (("metrics", "wall_ns"), True), (("metrics", "waited_children_cpu_ns"), -1),
                     (("metrics", "phase_wall_ns", "fixture_setup"), -1),
                     (("controls", "process_tree_cap"), "verified"),
                     (("identity", "lock_sha256"), "4"*64), (("status",), "controlled_ok"),
                     (("id",), "changed"), (("arm",), "changed"), (("reason",), "unexpected")]
        for path, value in mutations:
            with self.subTest(path=path):
                changed = copy.deepcopy(row)
                dst = changed
                for key in path[:-1]:
                    dst = dst[key]
                dst[path[-1]] = value
                # Semantic validation still rejects after updating the public checksum.
                with self.assertRaises(ValueError):
                    proof.replay(proof.receipt(self.lock, [changed]), self.lock, [target], verify, policy)

    def test_locked_eligibility_cannot_be_bypassed_with_valid_proof(self):
        policy = {"mode":"functional"}
        row, target = self.build(policy)
        for expected in (dict(target, eligible=False), dict(target, eligible=1),
                         {k:v for k,v in target.items() if k!="eligible"}):
            with self.assertRaises(ValueError):
                proof.replay(proof.receipt(self.lock,[row]),self.lock,[expected],verify,policy)
        excluded = {**row, "status":"blocked","reason":"unavailable control",
                    **{key: {} for key in ("raw", "fixture", "metrics", "controls", "proof")}}
        with self.assertRaisesRegex(ValueError,"locked adapter"):
            proof.replay(proof.receipt(self.lock,[excluded]),self.lock,[dict(target,eligible=False)],verify,policy)

    def test_exclusion_never_scored_as_a_success(self):
        target = {"id": "B", "arm": "B", "identity": {"interface": "unavailable"}}
        row = {**target, "status": "unsupported", "reason": "adapter lacks capability",
               **{key: {} for key in ("raw", "fixture", "metrics", "controls", "proof")}}
        def must_not_run(_):
            self.fail("attempted to verify absent or execute participant")
        result = proof.replay(proof.receipt(self.lock, [row]), self.lock, [dict(target,eligible=False)], must_not_run, {"mode":"functional"})
        self.assertEqual((result["successful"], result["excluded"]), (0, 1))
        for variant in (dict(row, reason=" "), dict(row, proof={"ok": True})):
            with self.subTest(reason=variant["reason"]), self.assertRaises(ValueError):
                proof.replay(proof.receipt(self.lock, [variant]), self.lock, [dict(target,eligible=False)], must_not_run, {"mode":"functional"})

    def test_rejects_non_json_and_invalid_policy(self):
        for data in ([float("nan")], {"ms": float("inf")}, {1:"x"}, (3,)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                proof.digest(data)
        for policy in ({"mode":"controlled"}, {"mode":"controlled", "cpu":True}, {"mode":"functional", "extra":0}):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                controls.policy_mode(policy)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux per-process resource controls")
class LinuxControlsTests(unittest.TestCase):
    def test_cli_wraps_only_required_roles_without_skipping_preflight(self):
        import os

        import test_core
        # Reuse the real isolated package and neutral oracle from the core CLI tests.
        case = test_core.Controller()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.plan["arms"] = case.plan["arms"][:1]
        excluded = copy.deepcopy(case.plan["arms"][0])
        excluded.update(id="excluded", adapter="excluded.json")
        test_core.dump(case.d/"excluded.json", {
            **json.loads((case.d/"bridge.json").read_text()), "capabilities":[]})
        case.plan["arms"].append(excluded)
        code = """
from pathlib import Path
from unittest.mock import patch
import json
from core import controls, driver
import bench
calls, wraps = [], []
original_wrap, original_inspect, original_response = controls.wrap, driver.inspect, driver.response
def track_wrap(argv, policy, path):
    wraps.append(Path(path).name)
    return original_wrap(argv, policy, path)
def track_inspect(*args):
    calls.append("inspection")
    return original_inspect(*args)
def track_response(argv, op, *args, **kwargs):
    calls.append(op)
    return original_response(argv, op, *args, **kwargs)
with patch.object(controls, "wrap", track_wrap), patch.object(driver, "inspect", track_inspect), patch.object(driver, "response", track_response):
    bench.main()
print(json.dumps({"calls":calls, "wraps":wraps}))
"""
        for mode, policy in (("functional", {"mode":"functional"}),
                             ("controlled", {"mode":"controlled","cpu":min(os.sched_getaffinity(0))})):
            with self.subTest(mode=mode):
                case.plan["controls"] = policy
                test_core.dump(case.manifest, case.plan)
                dest = case.d/(mode+".json")
                proc = subprocess.run([sys.executable,"-B","-c",code,"run",str(case.manifest),
                                       "--out",str(dest)], check=False, cwd=test_core.ROOT,
                                      capture_output=True,text=True,timeout=35)
                self.assertEqual(proc.returncode,0,proc.stderr)
                census = json.loads(proc.stdout.splitlines()[-1])
                all_roles = ["inspection","probe","run"]
                self.assertEqual(census["calls"],all_roles)
                self.assertEqual(census["wraps"],all_roles if mode=="controlled" else ["run"])
                rows = json.loads(dest.read_text())["slots"]
                self.assertEqual([row["status"] for row in rows],[mode+"_ok","unsupported"])
                self.assertEqual(rows[0]["proof"],{"checked":{"value":42}})
                controls.validate_controls(rows[0]["controls"],policy)
                result = test_core.cli("replay",case.manifest,dest)
                self.assertEqual(result,{"valid":True,"slots":2,"successful":1,"excluded":1})

    def test_controlled_requires_all_phase_markers(self):
        import os
        policy = {"mode":"controlled","cpu":min(os.sched_getaffinity(0))}
        # Call the existing real subprocess fixture under controlled policy.
        row, target = EvidenceTests().build(policy)
        baseline = proof.receipt(EvidenceTests.lock,[row])
        self.assertEqual(proof.replay(baseline,EvidenceTests.lock,[target],verify,policy)["successful"],1)
        row["metrics"]["phase_wall_ns"] = None
        with self.assertRaisesRegex(ValueError,"missing phase"):
            proof.replay(proof.receipt(EvidenceTests.lock,[row]),EvidenceTests.lock,[target],verify,policy)

    def test_actual_worker_limits_and_restore(self):
        import os
        import resource
        cpus, limits = os.sched_getaffinity(0), resource.getrlimit(resource.RLIMIT_AS)
        cpu = min(cpus)
        policy = {"mode":"controlled", "cpu":cpu}
        with tempfile.TemporaryDirectory() as work, controls.slot(policy) as sample:
            path = Path(work, "worker.json")
            cmd = [sys.executable, "-I", "-c",
                   ("import resource,os,json; print(json.dumps([list(os.sched_getaffinity(0)),"
                   "list(resource.getrlimit(resource.RLIMIT_AS)),os.getpid()]))")]
            out = subprocess.check_output(controls.wrap(cmd, policy, path), timeout=10)
            seen = sample.observations([path])
            self.assertEqual(json.loads(out), [[cpu], [controls.GIB, controls.GIB], seen["participant_pre_exec"]["pid"]])
            controls.validate_controls(seen, policy)
            for change in ({"affinity":[cpu+1]}, {"as_limit_bytes":[None, None]}, {"pid":seen["fixture_host_start"]["pid"]}):
                invalid = copy.deepcopy(seen)
                invalid["participant_pre_exec"].update(change)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    controls.validate_controls(invalid, policy)
        self.assertEqual(os.sched_getaffinity(0), cpus)
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), limits)
        with self.assertRaises(ValueError), controls.slot({"mode":"controlled","cpu":max(cpus)+1}):
            self.fail("unavailable CPU accepted")
        self.assertEqual(os.sched_getaffinity(0), cpus)
