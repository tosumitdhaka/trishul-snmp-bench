"""Pure-stdlib end-to-end test for adapter descriptors, balanced N-way runs, and cohort comparison."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from core import cohort, manifest

REPO = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-B", str(REPO / "bench.py")]

SUITE = """
from contextlib import contextmanager
import json
from pathlib import Path

class Session:
    context = {}
    def finish(self):
        return {"completed": True}

@contextmanager
def prepare(profile, workdir):
    yield Session()

def verify(profile, fixture, observed):
    expected = json.loads(Path(profile["oracle"]).read_text())
    if fixture != {"completed": True} or observed != expected:
        raise ValueError("incorrect result")
    return {"checked": expected}
"""

ADAPTER_PY = """
import json, sys, importlib.metadata as md, quadrant
r = json.load(sys.stdin)
ident = {"distribution": "quadrant", "module": "quadrant",
         "version": md.version("quadrant"), "origin": quadrant.__file__}
print(json.dumps({"protocol": 1, "status": "ok", "reason": "", "identity": ident,
                  "observed": {"value": quadrant.run()} if r["op"] == "run" else {}}))
"""


def _dump(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj), encoding="utf-8")


def _cli(*argv, code=0) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO)
    res = subprocess.run([*CLI, *map(str, argv)], check=False, capture_output=True, text=True,
                         timeout=35, env=env)
    if res.returncode != code:
        raise AssertionError((res.returncode, res.stdout, res.stderr))
    return json.loads(res.stdout) if res.stdout else {}


class NWayCohortE2ETests(unittest.TestCase):
    def test_all_adapter_descriptors_load_with_valid_cohorts(self):
        checked = 0
        for group in ("snmp", "smi"):
            repo_dir = REPO / "adapters" / group
            for path in sorted(repo_dir.glob("*.json")):
                with self.subTest(adapter=f"{group}/{path.name}"):
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    desc, pin = manifest.descriptor(path, suite=False)
                    self.assertEqual(desc["protocol"], 1)
                    self.assertTrue(pin["descriptor"])
                    if "cohort" in raw:
                        self.assertEqual(cohort.validate_cohort(desc["cohort"]), raw["cohort"])
                    checked += 1
        self.assertGreaterEqual(checked, 10)

    @unittest.skipUnless(os.name == "posix", "POSIX subprocess E2E")
    def test_nway_balanced_schedule_schema2_and_strict_compare(self):
        import test_core

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "suite.py").write_text(SUITE, encoding="utf-8")
            (d / "bridge.py").write_text(ADAPTER_PY, encoding="utf-8")
            _dump(d / "suite.json", {"id": "snmp-e2e", "protocol": 1,
                                     "capabilities": ["snmp.v2c.get.integer"], "entry": "suite.py"})
            _dump(d / "bridge.json", {"id": "bridge", "protocol": 1,
                                      "capabilities": ["snmp.v2c.get.integer"],
                                      "interface": "python-api",
                                      "argv": ["{runtime}", "-I", "-B", "bridge.py"]})
            _dump(d / "oracle.json", {"value": 42})

            identities = []
            for ver in ("1.0", "2.0", "3.0"):
                draft = d / f"draft-{ver}.json"
                _dump(draft, test_core.isolated_wheel(d, ver))
                identities.append(_cli("inspect", draft))

            plan_a = {
                "schema": 1,
                "profile": {"id": "snmp.v2c.get.integer", "suite": "suite.json",
                            "oracle": "oracle.json", "params": {}},
                "controls": {"mode": "functional"},
                "arms": [
                    {"id": "arm-a", "adapter": "bridge.json", "identity": identities[0],
                     "cohort": cohort.SNMP_PYTHON_TYPED},
                    {"id": "arm-b", "adapter": "bridge.json", "identity": identities[1],
                     "cohort": cohort.SNMP_PYTHON_TYPED},
                ],
            }
            manifest_a = d / "manifest_a.json"
            receipt_a = d / "receipt_a.json"
            _dump(manifest_a, plan_a)
            _cli("run", manifest_a, "--out", receipt_a,
                 "--warmup", "1", "--repeats", "2", "--order", "balanced-serial")

            rec_a = json.loads(receipt_a.read_text(encoding="utf-8"))
            self.assertEqual(rec_a["schema"], 2)
            self.assertEqual(len(rec_a["schedule"]), 6)
            for slot in rec_a["slots"]:
                dist = slot["timing_distribution"]
                self.assertEqual(dist["count"], 2)
                self.assertLessEqual(dist["min_ns"], dist["p50_ns"])
                self.assertLessEqual(dist["p50_ns"], dist["max_ns"])
            self.assertTrue(_cli("replay", manifest_a, receipt_a)["valid"])

            plan_b = copy.deepcopy(plan_a)
            plan_b["arms"] = [
                {"id": "arm-c", "adapter": "bridge.json", "identity": identities[2],
                 "cohort": cohort.SNMP_PYTHON_VALUES},
            ]
            manifest_b = d / "manifest_b.json"
            receipt_b = d / "receipt_b.json"
            _dump(manifest_b, plan_b)
            _cli("run", manifest_b, "--out", receipt_b)

            cmp = _cli("compare", manifest_a, receipt_a, "--pair", manifest_b, receipt_b)
            self.assertTrue(cmp["valid"])
            typed_key = f"{cohort.SNMP_PYTHON_TYPED}::startup-inclusive"
            values_key = f"{cohort.SNMP_PYTHON_VALUES}::startup-inclusive"
            self.assertEqual(set(cmp["cohorts"]), {typed_key, values_key})
            self.assertEqual(len(cmp["cohorts"][typed_key]["arms"]), 2)
            self.assertEqual(len(cmp["cohorts"][values_key]["arms"]), 1)
            self.assertEqual(cmp["verdict"], "DESCRIPTIVE")
            self.assertFalse(cmp["cohorts"][typed_key]["ranking_eligible"])
            self.assertIsNone(cmp["cohorts"][typed_key]["fastest_arm_id"])

            bad = d / "bad.json"
            tampered = json.loads(receipt_b.read_text(encoding="utf-8"))
            tampered["slots"][0]["metrics"]["wall_ns"] += 1
            _dump(bad, tampered)
            _cli("compare", manifest_b, bad, code=1)


if __name__ == "__main__":
    unittest.main()
