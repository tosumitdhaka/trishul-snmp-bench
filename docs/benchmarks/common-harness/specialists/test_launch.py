# ruff: noqa: PT009, PT027  # Stdlib unittest, no external dependencies.
"""Offline derivative mutation tests; no synthetic observations are performance evidence."""

import ast
import copy
import tempfile
import unittest
from pathlib import Path

from launch import allowed_roles, interpreter, role_map, stage, verify_stage, write_stage
from meta import HERE, PROFILES, api, config, source


class Derivative(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c, cls.arms = config(HERE / "example.json")

    def test_exact_pinned_source_stage_and_fixture(self):
        a, b = self.c["trials"][:2]
        for p in PROFILES:
            orig = source(p)
            roles = role_map(self.c, self.arms, a, p)
            other = role_map(self.c, self.arms, b, p)
            self.assertTrue(allowed_roles(roles))
            self.assertNotEqual(roles["T"]["wheels"], other["T"]["wheels"])
            if "F" in roles:
                self.assertEqual(roles["F"], other["F"])
            rt = interpreter()
            ma, sa = stage(p, a["id"], roles, [], orig, rt)
            for f, script in sa.items():
                if f.endswith(".py"):
                    ast.parse(script, f)
            mb, _ = stage(p, b["id"], other, [], orig, rt)
            self.assertNotEqual(ma["identity"], mb["identity"])
            # Real historical Git BASE/TREE remain not transformed.
            for line in orig["protocol.py"].splitlines():
                if line.startswith(("BASE =", "TREE =")):
                    self.assertIn(line, sa["protocol.py"])
            # Workload/oracle inputs retain byte identity.
            for f, old in orig.items():
                if f.endswith(("/manifest.json", "/workload.json", "/additional.lock.json")):
                    self.assertEqual(sa[f], old)
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                write_stage(root, ma, sa)
                self.assertEqual(verify_stage(p, root, ma, orig), ma["identity"])
                wrong = copy.deepcopy(ma)
                wrong["descriptor"]["roles"]["T"]["wheels"][0]["version"] = "not-the-version"
                with self.assertRaises(ValueError):
                    verify_stage(p, root, wrong, orig)
                if "F" in roles:
                    wrong = copy.deepcopy(ma)
                    wrong["descriptor"]["roles"]["F"] = wrong["descriptor"]["roles"]["T"]
                    with self.assertRaises(ValueError):
                        verify_stage(p, root, wrong, orig)
                file = root / "study/protocol.py"
                file.write_text(file.read_text() + "\n# changed")
                with self.assertRaises(ValueError):
                    verify_stage(p, root, ma, orig)

    def test_native_and_wrong_api(self):
        t = self.c["trials"][-1]
        self.assertFalse(allowed_roles(role_map(self.c, self.arms, t, "heavy")))
        self.assertIsNone(api(self.arms[t["trishul"]]))
        roles = role_map(self.c, self.arms, self.c["trials"][0], "collector")
        roles["P"] = roles["T"]
        self.assertFalse(allowed_roles(roles))

    def test_source_must_match_pinned_blob(self):
        with tempfile.TemporaryDirectory() as d:
            source_root = Path(d)
            for name, s in source("heavy").items():
                p = source_root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(s)
            self.assertTrue(source("heavy", source_root))
            p = source_root / "heavy/worker.py"
            p.write_text(p.read_text() + "\n# drift")
            with self.assertRaises(ValueError):
                source("heavy", source_root)


if __name__ == "__main__":
    unittest.main()
