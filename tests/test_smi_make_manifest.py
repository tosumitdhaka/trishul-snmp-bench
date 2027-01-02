"""Unit tests for profiles/smi/make_manifest.py and canonical SMI arm descriptors."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAKE_MANIFEST = ROOT / "profiles" / "smi" / "make_manifest.py"
ARMS_JSON = ROOT / "profiles" / "smi" / "arms.json"


class SmiMakeManifestTests(unittest.TestCase):
    def test_arms_json_uses_only_canonical_adapters(self):
        arms = json.loads(ARMS_JSON.read_text(encoding="utf-8"))["arms"]
        allowed = {"trishul_smi", "trishul_smi_rust_py", "pysmi"}
        for arm in arms:
            with self.subTest(arm=arm["id"]):
                self.assertIn(arm["adapter"], allowed)
                descriptor = ROOT / "adapters" / "smi" / f"{arm['adapter']}.json"
                self.assertTrue(descriptor.is_file(), f"missing descriptor: {descriptor}")

    def test_make_manifest_rejects_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "manifest.json"
            out.write_text("{}", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(MAKE_MANIFEST),
                    "--venvs",
                    tmp,
                    "--wheelhouse",
                    tmp,
                    "--standards",
                    tmp,
                    "--out",
                    str(out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("output already exists", proc.stderr)

    def test_make_manifest_rejects_legacy_adapter_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            venvs = root / "venvs"
            wheelhouse = root / "wheels"
            standards = root / "standards"
            for d in (venvs, wheelhouse, standards):
                d.mkdir()
            bad_arms = root / "arms.json"
            bad_arms.write_text(
                json.dumps(
                    {
                        "materials": {},
                        "arms": [
                            {
                                "id": "legacy-arm",
                                "runtime": "missing/bin/python",
                                "adapter": "tsmi",
                                "packages": [],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out = root / "manifest.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(MAKE_MANIFEST),
                    "--arms",
                    str(bad_arms),
                    "--venvs",
                    str(venvs),
                    "--wheelhouse",
                    str(wheelhouse),
                    "--standards",
                    str(standards),
                    "--out",
                    str(out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("no SMI driver for requested adapter", proc.stderr)


if __name__ == "__main__":
    unittest.main()
