"""Unit tests for profiles/snmp/arms.json and make_manifest.py."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILES_DIR = ROOT / "profiles" / "snmp"
ADAPTERS_DIR = ROOT / "adapters" / "snmp"


class SnmpMakeManifestTests(unittest.TestCase):
    def test_arms_json_uses_only_canonical_descriptors(self):
        data = json.loads((PROFILES_DIR / "arms.json").read_text(encoding="utf-8"))
        retired = {"manager", "dispatcher", "binding"}
        self.assertTrue(len(data["arms"]) > 0)
        for arm in data["arms"]:
            adapter = arm["adapter"]
            self.assertNotIn(adapter, retired)
            descriptor = ADAPTERS_DIR / f"{adapter}.json"
            self.assertTrue(descriptor.exists(), f"missing descriptor: {descriptor}")

    def test_legacy_adapter_files_retired(self):
        for name in ("client.py", "manager.json", "dispatcher.json", "binding.json"):
            self.assertFalse((ADAPTERS_DIR / name).exists(), f"legacy file still exists: {name}")

    def test_profile_aliases_resolve_to_suite_capabilities(self):
        suite_caps = set(json.loads((ROOT / "suites" / "snmp" / "suite.json").read_text(encoding="utf-8"))["capabilities"])
        sys.path.insert(0, str(PROFILES_DIR))
        try:
            import make_manifest
        finally:
            sys.path.remove(str(PROFILES_DIR))

        for alias in ("integer", "mixed", "mixed-typed", "mixed-values", "batch20", "concurrent32", "walk.getnext", "walk.bulk200", "set.readback", "v1.get.integer"):
            resolved = make_manifest._resolve_profile_id(alias)
            self.assertIn(resolved, suite_caps)

        with self.assertRaises(ValueError):
            make_manifest._resolve_profile_id("not-a-profile")


if __name__ == "__main__":
    unittest.main()
