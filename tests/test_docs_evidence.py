"""The lean suite must not require archival files for these checks."""
import re
import unittest
from pathlib import Path

from tools.audit_disposition import DEFAULT, DIGEST, SIZES, decisions

ROOT = Path(__file__).resolve().parents[1]


class DocsEvidence(unittest.TestCase):
    def test_crosswalk_partition_and_negative(self):
        rows = [{"id": f"{lane}-{n:03d}", "lane": lane, "participant": "role", "feature": "contract",
                 "status": "unknown"} for lane, count in SIZES.items() for n in range(1, count + 1)]
        audited = decisions(rows)
        self.assertEqual(len(audited), 1293)
        self.assertEqual(audited[-1]["decision"], "unverified")
        self.assertTrue(any(r["decision"].startswith("covered:") for r in audited))
        for changed in (rows[:-1], rows[:-1] + rows[:1]):
            with self.assertRaises(ValueError):
                decisions(changed)
        self.assertEqual(len(DEFAULT), 7)
        self.assertIn(DIGEST, (ROOT / "docs/coverage.md").read_text())

    def test_historical_paths_and_hashes(self):
        doc = (ROOT / "docs/history.md").read_text()
        root = ("https://github.com/tosumitdhaka/trishul-snmp-bench/blob/"
                "86d8a28c7da757a00721e5570dae9e5fdf5e4757/")
        entries = re.findall(re.escape(root) + r"([^ )]+)\) \| `([a-f0-9]{64})` \|", doc)
        self.assertEqual(len(entries), 4)
        self.assertEqual(len({sha for _, sha in entries}), 4)
        self.assertEqual(len({path for path, _ in entries}), 4)
        self.assertTrue(all(not (ROOT / path).exists() for path, _ in entries))
