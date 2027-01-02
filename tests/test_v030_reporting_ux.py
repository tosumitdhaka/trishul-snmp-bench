"""Tests for v0.3.0 3-section reporting UX, verdict banners, Peak RSS, and reusable workflow gates."""
import unittest
from pathlib import Path

from tools import render_summary

ROOT = Path(__file__).resolve().parents[1]


class V030ReportingUxTests(unittest.TestCase):
    def test_verdict_banner_coverage_peak_rss_interop_and_replay_footer(self):
        payload = {
            "valid": False,
            "verdict": "HOLD",
            "hold_reasons": ["missing required arm: trishul-rust"],
            "missing_required_arms": ["trishul-rust"],
            "receipt_sha256": "a" * 64,
            "evidence_pack": "evidence-pack.tar.gz",
            "coverage": {
                "trishul-smi-py": {
                    "counts": {
                        "accepted": 4600,
                        "cached": 2,
                        "partial": 0,
                        "rejected": 216,
                        "missing": 0,
                        "type_only_na": 2,
                    },
                    "usable_coverage_ratio": 0.955168,
                }
            },
            "cohorts": {
                "snmp-python-typed::steady-state": {
                    "cohort": "snmp-python-typed",
                    "timing_scope": "steady-state",
                    "arms": [
                        {
                            "arm_id": "trishul-snmp-0.7.4",
                            "count": 25,
                            "median_ns": 1_000_000,
                            "p95_ns": 1_100_000,
                            "p99_ns": 1_200_000,
                            "min_ns": 950_000,
                            "max_ns": 1_250_000,
                            "median_ops_per_sec": 1000.0,
                            "throughput_unit": "ops/s",
                            "peak_rss_kb": 32768,
                        }
                    ],
                }
            },
            "interop": {
                "trishul-smi-py": {
                    "modules_loaded": 2,
                    "sidecars_present": ["manifest.json", "oid_index.json"],
                    "queries_verified": 4,
                    "bidirectional_ok": True,
                }
            },
            "excluded": [
                {"arm_id": "puresnmp-v3", "status": "na_unsupported", "reason": "SNMPv3 not supported"},
                {"arm_id": "mib-rs", "status": "unwired", "reason": "feature not yet wired"},
            ],
        }
        md = render_summary.render_markdown(payload)
        self.assertIn("> **Verdict:** `HOLD (gate failed)`", md)
        self.assertIn("missing required arm: trishul-rust", md)
        self.assertIn("### Section A: Correctness & Corpus Coverage", md)
        self.assertIn("| trishul-smi-py | 4600 | 2 | 0 | 216 | 0 | 2 | 95.52% |", md)
        self.assertIn("| Peak RSS (MB) |", md)
        self.assertIn("| 32.0 |", md)
        self.assertIn("### Section C: Downstream Consumer Interop", md)
        self.assertIn("manifest.json, oid_index.json", md)
        self.assertIn("N/A (product unsupported): SNMPv3 not supported", md)
        self.assertIn("UNWIRED: feature not yet wired", md)
        self.assertIn("### Offline Replay Verification", md)
        self.assertIn("python3 -B bench.py replay manifest.json receipt.json", md)

    def test_reusable_bench_workflow_v030_pack_and_hold_gate(self):
        wf = (ROOT / ".github" / "workflows" / "reusable-bench.yml").read_text(encoding="utf-8")
        self.assertIn('default: "v0.3.0"', wf)
        self.assertIn("bench.py pack", wf)
        self.assertIn("evidence-pack.tar.gz", wf)
        self.assertIn("allow-hold:", wf)
        self.assertIn('if [ "$VERDICT" = "HOLD" ]', wf)


if __name__ == "__main__":
    unittest.main()
