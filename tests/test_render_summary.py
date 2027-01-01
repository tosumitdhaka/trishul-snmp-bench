import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from core.schedule import compare_by_cohort
from tools import render_summary

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "render_summary.py"


class RenderSummaryTests(unittest.TestCase):
    def _sample_payload(self):
        cohorts = compare_by_cohort([
            {
                "arm_id": "trishul-0.2.4",
                "cohort": "python-snmp-typed",
                "timing_scope": "startup-inclusive",
                "median_ns": 1_000_000,
                "p95_ns": 1_200_000,
                "p99_ns": 1_400_000,
                "median_ops_per_sec": 1000.0,
            },
            {
                "arm_id": "pysnmp-7.1",
                "cohort": "python-snmp-typed",
                "timing_scope": "startup-inclusive",
                "median_ns": 2_500_000,
                "p95_ns": 3_000_000,
                "p99_ns": 3_500_000,
                "median_ops_per_sec": 400.0,
            },
            {
                "arm_id": "puresnmp-2.0",
                "cohort": "python-snmp-values",
                "timing_scope": "startup-inclusive",
                "median_ns": 1_500_000,
                "p95_ns": 1_800_000,
                "p99_ns": 2_000_000,
                "median_ops_per_sec": 666.666667,
            },
        ])
        return {
            "valid": True,
            "cohorts": cohorts,
            "excluded": [
                {
                    "arm_id": "netsnmp-cli",
                    "cohort": "cli-snmp",
                    "status": "unavailable",
                    "reason": "snmpget not found",
                }
            ],
        }

    def test_render_markdown_separates_cohorts_and_lists_excluded(self):
        md = render_summary.render_markdown(self._sample_payload())
        self.assertIn("## Trishul Benchmark Cohort Summary", md)
        self.assertIn("### python-snmp-typed (startup-inclusive)", md)
        self.assertIn("### python-snmp-values (startup-inclusive)", md)
        self.assertEqual(md.count("| Rank | Arm | Median (ms) | p95 (ms) | p99 (ms) | Ops/s | Relative |"), 2)
        self.assertIn("| 1 | trishul-0.2.4 | 1.000 | 1.200 | 1.400 | 1000.00 | 1.00x |", md)
        self.assertIn("| 2 | pysnmp-7.1 | 2.500 | 3.000 | 3.500 | 400.00 | 2.50x |", md)
        self.assertIn("| 1 | puresnmp-2.0 | 1.500 | 1.800 | 2.000 | 666.67 | 1.00x |", md)
        self.assertIn("### Excluded Slots", md)
        self.assertIn("- `netsnmp-cli` — unavailable: snmpget not found", md)

    def test_escapes_pipes_and_newlines_and_computes_relative(self):
        payload = {
            "valid": True,
            "cohorts": {
                "c::s": {
                    "cohort": "c|1\nline",
                    "timing_scope": "steady-state",
                    "arms": [
                        {
                            "arm_id": "arm|a\nb",
                            "median_ns": 2_000_000,
                            "p95_ns": 2_500_000,
                            "p99_ns": 3_000_000,
                            "median_ops_per_sec": 500.0,
                        },
                        {
                            "arm_id": "arm|slow",
                            "median_ns": 4_000_000,
                            "p95_ns": 4_500_000,
                            "p99_ns": 5_000_000,
                            "median_ops_per_sec": 250.0,
                        },
                    ],
                }
            },
            "excluded": [{"arm_id": "bad\narm", "status": "error", "reason": "line1\nline2"}],
        }
        md = render_summary.render_markdown(payload)
        self.assertIn("### c|1 line (steady-state)", md)
        self.assertIn("| 1 | arm\\|a b | 2.000 | 2.500 | 3.000 | 500.00 | 1.00x |", md)
        self.assertIn("| 2 | arm\\|slow | 4.000 | 4.500 | 5.000 | 250.00 | 2.00x |", md)
        self.assertIn("- `bad arm` — error: line1 line2", md)

    def test_cli_file_stdin_and_error_handling(self):
        payload = self._sample_payload()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "compare.json"
            path.write_text(json.dumps(payload), encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertIn("## Trishul Benchmark Cohort Summary", proc.stdout)

            # Non-finite JSON rejected
            bad_json = Path(tmp) / "nan.json"
            bad_json.write_text('{"cohorts": {}, "x": NaN}', encoding="utf-8")
            bad_proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(bad_json)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 2)
            self.assertIn("non-finite", bad_proc.stderr)

            # Missing file rejected
            missing = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(Path(tmp) / "missing.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing.returncode, 2)

        # Stdin support via "-"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(json.dumps(payload))), \
             mock.patch("sys.stdout", stdout), \
             mock.patch("sys.stderr", stderr):
            code = render_summary.main(["-"])
        self.assertEqual(code, 0)
        self.assertIn("### python-snmp-typed (startup-inclusive)", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
