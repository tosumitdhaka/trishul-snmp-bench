"""Contract tests for .github/workflows/reusable-bench.yml."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "reusable-bench.yml"
SECRET_PATTERN = re.compile(
    r"(?i)(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"aws_secret_access_key|x-access-token\s*:\s*\S+)"
)


class ReusableBenchWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(WORKFLOW.is_file(), f"missing workflow: {WORKFLOW}")
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_valid_structure_permissions_and_version_alignment(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        expected_ref = f'default: "v{project["version"]}"'
        self.assertIn("workflow_call:", self.text)
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("persist-credentials: false", self.text)
        self.assertIn("timeout-minutes:", self.text)
        self.assertIn(expected_ref, self.text)
        self.assertIsNone(SECRET_PATTERN.search(self.text))

    def test_inputs_outputs_and_steps_contract(self):
        for name in (
            "manifest-path:",
            "inputs-artifact:",
            "bench-ref:",
            "python-version:",
            "warmup:",
            "repeats:",
            "order:",
            "runs-on:",
            "artifact-name:",
            "receipt-sha256:",
        ):
            with self.subTest(key=name):
                self.assertIn(name, self.text)
        for cmd in ("bench.py plan", "bench.py run", "bench.py replay", "bench.py compare"):
            with self.subTest(cmd=cmd):
                self.assertIn(cmd, self.text)
        self.assertIn("GITHUB_STEP_SUMMARY", self.text)
        self.assertIn("if: ${{ !cancelled() }}", self.text)
        self.assertIn("hashlib.sha256", self.text)
        self.assertNotIn("sha256sum", self.text)
        self.assertRegex(self.text, r"actions/upload-artifact@[0-9a-f]{40}\s+#\s+v4")
        self.assertRegex(self.text, r"actions/download-artifact@[0-9a-f]{40}\s+#\s+v4")
        self.assertIn("allow-prereleases: true", self.text)

    def test_no_expression_injection_inside_run_blocks(self):
        in_run = False
        run_indent = 0
        run_lines = []
        for line in self.text.splitlines():
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                else:
                    run_lines.append(line)
                    continue
            if stripped.startswith("run:"):
                run_lines.append(stripped[4:])
                if stripped.endswith("|") or stripped.endswith(">"):
                    in_run = True
                    run_indent = indent
        joined = "\n".join(run_lines)
        self.assertNotIn("${{ inputs.", joined, "inputs must be passed via env:, not interpolated in run:")


if __name__ == "__main__":
    unittest.main()
