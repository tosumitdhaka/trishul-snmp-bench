from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SECRET_PATTERN = re.compile(
    r"(?i)(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"aws_secret_access_key|x-access-token\s*:\s*\S+)"
)


class WorkflowContractTests(unittest.TestCase):
    def _read(self, name: str) -> str:
        path = WORKFLOWS / name
        self.assertTrue(path.is_file(), f"missing workflow: {path}")
        return path.read_text(encoding="utf-8")

    def test_both_workflows_enforce_read_only_safety_contract(self):
        for name in ("check.yml", "native-smoke.yml"):
            with self.subTest(workflow=name):
                text = self._read(name)
                self.assertIn("permissions:\n  contents: read", text)
                self.assertIn("persist-credentials: false", text)
                self.assertIn("timeout-minutes:", text)
                self.assertIsNone(SECRET_PATTERN.search(text))

    def test_check_workflow_matrix_and_checks(self):
        text = self._read("check.yml")
        self.assertIn("pull_request:", text)
        self.assertIn("push:", text)
        self.assertIn("main", text)
        self.assertIn("integration/**", text)
        self.assertIn('"3.11"', text)
        self.assertIn('"3.13"', text)
        self.assertIn("tomllib", text)
        self.assertIn("dependencies", text)
        self.assertIn("core.cohort", text)
        self.assertIn("core.schedule", text)
        self.assertIn("compare_by_cohort", text)

    def test_native_smoke_workflow_contract(self):
        text = self._read("native-smoke.yml")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("runners/**", text)
        self.assertIn("adapters/**", text)
        self.assertIn(".github/workflows/native-smoke.yml", text)
        self.assertIn("rust-check:", text)
        self.assertIn("cli-tools-check:", text)
        self.assertIn("runners/snmp-native/Cargo.toml", text)
        self.assertIn("runners/smi-native/Cargo.toml", text)
        self.assertIn("snmpget", text)
        self.assertIn("smidump", text)


if __name__ == "__main__":
    unittest.main()
