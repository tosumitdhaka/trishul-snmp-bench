import re
import unittest
from pathlib import Path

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
        for ver in ('"3.11"', '"3.12"', '"3.13"', '"3.14"', '"3.15"'):
            self.assertIn(ver, text)
        self.assertIn("allow-prereleases: true", text)
        self.assertIn("tomllib", text)
        self.assertIn("dependencies", text)
        self.assertIn("core.cohort", text)
        self.assertIn("SNMP_PYTHON_TYPED", text)
        self.assertIn("SNMP_CLI", text)
        self.assertNotIn("PYTHON_SNMP_TYPED", text)
        self.assertNotIn("CLI_SNMP", text)
        self.assertIn("core.schedule", text)
        self.assertIn("compare_by_cohort", text)

    def test_release_workflow_contract(self):
        text = self._read("release.yml")
        self.assertIn("push:", text)
        self.assertIn('"v*"', text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("    permissions:\n      contents: write", text)
        self.assertNotIn("\npermissions:\n  contents: write", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("timeout-minutes:", text)
        self.assertIn("pyproject.toml", text)
        self.assertIn("runners/snmp-native/Cargo.toml", text)
        self.assertIn("runners/smi-native/Cargo.toml", text)
        self.assertIn("reusable-bench.yml", text)
        self.assertIn("GITHUB_REF_NAME", text)
        self.assertIn("unittest discover -s tests -v", text)
        self.assertIn("gh release create", text)
        self.assertIsNone(SECRET_PATTERN.search(text))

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
        self.assertIn("--all-targets", text)
        self.assertIn("snmp-peer", text)
        self.assertIn("snmpget", text)
        self.assertIn("smidump", text)


    def test_all_workflow_actions_are_sha_pinned(self) -> None:
        import re
        for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            for line in wf.read_text(encoding="utf-8").splitlines():
                m = re.search(r"\buses:\s*([^\s#]+)", line)
                if m:
                    ref = m.group(1)
                    self.assertRegex(
                        ref,
                        r"^[^@]+@[0-9a-f]{40}$",
                        f"Unpinned GitHub Action in {wf.name}: {ref}",
                    )

if __name__ == "__main__":
    unittest.main()
