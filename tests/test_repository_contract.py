"""Check the repository's dependency, documentation and license baseline."""

import os
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Check project notices rather than downloaded inputs, virtual environments, or
# generated benchmark products; these may contain unrelated third-party terms.
IGNORED_DIRECTORIES = {
    ".git", ".venv", "venv", ".tox", ".nox", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "build", "dist", "node_modules", "fixtures",
    "generated", "artifacts", "outputs", "results",
}
LICENSE_DIRECTORIES = {"license", "licenses", "licence", "licences"}
NOTICE_FILENAME = re.compile(r"^(?:licen[cs]es?|copying|notices?)(?:$|[._-])", re.IGNORECASE)
MIT_MARKERS = (
    "permission is hereby granted, free of charge",
    "copies or substantial portions of the software",
    'the software is provided "as is"',
    "authors or copyright holders",
)


class RepositoryContractTests(unittest.TestCase):
    def test_project_metadata(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
            "project"
        ]
        self.assertEqual(project["name"], "trishul-snmp-bench")
        self.assertRegex(project["version"], re.compile(r"^\d+\.\d+\.\d+(?:\.dev\d+)?$"))
        self.assertEqual(project["requires-python"], ">=3.11,<3.16")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["readme"], "README.md")
        self.assertEqual(project["license"], {"file": "LICENSE"})

    def test_readme_documents_development_checks_and_license(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("python3 -B -m unittest discover -s tests -v", readme)
        self.assertIn("(LICENSE)", readme)

    def test_mit_license_retains_attribution_and_one_grant(self):
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(license_text.startswith("MIT License"))
        self.assertIn("Copyright (c) 2027 Sumit Dhaka (GhaatakJi)", license_text)
        self.assertEqual(license_text.count("Permission is hereby granted"), 1)
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS"', license_text)

    def test_no_duplicate_mit_grant_in_project_notices(self):
        allowed_third_party = {Path("LICENSES/trishul-snmp-MIT.txt")}
        repeated = []
        for directory, subdirs, filenames in os.walk(ROOT, followlinks=False):
            subdirs[:] = [d for d in subdirs if d.casefold() not in IGNORED_DIRECTORIES]
            for filename in filenames:
                path = Path(directory) / filename
                relative = path.relative_to(ROOT)
                if relative == Path("LICENSE") or relative in allowed_third_party or path.is_symlink():
                    continue
                if not NOTICE_FILENAME.match(filename) and not any(
                    part.casefold() in LICENSE_DIRECTORIES for part in relative.parts[:-1]
                ):
                    continue
                normalized = " ".join(path.read_text(encoding="utf-8").casefold().split())
                if all(marker in normalized for marker in MIT_MARKERS):
                    repeated.append(relative.as_posix())
        self.assertEqual(sorted(repeated), [], "Keep applicable attributions in one MIT grant")


if __name__ == "__main__":
    unittest.main()
