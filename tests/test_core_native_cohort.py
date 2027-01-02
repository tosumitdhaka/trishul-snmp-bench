"""Unit tests for cohort governance, native executable build provenance, and version modes."""
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from core import cohort, identity, manifest
from core.common import filehash


def _write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj), encoding="utf-8")


def _write_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class CohortTests(unittest.TestCase):
    def test_standard_constants(self):
        self.assertEqual(cohort.SNMP_PYTHON_TYPED, "snmp-python-typed")
        self.assertEqual(cohort.SNMP_PYTHON_VALUES, "snmp-python-values")
        self.assertEqual(cohort.SNMP_PYTHON_PYO3, "snmp-python-pyo3")
        self.assertEqual(cohort.SNMP_PYTHON_V1ARCH, "snmp-python-v1arch")
        self.assertEqual(cohort.SNMP_PYTHON_V3ARCH, "snmp-python-v3arch")
        self.assertEqual(cohort.SNMP_RUST_NATIVE, "snmp-rust-native")
        self.assertEqual(cohort.SNMP_CLI, "snmp-cli")
        self.assertEqual(cohort.SMI_PYTHON, "smi-python")
        self.assertEqual(cohort.SMI_PYTHON_PYO3, "smi-python-pyo3")
        self.assertEqual(cohort.SMI_RUST_LIB, "smi-rust-lib")
        self.assertEqual(cohort.SMI_CLI, "smi-cli")
        self.assertEqual(len(cohort.KNOWN_COHORTS), 11)
        # Temporary Wave 1 transition aliases remain available
        self.assertEqual(cohort.PYTHON_SNMP_TYPED, "python-snmp-typed")
        self.assertEqual(cohort.CLI_SNMP, "cli-snmp")
        self.assertEqual(cohort.NATIVE_SMI_CLI, "native-smi-cli")

    def test_validate_cohort(self):
        for valid in (cohort.SNMP_PYTHON_TYPED, cohort.PYTHON_SNMP_TYPED, "custom-123", "a", "0-9"):
            self.assertEqual(cohort.validate_cohort(valid), valid)
        for bad in ("", "Python-SNMP", "has_underscore", "has space", "bad/slug", None, 42):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cohort.validate_cohort(bad)

    def test_infer_cohort(self):
        self.assertEqual(
            cohort.infer_cohort("snmp-pilot", "python-api", "get-typed"),
            cohort.SNMP_PYTHON_TYPED,
        )
        self.assertEqual(
            cohort.infer_cohort("snmp-pilot", "python-api", "get-values"),
            cohort.SNMP_PYTHON_VALUES,
        )
        self.assertEqual(
            cohort.infer_cohort("snmp-pilot", "native-executable", "get-values"),
            cohort.SNMP_CLI,
        )
        self.assertEqual(
            cohort.infer_cohort("smi-pilot", "python-api", "compile"),
            cohort.SMI_PYTHON,
        )
        self.assertEqual(
            cohort.infer_cohort("smi-pilot", "python-native-binding", "compile"),
            cohort.SMI_PYTHON_PYO3,
        )
        self.assertEqual(
            cohort.infer_cohort("smi-pilot", "native-executable", "compile"),
            cohort.SMI_CLI,
        )
        self.assertEqual(
            cohort.infer_cohort("snmp-pilot", "python-api", "snmp.v2c.get.mixed-typed"),
            cohort.SNMP_PYTHON_TYPED,
        )
        self.assertEqual(
            cohort.infer_cohort("snmp-pilot", "python-native-binding", "snmp.v2c.get.mixed-values"),
            cohort.SNMP_PYTHON_PYO3,
        )
        # Fail closed on unknown suites or unknown ABIs
        for suite, iface in (("third", "python-api"), ("third", "native-executable"), ("third", "unknown-abi"), ("snmp-pilot", "unknown-abi"), ("smi-pilot", "unknown-abi")):
            with self.subTest(suite=suite, iface=iface), self.assertRaises(ValueError):
                cohort.infer_cohort(suite, iface)

    def test_group_by_cohort_and_require_single(self):
        r1 = {"id": "a", "cohort": cohort.CLI_SNMP}
        r2 = {"id": "b", "cohort": cohort.PYTHON_SNMP_VALUES}
        r3 = {"id": "c", "cohort": cohort.CLI_SNMP}
        grouped = cohort.group_by_cohort([r1, r2, r3])
        self.assertEqual(grouped, {cohort.CLI_SNMP: [r1, r3], cohort.PYTHON_SNMP_VALUES: [r2]})
        self.assertEqual(cohort.require_single_cohort([r1, r3]), cohort.CLI_SNMP)
        with self.assertRaises(ValueError):
            cohort.require_single_cohort([])
        with self.assertRaisesRegex(ValueError, "cross-cohort"):
            cohort.require_single_cohort([r1, r2])
        with self.assertRaises(ValueError):
            cohort.group_by_cohort([{"id": "missing"}])
        with self.assertRaises(ValueError):
            cohort.group_by_cohort([{"id": "bad", "cohort": "INVALID"}])


class IdentityNativeTests(unittest.TestCase):
    def test_build_provenance_validation(self):
        hex64 = "a" * 64
        base = {
            "runtime": "bin/tool",
            "runtime_sha256": "b" * 64,
            "executable": {
                "name": "tool",
                "version": "1.2.3",
                "version_args": ["--version"],
                "build": {
                    "source_vcs_rev": "deadbeef",
                    "lockfile_sha256": hex64,
                    "compiler": "rustc 1.85.0",
                    "features": ["default", "snmpv3"],
                    "linked_libs": {"lib/libnetsnmp.so": hex64},
                },
            },
        }
        identity.shape(base, complete=True)

        bad_builds = [
            {"source_vcs_rev": ""},
            {"compiler": 123},
            {"lockfile_sha256": "not-hex"},
            {"features": ["snmpv3", "default"]},  # unsorted
            {"features": ["dup", "dup"]},  # duplicate
            {"features": [""]},  # empty string
            {"linked_libs": {"": hex64}},
            {"linked_libs": {"lib/a.so": "short"}},
            {"unknown": "field"},
        ]
        for bad in bad_builds:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                lock = {**base, "executable": {**base["executable"], "build": bad}}
                identity.shape(lock, complete=True)

    @unittest.skipUnless(os.name == "posix", "POSIX stub scripts")
    def test_version_mode_regex_stdout_and_stderr_and_tampered_linked_lib(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            stub = d / "snmpget"
            _write_exec(
                stub,
                "#!/bin/sh\necho 'NET-SNMP version: 5.9.4' >&2\n",
            )
            lib = d / "libnetsnmp.so"
            lib.write_bytes(b"original-library-bytes")
            lib_hash = filehash(lib)

            draft = {
                "runtime": "snmpget",
                "executable": {
                    "name": "snmpget",
                    "version": "5.9.4",
                    "version_args": ["-V"],
                    "version_mode": "regex",
                    "version_regex": r"NET-SNMP version:\s*(?P<version>[0-9.]+)",
                    "build": {
                        "compiler": "gcc 13.2",
                        "linked_libs": {"libnetsnmp.so": lib_hash},
                    },
                },
            }
            locked, origin = identity.inspect(draft, d)
            self.assertEqual(locked["runtime_sha256"], filehash(stub))
            self.assertEqual(origin, str(stub.resolve()))

            # Wrong expected version fails.
            wrong = {
                "runtime": "snmpget",
                "executable": {**draft["executable"], "version": "5.9.3"},
            }
            with self.assertRaisesRegex(ValueError, "version mismatch"):
                identity.inspect(wrong, d)

            # Tampered linked library fails.
            lib.write_bytes(b"tampered-library-bytes")
            with self.assertRaisesRegex(ValueError, "linked_libs"):
                identity.inspect(draft, d)

    def test_version_mode_shape_rejections(self):
        base = {"runtime": "tool", "executable": {"name": "t", "version": "1", "version_args": ["-V"]}}
        # regex without version_regex
        with self.assertRaises(ValueError):
            identity.shape({**base, "executable": {**base["executable"], "version_mode": "regex"}}, False)
        # regex without (?P<version>...)
        with self.assertRaises(ValueError):
            identity.shape({**base, "executable": {**base["executable"], "version_mode": "regex",
                                                     "version_regex": r"v([0-9.]+)"}}, False)
        # regex invalid pattern
        with self.assertRaises(ValueError):
            identity.shape({**base, "executable": {**base["executable"], "version_mode": "regex",
                                                     "version_regex": r"(?P<version>[unclosed"}}, False)
        # json mode forbids regex/wrapper fields
        with self.assertRaises(ValueError):
            identity.shape({**base, "executable": {**base["executable"], "version_regex": r"(?P<version>1)"}}, False)
        # wrapper mode requires target
        with self.assertRaises(ValueError):
            identity.shape({**base, "executable": {**base["executable"], "version_mode": "wrapper"}}, False)
        # unknown version_mode
        with self.assertRaises(ValueError):
            identity.shape({**base, "executable": {**base["executable"], "version_mode": "bogus"}}, False)

    @unittest.skipUnless(os.name == "posix", "POSIX wrapper script")
    def test_version_mode_wrapper_pins_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            target = d / "smidump-real"
            target.write_bytes(b"synthetic-binary-content")
            wrapper = d / "smidump-wrap"
            _write_exec(
                wrapper,
                "#!/bin/sh\nprintf '{\"name\":\"smidump\",\"version\":\"0.5.0\"}\\n'\n",
            )
            draft = {
                "runtime": "smidump-wrap",
                "executable": {
                    "name": "smidump",
                    "version": "0.5.0",
                    "version_args": ["--version-json"],
                    "version_mode": "wrapper",
                    "target": "smidump-real",
                },
            }
            locked, _ = identity.inspect(draft, d)
            self.assertEqual(locked["runtime_sha256"], filehash(wrapper))
            self.assertEqual(locked["executable"]["target_sha256"], filehash(target))

            # Tampering target triggers mismatch when target_sha256 is pinned.
            target.write_bytes(b"modified-binary-content")
            with self.assertRaisesRegex(ValueError, "target_sha256"):
                identity.inspect(locked, d)


    def test_public_strips_host_paths_from_target_and_linked_libs(self):
        h1, h2 = "a" * 64, "b" * 64
        lock_a = {
            "runtime": "/opt/host-a/bin/wrap",
            "runtime_sha256": h1,
            "executable": {
                "name": "tool", "version": "1.0", "version_args": ["--version-json"],
                "version_mode": "wrapper", "target": "/opt/host-a/libexec/tool-bin",
                "target_sha256": h2, "build": {"linked_libs": {"/opt/host-a/lib/libfoo.so": h2}},
            },
        }
        lock_b = {
            "runtime": "/home/other/bin/wrap",
            "runtime_sha256": h1,
            "executable": {
                "name": "tool", "version": "1.0", "version_args": ["--version-json"],
                "version_mode": "wrapper", "target": "/home/other/libexec/tool-bin",
                "target_sha256": h2, "build": {"linked_libs": {"/home/other/lib/libfoo.so": h2}},
            },
        }
        self.assertEqual(identity.public(lock_a, "native-executable"), identity.public(lock_b, "native-executable"))


class ManifestCohortTests(unittest.TestCase):
    def _build_fixture(self, d: Path, suite_id="snmp-demo", cap="get-values",
                       adapter_cohort=None, arm_cohort=None):
        (d / "suite.py").write_text("# stub suite\n", encoding="utf-8")
        (d / "adapter.py").write_text("# stub adapter\n", encoding="utf-8")
        _write_json(d / "oracle.json", {"ok": True})
        _write_json(d / "suite.json", {
            "id": suite_id,
            "protocol": 1,
            "capabilities": [cap],
            "entry": "suite.py",
        })
        adapter = {
            "id": "demo-adapter",
            "protocol": 1,
            "capabilities": [cap],
            "interface": "python-api",
            "argv": ["{runtime}", "-I", "-B", "adapter.py"],
        }
        if adapter_cohort is not None:
            adapter["cohort"] = adapter_cohort
        _write_json(d / "adapter.json", adapter)
        ident = {
            "runtime": "python",
            "runtime_sha256": "1" * 64,
            "environment_sha256": "2" * 64,
            "packages": [{
                "distribution": "pkg",
                "module": "pkg",
                "version": "1.0",
                "tree_sha256": "3" * 64,
            }],
        }
        arm = {"id": "arm-1", "adapter": "adapter.json", "identity": ident}
        if arm_cohort is not None:
            arm["cohort"] = arm_cohort
        manifest_path = d / "manifest.json"
        _write_json(manifest_path, {
            "schema": 1,
            "profile": {"suite": "suite.json", "id": cap, "params": {}, "oracle": "oracle.json"},
            "controls": {"mode": "functional"},
            "arms": [arm],
        })
        return manifest_path

    def test_controller_includes_cohort_py_and_all_core_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            m = self._build_fixture(Path(tmp))
            info, *_ = manifest.load(m)
            self.assertIn("cohort.py", info["controller"])
            core_dir = Path(manifest.__file__).resolve().parent
            for p in core_dir.glob("*.py"):
                self.assertIn(p.name, info["controller"])

    def test_cohort_inference_and_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Inferred from suite + interface + capability.
            m1 = self._build_fixture(d, suite_id="snmp-demo", cap="get-typed")
            info1, *_ = manifest.load(m1)
            self.assertEqual(info1["slots"][0]["cohort"], cohort.SNMP_PYTHON_TYPED)

            # Adapter descriptor overrides inference.
            m2 = self._build_fixture(d, adapter_cohort=cohort.SNMP_RUST_NATIVE)
            info2, *_ = manifest.load(m2)
            self.assertEqual(info2["slots"][0]["cohort"], cohort.SNMP_RUST_NATIVE)

            # Arm cohort overrides adapter descriptor.
            m3 = self._build_fixture(
                d,
                adapter_cohort=cohort.SNMP_RUST_NATIVE,
                arm_cohort=cohort.SNMP_PYTHON_VALUES,
            )
            info3, *_ = manifest.load(m3)
            self.assertEqual(info3["slots"][0]["cohort"], cohort.SNMP_PYTHON_VALUES)

    def test_invalid_cohort_rejected_by_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            m_bad_adapter = self._build_fixture(d, adapter_cohort="Not_A_Slug")
            with self.assertRaises(ValueError):
                manifest.load(m_bad_adapter)
            m_bad_arm = self._build_fixture(d, arm_cohort="bad cohort")
            with self.assertRaises(ValueError):
                manifest.load(m_bad_arm)


if __name__ == "__main__":
    unittest.main()
