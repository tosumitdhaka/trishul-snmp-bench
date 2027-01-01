import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "suites" / "smi"
spec = importlib.util.spec_from_file_location("smi_profile", SUITE / "suite.py")
suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(suite)
spec = importlib.util.spec_from_file_location("smi_adapter", ROOT / "adapters" / "smi" / "compiler.py")
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class SmiPilot(unittest.TestCase):
    def setUp(self):
        self.profile = {"id": "smi.v2.compile.local-dependency", "params": {}, "oracle": str(SUITE/"oracle.json")}
        self.oracle = suite.config(self.profile)
        names = self.oracle["modules"]
        outputs = {n + ".json": sha256(n.encode()).hexdigest() for n in names}
        self.fixture = {"sources": self.oracle["sources"].copy(), "outputs": outputs.copy()}
        self.raw = {"modules": copy.deepcopy(names), "target": self.oracle["target"],
                    "outcomes": dict.fromkeys(names, "compiled"), "warnings": 0, "missing": [],
                    "artifact_hashes": outputs.copy()}

    def verify(self):
        return suite.verify(self.profile, self.fixture, self.raw)

    def test_neutral_projection_not_producer_format(self):
        proof = self.verify()
        self.assertEqual(len(proof["compiled"]), 2)
        self.assertEqual(len(proof["supplied_not_emitted"]), 3)
        self.assertEqual(proof["comparison"], "functional-only")

    def test_compiler_observations_must_match_independent_oracle(self):
        def scalar():
            return self.raw["modules"]["COUNTER-READOUT"]["symbols"]["currentReading"]
        tests = [
            lambda: scalar().__setitem__(0, "1.3.6.1.7"), lambda: scalar().__setitem__(2, "Integer32"),
            lambda: scalar().__setitem__(3, "read-write"),
            lambda: self.raw["modules"]["COUNTER-READOUT"].update(imports_local={}),
            lambda: self.raw["outcomes"].pop("COUNTER-BASE"),
            lambda: self.raw["outcomes"].update({"COUNTER-BASE": "borrowed"}),
            lambda: self.raw.update(warnings=1), lambda: self.raw.update(missing=["COUNTER-BASE"]),
            lambda: self.raw["artifact_hashes"].update({"COUNTER-BASE.json": "0"*64}),
            lambda: self.fixture.update(outputs={"index.json": "0"*64}),
            lambda: self.fixture["sources"].pop("SNMPv2-TC.txt"),
        ]
        for mutate in tests:
            with self.subTest(change=mutate.__code__.co_firstlineno):
                self.setUp()
                mutate()
                with self.assertRaises(ValueError):
                    self.verify()

    def test_native_json_rejects_duplicate_or_nonfinite_fields(self):
        native = '{"meta":{"module":"CASE"},"reading":{"oid":"1.9.9.9"},"reading":{"oid":"1.3.6"}}'
        nested = '{"module":"CASE","objects":{"reading":{"oid":"1.9.9.9","oid":"1.3.6"}}}'
        conflicting_exports = '{"module":"CASE","objects":{"reading":{},"reading":{}}}'
        for raw in (native, nested, conflicting_exports, '{"number":NaN}',
                    '{"number":Infinity}', '{"number":1e400}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    adapter.decode_native(raw.encode())
        self.assertEqual(adapter.decode_native(b'{"nested":{"a":1,"b":2}}'), {"nested":{"a":1,"b":2}})

    def test_native_projection_rejects_contradictory_symbol_name(self):
        raw = adapter.decode_native(b'{"meta":{"module":"CASE"},"imports":{},'
            b'"reading":{"name":"other","oid":"1.3.6","class":"objecttype","nodetype":"scalar"}}')
        with self.assertRaisesRegex(ValueError, "symbol/output name mismatch"):
            adapter.projection("pysmi", "CASE", raw, ["CASE"])

    def test_external_standards_required_and_full_closure_staged(self):
        with tempfile.TemporaryDirectory() as t:
            source = Path(t)/"standards"
            source.mkdir()
            lock = copy.deepcopy(self.oracle)
            self.profile["params"] = {"standards_dir": str(source)}
            for name in lock["sources"]:
                if name.endswith(".txt"):
                    # These are staging unit-test sentinels, not compiled standards.
                    content = name.encode()
                    (source / name).write_bytes(content)
                    lock["sources"][name] = sha256(content).hexdigest()
            oracle = Path(t) / "oracle.json"
            oracle.write_text(json.dumps(lock))
            self.profile["oracle"] = str(oracle)
            for case in ("ok", "changed", "missing"):
                private = Path(t)/case
                private.mkdir()
                if case == "ok":
                    with suite.prepare(self.profile, private) as job:
                        self.assertEqual(job.finish()["sources"], lock["sources"])
                else:
                    path = source/"SNMPv2-SMI.txt"
                    if case == "changed":
                        path.write_bytes(b"different source")
                    else:
                        path.unlink()
                    with self.assertRaises((ValueError, FileNotFoundError)):
                        with suite.prepare(self.profile, private):
                            self.fail("damaged source entered the workload")
