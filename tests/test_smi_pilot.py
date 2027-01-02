import copy
import importlib.util
import json
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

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
        self.fixture = {
            "sources": self.oracle["sources"].copy(),
            "outputs": outputs.copy(),
            "projected_modules": copy.deepcopy(names),
        }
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
        self.assertFalse(proof["oid_completeness"]["zero_oid_failure"])

    def test_compiler_observations_must_match_independent_oracle(self):
        def scalar():
            return self.raw["modules"]["COUNTER-READOUT"]["symbols"]["currentReading"]
        def disk_scalar():
            return self.fixture["projected_modules"]["COUNTER-READOUT"]["symbols"]["currentReading"]
        tests = [
            lambda: scalar().__setitem__(0, "1.3.6.1.7"), lambda: scalar().__setitem__(2, "Integer32"),
            lambda: scalar().__setitem__(3, "read-write"),
            lambda: disk_scalar().__setitem__(0, "1.3.6.1.7"),
            lambda: self.fixture.update(projected_modules=None),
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

    def test_cheating_adapter_fake_reported_modules_fails_disk_verification(self):
        with tempfile.TemporaryDirectory() as t:
            standards = Path(t) / "standards"
            standards.mkdir()
            lock = copy.deepcopy(self.oracle)
            for name in lock["sources"]:
                if name.endswith(".txt"):
                    content = name.encode()
                    (standards / name).write_bytes(content)
                    lock["sources"][name] = sha256(content).hexdigest()
            oracle = Path(t) / "oracle.json"
            oracle.write_text(json.dumps(lock))
            profile = {"id": "smi.v2.compile.local-dependency",
                       "params": {"standards_dir": str(standards)},
                       "oracle": str(oracle)}

            # Emit wrong OID on disk for COUNTER-READOUT while adapter lies and reports oracle modules.
            base_doc = {
                "module": "COUNTER-BASE",
                "imports": {},
                "objects": {
                    "counterBase": {"oid": "1.3.6.1.4.1.32473", "class": "moduleidentity"},
                    "counterBranch": {"oid": "1.3.6.1.4.1.32473.89", "class": "objectidentifier"},
                },
            }
            bad_readout = {
                "module": "COUNTER-READOUT",
                "imports": {"COUNTER-BASE": ["counterBranch"]},
                "objects": {
                    "counterReadout": {"oid": "1.3.6.1.4.1.32473.89.1", "class": "moduleidentity"},
                    "currentReading": {
                        "oid": "1.3.6.1.4.1.99999.0.0",
                        "class": "objecttype",
                        "nodetype": "scalar",
                        "syntax": {"type": "Gauge32"},
                        "max_access": "read-only",
                        "status": "current",
                    },
                },
            }
            private = Path(t) / "cheat"
            private.mkdir()
            with suite.prepare(profile, private) as job:
                out = Path(job.context["output"])
                (out / "COUNTER-BASE.json").write_text(json.dumps(base_doc), encoding="utf-8")
                (out / "COUNTER-READOUT.json").write_text(json.dumps(bad_readout), encoding="utf-8")
                fixture = job.finish()

            fake_observed = {
                "modules": copy.deepcopy(lock["modules"]),
                "symbols": {"currentReading": "1.3.6.1.4.1.32473.89.1.1"},
                "target": lock["target"],
                "outcomes": {"COUNTER-BASE": "compiled", "COUNTER-READOUT": "compiled"},
                "warnings": 0,
                "missing": [],
                "artifact_hashes": fixture["outputs"].copy(),
            }
            with self.assertRaisesRegex(ValueError, "emitted artifact projection mismatch"):
                suite.verify(profile, fixture, fake_observed)

            # Valid emitted JSON (also exercising pysmi schema on COUNTER-BASE) passes.
            good_base_pysmi = {
                "meta": {"module": "COUNTER-BASE"},
                "imports": {},
                "counterBase": {"oid": "1.3.6.1.4.1.32473", "class": "moduleidentity"},
                "counterBranch": {"oid": "1.3.6.1.4.1.32473.89", "class": "objectidentifier"},
            }
            good_readout = copy.deepcopy(bad_readout)
            good_readout["objects"]["currentReading"]["oid"] = "1.3.6.1.4.1.32473.89.1.1"
            private_ok = Path(t) / "valid"
            private_ok.mkdir()
            with suite.prepare(profile, private_ok) as job:
                out = Path(job.context["output"])
                (out / "COUNTER-BASE.json").write_text(json.dumps(good_base_pysmi), encoding="utf-8")
                (out / "COUNTER-READOUT.json").write_text(json.dumps(good_readout), encoding="utf-8")
                fixture_ok = job.finish()

            good_observed = {
                "modules": copy.deepcopy(lock["modules"]),
                "target": lock["target"],
                "outcomes": {"COUNTER-BASE": "compiled", "COUNTER-READOUT": "compiled"},
                "warnings": 0,
                "missing": [],
                "artifact_hashes": fixture_ok["outputs"].copy(),
            }
            proof = suite.verify(profile, fixture_ok, good_observed)
            self.assertEqual(proof["modules"], lock["modules"])

    def compiler_result(self, engine, rows):
        ctx = {"source": "fixture-dir", "output": "output-dir", "target": "COUNTER-READOUT"}
        if engine == "binding":
            package = SimpleNamespace(compile_modules=lambda *a, **k: rows)
        else:
            # Same result shape as the public Python compiler API, no extra
            # compiler dependency required in the unit-test environment.
            class Compiler:
                def __init__(self, config):
                    pass

                def add_reader(self, reader):
                    return self

                async def compile(self, target):
                    return [SimpleNamespace(**{"error": None, "missing_dependencies": None, **row})
                            for row in rows]

            package = SimpleNamespace(MibCompiler=Compiler, CompilerConfig=lambda **k: k,
                                      FileReader=lambda source: source)
        return adapter.compile_local(engine, package, ctx)

    def test_explicit_missing_dependencies_survive_unknown_siblings(self):
        def row(name, **fields):
            return {"name": name, "status": "compiled", "warnings": [], **fields}
        base, leaf = self.oracle["modules"]
        known = row(base, missing_dependencies=["DECLARED-MISSING-MIB"])
        known_empty = row(base, missing_dependencies=[])
        unknown = row(leaf)
        for engine in ("binding", "tsmi"):
            for rows in ([known, unknown], [unknown, known]):
                with self.subTest(engine=engine, rows=rows):
                    self.setUp()
                    outcomes, missing, warnings = self.compiler_result(engine, rows)
                    self.assertEqual(missing, ["DECLARED-MISSING-MIB"])
                    self.raw.update(outcomes=outcomes, missing=missing, warnings=warnings)
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        self.verify()
            for rows, expected in (([known_empty, unknown], None),
                                   ([row(leaf, missing_dependencies=[]), known_empty], [])):
                with self.subTest(engine=engine, rows=rows):
                    self.assertEqual(self.compiler_result(engine, rows)[1], expected)

    def test_duplicate_compiler_module_results_are_never_overwritten(self):
        for engine in ("binding", "tsmi"):
            good = {"name": "COUNTER-BASE", "status": "compiled", "warnings": []}
            failed = {**good, "status": "failed", "error": "explicit compiler error"}
            for rows in ([failed, good], [good, failed], [good, good]):
                with (
                    self.subTest(engine=engine, rows=rows),
                    self.assertRaisesRegex(ValueError, "duplicate compiler module result"),
                ):
                    self.compiler_result(engine, rows)

    def test_native_json_rejects_duplicate_or_nonfinite_fields(self):
        native = '{"meta":{"module":"CASE"},"reading":{"oid":"1.9.9.9"},"reading":{"oid":"1.3.6"}}'
        nested = '{"module":"CASE","objects":{"reading":{"oid":"1.9.9.9","oid":"1.3.6"}}}'
        conflicting_exports = '{"module":"CASE","objects":{"reading":{},"reading":{}}}'
        for raw in (native, nested, conflicting_exports, '{"number":NaN}',
                    '{"number":Infinity}', '{"number":1e400}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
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
                    with (
                        self.assertRaises((ValueError, FileNotFoundError)),
                        suite.prepare(self.profile, private),
                    ):
                        self.fail("damaged source entered the workload")

    def test_wired_v020_profiles_prepare_and_verify(self):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            corpus_dir = tmp / "corpus"
            corpus_dir.mkdir()
            (corpus_dir / "EXAMPLE.mib").write_text("EXAMPLE DEFINITIONS ::= BEGIN END\n", encoding="utf-8")
            oracle = tmp / "oracle.json"
            oracle.write_text(json.dumps({"target": "CASE", "sources": {}, "modules": {}}), encoding="utf-8")

            for work_name in ("work-corpus", "work-parity", "work-det", "work-ir"):
                (tmp / work_name).mkdir()

            # smi.v2.compile.corpus
            corpus_profile = {
                "id": "smi.v2.compile.corpus",
                "oracle": str(oracle),
                "params": {"corpus_profile": "rfc-core", "corpus_dir": str(corpus_dir)},
            }
            with suite.prepare(corpus_profile, tmp / "work-corpus") as job:
                self.assertEqual(job.context["corpus_profile"], "rfc-core")
                fixture = job.finish()
            # The former empty-observation success was vacuous, and is now fail-closed.
            with self.assertRaisesRegex(ValueError, "missing corpus/module evidence"):
                suite.verify(corpus_profile, fixture, {"mode": "strict", "diagnostics": []})

            # smi.v2.parity.strict-permissive
            parity_profile = {"id": "smi.v2.parity.strict-permissive", "oracle": str(oracle), "params": {}}
            with suite.prepare(parity_profile, tmp / "work-parity") as job:
                self.assertEqual(job.context["fixture"], "malformed_strict_edge")
                fixture = job.finish()
            res = suite.verify(
                parity_profile,
                fixture,
                {
                    "strict": {"status": "error", "diagnostics": [{"severity": "error"}]},
                    "permissive": {
                        "status": "compiled",
                        "diagnostics": [{"severity": "warning"}],
                        "total_symbols": 1,
                        "resolved_oids": 1,
                    },
                },
            )
            self.assertEqual(res["comparison"], "functional-only")

            # smi.v2.determinism.cold
            det_profile = {"id": "smi.v2.determinism.cold", "oracle": str(oracle), "params": {"runs": 2}}
            with suite.prepare(det_profile, tmp / "work-det") as job:
                self.assertEqual(job.context["runs"], 2)
                fixture = job.finish()
            res = suite.verify(det_profile, fixture, {"runs": [b'{"a":1}', b'{"a":1}']})
            self.assertTrue(res["determinism"]["deterministic"])

            # smi.v2.ir.validate
            ir_profile = {"id": "smi.v2.ir.validate", "oracle": str(oracle), "params": {}}
            with suite.prepare(ir_profile, tmp / "work-ir") as job:
                fixture = job.finish()
            doc = {
                "schema_version": "1.0",
                "modules": ["M"],
                "nodes": [{"module": "M", "symbol": "s", "oid": "1.3.6.1", "kind": "scalar"}],
                "diagnostics": [],
            }
            res = suite.verify(ir_profile, fixture, {"ir": doc})
            self.assertTrue(res["ir_validation"]["valid"])

    def test_compiler_steady_state_timing_contract(self):
        with tempfile.TemporaryDirectory() as t:
            calls = []
            original = adapter.compile_local

            def fake_compile(engine, package, ctx):
                calls.append(engine)
                return {"CASE": "compiled"}, [], 0

            adapter.compile_local = fake_compile
            try:
                outcomes, missing, warnings, timing = adapter._run_with_timing(
                    "trishul_smi",
                    SimpleNamespace(),
                    {
                        "source": t,
                        "output": t,
                        "target": "CASE",
                        "timing_scope": "steady-state",
                        "warmup_ops": 2,
                        "measure_ops": 3,
                    },
                )
            finally:
                adapter.compile_local = original

            self.assertEqual(outcomes, {"CASE": "compiled"})
            self.assertEqual(missing, [])
            self.assertEqual(warnings, 0)
            self.assertEqual(len(calls), 5)
            self.assertEqual(timing["scope"], "steady-state")
            self.assertEqual(timing["ops"], 3)
            self.assertEqual(len(timing["per_op_ns"]), 3)
            self.assertGreaterEqual(timing["elapsed_ns"], sum(timing["per_op_ns"]))

