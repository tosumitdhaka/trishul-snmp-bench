"""Offline negative tests of the functional artifact/identity replay."""
import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from replay import artifacts, validate
from runtime import HERE, sha

class ProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=HERE/"evidence"
        cls.collection=json.loads((cls.e/"collection.json").read_bytes())

    def collection_bad(self, mutate):
        with tempfile.TemporaryDirectory() as td:
            dest=Path(td)/"evidence"
            shutil.copytree(self.e,dest)
            d=copy.deepcopy(self.collection)
            mutate(d,d["rounds"][0]["workers"][0])
            (dest/"collection.json").write_text(json.dumps(d))
            with self.assertRaises((ValueError,KeyError)):
                validate(dest)

    def artifact_bad(self,file,mutate):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"artifacts"
            shutil.copytree(self.e/"round-1/python/artifacts",p)
            d=json.loads((p/file).read_bytes());mutate(d)
            (p/file).write_text(json.dumps(d))
            hashes={x.name:sha(x) for x in p.glob("*.json")}
            # Recompute hashes to exercise independent expected-semantic checks.
            with self.assertRaises((ValueError,KeyError)):
                artifacts(p,hashes,"python")

    def test_real_reference(self):
        r=validate(self.e)
        self.assertEqual(r["compiled_module_results"],8)
        self.assertEqual(r["named_objects_per_compile"],6)
        self.assertTrue(all(v for w in r["within_arm_original_byte_equal"].values() for v in w.values()))
    def test_missing_worker(self):self.collection_bad(lambda d,w:d["rounds"][0]["workers"].pop())
    def test_failed_worker(self):self.collection_bad(lambda d,w:w.update(status="worker_failed"))
    def test_wrong_cap(self):self.collection_bad(lambda d,w:w["result"]["initial"]["guard"].update(as_bytes=[2**31,2**31]))
    def test_wrong_affinity(self):self.collection_bad(lambda d,w:w["result"]["end_guard"].update(cpu=99))
    def test_wrong_version(self):self.collection_bad(lambda d,w:w["result"].update(public_version="invalid"))
    def test_bad_wheel(self):self.collection_bad(lambda d,w:d["wheel_hashes"].clear())
    def test_bad_fixture(self):self.collection_bad(lambda d,w:d["fixture_hashes"].clear())
    def test_dependency_wrong(self):self.collection_bad(lambda d,w:w["result"]["compiler_results"][1].update(is_dependency=False))
    def test_compiled_error(self):self.collection_bad(lambda d,w:w["result"]["compiler_results"][0].update(status="failed"))
    def test_peak_cap(self):self.collection_bad(lambda d,w:w["result"]["active_usage"].update(peak_rss_kib=2**20+1))
    def test_schema(self):self.artifact_bad("BENCH-ROOT-MIB.json",lambda d:d.update(schema_version="9.9"))
    def test_oid(self):self.artifact_bad("BENCH-ROOT-MIB.json",lambda d:d["objects"]["benchState"].update(oid="1.3.6.1.4.1.32473.999"))
    def test_syntax(self):self.artifact_bad("BENCH-LEAF-MIB.json",lambda d:d["objects"]["benchLevel"].update(syntax="Integer32"))
    def test_import(self):self.artifact_bad("BENCH-LEAF-MIB.json",lambda d:d["imports"].pop("BENCH-ROOT-MIB"))
    def test_manifest(self):self.artifact_bad("manifest.json",lambda d:d["modules"].pop())
    def test_index(self):self.artifact_bad("oid_index.json",lambda d:d["oids"].pop("1.3.6.1.4.1.32473.42.2.2"))
    def test_private_path(self):self.artifact_bad("BENCH-LEAF-MIB.json",lambda d:d.update(private="/tmp/secret"))
    def test_hash_reject_original_byte_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"artifacts";shutil.copytree(self.e/"round-1/python/artifacts",p)
            hashes={x.name:sha(x) for x in p.glob("*.json")}
            x=p/"manifest.json";x.write_bytes(x.read_bytes()+b"\n")
            with self.assertRaisesRegex(ValueError,"artifact SHA"):
                artifacts(p,hashes,"python")
    def test_within_arm_change_even_when_semantics_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"evidence";shutil.copytree(self.e,p)
            f=p/"round-2/python/artifacts/manifest.json";f.write_bytes(f.read_bytes()+b"\n")
            d=json.loads((p/"collection.json").read_bytes())
            w=d["rounds"][1]["workers"][1];w["original_artifact_hashes"]["manifest.json"]=sha(f)
            (p/"collection.json").write_text(json.dumps(d))
            # Adjust journal to preserve authentic record structure under mutation.
            j=[json.loads(x) for x in (p/"journal.jsonl").read_text().splitlines()]
            next(x for x in j if x["event"]=="worker_result" and x["round"]==2 and x["row"]["arm"]=="python")["row"]=w
            (p/"journal.jsonl").write_text("".join(json.dumps(x)+"\n" for x in j))
            with self.assertRaisesRegex(ValueError,"within-arm original JSON byte"):
                validate(p)
    def test_journal(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"evidence";shutil.copytree(self.e,p)
            j=(p/"journal.jsonl").read_text().splitlines();(p/"journal.jsonl").write_text("\n".join(j[:-1])+"\n")
            with self.assertRaisesRegex(ValueError,"journal completion"):validate(p)
if __name__=="__main__":unittest.main()
