"""Tiny two-batch controls, not timed or full LibreNMS evidence."""
import copy
import gzip
import json
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from core.common import digest
from suites.smi import ordered_coverage as oc


def synthetic_manifest(root, paths, targets, reader_dirs):
    files = []
    for rel in sorted(paths):
        raw = (root / rel).read_bytes()
        files.append({"path": rel, "bytes": len(raw), "sha256": sha256(raw).hexdigest()})
    file_map = {r["path"]: r for r in files}
    return {"directory_order": reader_dirs, "files": files, "targets": [
        {"name": name, "aliases": [rel], **file_map[rel]} for name, rel in targets]}


def native_identity():
    return {"producer": "rust-native", "version": "0.1.2", "source_commit": "1"*40,
            "artifact_sha256": "a"*64, "runtime_lock_sha256": "b"*64}


def write_json(path, obj):
    raw = json.dumps(obj, sort_keys=True).encode()
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


class OrderedCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source = self.root/"source"
        self.source.mkdir()
        self.cache = self.root/"cache"
        self.cache.mkdir()
        self.evidence = self.root/"proof"
        self.evidence.mkdir()
        self.paths = ["A-MIB", "B-MIB"]
        for name in self.paths:
            (self.source/name).write_bytes((name+" PRESENT").encode())
        self.manifest = synthetic_manifest(self.source, self.paths, [(x, x) for x in self.paths], ["."])
        self.anchors = {("A-MIB", "objects", "x"): "1.3.6.1",
                        ("B-MIB", "objects", "x"): "1.3.6.2"}
        self.plan = oc.make_plan(self.manifest, "strict", native_identity(),
                                 synthetic_batch_size=1, known_anchors=self.anchors, proof_schema=2)
        self.session = oc.OrderedSession(self.plan,self.manifest,self.source,self.cache,
                                         self.evidence,self.anchors)

    def fake_batch(self, i, *, unknown_source=False, missing_dep=False, oid=None, checkpoint_before=None):
        out = self.root/f"out{i}"
        out.mkdir()
        ctx = self.session.begin(out)
        if checkpoint_before is not None:
            self.session.save_checkpoint(checkpoint_before)
        t = ctx["targets"][0]
        n = t["requested_name"]
        source = {"relative_path": t["relative_path"], "sha256": t["source_sha256"],
                  "text_sha256": t["text_sha256"]}
        mode=self.plan["mode"]
        before = oc.cache_inventory(self.cache,"rust-native",mode)
        cd = self.cache/"compiled"
        cd.mkdir(exist_ok=True)
        if not unknown_source:
            write_json(cd/(n+".json"), {"cache_schema_version":2,"compile_mode":mode.capitalize(),
                                       "include_texts": True,"module":{"name":n},
                                       "source_fingerprint":t["text_sha256"]})
        oid = oid if oid is not None else self.anchors[(n,"objects","x")]
        documents = {n+".json": {"module":n,"objects":{"x":{"oid":oid,"oid_path":list(map(int,oid.split("."))),
                                                      "class":"objectidentifier","object_type":"OBJECT IDENTIFIER" }},
                                 "notifications":{},"types":{},"imports":{}},
                     "manifest.json":{"modules":[{"module":n,"file":n+".json"}],
                                      "sidecars":{"oid_index":"oid_index.json"}},
                     "oid_index.json":{"oids":{oid:{"module":n,"object":"x","class":"objectidentifier","object_type":"OBJECT IDENTIFIER"}}}}
        if mode == "permissive":
            documents[n+".json"]["compile_mode"]="permissive"
            documents["manifest.json"]["modules"][0].update(compile_mode="permissive",warning_count=0)
        files = [{"relative_path":k,"sha256":write_json(out/k,
                    {**v,"producer_version":"trishul-smi/0.1.2","schema_version":"1.1",
                     "generated_by":"trishul-smi","generated_at":"1970-01-01T00:00:00Z"})} for k,v in documents.items()]
        rows = [{"name":n,"requested_name":n,"status":"compiled","is_dependency":False,
                 "source":None if unknown_source else source,
                 "error":None,"warnings":[],"diagnostics_truncated":False,
                 "missing_dependencies":["ABSENT-MIB"] if missing_dep else [],
                 "outputs":[n+".json"]}]
        response = {"batch":{"version":1,"mode":mode,"batch":i,
                    "manifest_sha256":ctx["manifest_sha256"],"cache_mode":oc.CACHE_MODE,
                    "requested":[n],"results":rows,"cache":oc.cache_inventory(self.cache,"rust-native",mode),
                    "cache_before_sha256":digest(before),"artifacts":files}}
        return response

    def replay(self, receipt):
        return oc.replay(self.plan,receipt,self.evidence,self.manifest,self.source,self.anchors)

    def test_two_batches_and_replay(self):
        self.session.finish(self.fake_batch(0))
        self.session.finish(self.fake_batch(1))
        r = self.session.receipt()
        self.assertEqual(r["status"],"COLLECTED_PENDING_REVIEW")
        self.assertEqual(r["totals"]["exact_compile"],2)
        self.assertEqual(r["totals"]["anchored_nodes"],2)
        self.assertFalse(r["semantic_qualified"])
        self.assertEqual(self.replay(r),r)
        self.assertLess(len(oc.canonical(r)), 2 << 20)

    def _structural_session(self, anchors):
        self.anchors = anchors
        self.plan = oc.make_plan(self.manifest, "strict", native_identity(),
                                 synthetic_batch_size=1, known_anchors=anchors)
        self.session = oc.OrderedSession(self.plan,self.manifest,self.source,self.cache,self.evidence,anchors)

    def test_schema3_source_bound_anchor_and_legacy_hint(self):
        source_sha = self.manifest["targets"][0]["sha256"]
        self._structural_session({("A-MIB","objects","x"):{"oid":"1.3.6.1","source_sha256":source_sha},
                                  ("B-MIB","objects","x"):"1.3.6.2"})
        self.session.finish(self.fake_batch(0,oid="1.3.6.1"))
        self.session.finish(self.fake_batch(1,oid="1.3.6.2"))
        r = self.session.receipt()
        self.assertEqual((self.plan["version"],self.plan["proof_schema"],r["schema"]),(2,3,3))
        self.assertEqual(r["totals"]["anchored_nodes"],1)
        self.assertEqual(r["totals"]["legacy_anchored_nodes"],1)
        self.assertEqual(r["totals"]["unknown_anchor_nodes"],1)
        self.assertEqual(self.replay(r),r)
        self.assertFalse(r["semantic_qualified"])

    def test_schema3_anchor_source_mismatch_is_not_verified(self):
        self._structural_session({("A-MIB","objects","x"):{"oid":"1.3.6.1","source_sha256":"f"*64}})
        self.session.finish(self.fake_batch(0,oid="1.3.6.1"))
        r = self.session.receipt()
        self.assertEqual(r["totals"]["anchored_nodes"],0)
        self.assertEqual(r["totals"]["unknown_anchor_nodes"],1)
        self.assertEqual(self.replay(r),r)

    def test_schema3_rehashed_false_metrics_missing_proof_and_cache_rows_hold(self):
        self._structural_session(self.anchors)
        self.session.finish(self.fake_batch(0))
        original = self.session.receipt()
        path = self.evidence/original["chunks"][0]["name"]
        packet = path.read_bytes()
        payload = oc.unpack(packet)
        self.assertEqual(self.replay(original),original)
        for label, mutate, error in (
            ("screen",lambda p:p["artifacts"]["structural_screens"]["modules"]["A-MIB"]["counts"].update(
                missing_reference_witnesses=999),"structural screen replay drift"),
            ("missing",lambda p:p["artifacts"].update(structural_screens=None),"missing structural proof"),
            ("legacy",lambda p:p["artifacts"].update(necessary_screens=None),"missing structural proof"),
            ("owner",lambda p:p["artifacts"]["owners"].__setitem__(0,p["artifacts"]["owners"][0][:4]),
                "incomplete structural witness"),
            ("cache_schema",lambda p:p["cache"][0].update(schema=True),"cache namespace/schema/path"),
            ("cache_path",lambda p:p["cache"][0].update(relative_path="other/A-MIB.json"),"cache namespace/schema/path"),
            ("cache_dupe",lambda p:p["cache"].append(copy.deepcopy(p["cache"][0])),"duplicate/unsorted"),
        ):
            with self.subTest(label=label):
                altered=copy.deepcopy(payload)
                mutate(altered)
                raw=gzip.compress(oc.canonical(altered),compresslevel=6,mtime=0)
                rec=copy.deepcopy(original["chunks"][0])
                rec.update(sha256=sha256(raw).hexdigest(),bytes=len(raw),cache_after_sha256=digest(altered["cache"]))
                # Even rehashing the entire packet/compact receipt and summary
                # cannot make an inconsistent projection a trusted observation.
                try:
                    rec["summary"]=oc.summarize(altered)
                except (IndexError, KeyError, TypeError):
                    # Missing shape can't produce a legal summary, but still
                    # cannot escape the independent replay guard.
                    pass
                path.write_bytes(raw)
                forged=oc.receipt_summary(self.plan,[rec])
                with self.assertRaisesRegex(ValueError,error):
                    self.replay(forged)
                path.write_bytes(packet)
        self.assertEqual(self.replay(original),original)

    def test_partial_missing_provider_and_unanchored_oid(self):
        self.session.finish(self.fake_batch(0, missing_dep=True, oid="1.3"))
        r = self.session.receipt()
        self.assertEqual(r["status"],"HOLD")
        self.assertEqual(r["totals"]["raw_compile"], 1)
        self.assertEqual(r["totals"]["exact_compile"],1)
        self.assertEqual(r["totals"]["exact_compile_screen_flagged"],1)
        self.assertEqual(r["totals"]["anchored_nodes"],0)
        self.assertEqual(r["totals"]["unknown_anchor_nodes"],1)
        self.assertEqual(self.replay(r),r)

    def test_unknown_native_source_not_exact_even_with_output(self):
        self.session.finish(self.fake_batch(0, unknown_source=True))
        r = self.session.receipt()
        self.assertEqual(r["totals"]["raw_compile"],1)
        self.assertEqual(r["totals"]["exact_compile"],0)
        self.assertEqual(r["totals"]["identity_hold"],1)
        self.assertEqual(r["status"],"HOLD")

    def test_wrong_target_order_rejected(self):
        data = self.fake_batch(0)
        data["batch"]["requested"]=["B-MIB"]
        with self.assertRaisesRegex(ValueError,"target/mode/order mismatch"):
            self.session.finish(data)

    def test_changed_source_witness_rejected(self):
        data = self.fake_batch(0)
        data["batch"]["results"][0]["source"]["text_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"source/raw/text hash mismatch"):
            self.session.finish(data)

    def test_tampered_cache_predecessor_rejected(self):
        data = self.fake_batch(0)
        data["batch"]["cache_before_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"reported cache predecessor"):
            self.session.finish(data)

    def test_replaced_cache_between_batches_rejected(self):
        self.session.finish(self.fake_batch(0))
        (self.cache/"compiled/A-MIB.json").unlink()
        other = self.root/"second"
        other.mkdir()
        with self.assertRaisesRegex(ValueError,"cache predecessor drift"):
            self.session.begin(other)

    def test_unknown_output_hash_rejected(self):
        data=self.fake_batch(0)
        data["batch"]["artifacts"][0]["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"artifact hash/inventory mismatch"):
            self.session.finish(data)

    def test_self_consistent_but_wrong_typed_index_is_held(self):
        data = self.fake_batch(0)
        path = self.root/"out0/oid_index.json"
        doc = json.loads(path.read_bytes())
        next(iter(doc["oids"].values()))["class"] = "notificationtype"
        h = write_json(path, doc)
        for row in data["batch"]["artifacts"]:
            if row["relative_path"] == path.name:
                row["sha256"] = h
        with self.assertRaisesRegex(ValueError, "singleton index disagrees"):
            self.session.finish(data)

    def test_missing_witnessed_cache_even_with_consistent_claim_fails(self):
        data = self.fake_batch(0)
        (self.cache/"compiled/A-MIB.json").unlink()
        data["batch"]["cache"] = []
        with self.assertRaisesRegex(ValueError, "incomplete cache witness"):
            self.session.finish(data)

    def test_chunk_order_summary_and_data_tamper_rejected(self):
        self.session.finish(self.fake_batch(0))
        self.session.finish(self.fake_batch(1))
        r=self.session.receipt()
        wrong=copy.deepcopy(r)
        wrong["chunks"].reverse()
        with self.assertRaisesRegex(ValueError,"chunk hash/order"):
            self.replay(wrong)
        wrong=copy.deepcopy(r)
        wrong["totals"]["raw_compile"]=0
        with self.assertRaisesRegex(ValueError,"summary/provenance"):
            self.replay(wrong)
        p=self.evidence/r["chunks"][0]["name"]
        p.write_bytes(p.read_bytes()+b"x")
        with self.assertRaisesRegex(ValueError,"chunk hash/order"):
            self.replay(r)

    def test_comparison_uses_exact_sets_and_no_semantic_claim(self):
        self.session.finish(self.fake_batch(0))
        self.session.finish(self.fake_batch(1))
        r = self.session.receipt()
        arm = (self.plan, r, self.evidence)
        result = oc.compare_collected(arm, arm, self.manifest, self.source, self.anchors)
        self.assertEqual(result["counts"], {"both_exact_compile":2, "identity_or_missing_hold":0,
                                             "left_only":0, "right_only":0, "both_not_compiled":0})
        self.assertEqual(result["status"], "DESCRIPTIVE")
        self.assertFalse(result["semantic_qualified"])
        self.assertEqual(result["equal_module_field_commitments"],2)

    def test_invalid_rehashed_plan_hold_at_session_and_replay(self):
        changes = [{"cohort":"librenms-4820"}, {"mode":"wrong"}, {"version":True},
                   {"profile":"other"}, {"cache_mode":"wrong"}, {"extraneous":True},
                   {"batches":[[],["A-MIB","B-MIB"]],
                    "schedule_sha256":oc.commit("ordered_targets",[[],["A-MIB","B-MIB"]])}]
        for change in changes:
            with self.subTest(change=change):
                forged={**self.plan,**change}
                with self.assertRaises(ValueError):
                    oc.OrderedSession(forged,self.manifest,self.source,self.cache,self.evidence,self.anchors)
                receipt=oc.receipt_summary(forged,[])
                with self.assertRaises(ValueError):
                    oc.replay(forged,receipt,self.evidence,self.manifest,self.source,self.anchors)

    def _tamper_output(self, response, filename, mutate):
        path=self.root/"out0"/filename
        obj=json.loads(path.read_bytes())
        mutate(obj)
        h=write_json(path,obj)
        for row in response["batch"]["artifacts"]:
            if row["relative_path"]==filename:
                row["sha256"]=h

    def test_wrong_emitted_module_mode(self):
        r=self.fake_batch(0)
        self._tamper_output(r,"A-MIB.json",lambda d:d.update(compile_mode="permissive"))
        with self.assertRaisesRegex(ValueError,"mode"):
            self.session.finish(r)

    def test_wrong_manifest_sidecar_link(self):
        r=self.fake_batch(0)
        self._tamper_output(r,"manifest.json",lambda d:d.update(sidecars={"oid_index":"wrong.json"}))
        with self.assertRaisesRegex(ValueError,"sidecar"):
            self.session.finish(r)

    def test_permissive_manifest_warning_count(self):
        self.plan=oc.make_plan(self.manifest,"permissive",native_identity(),
                               synthetic_batch_size=1,known_anchors=self.anchors)
        self.session=oc.OrderedSession(self.plan,self.manifest,self.source,self.cache,self.evidence,self.anchors)
        r=self.fake_batch(0)
        self._tamper_output(r,"manifest.json",lambda d:d["modules"][0].update(warning_count=999))
        with self.assertRaisesRegex(ValueError,"warning"):
            self.session.finish(r)

    def test_gzip_os_header_portable_but_not_trailing_or_noncanonical(self):
        packet=gzip.compress(oc.canonical({"a":1}),compresslevel=6,mtime=0)
        other=packet[:9]+bytes([255 if packet[9]==3 else 3])+packet[10:]
        self.assertEqual(oc.unpack(other),{"a":1})
        with self.assertRaises(ValueError):
            oc.unpack(other+b"x")
        with self.assertRaises(ValueError):
            oc.unpack(gzip.compress(b'{"a": 1}',compresslevel=6,mtime=0))

    def test_parsed_blocked_python_cache_is_not_compile_success(self):
        identity={**native_identity(),"producer":"python","version":"0.6.4"}
        home=self.root/"home"
        home.mkdir()
        sg=self.root/"grammars"
        sg.mkdir()
        grammar_sources={}
        hashes={}
        for dialect in ("smiv1","smiv2"):
            path=sg/(dialect+".lark")
            text=(dialect+" grammar").encode()
            path.write_bytes(text)
            grammar_sources[dialect]=path
            hashes[dialect]=sha256(text).hexdigest()
        lock={"python_version":"3.12.16","lark_version":"1.3.1","sources":hashes}
        plan=oc.make_plan(self.manifest,"permissive",identity,synthetic_batch_size=1,
                          known_anchors=self.anchors,grammar_lock=lock)
        session=oc.OrderedSession(plan,self.manifest,self.source,self.cache,self.evidence,
                                   self.anchors,python_home=home,grammar_sources=grammar_sources)
        out=self.root/"failed-output"
        out.mkdir()
        ctx=session.begin(out)
        t=ctx["targets"][0]
        self.assertEqual(ctx["grammar_before"],[])
        self.assertEqual(ctx["cache_before_sha256"],digest([]))
        lark=home/".cache/trishul-smi/lark"
        lark.mkdir(parents=True)
        h=hashes["smiv2"]
        path=lark/f"smiv2_py312_lark1.3.1_{h[:12]}.lalr"
        header=sha256(grammar_sources["smiv2"].read_bytes()+
                      f"parserlalrpropagate_positionsFalsecache{path}1.3.1(3, 12)".encode()).hexdigest()
        path.write_bytes((header+"\n").encode()+b"opaque payload (never deserialize)")
        cd=self.cache/"compiled-python"
        cd.mkdir()
        fp=t["text_sha256"]+":permissive"
        write_json(cd/"A-MIB.json",{"name":"A-MIB","cache_schema_version":4,"source_fingerprint":fp})
        source={"relative_path":t["relative_path"],"sha256":t["source_sha256"],"text_sha256":t["text_sha256"]}
        r={"batch":{"version":1,"mode":"permissive","batch":0,"manifest_sha256":plan["manifest_sha256"],
                    "cache_mode":oc.CACHE_MODE,"requested":["A-MIB"],"results":[
                      {"name":"A-MIB","status":"failed","is_dependency":False,"source":source,
                       "missing_dependencies":["ABSENT"],"outputs":[],"error":"no provider","warnings":[]}],
                    "cache_before_sha256":digest([]),"cache":oc.cache_inventory(self.cache,"python","permissive"),
                    "artifacts":[],"grammar_before_sha256":digest([]),
                    "grammar":oc.grammar_inventory(home,grammar_sources,lock),
                    "parsed_cache_witnesses":[{"requested_name":"A-MIB","declared_module":"A-MIB","source":source,
                        "parse_status":"parsed","source_fingerprint":fp,"cache_keys":["compiled-python/A-MIB.json"]}]}}
        bad=copy.deepcopy(r)
        bad["batch"]["parsed_cache_witnesses"]=[]
        with self.assertRaisesRegex(ValueError,"cache witness"):
            session.finish(bad)
        bad=copy.deepcopy(r)
        bad["batch"]["parsed_cache_witnesses"][0]["source_fingerprint"]="a"*64+":permissive"
        with self.assertRaisesRegex(ValueError,"fingerprint"):
            session.finish(bad)
        bad=copy.deepcopy(r)
        bad["batch"]["grammar"][0]["header_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"grammar"):
            session.finish(bad)
        session.finish(r)
        receipt=session.receipt()
        self.assertEqual(receipt["totals"]["raw_compile"],0)
        self.assertEqual(receipt["totals"]["exact_compile"],0)
        self.assertEqual(receipt["totals"]["parsed_only_cache_witnesses"],1)
        self.assertEqual(oc.replay(plan,receipt,self.evidence,self.manifest,self.source,self.anchors),receipt)
        # Actual same schema/header but changed cache bytes cannot pass the next begin.
        path.write_bytes(path.read_bytes()+b"changed")
        out2=self.root/"next-output"
        out2.mkdir()
        with self.assertRaisesRegex(ValueError,"grammar predecessor drift"):
            session.begin(out2)

    def _restore(self, audit):
        return oc.OrderedSession.restore(self.plan,self.manifest,self.source,self.cache,
                                         self.evidence,audit,self.anchors)

    def test_checkpoint_resume_between_separate_prepare_and_audit(self):
        audit=self.root/"audit"
        audit.mkdir(mode=0o700)
        first=self.fake_batch(0,checkpoint_before=audit)
        self.session=self._restore(audit)
        self.session.finish(first)
        self.session.save_checkpoint(audit)
        self.session=self._restore(audit)
        second=self.fake_batch(1,checkpoint_before=audit)
        self.session=self._restore(audit)
        self.session.finish(second)
        self.session.save_checkpoint(audit)
        self.session=self._restore(audit)
        receipt=self.session.receipt()
        self.assertEqual(receipt["totals"]["exact_compile"],2)
        self.assertEqual(self.replay(receipt),receipt)

    def test_checkpoint_audit_private_dir_and_tamper_guards(self):
        audit=self.root/"unsafe-audit"
        audit.mkdir(mode=0o755)
        with self.assertRaisesRegex(ValueError,"not private"):
            self.session.save_checkpoint(audit)
        audit.chmod(0o700)
        self.session.save_checkpoint(audit)
        p=audit/"checkpoint.json"
        envelope=json.loads(p.read_bytes())
        envelope["state"]["plan_sha256"]="0"*64
        p.write_bytes(oc.canonical(envelope))
        with self.assertRaisesRegex(ValueError,"binding/integrity"):
            self._restore(audit)

    def test_checkpoint_replaced_active_output_and_prior_chunk_fail(self):
        audit=self.root/"audit"
        audit.mkdir(mode=0o700)
        first=self.fake_batch(0,checkpoint_before=audit)
        self.session=self._restore(audit)
        self.session.finish(first)
        self.session.save_checkpoint(audit)
        receipt=self.session.receipt()
        p=self.evidence/receipt["chunks"][0]["name"]
        p.write_bytes(p.read_bytes()+b"tampered")
        with self.assertRaisesRegex(ValueError,"artifact/order"):
            self._restore(audit)

    def test_schema3_checkpoint_rejects_old_structural_projection_before_resume(self):
        self._structural_session(self.anchors)
        audit=self.root/"audit"
        audit.mkdir(mode=0o700)
        self.session.finish(self.fake_batch(0))
        self.session.save_checkpoint(audit)
        # Current structural protocol is resumable from a valid checkpoint.
        self.session=self._restore(audit)
        receipt=self.session.receipt()
        rec=receipt["chunks"][0]
        path=self.evidence/rec["name"]
        original=path.read_bytes()
        payload=oc.unpack(original)
        self.assertEqual(payload["artifacts"]["structural_projection"]["version"],2)
        # Rehash a purported old projection and private checkpoint coherently.
        # A version mismatch must be rejected BEFORE another batch can begin.
        for key, version in (("structural_projection",1),("structural_screens",1),
                             ("structural_projection",True)):
            with self.subTest(key=key,version=version):
                changed=copy.deepcopy(payload)
                changed["artifacts"][key]["version"]=version
                packet=gzip.compress(oc.canonical(changed),compresslevel=6,mtime=0)
                path.write_bytes(packet)
                self.session.receipts[0]=dict(rec,bytes=len(packet),sha256=sha256(packet).hexdigest())
                self.session.save_checkpoint(audit)
                with self.assertRaisesRegex(ValueError,"checkpoint structural protocol"):
                    self._restore(audit)
        path.write_bytes(original)
        self.session.receipts[0]=rec
        self.session.save_checkpoint(audit)
        self.session=self._restore(audit)
        self.assertEqual(self.session.receipt(),receipt)
        second=self.fake_batch(1,checkpoint_before=audit)
        self.session=self._restore(audit)
        self.session.finish(second)
        self.assertEqual(self.replay(self.session.receipt())["totals"]["exact_compile"],2)

    def test_checkpoint_active_output_inode_replacement_fail(self):
        audit=self.root/"audit"
        audit.mkdir(mode=0o700)
        self.fake_batch(0,checkpoint_before=audit)
        out=self.root/"out0"
        out.rename(self.root/"worker-unlinked-output")
        out.mkdir()
        with self.assertRaisesRegex(ValueError,"active context/output identity"):
            self._restore(audit)

    def test_no_synthetic_manifest_can_claim_production(self):
        with self.assertRaisesRegex(ValueError,"noncanonical full corpus"):
            oc.make_plan(self.manifest,"strict",native_identity())


if __name__ == "__main__":
    unittest.main()
