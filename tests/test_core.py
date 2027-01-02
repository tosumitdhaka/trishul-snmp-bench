import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-B", str(ROOT/"bench.py")]
SUITE = '''
from contextlib import contextmanager
import json
from pathlib import Path
class Session:
    context = {}
    def finish(self): return {"completed":True}
@contextmanager
def prepare(profile, workdir):
    yield Session()
def verify(profile,fixture,observed):
    expected = json.loads(Path(profile["oracle"]).read_text())
    if fixture != {"completed":True} or observed != expected: raise ValueError("incorrect result")
    return {"checked": expected}
'''
ADAPTER = '''
import json,sys
import importlib.metadata as md
import quadrant
r=json.load(sys.stdin)
ident={"distribution":"quadrant","module":"quadrant","version":md.version("quadrant"),"origin":quadrant.__file__}
print(json.dumps({"protocol":1,"status":"ok","reason":"","identity":ident,
    "observed": {"value":quadrant.run()} if r["op"]=="run" else {}}))
'''


def dump(path, obj):
    path.write_text(json.dumps(obj),encoding="utf-8")


def cli(*argv, code=0):
    res = subprocess.run([*CLI,*map(str,argv)],check=False,capture_output=True,text=True,timeout=35)
    if res.returncode != code:
        raise AssertionError((res.returncode,res.stdout,res.stderr))
    return json.loads(res.stdout) if res.stdout else {}


def isolated_wheel(root, ver):
    runtime = root/("env"+ver)
    venv.EnvBuilder(with_pip=False).create(runtime)
    exe = runtime/"bin/python"
    site = Path(subprocess.check_output([str(exe),"-I","-c",
                'import sysconfig;print(sysconfig.get_path("purelib"))'],text=True).strip())
    wheel = root/f"quadrant-{ver}-py3-none-any.whl"
    info = f"quadrant-{ver}.dist-info/"
    contents = {"quadrant.py":b"def run(): return 42\n",
                info+"METADATA":f"Metadata-Version: 2.1\nName: quadrant\nVersion: {ver}\n".encode(),
                info+"WHEEL":b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    rows = []
    for k,v in contents.items():
        h = base64.urlsafe_b64encode(hashlib.sha256(v).digest()).decode().rstrip("=")
        rows.append(f"{k},sha256={h},{len(v)}")
    contents[info+"RECORD"] = ("\n".join([*rows,info+"RECORD,,",""])).encode()
    with zipfile.ZipFile(wheel,"w") as z:
        for k,v in contents.items():
            z.writestr(k,v)
        z.extractall(site)  # exclusively test-authored regular members
    return {"runtime":str(exe),"packages":[{"distribution":"quadrant","version":ver,
             "module":"quadrant","wheel":{"path":wheel.name}}]}


@unittest.skipUnless(os.name == "posix","POSIX pilot")
class Controller(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.manifest,self.trace = self.d/"manifest.json",self.d/"trace.json"
        for name,text in [("third.py",SUITE),("bridge.py",ADAPTER)]:
            (self.d/name).write_text(text)
        dump(self.d/"third.json",{"id": "third","protocol": 1,"capabilities": ["answer"],"entry": "third.py"})
        dump(self.d/"bridge.json",{"id": "bridge","protocol": 1,"capabilities": ["answer"],"interface": "python-api",
                                             "argv": ["{runtime}","-I","-B","bridge.py"]})
        dump(self.d/"expected.json",{"value":42})
        self.plan={"schema":1,"profile":{"id":"answer","suite":"third.json","oracle":"expected.json","params":{}},
                   "controls":{"mode":"functional"},"arms":[]}
        for ver in ("2.2","9.0"):
            draft=self.d/"draft.json"
            dump(draft,isolated_wheel(self.d,ver))
            self.plan["arms"].append({"id": ver,"adapter": "bridge.json","cohort": "snmp-python-typed","identity": cli("inspect",draft)})
        dump(self.manifest,self.plan)

    def test_version_order_and_extension_without_core_change(self):
        for order in (["2.2","9.0"],["9.0","2.2"]):
            self.plan["arms"].sort(key=lambda a:order.index(a["id"]))
            dump(self.manifest,self.plan)
            p=cli("plan",self.manifest)
            self.assertEqual(order,[s["id"] for s in p["slots"]])
            output=self.d/order[0]
            cli("run",self.manifest,"--out",output)
            slots=json.loads(output.read_text())["slots"]
            self.assertEqual(["functional_ok"]*2,[s["status"] for s in slots])
            self.assertNotEqual(slots[0]["identity"],slots[1]["identity"])
            self.assertEqual(slots[0]["proof"],slots[1]["proof"])

    def test_missing_stale_material_and_exclusive_output(self):
        self.plan["arms"][0]["identity"]["runtime"] = "missing"
        self.plan["arms"][1]["identity"]["packages"][0]["version"] = "1"
        dump(self.manifest,self.plan)
        summary=cli("run",self.manifest,"--out",self.trace,code=1)
        self.assertEqual([["2.2","unavailable"],["9.0","mismatch"]],summary["status"])
        before=self.trace.read_bytes()
        cli("run",self.manifest,"--out",self.trace,code=1)
        self.assertEqual(before,self.trace.read_bytes())

    def test_reject_bad_material_and_membership(self):
        lock=self.plan["arms"][0]["identity"]
        (self.d/lock["packages"][0]["wheel"]["path"]).write_bytes(b"not a wheel")
        draft=self.d/"bad.json"
        dump(draft,lock)
        cli("inspect",draft,code=1)
        self.plan["arms"][1]["id"] = self.plan["arms"][0]["id"]
        dump(self.manifest,self.plan)
        cli("plan",self.manifest,code=1)
        for bad in ('{"schema":1,"schema":1}', '{"x":1e999}'):
            self.manifest.write_text(bad)
            cli("plan",self.manifest,code=1)

    def test_invalid_object_and_array_shapes(self):
        original = self.plan["profile"]
        pair_list = list(original.items())
        for bad in (pair_list, [*pair_list, ["id", original["id"]]], [], None, ""):
            self.plan["profile"] = bad
            dump(self.manifest, self.plan)
            cli("plan", self.manifest, code=1)
        self.plan["profile"] = original
        for bad in ({}, "", None, 0):
            self.plan["inputs"] = bad
            dump(self.manifest, self.plan)
            cli("plan", self.manifest, code=1)

    def test_finalization_timeout_is_excluded_without_losing_other_slots(self):
        # Exercise the entire driver with a deliberately short process timeout.
        # Do not add a configurable timeout seam to the production CLI for tests.
        bridge = self.d/"bridge.py"
        bridge.write_text(ADAPTER + """
if r["op"] == "run" and ident["version"] == "9.0":
    import os, time
    sys.stdout.flush(); sys.stderr.flush()
    os.close(1); os.close(2)
    time.sleep(35)
""")
        code = """
from unittest.mock import patch
import sys
from core import driver, common, identity
original = common.protocol
def fast(*args):
    return original(*args, timeout=2)
import bench
with patch.object(driver, 'protocol', fast), patch.object(identity, 'protocol', fast):
    bench.main()
"""
        proc = subprocess.run([sys.executable, "-B", "-c", code, "run", str(self.manifest),
                        "--out", str(self.trace)], check=False, cwd=ROOT, capture_output=True,text=True,timeout=20)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        rows=json.loads(self.trace.read_text())["slots"]
        self.assertEqual([r["status"] for r in rows], ["functional_ok","mismatch"])
        self.assertFalse(rows[1]["proof"])

    def test_incorrect_adapter_identity_and_failed_verification(self):
        p=self.d/"bridge.py"
        p.write_text(ADAPTER.replace('md.version("quadrant")','"invented"'))
        self.assertTrue(all(s=="mismatch" for _,s in
                        cli("run",self.manifest,"--out",self.trace,code=1)["status"]))
        p.write_text(ADAPTER)
        dump(self.d/"expected.json",{"value":0})
        self.assertTrue(all(s=="mismatch" for _,s in
                        cli("run",self.manifest,"--out",self.d/"other",code=1)["status"]))

    def test_absent_adapter_is_not_product_non_support(self):
        path=self.d/"bridge.json"
        obj=json.loads(path.read_text())
        obj["capabilities"]=[]
        dump(path,obj)
        plan = cli("plan",self.manifest)
        self.assertEqual([s["eligible"] for s in plan["slots"]], [False,False])
        cli("run",self.manifest,"--out",self.trace,code=1)
        for row in json.loads(self.trace.read_text())["slots"]:
            self.assertEqual("unsupported",row["status"])
            self.assertIn("adapter descriptor",row["reason"])
            self.assertFalse(row["proof"])

@unittest.skipUnless(sys.platform.startswith("linux") and __import__("shutil").which("cc"),
                     "standalone ELF protocol example requires C compiler on Linux")
class NativeBridge(unittest.TestCase):
    def test_process_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            exe = d/"client"
            src = d/"client.c"
            src.write_text(r'''
#include <stdio.h>
#include <string.h>
int main(int argc,char** argv) {
  if(argc>1){puts("{\"name\":\"external\",\"version\":\"4\"}");return 0;}
  char in[8192]; if(!fgets(in,sizeof(in),stdin))return 1;
  printf("{\"protocol\":1,\"status\":\"ok\",\"reason\":\"\",\"identity\":{\"name\":\"external\",\"version\":\"4\",\"origin\":\"%s\"},\"observed\":%s}\n",
      argv[0],strstr(in,"\"op\":\"run\"")?"{\"value\":42}":"{}");
  return 0;
}
''')
            subprocess.run(["cc","-o",str(exe),str(src)],check=True)
            dump(d/"draft.json",{"runtime":"client","executable":{
                "name":"external","version":"4","version_args":["--version-json"]}})
            lock=cli("inspect",d/"draft.json")
            (d/"third.py").write_text(SUITE)
            dump(d/"suite.json",{"id": "third","protocol": 1,"capabilities": ["answer"],"entry": "third.py"})
            dump(d/"adapter.json",{"id": "native","protocol": 1,"capabilities": ["answer"],
                                      "argv": ["{runtime}"],"interface": "native-executable"})
            dump(d/"oracle.json",{"value":42})
            dump(d/"plan.json",{"schema":1,"profile":{"id":"answer","params":{},"suite":"suite.json",
                "oracle":"oracle.json"},"controls":{"mode":"functional"},
                "arms":[{"id":"n","adapter":"adapter.json","cohort":"snmp-cli","identity":lock}]})
            out=cli("run",d/"plan.json","--out",d/"evidence.json")
            self.assertEqual(out["status"],[["n","functional_ok"]])


if __name__ == "__main__":
    unittest.main()
