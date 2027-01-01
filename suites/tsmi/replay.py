"""Validate actual emitted Schema 1.1 artifacts and deterministic common semantics offline."""
import argparse
import json
import shutil
from pathlib import Path

from runtime import HERE, ARMS, CAP, MODULES, PRODUCERS, TARGET, digest, fixture_ids, lock, need, sha, sources

ROOT = "BENCH-ROOT-MIB"
LEAF = "BENCH-LEAF-MIB"
EXPECTED = {
    ROOT: {
        "benchRoot": ("1.3.6.1.4.1.32473", "MODULE-IDENTITY", None),
        "benchObjects": ("1.3.6.1.4.1.32473.42", "OBJECT IDENTIFIER", None),
        "benchState": ("1.3.6.1.4.1.32473.42.1", "OBJECT-TYPE", "Integer32"),
    },
    LEAF: {
        "benchLeaf": ("1.3.6.1.4.1.32473.42.2", "MODULE-IDENTITY", None),
        "benchLevel": ("1.3.6.1.4.1.32473.42.2.1", "OBJECT-TYPE", "Gauge32"),
        "benchLabel": ("1.3.6.1.4.1.32473.42.2.2", "OBJECT-TYPE", "OCTET STRING"),
    },
}
IMPORTS = {
    ROOT: {"SNMPv2-SMI": sorted(["MODULE-IDENTITY", "OBJECT-TYPE", "Integer32", "enterprises"])},
    LEAF: {"SNMPv2-SMI": sorted(["MODULE-IDENTITY", "OBJECT-TYPE", "Gauge32"]), ROOT: ["benchObjects"]},
}
FILES = sorted([m + ".json" for m in MODULES] + ["manifest.json", "oid_index.json"])
SCHEDULE = (("python", "rust"), ("rust", "python"))


def guard(g, cpu):
    need(g["cpu"] == cpu and g["as_bytes"] == [CAP, CAP] and type(g["threads"]) is int and g["threads"] > 0, "resource guard")


def usage(u, old=None):
    need(type(u["cpu_ns"]) is int and u["cpu_ns"] >= 0 and type(u["peak_rss_kib"]) is int
         and 0 < u["peak_rss_kib"] <= CAP // 1024, "usage bounds")
    if old is not None:
        need(all(u[k] >= old[k] for k in ("cpu_ns", "peak_rss_kib")), "decreasing cumulative usage")


def clean(o):
    # Artifacts and collection records are public only for this synthetic suite.
    if isinstance(o, dict):
        for k, v in o.items():
            clean(k)
            clean(v)
    elif isinstance(o, list):
        for x in o:
            clean(x)
    elif isinstance(o, str):
        need(not o.startswith(("/", "file://")) and "/workspace/scratch/" not in o and "/tmp/" not in o
             and not (len(o) > 2 and o[1:3] in (":\\", ":/")), "unexpected absolute path in public evidence")


def artifacts(path, expected_hashes, arm):
    need(sorted(p.name for p in path.glob("*.json")) == FILES and set(expected_hashes) == set(FILES), "artifact file set")
    actual = {}
    for name in FILES:
        p = path / name
        need(sha(p) == expected_hashes[name], "artifact SHA mismatch: " + name)
        d = json.loads(p.read_bytes())
        clean(d)
        actual[name] = d
    projection = {}
    want_index = {}
    for name, nodes in EXPECTED.items():
        d = actual[name + ".json"]
        need(d["module"] == name and d["schema_version"] == "1.1" and d["language"] == "SMIv2", "IR identity")
        need(str(d["producer_version"]).split("/")[-1] == PRODUCERS[arm] and d["generated_by"] == "trishul-smi", "IR producer")
        need({k: sorted(v) for k, v in d["imports"].items()} == IMPORTS[name], "module import closure")
        need(set(d["objects"]) == set(nodes), "unexpected/missing named object")
        need(not d.get("types") and not d.get("notifications"), "unexpected type/notification declarations")
        obj = {}
        for symbol, (oid, typ, syntax) in nodes.items():
            x = d["objects"][symbol]
            arcs = [int(q) for q in oid.split(".")]
            need(x["oid"] == oid and x["oid_path"] == arcs and x["object_type"] == typ and x.get("syntax") == syntax,
                 f"wrong named OID/type: {name}::{symbol}")
            if typ == "OBJECT-TYPE":
                need(x["nodetype"] == "scalar" and x["max_access"] == "read-only" and x["status"] == "current",
                     "scalar semantics")
            obj[symbol] = [oid, typ, syntax, x.get("nodetype"), x.get("max_access"), x.get("status")]
            want_index[oid] = [name, symbol]
        projection[name] = {"objects": obj, "imports": IMPORTS[name]}
    m, idx = actual["manifest.json"], actual["oid_index.json"]
    for d in (m, idx):
        need(d["schema_version"] == "1.1" and str(d["producer_version"]).split("/")[-1] == PRODUCERS[arm]
             and d["generated_by"] == "trishul-smi", "sidecar identity")
    need({x["module"]: x["file"] for x in m["modules"]} == {n: n + ".json" for n in MODULES}
         and len(m["modules"]) == len(MODULES) and m["sidecars"]["oid_index"] == "oid_index.json", "manifest closure")
    need({k: [v["module"], v.get("object", v.get("symbol"))] for k, v in idx["oids"].items()} == want_index,
         "OID-index named resolution")
    return actual, {"modules": projection, "oid_index": want_index}


def differences(a, b, path=""):
    """Report structural JSON differences without silently erasing fields."""
    if type(a) is not type(b):
        return [{"path": path, "python": a, "rust": b}]
    if isinstance(a, dict):
        rows = []
        for key in sorted(set(a) | set(b)):
            p = path + "/" + key
            if key not in a or key not in b:
                rows.append({"path": p, "python": a.get(key), "rust": b.get(key),
                             "python_present": key in a, "rust_present": key in b})
            else:
                rows += differences(a[key], b[key], p)
        return rows
    if a != b:
        return [{"path": path, "python": a, "rust": b}]
    return []


def validate(path):
    d = json.loads((path / "collection.json").read_bytes())
    clean(d)
    need(d["schema"] == 1 and d["contract"] == "trishul-benchmark-v1" and d["suite"] == "tsmi"
         and d["profile"] == "synthetic-smiv2-functional-starter" and d["complete"], "incomplete run")
    need(d["source_files"] == sources() and d["fixture_hashes"] == fixture_ids(), "source/fixture identity")
    arcs = lock()["archives"]
    need(d["wheel_hashes"] == {r["file"]: r["sha256"] for r in arcs}, "wheel lock")
    expected_packages = {
        a: {r["name"]: {k: r[k] for k in ("version", "payload_files", "payload_sha256")}
            for r in arcs if r["role"] == a} for a in ARMS}
    c = d["controller"]
    cc = c["guard"]["cpu"]
    cpu = d["worker_cpu"]
    need(cpu != cc and c["negative_cap"] == "ENOMEM", "controller resource cap")
    guard(c["guard"], cc)
    guard(c["end_guard"], cc)
    usage(c["usage"])
    need(d["host"]["system"] == "Linux" and d["host"]["machine"] == "x86_64", "host")
    py = list(map(int, d["host"]["python"].split(".")))
    need(len(d["rounds"]) == 2, "missing round")
    views = {a: [] for a in ARMS}
    raws = {a: [] for a in ARMS}
    hashes = {a: [] for a in ARMS}
    want_events = []
    for i, (rd, order) in enumerate(zip(d["rounds"], SCHEDULE, strict=True), 1):
        need(rd["round"] == i and rd["order"] == list(order) and [w["arm"] for w in rd["workers"]] == list(order), "schedule")
        for w in rd["workers"]:
            a = w["arm"]
            need(w["status"] == "returned", "failed worker")
            z = w["result"]
            need(z["arm"] == a and z["packages"] == expected_packages[a] and z["python"] == py
                 and str(z["public_version"]).split("/")[-1] == PRODUCERS[a], "worker identity")
            init = z["initial"]
            guard(init["guard"], cpu)
            guard(z["end_guard"], cpu)
            need(init["negative_cap"] == "ENOMEM", "worker cap")
            old = init["usage"]
            usage(old)
            for n in ("root_import", "public_api_import", "setup", "compile_api"):
                v = z["stages"][n]
                need(type(v["wall_ns"]) is int and v["wall_ns"] > 0 and
                     type(v["process_cpu_ns"]) is int and v["process_cpu_ns"] > 0, "invalid clocks")
                usage(v["usage"], old)
                old = v["usage"]
            usage(z["active_usage"], old)
            base = z["compiler_results"]
            need([r["name"] for r in base] == list(MODULES), "compiler result names")
            for r in base:
                need(r["status"] == "compiled" and not r["error"] and not r["missing_dependencies"]
                     and r["outputs"] == [r["name"] + ".json"] and r["is_dependency"] == (r["name"] != TARGET),
                     "compiler status/dependency proof")
            need(z["output_files"] == FILES, "compiler output file set")
            raw, projection = artifacts(path / f"round-{i}" / a / "artifacts", w["original_artifact_hashes"], a)
            views[a].append(projection)
            raws[a].append(raw)
            hashes[a].append(w["original_artifact_hashes"])
            want_events.append((i, a, w))
    need(all(views[a][0] == views[a][1] for a in ARMS), "within-arm semantic nondeterminism")
    need(views["python"][0] == views["rust"][0], "common named-node projection differs")
    repeat = {a: {n: hashes[a][0][n] == hashes[a][1][n] for n in FILES} for a in ARMS}
    # Real within-arm byte-repeat proof; any false cell remains a failed determinism gate.
    need(all(v for a in ARMS for v in repeat[a].values()), "within-arm original JSON byte nondeterminism")
    journal = [json.loads(s) for s in (path / "journal.jsonl").read_text().splitlines()]
    clean(journal)
    need(len(journal) == 2 + 2 * len(want_events) and journal[0]["event"] == "begin"
         and journal[-1] == {"event":"complete","completed_workers":4}, "journal completion")
    for j, (i, a, w) in enumerate(want_events):
        start, finish = journal[1 + 2*j:3 + 2*j]
        need(start["event"]=="worker_start" and start["round"]==i and start["arm"]==a
             and finish == {"event":"worker_result","round":i,"row":w}, "journal/collection mismatch")
    return {
        "profile": d["profile"], "workers": 4, "compiled_module_results": 8,
        "named_objects_per_compile": 6, "schema_version": "1.1",
        "common_projection": views["python"][0], "common_projection_sha256": digest(views["python"][0]),
        "within_arm_original_byte_equal": repeat,
        "cross_arm_original_byte_equal": {n: hashes["python"][0][n] == hashes["rust"][0][n] for n in FILES},
        "cross_arm_structural_differences": {n: differences(raws["python"][0][n], raws["rust"][0][n]) for n in FILES},
        "scope": "Functional common semantic projection only; not full IR or compiler parity and not a performance ranking.",
    }


def save_reference(path, target):
    target.mkdir(parents=True)
    for n in ("collection.json", "journal.jsonl"):
        shutil.copyfile(path / n, target / n)
    for i in (1, 2):
        for a in ARMS:
            out = target / f"round-{i}" / a / "artifacts"
            out.mkdir(parents=True)
            for n in FILES:
                shutil.copyfile(path / f"round-{i}" / a / "artifacts" / n, out / n)
    result = validate(target)
    (target / "proof.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-dir", type=Path, default=HERE / "evidence")
    p.add_argument("--save-reference", type=Path, help="new sanitized evidence directory (no stdout/stderr copied)")
    p.add_argument("--reference", action="store_true", help="check frozen proof and SHA manifest")
    a = p.parse_args()
    res = validate(a.run_dir)
    if a.save_reference:
        need(res == save_reference(a.run_dir, a.save_reference), "saved proof mismatch")
    if a.reference:
        need(res == json.loads((a.run_dir / "proof.json").read_bytes()), "frozen proof mismatch")
        manifest = json.loads((HERE / "evidence.sha256.json").read_bytes())
        expected = {str(p.relative_to(HERE)) for p in (HERE / "evidence").rglob("*.json")} | {"evidence/journal.jsonl","first-attempt-summary.json","wheels.lock.json","workloads.json"}
        need(set(manifest) == expected, "evidence manifest completeness")
        for n,h in manifest.items():
            need(sha(HERE/n)==h, "frozen evidence hash "+n)
    print(json.dumps({k:v for k,v in res.items() if k not in ("common_projection","cross_arm_structural_differences")},sort_keys=True))
