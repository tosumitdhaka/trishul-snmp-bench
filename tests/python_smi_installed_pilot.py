"""Small opt-in installed-package checks, not the stdlib test suite or timing."""
import argparse
import asyncio
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "adapters/smi/compiler.py"
FIXTURE = ROOT / "suites/smi/fixtures"
CASES = {
    "TYPEONLY-MIB": "TYPEONLY-MIB DEFINITIONS ::= BEGIN\nSmall ::= INTEGER (0..10)\nEND\n",
    "MISSING-MIB": """MISSING-MIB DEFINITIONS ::= BEGIN
IMPORTS absent FROM NO-PROVIDER-MIB;
broken OBJECT IDENTIFIER ::= { absent 2 }
END
""",
    "SUFFIX-MIB": """SUFFIX-MIB DEFINITIONS ::= BEGIN
broken OBJECT IDENTIFIER ::= { unknowable 3 4 }
END
""",
    "UPPER-MIB": """UPPER-MIB DEFINITIONS ::= BEGIN
IMPORTS OBJECT-TYPE, enterprises FROM SNMPv2-SMI;
edgeRoot OBJECT IDENTIFIER ::= { enterprises 32473 }
edge OBJECT-TYPE
 SYNTAX INTEGER { Uppercase(1), lower(2) }
 MAX-ACCESS read-only STATUS current DESCRIPTION "Synthetic enum."
 ::= { edgeRoot 2 }
END
""",
    "ALIAS-MIB": """CANONICAL-MIB DEFINITIONS ::= BEGIN
IMPORTS enterprises FROM SNMPv2-SMI;
aliasRoot OBJECT IDENTIFIER ::= { enterprises 32473 }
END
""",
}
EXPECTED = {"COUNTER-BASE": "compiled", "COUNTER-READOUT": "compiled", "TYPEONLY-MIB": "compiled",
            "ALIAS-MIB": "identity_hold", "MISSING-MIB": "rejected"}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def invoke(argv, **kwargs):
    return subprocess.run(list(map(str, argv)), check=False, capture_output=True, timeout=40, **kwargs)


def content_digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def canonical(doc):
    doc.pop("producer_version", None)
    return doc


def documents(path):
    return {p.name: canonical(json.loads(p.read_bytes())) for p in sorted(path.glob("*.json"))}


def verify_install(runtime, wheel):
    # Verify every published wheel runtime payload against installed bytes.
    pkg = invoke([runtime, "-I", "-B", "-c",
                  ("import trishul_smi,importlib.metadata; print(trishul_smi.__file__);"
                  "print(importlib.metadata.version('trishul-smi'))")])
    require(pkg.returncode == 0, "runtime probe")
    origin, version = pkg.stdout.decode().splitlines()
    site = Path(origin).parent.parent
    with zipfile.ZipFile(wheel) as archive:
        members = [n for n in archive.namelist() if n.startswith("trishul_smi/") and not n.endswith("/")]
        require(bool(members) and all((site / n).read_bytes() == archive.read(n) for n in members),
                "installed wheel payload mismatch")
    if invoke([runtime, "-I", "-B", "-m", "pip", "--version"]).returncode == 0:
        cmd = [runtime, "-I", "-B", "-m", "pip", "check"]
    else:
        # uv-created virtualenvs need not contain the pip module.
        cmd = ["uv", "pip", "check", "--no-cache", "--python", runtime]
    require(invoke(cmd).returncode == 0, "dependency check")
    return version, len(members)


def cli_check(runtime, root, source, mode):
    # CLI has no structured per-root compile result protocol. Validate actual
    # output via both installed entrypoints; don't synthesize native statuses.
    reports = {}
    for binary in ("tsmi", "trishul-smi"):
        cli = runtime.parent / binary
        out = root / (binary + "-" + mode)
        argv = [cli, "compile", "--cache-dir", "", "--mib-dir", source,
                "--output-dir", out, "--emit-manifest", "--emit-oid-index", "--reproducible"]
        if mode == "permissive":
            argv += ["--permissive"]
        argv += ["--", "COUNTER-READOUT"]
        proc = invoke(argv)
        require(proc.returncode == 0, "installed CLI compile failed")
        docs = documents(out)
        require(set(docs) == {"COUNTER-BASE.json", "COUNTER-READOUT.json", "manifest.json", "oid_index.json"},
                "CLI artifact inventory changed")
        require(docs["COUNTER-READOUT.json"]["objects"]["currentReading"]["oid"] ==
                "1.3.6.1.4.1.32473.89.1.1", "CLI OID changed")
        require(docs["oid_index.json"]["oids"]["1.3.6.1.4.1.32473.89.1.1"]["object"] ==
                "currentReading", "CLI sidecar OID changed")
        reports[binary] = docs
    require(reports["tsmi"] == reports["trishul-smi"], "CLI alias divergence")
    return reports["tsmi"]


def cache_control(root, source, mode):
    """Independent untimed proof of the same work in three cache states."""
    from trishul_smi import CompilerConfig, FileReader, MibCompiler

    def snapshot(cache):
        paths = [p for p in cache.rglob("*") if p.is_file()]
        require(bool(paths) and all(p.suffix == ".json" and not p.is_symlink() for p in paths),
                "invalid native cache inventory")
        return {p.relative_to(cache).as_posix(): content_digest(p) for p in sorted(paths)}

    names = {"COUNTER-READOUT", "COUNTER-BASE"}
    prime = root / ("prime-" + mode)
    empty = root / ("empty-" + mode)
    empty.mkdir()
    reference = None
    proof = {}
    for state in ("cold", "warm", "offline"):
        cache = prime if state == "cold" else root / ("cache-" + mode + "-" + state)
        out = root / ("state-" + mode + "-" + state)
        if state != "cold":
            shutil.copytree(prime, cache)
            before = snapshot(cache)
            require(before == snapshot(prime), "cache template changed")
        config = CompilerConfig(output_dir=out, cache_dir=cache, cache_ttl_days=0,
                                emit_manifest=True, emit_oid_index=True,
                                reproducible=True, permissive=mode == "permissive")
        compiler = MibCompiler(config).add_reader(FileReader(empty if state == "offline" else source))
        rows = asyncio.run(compiler.compile("COUNTER-READOUT"))
        expected = "compiled" if state == "cold" else "cached"
        require(len(rows) == 2 and {r.name for r in rows} == names, "cache closure mismatch")
        for row in rows:
            require(row.status == expected and not row.error and not row.missing_dependencies and
                    row.is_dependency == (row.name == "COUNTER-BASE"), "native cache result mismatch")
            if state == "offline":
                require(row.source_path is None and any(w.startswith("serving cached ") and
                                                        w.endswith("; source unavailable")
                                                        for w in row.warnings), "false offline hit")
            else:
                require(row.source_path == source / (row.name + ".mib"), "live source mismatch")
        docs = documents(out)
        if state == "cold":
            reference = docs
            cache_digests = snapshot(cache)
            for path in cache_digests:
                doc = json.loads((cache / path).read_bytes())
                filename = Path(path).stem
                name = doc["name"]
                suffix = ":permissive" if mode == "permissive" else ""
                require(name == filename and name in names and doc["source_fingerprint"] ==
                        content_digest(source / (name + ".mib")) + suffix,
                        "cache declared name/source witness mismatch")
        else:
            require(snapshot(cache) == before, "cache read altered native entries")
            require(docs == reference, "cache output semantic drift")
        proof[state] = {"status": expected, "module_results": len(rows),
                        "cache_files": len(snapshot(cache)), "output_documents": len(docs)}
    return proof


def formatter_control(root, source, version):
    """Exercise real entry-point formatter aliases and inherited redaction.

    No production plugin install: a temporary synthetic distribution exposes
    two exact providers in this isolated test process and is removed on exit.
    """
    from trishul_smi import CompilerConfig, FileReader, MibCompiler

    plugins = root / "plugins"
    metadata = plugins / "local_pilot_plugins-1.0.dist-info"
    metadata.mkdir(parents=True)
    (metadata / "METADATA").write_text("Metadata-Version: 2.1\nName: local-pilot-plugins\nVersion: 1.0\n")
    (metadata / "entry_points.txt").write_text(
        "[trishul_smi.formatters]\nlocal-pilot-alias = trishul_smi.output.json_fmt:JsonFormatter\n"
        "local-pilot-redacted = local_pilot_plugin:Redacted\n")
    (plugins / "local_pilot_plugin.py").write_text(
        "from trishul_smi.output.json_fmt import JsonFormatter\n"
        "class Redacted(JsonFormatter):\n"
        "    FILE_SUFFIX = '.redacted.json'\n"
        "    def __init__(self):\n"
        "        super().__init__(no_texts=True)\n")
    sys.path.insert(0, str(plugins))
    verdict = {}
    try:
        for fmt, extension, no_texts in (
            ("local-pilot-alias", ".json", True),
            ("local-pilot-redacted", ".redacted.json", False),
        ):
            out = root / fmt
            try:
                config = CompilerConfig(formats=[fmt], output_dir=out, cache_dir=None,
                                        emit_manifest=True, emit_oid_index=True, reproducible=True,
                                        no_texts=no_texts)
                compiler = MibCompiler(config).add_reader(FileReader(source))
                rows = asyncio.run(compiler.compile("COUNTER-BASE"))
            except (ValueError, TypeError) as exc:
                require(version == "0.6.3", "released formatter control unexpectedly refused")
                verdict[fmt] = {"supported": False, "exception_type": type(exc).__name__}
                continue
            require(len(rows) == 1 and rows[0].status == "compiled", "formatter result failed")
            file = "COUNTER-BASE" + extension
            module = json.loads((out / file).read_bytes())
            manifest = json.loads((out / "manifest.json").read_bytes())
            index = json.loads((out / "oid_index.json").read_bytes())["oids"]
            require(all(k not in module.get("module_metadata", {}) for k in
                        ("description", "organization", "contactinfo")), "formatter text leak")
            require(manifest["modules"] == [{"module": "COUNTER-BASE", "file": file}] and
                    index["1.3.6.1.4.1.32473.89"]["object"] == "counterBranch",
                    "formatter manifest/index mismatch")
            verdict[fmt] = {"supported": True, "redacted": True, "canonical_sidecars": True}
    finally:
        sys.path.remove(str(plugins))
    return verdict


def run_pilot(runtime, wheel):
    require(Path(sys.executable).absolute() == runtime, "run pilot with target interpreter")
    version, runtime_files = verify_install(runtime, wheel)
    report = {"package_version": version, "wheel_sha256": content_digest(wheel),
              "verified_runtime_files": runtime_files, "modes": {}}
    with tempfile.TemporaryDirectory() as private:
        root = Path(private).resolve()
        source = root / "sources"
        source.mkdir()
        for p in FIXTURE.glob("COUNTER-*.mib"):
            shutil.copyfile(p, source / p.name)
        for name, text in CASES.items():
            (source / (name + ".mib")).write_text(text)
        entries = [
            {"target_id": p.stem, "requested_name": p.stem, "relative_path": p.name,
             "source_sha256": content_digest(p)}
            for p in sorted(source.glob("*.mib"))
        ]
        manifest_sha = hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()
        for mode in ("strict", "permissive"):
            out = root / ("output-" + mode)
            out.mkdir()
            request = {"protocol": 1, "op": "run", "profile": {"id": "smi.compile.coverage.v1"},
                       "context": {"source": str(source), "output": str(out), "targets": entries,
                                   "manifest_sha256": manifest_sha, "mode": mode}}
            proc = invoke([runtime, "-I", "-B", ENTRY, "trishul_smi"],
                          input=json.dumps(request).encode())
            require(proc.returncode == 0, "adapter process failed")
            payload = json.loads(proc.stdout)
            require(payload["status"] == "ok", str(payload))
            rows = payload["observed"]["coverage"]["targets"]
            status = {row["requested_name"]: row["status"] for row in rows}
            for name, expected in EXPECTED.items():
                require(status[name] == expected, f"{name}: {status}")
            require(status["UPPER-MIB"] == ("rejected" if mode == "strict" else "compiled"),
                    "strict/permissive fixture status changed")
            upper = next(row for row in rows if row["requested_name"] == "UPPER-MIB")
            require(mode == "strict" or any(r["warnings"] for r in upper["results"]),
                    "missing permissive warning")
            suffix = next(row for row in rows if row["requested_name"] == "SUFFIX-MIB")
            require(all(n["anchor_verified"] is None for n in suffix["nodes"]),
                    "unproven suffix counted as absolute")
            readout = next(row for row in rows if row["requested_name"] == "COUNTER-READOUT")
            require(len(readout["results"]) == 2 and readout["artifact_identity_verified"] and
                    readout["source_identity_verified"], "dependency/source witness incomplete")
            for row in rows:
                for a in row["artifacts"]:
                    require(content_digest(out / a["relative_path"]) == a["sha256"], "artifact drift")
            valid = documents(out / "COUNTER-READOUT")
            require(cli_check(runtime, root, source, mode) == valid, "API/CLI artifact divergence")
            report["modes"][mode] = {"statuses": status, "cli_aliases_equal": True,
                                    "suffix_status": suffix["status"], "suffix_nodes": suffix["nodes"],
                                    "cache": cache_control(root, source, mode)}
        report["formatter"] = formatter_control(root, source, version)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("python", type=Path)
    p.add_argument("wheel", type=Path)
    a = p.parse_args()
    print(json.dumps(run_pilot(a.python.absolute(), a.wheel.absolute()), indent=2))
