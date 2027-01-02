"""Opt-in untimed checks through an exact installed Python TSMI console entry."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.common import parse_strict_json
from suites.smi.parity import validate_sarif_diagnostics
from tests.python_smi_installed_pilot import verify_install

# These authored controls deliberately preserve released behavior, including
# the two deferred #87/#95 syntax gaps. A clean lint is not standards approval.
SOURCES = {
    "ENUM-COMMA-MIB": """ENUM-COMMA-MIB DEFINITIONS ::= BEGIN
IMPORTS OBJECT-TYPE, enterprises FROM SNMPv2-SMI;
edgeRoot OBJECT IDENTIFIER ::= { enterprises 32473 }
edge OBJECT-TYPE
 SYNTAX INTEGER { alpha(1), beta(2), }
 MAX-ACCESS read-only STATUS current DESCRIPTION "Synthetic enum."
 ::= { edgeRoot 2 }
END
""",
    "TRAP-UPPER-MIB": """TRAP-UPPER-MIB DEFINITIONS ::= BEGIN
IMPORTS enterprises FROM RFC1155-SMI
        TRAP-TYPE FROM RFC-1215;
eventRoot OBJECT IDENTIFIER ::= { enterprises 32473 }
UpperTrap TRAP-TYPE
 ENTERPRISE eventRoot
 DESCRIPTION "Synthetic trap."
 ::= 7
END
""",
    "BROKEN-LIST-MIB": """BROKEN-LIST-MIB DEFINITIONS ::= BEGIN
IMPORTS NOTIFICATION-TYPE, OBJECT-TYPE, enterprises FROM SNMPv2-SMI;
edgeRoot OBJECT IDENTIFIER ::= { enterprises 32473 }
edge OBJECT-TYPE
 SYNTAX INTEGER
 MAX-ACCESS read-only STATUS current DESCRIPTION "Synthetic scalar."
 ::= { edgeRoot 2 }
edgeNotice NOTIFICATION-TYPE
 OBJECTS { edge, }
 STATUS current DESCRIPTION "Synthetic malformed notification."
 ::= { edgeRoot 3 }
END
""",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cli(cli, args, private):
    # Different HOME and TMPDIR for each compile; parser grammar caches cannot
    # be shared across these cold deterministic observations.
    private.mkdir()
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    for key in ("HOME", "XDG_CACHE_HOME", "TMPDIR"):
        directory = private / key.lower()
        directory.mkdir()
        env[key] = str(directory)
    return subprocess.run([str(cli), *map(str, args)], cwd=private, env=env,
                          capture_output=True, check=False, timeout=30)


def lint_control(cli, source, target, mode, private):
    args = ["lint", "--format", "sarif", "--profile", "strict",
            "--cache-dir", "", "-d", source]
    if mode == "permissive":
        args.append("--permissive")
    proc = run_cli(cli, [*args, "--", target], private)
    doc = parse_strict_json(proc.stdout)
    schema = validate_sarif_diagnostics(doc)
    require(schema["valid"] and schema["run_count"] == 1, "invalid SARIF shape")
    results = doc["runs"][0]["results"]
    rows = Counter((r["ruleId"], r["level"]) for r in results)
    expected = {}
    if target == "ENUM-COMMA-MIB" or (target == "BROKEN-LIST-MIB" and mode == "permissive"):
        expected = {("missing-description", "warning"): 1}
    elif target == "BROKEN-LIST-MIB":
        expected = {("parse-error", "error"): 1}
    require(rows == expected and proc.returncode == int(bool(expected)) and not proc.stderr,
            "unexpected SARIF diagnostics or exit")
    for row in results:
        loc = row["locations"][0]["physicalLocation"]
        require(loc["artifactLocation"]["uri"] == (source / (target + ".mib")).as_uri(),
                "diagnostic points outside exact source")
        region = loc["region"]
        expected_line = 9 if row["ruleId"] == "parse-error" else 1
        require(region["startLine"] == expected_line and region["startColumn"] > 0,
                "diagnostic source location changed")
        if row["ruleId"] == "parse-error":
            require(region["startColumn"] == 16, "strict malformed comma location changed")
    # Retain a compact normalized summary, not raw host paths or excerpts.
    return {"sarif_version": doc["version"], "exit_code": proc.returncode,
            "diagnostics": [{"rule": rule, "level": level, "count": count}
                            for (rule, level), count in sorted(rows.items())]}


def compile_control(cli, source, target, mode, private, version):
    out = private / "output"
    args = ["compile", "--cache-dir", "", "--reproducible", "--emit-manifest",
            "--emit-oid-index", "-d", source, "-o", out]
    if mode == "permissive":
        args.append("--permissive")
    proc = run_cli(cli, [*args, "--", target], private)
    rejected = target == "BROKEN-LIST-MIB" and mode == "strict"
    require(proc.returncode == int(rejected), "compile baseline changed")
    files = sorted(out.glob("*.json"))
    if rejected:
        require(not files, "rejected fixture published JSON")
        return {"exit_code": 1, "artifacts": {}}
    names = {target + ".json", "manifest.json", "oid_index.json"}
    if target == "COUNTER-READOUT":
        names.add("COUNTER-BASE.json")
    require({p.name for p in files} == names, "artifact inventory mismatch")
    docs = {p.name: parse_strict_json(p.read_bytes()) for p in files}
    for doc in docs.values():
        require(doc["producer_version"] == version and doc["schema_version"] == "1.1" and
                doc["generated_at"] == "1970-01-01T00:00:00Z", "nonreproducible metadata")
    index = docs["oid_index.json"]["oids"]
    manifest = docs["manifest.json"]
    require({m["file"] for m in manifest["modules"]} == names - {"manifest.json", "oid_index.json"} and
            manifest["sidecars"] == {"oid_index": "oid_index.json"}, "sidecars incomplete")
    expected_oid, node, section = {
        "COUNTER-READOUT": ("1.3.6.1.4.1.32473.89.1.1", "currentReading", "objects"),
        "ENUM-COMMA-MIB": ("1.3.6.1.4.1.32473.2", "edge", "objects"),
        "TRAP-UPPER-MIB": ("1.3.6.1.4.1.32473.0.7", "UpperTrap", "objects"),
        "BROKEN-LIST-MIB": ("1.3.6.1.4.1.32473.3", "edgeNotice", "notifications"),
    }[target]
    module = docs[target + ".json"]
    require(module[section][node]["oid"] == expected_oid and
            index[expected_oid]["module"] == target and index[expected_oid]["object"] == node,
            "typed OID or index owner changed")
    warnings = module.get("warnings", [])
    expected_warning = (target in {"BROKEN-LIST-MIB", "ENUM-COMMA-MIB"} and mode == "permissive")
    require(bool(warnings) == expected_warning and
            (not expected_warning or len(warnings) == 1 and "trailing comma" in warnings[0]),
            "baseline compiler-warning contract changed")
    return {"exit_code": 0, "artifacts": {p.name: digest(p) for p in files},
            "warnings": len(warnings), "verified_oid": expected_oid}


def pilot(runtime, wheel):
    require(Path(sys.executable).absolute() == runtime, "run pilot with target interpreter")
    version, count = verify_install(runtime, wheel)
    require(version in {"0.6.3", "0.6.4"}, "this is the frozen two-release baseline control")
    cli = runtime.parent / "tsmi"
    with tempfile.TemporaryDirectory() as empty:
        temp = Path(empty).resolve()
        source = temp / "source"
        source.mkdir()
        for f in (ROOT / "suites/smi/fixtures").glob("COUNTER-*.mib"):
            (source / f.name).write_bytes(f.read_bytes())
        for name, text in SOURCES.items():
            (source / (name + ".mib")).write_text(text, encoding="utf-8")
        before = {p.name: digest(p) for p in source.iterdir()}
        observations = []
        targets = ["COUNTER-READOUT", *sorted(SOURCES)]
        for mode in ("strict", "permissive"):
            for target in targets:
                label = target + "-" + mode
                lint = lint_control(cli, source, target, mode, temp / (label + "-lint"))
                cold = [compile_control(cli, source, target, mode,
                                        temp / (label + f"-cold-{repeat}"), version)
                        for repeat in (0, 1)]
                require(cold[0] == cold[1], "cold runs' native artifact bytes or statuses differ")
                observations.append({"target": target, "mode": mode, "lint": lint,
                                     "cold_repetitions": 2, "cold_result": cold[0]})
        require(before == {p.name: digest(p) for p in source.iterdir()}, "source mutated")
        return {"version": version, "verified_wheel_files": count,
                "wheel_sha256": digest(wheel), "source_hashes": before,
                "observations": observations}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("python", type=Path)
    p.add_argument("wheel", type=Path)
    a = p.parse_args()
    print(json.dumps(pilot(a.python.absolute(), a.wheel.absolute()), indent=2, sort_keys=True))
