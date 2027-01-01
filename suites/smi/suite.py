"""Trusted offline two-module SMIv2 semantic profile. No participant imports."""
from contextlib import contextmanager
from hashlib import sha256
import importlib.util
import json
import math
from pathlib import Path

try:
    from .accounting import compute_bootstrap_accounting, compute_oid_completeness
except ImportError:
    _accounting_path = Path(__file__).resolve().parent / "accounting.py"
    _spec = importlib.util.spec_from_file_location("_smi_accounting", _accounting_path)
    _accounting = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_accounting)
    compute_bootstrap_accounting = _accounting.compute_bootstrap_accounting
    compute_oid_completeness = _accounting.compute_oid_completeness


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _decode_json_strict(raw):
    """Fail closed on duplicate keys or non-finite numbers in emitted JSON."""
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate field in emitted compiler JSON")
        return result

    def finite_number(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("non-finite number in emitted compiler JSON")
        return value

    return json.loads(raw, object_pairs_hook=unique, parse_constant=finite_number,
                      parse_float=finite_number)


def project_emitted_module(name, data, subjects):
    """Project a single emitted module JSON document (pysmi or trishul-smi schema) to neutral IR."""
    require(isinstance(data, dict), f"emitted JSON for {name} must be an object")
    if "meta" in data and isinstance(data["meta"], dict) and "module" in data["meta"]:
        require(data["meta"]["module"] == name, "module/output mismatch")
        objects = {k: v for k, v in data.items() if k not in ("meta", "imports")}
    elif "module" in data and "objects" in data:
        require(data["module"] == name, "module/output mismatch")
        objects = data["objects"]
    else:
        raise ValueError(f"unrecognized emitted JSON schema for module {name}")
    require(isinstance(objects, dict), f"invalid objects mapping in module {name}")
    imports = data.get("imports")
    require(isinstance(imports, dict), f"invalid imports mapping in module {name}")
    result = {}
    for symbol, obj in objects.items():
        require(isinstance(obj, dict), f"invalid symbol entry {symbol} in module {name}")
        if "name" in obj and obj["name"] != symbol:
            raise ValueError("symbol/output name mismatch")
        cls = obj.get("class")
        role_map = {"moduleidentity": "module", "objectidentity": "branch",
                    "objectidentifier": "branch", "objecttype": "scalar"}
        require(cls in role_map, f"unsupported symbol class {cls!r} in module {name}")
        role = role_map[cls]
        if role == "scalar" and obj.get("nodetype") != "scalar":
            raise ValueError("wrong scalar node type")
        syntax = obj.get("syntax")
        if isinstance(syntax, dict):
            syntax = syntax.get("type")
        result[symbol] = [obj.get("oid"), role, syntax, obj.get("maxaccess", obj.get("max_access")),
                          obj.get("status")]
    return {
        "symbols": result,
        "imports_local": {k: sorted(v) for k, v in imports.items() if k in subjects},
    }


def config(profile):
    require(profile["id"] == "smi.v2.compile.local-dependency", "unknown SMI capability")
    lock = json.loads(Path(profile["oracle"]).read_text(encoding="utf-8"))
    for name in lock["sources"]:
        require(name.isascii() and name.replace("-", "").replace(".", "").isalnum()
                and Path(name).suffix in {".mib", ".txt"}, "invalid fixture filename")
    return lock


@contextmanager
def prepare(profile, workdir):
    lock = config(profile)
    oracle_dir = Path(profile["oracle"]).parent
    standards = oracle_dir / profile["params"]["standards_dir"]
    root = Path(workdir) / "mib-input"
    root.mkdir()
    out = Path(workdir) / "mib-output"
    out.mkdir()
    # Stage only the exact closure, not arbitrary siblings in the external tree.
    for name, expected in lock["sources"].items():
        src = (Path(__file__).parent / "fixtures" if name.endswith(".mib") else standards) / name
        content = src.read_bytes()
        require(sha256(content).hexdigest() == expected, f"changed source: {name}")
        (root / name).write_bytes(content)

    subjects = sorted(lock["modules"])

    class Session:
        context = {"source": str(root), "output": str(out), "target": lock["target"],
                   "subjects": subjects}

        def finish(self):
            outputs = {}
            projected = {}
            for p in sorted(out.iterdir(), key=lambda x: x.name):
                if not p.is_file() or p.is_symlink():
                    continue
                raw = p.read_bytes()
                outputs[p.name] = sha256(raw).hexdigest()
                if p.suffix == ".json" and p.stem in lock["modules"]:
                    doc = _decode_json_strict(raw)
                    projected[p.stem] = project_emitted_module(p.stem, doc, subjects)
            return {
                "sources": {p.name: digest(p) for p in root.iterdir()},
                "outputs": outputs,
                "projected_modules": projected,
            }

    yield Session()


def verify_accounting(lock, observed):
    """Compute bootstrap and OID completeness accounting for an SMI run."""
    sources = sorted(lock["sources"])
    standards = sorted(Path(n).stem for n in sources if n.endswith(".txt"))
    bootstrap = compute_bootstrap_accounting(
        all_sources=sources,
        target_modules=sorted(lock["modules"]),
        compiled_modules=sorted(observed.get("outcomes", {})),
        standard_modules=standards,
    )
    oid_completeness = compute_oid_completeness(observed.get("symbols", {}))
    return {"bootstrap": bootstrap, "oid_completeness": oid_completeness}


def verify(profile, fixture, observed):
    """Functional projection only. Verifies emitted JSON parsed from disk when present."""
    lock = config(profile)
    require(fixture["sources"] == lock["sources"], "source identity mismatch")
    if "projected_modules" in fixture:
        projected = fixture["projected_modules"]
        require(isinstance(projected, dict), "invalid disk-derived module projection")
        require(projected == lock["modules"], "emitted artifact projection mismatch")
        if "modules" in observed:
            require(observed["modules"] == projected, "reported modules disagree with emitted artifacts")
        verified_modules = projected
    else:
        require(observed["modules"] == lock["modules"], "symbol/import projection mismatch")
        verified_modules = observed["modules"]
    require(observed["target"] == lock["target"], "requested target mismatch")
    outcomes = observed["outcomes"]
    names = {Path(n).stem for n in lock["sources"]}
    require(set(lock["modules"]) <= set(outcomes) <= names, "wrong compiled module set")
    require(all(v == "compiled" for v in outcomes.values()), "non-compiled module")
    require(observed["missing"] in ([], None) and (observed["warnings"] is None or
            type(observed["warnings"]) is int and observed["warnings"] == 0),
            "incomplete/diagnostic-bearing result")
    require(set(fixture["outputs"]) == {n + ".json" for n in outcomes},
            "unexpected output or missing compiled artifact")
    require(all(len(v) == 64 and set(v) <= set("0123456789abcdef")
                for v in fixture["outputs"].values()), "invalid native artifact fingerprint")
    require(observed["artifact_hashes"] == fixture["outputs"], "artifact evidence mismatch")
    proof = {
        "modules": verified_modules,
        "target": lock["target"],
        "compiled": sorted(outcomes),
        "supplied_not_emitted": sorted(names - set(outcomes)),
        "warnings": observed["warnings"],
        "reported_missing": observed["missing"],
        "comparison": "functional-only",
    }
    if "symbols" in observed:
        oid_report = compute_oid_completeness(observed["symbols"])
        require(not oid_report["zero_oid_failure"], "zero resolved numeric OIDs")
        proof["oid_completeness"] = oid_report
    elif "projected_modules" in fixture:
        disk_symbols = {}
        for mod_name, mod_data in verified_modules.items():
            for sym, entry in mod_data.get("symbols", {}).items():
                oid_val = entry[0] if isinstance(entry, list) and entry else None
                disk_symbols[f"{mod_name}::{sym}"] = {"oid": oid_val}
        oid_report = compute_oid_completeness(disk_symbols)
        require(not oid_report["zero_oid_failure"], "zero resolved numeric OIDs")
        proof["oid_completeness"] = oid_report
    return proof
