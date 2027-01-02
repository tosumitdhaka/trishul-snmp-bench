"""Trusted offline SMIv2 semantic suite. No participant imports."""
import importlib.util
import json
import sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.common import parse_strict_json


def _load_sibling(name: str):
    path = Path(__file__).resolve().parent / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_smi_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


try:
    from .accounting import (
        SIDECAR_FILENAMES,
        compute_bootstrap_accounting,
        compute_oid_completeness,
    )
    from .corpus import (
        CORPUS_PROFILES,
        evaluate_corpus_coverage,
        evaluate_corpus_result,
        hash_corpus_dir,
    )
    from .ir_validation import diff_ir_trees, validate_ir_document
    from .parity import (
        PARITY_FIXTURES,
        check_strict_permissive_parity,
        validate_sarif_diagnostics,
        verify_cold_determinism,
        verify_downstream_bundle_interop,
        verify_downstream_oid_lookup,
    )
except ImportError:
    _accounting = _load_sibling("accounting")
    SIDECAR_FILENAMES = _accounting.SIDECAR_FILENAMES
    compute_bootstrap_accounting = _accounting.compute_bootstrap_accounting
    compute_oid_completeness = _accounting.compute_oid_completeness
    _corpus = _load_sibling("corpus")
    CORPUS_PROFILES = _corpus.CORPUS_PROFILES
    evaluate_corpus_coverage = _corpus.evaluate_corpus_coverage
    evaluate_corpus_result = _corpus.evaluate_corpus_result
    hash_corpus_dir = _corpus.hash_corpus_dir
    _ir = _load_sibling("ir_validation")
    diff_ir_trees = _ir.diff_ir_trees
    validate_ir_document = _ir.validate_ir_document
    _parity = _load_sibling("parity")
    PARITY_FIXTURES = _parity.PARITY_FIXTURES
    check_strict_permissive_parity = _parity.check_strict_permissive_parity
    validate_sarif_diagnostics = _parity.validate_sarif_diagnostics
    verify_cold_determinism = _parity.verify_cold_determinism
    verify_downstream_bundle_interop = _parity.verify_downstream_bundle_interop
    verify_downstream_oid_lookup = _parity.verify_downstream_oid_lookup

LOCAL_DEP_PROFILE = "smi.v2.compile.local-dependency"
CORPUS_PROFILE = "smi.v2.compile.corpus"
COVERAGE_PROFILE = "smi.v2.coverage.corpus"
INTEROP_PROFILE = "smi.v2.interop.bundle"
PARITY_PROFILE = "smi.v2.parity.strict-permissive"
DETERMINISM_PROFILE = "smi.v2.determinism.cold"
IR_VALIDATE_PROFILE = "smi.v2.ir.validate"

ALL_PROFILES = (
    LOCAL_DEP_PROFILE,
    CORPUS_PROFILE,
    COVERAGE_PROFILE,
    INTEROP_PROFILE,
    PARITY_PROFILE,
    DETERMINISM_PROFILE,
    IR_VALIDATE_PROFILE,
)

ROLE_MAP = {
    "moduleidentity": "module",
    "objectidentity": "branch",
    "objectidentifier": "branch",
    "objecttype": "scalar",
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _decode_json_strict(raw):
    """Fail closed on duplicate keys or non-finite numbers via core.common.parse_strict_json."""
    return parse_strict_json(raw)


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
        require(cls in ROLE_MAP, f"unsupported symbol class {cls!r} in module {name}")
        role = ROLE_MAP[cls]
        if role == "scalar" and obj.get("nodetype") != "scalar":
            raise ValueError("wrong scalar node type")
        syntax = obj.get("syntax")
        if isinstance(syntax, dict):
            syntax = syntax.get("type")
        result[symbol] = [
            obj.get("oid"),
            role,
            syntax,
            obj.get("maxaccess", obj.get("max_access")),
            obj.get("status"),
        ]
    return {
        "symbols": result,
        "imports_local": {k: sorted(v) for k, v in imports.items() if k in subjects},
    }


def config(profile):
    profile_id = profile["id"]
    require(profile_id in ALL_PROFILES, "unknown SMI capability")
    if profile_id != LOCAL_DEP_PROFILE:
        oracle_path = profile.get("oracle")
        if oracle_path:
            return json.loads(Path(oracle_path).read_text(encoding="utf-8"))
        return {}
    lock = json.loads(Path(profile["oracle"]).read_text(encoding="utf-8"))
    for name in lock["sources"]:
        require(
            name.isascii()
            and name.replace("-", "").replace(".", "").isalnum()
            and Path(name).suffix in {".mib", ".txt"},
            "invalid fixture filename",
        )
    return lock


class _Session:
    def __init__(self, context, root, out, lock, subjects, profile_id):
        self.context = context
        self._root = root
        self._out = out
        self._lock = lock
        self._subjects = subjects
        self._profile_id = profile_id

    def finish(self):
        outputs = {}
        sidecars = {}
        projected = {}
        for p in sorted(self._out.iterdir(), key=lambda x: x.name):
            if not p.is_file() or p.is_symlink():
                continue
            raw = p.read_bytes()
            h = sha256(raw).hexdigest()
            if p.name in SIDECAR_FILENAMES:
                sidecars[p.name] = h
                continue
            outputs[p.name] = h
            if (
                self._profile_id == LOCAL_DEP_PROFILE
                and p.suffix == ".json"
                and p.stem in self._lock.get("modules", {})
            ):
                doc = _decode_json_strict(raw)
                projected[p.stem] = project_emitted_module(p.stem, doc, self._subjects)
        result = {
            "sources": {p.name: digest(p) for p in self._root.iterdir() if p.is_file()},
            "outputs": outputs,
            "output_dir": str(self._out),
        }
        if sidecars:
            result["sidecars"] = sidecars
        if self._profile_id == LOCAL_DEP_PROFILE:
            result["projected_modules"] = projected
        return result


@contextmanager
def prepare(profile, workdir):
    profile_id = profile["id"]
    lock = config(profile)
    params = profile.get("params", {})
    root = Path(workdir) / "mib-input"
    root.mkdir()
    out = Path(workdir) / "mib-output"
    out.mkdir()

    mode = params.get("mode", "strict")
    cache_mode = params.get("cache_mode", "cold")
    require(mode in {"strict", "permissive"}, f"invalid SMI mode: {mode!r}")
    require(cache_mode in {"cold", "warm", "offline"}, f"invalid SMI cache_mode: {cache_mode!r}")
    no_texts = bool(params.get("no_texts", False))
    cache_dir = None
    if cache_mode in {"warm", "offline"}:
        cache_dir = str(Path(workdir) / "smi-cache")
        Path(cache_dir).mkdir(exist_ok=True)

    if profile_id == LOCAL_DEP_PROFILE:
        oracle_dir = Path(profile["oracle"]).parent
        standards = oracle_dir / params["standards_dir"]
        # Stage only the exact closure, not arbitrary siblings in the external tree.
        for name, expected in lock["sources"].items():
            src = (Path(__file__).parent / "fixtures" if name.endswith(".mib") else standards) / name
            content = src.read_bytes()
            require(sha256(content).hexdigest() == expected, f"changed source: {name}")
            (root / name).write_bytes(content)
        subjects = sorted(lock["modules"])
        context = {
            "source": str(root),
            "output": str(out),
            "target": lock["target"],
            "subjects": subjects,
            "mode": mode,
            "cache_mode": cache_mode,
            "cache_dir": cache_dir,
            "no_texts": no_texts,
        }
        yield _Session(context, root, out, lock, subjects, profile_id)
        return

    if profile_id in {CORPUS_PROFILE, COVERAGE_PROFILE}:
        corpus_profile = params.get("corpus_profile", "rfc-core")
        require(corpus_profile in CORPUS_PROFILES, f"unknown corpus profile: {corpus_profile!r}")
        corpus_dir = Path(params["corpus_dir"])
        manifest = hash_corpus_dir(corpus_dir)
        for entry in manifest["files"]:
            dest = root / entry["path"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((corpus_dir / entry["path"]).read_bytes())
        context = {
            "source": str(root),
            "output": str(out),
            "corpus_profile": corpus_profile,
            "manifest_sha256": manifest["manifest_sha256"],
            "mode": mode,
            "cache_mode": cache_mode,
            "cache_dir": cache_dir,
            "no_texts": no_texts,
        }
        if "targets" in params:
            context["targets"] = list(params["targets"])
        yield _Session(context, root, out, lock, [], profile_id)
        return

    if profile_id == INTEROP_PROFILE:
        context = {
            "source": str(root),
            "output": str(out),
            "target": lock.get("target", ""),
            "mode": mode,
            "cache_mode": cache_mode,
            "cache_dir": cache_dir,
            "no_texts": no_texts,
        }
        yield _Session(context, root, out, lock, [], profile_id)
        return

    if profile_id == PARITY_PROFILE:
        fixture_name = params.get("fixture", "malformed_strict_edge")
        require(fixture_name in PARITY_FIXTURES, f"unknown parity fixture: {fixture_name!r}")
        fx = PARITY_FIXTURES[fixture_name]
        filename = f"{fx['module']}.mib"
        (root / filename).write_text(fx["mib"], encoding="utf-8")
        context = {
            "source": str(root),
            "output": str(out),
            "fixture": fixture_name,
            "target": fx["module"],
            "mode": mode,
            "cache_mode": cache_mode,
            "cache_dir": cache_dir,
            "no_texts": no_texts,
        }
        yield _Session(context, root, out, lock, [fx["module"]], profile_id)
        return

    if profile_id == DETERMINISM_PROFILE:
        runs = params.get("runs", 2)
        require(type(runs) is int and runs >= 2, "runs must be an integer >= 2")
        subjects = sorted(lock.get("modules", []))
        context = {
            "source": str(root),
            "output": str(out),
            "runs": runs,
            "target": lock.get("target", ""),
            "subjects": subjects,
            "mode": mode,
            "cache_mode": cache_mode,
            "cache_dir": cache_dir,
            "no_texts": no_texts,
        }
        yield _Session(context, root, out, lock, subjects, profile_id)
        return

    # IR_VALIDATE_PROFILE
    context = {
        "source": str(root),
        "output": str(out),
        "target": lock.get("target", ""),
        "mode": mode,
        "cache_mode": cache_mode,
        "cache_dir": cache_dir,
        "no_texts": no_texts,
    }
    yield _Session(context, root, out, lock, [], profile_id)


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


def _verify_local_dependency(lock, fixture, observed):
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
    require(
        observed["missing"] in ([], None)
        and (
            observed["warnings"] is None
            or (type(observed["warnings"]) is int and observed["warnings"] == 0)
        ),
        "incomplete/diagnostic-bearing result",
    )
    require(
        set(fixture["outputs"]) == {n + ".json" for n in outcomes},
        "unexpected output or missing compiled artifact",
    )
    require(
        all(len(v) == 64 and set(v) <= set("0123456789abcdef") for v in fixture["outputs"].values()),
        "invalid native artifact fingerprint",
    )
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


def verify(profile, fixture, observed):
    """Functional verification across all SMI profiles (correctness separate from timing)."""
    profile_id = profile["id"]
    lock = config(profile)
    params = profile.get("params", {})

    if profile_id == LOCAL_DEP_PROFILE:
        return _verify_local_dependency(lock, fixture, observed)

    if profile_id == CORPUS_PROFILE:
        corpus_profile = params.get("corpus_profile", "rfc-core")
        report = evaluate_corpus_result(corpus_profile, observed)
        require(report["passed"], f"corpus evaluation failed: {report['issues']}")
        return {"corpus_report": report, "comparison": "functional-only"}

    if profile_id == COVERAGE_PROFILE:
        expected_targets = observed.get("expected_targets") or params.get("targets")
        require(isinstance(expected_targets, list) and expected_targets, "expected_targets required")
        coverage = evaluate_corpus_coverage(
            expected_targets,
            observed.get("module_records", {}),
            excluded_oversized=observed.get("excluded_oversized"),
            case_collision_holds=observed.get("case_collision_holds"),
        )
        if params.get("fail_on_partial", True) and coverage["zero_oid_modules"]:
            raise ValueError(
                f"zero-OID partial modules cannot pass coverage gate: {coverage['zero_oid_modules']}"
            )
        if coverage["counts"]["identity_unverified"] > 0:
            raise ValueError("identity-unverified modules present in coverage run")
        if coverage["semantic_issues"]:
            raise ValueError(f"semantic completeness issues: {coverage['semantic_issues']}")
        min_ratio = params.get("min_usable_coverage_ratio")
        if min_ratio is not None and coverage["usable_coverage_ratio"] < float(min_ratio):
            raise ValueError(
                f"usable coverage {coverage['usable_coverage_ratio']} below threshold {min_ratio}"
            )
        return {"coverage": coverage, "comparison": "functional-only"}

    if profile_id == INTEROP_PROFILE:
        bundle_dir = observed.get("bundle_dir") or fixture.get("output_dir")
        queries = observed.get("expected_queries") or lock.get("expected_queries")
        report = verify_downstream_bundle_interop(bundle_dir, queries)
        return {"interop": report, "comparison": "functional-only"}

    if profile_id == PARITY_PROFILE:
        parity_report = check_strict_permissive_parity(observed["strict"], observed["permissive"])
        if "sarif" in observed:
            parity_report["sarif"] = validate_sarif_diagnostics(observed["sarif"])
        return {"parity": parity_report, "comparison": "functional-only"}

    if profile_id == DETERMINISM_PROFILE:
        raw_runs = observed["runs"]
        run_bytes = [
            item.encode("utf-8") if isinstance(item, str) else item
            for item in raw_runs
        ]
        det = verify_cold_determinism(run_bytes)
        return {"determinism": det, "comparison": "functional-only"}

    # IR_VALIDATE_PROFILE
    doc = observed["ir"]
    report = validate_ir_document(doc)
    if "expected_ir" in lock:
        diff = diff_ir_trees(lock["expected_ir"], doc)
        require(diff["equal"], f"IR tree mismatch: {diff}")
        report["diff"] = diff
    if "oid_queries" in observed and "oid_map" in observed:
        report["oid_lookup"] = verify_downstream_oid_lookup(
            observed["oid_map"],
            [tuple(q) for q in observed["oid_queries"]],
        )
    return {"ir_validation": report, "comparison": "functional-only"}
