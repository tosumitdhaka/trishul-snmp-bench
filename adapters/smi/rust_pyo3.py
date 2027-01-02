"""Use the installed, locked Rust SMI extension; no network or ambient cache."""
import importlib
import json
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import compiler
from rust_execution import (
    COVERAGE_PROFILE,
    LOCAL_PROFILE,
    cache_compile,
    collect_coverage,
)

DIST = "trishul-smi-rust"
MODULE = "trishul_smi_rust.trishul_smi_rust"


def compile_one(package, src, out, target, mode, cache, sidecars):
    rows = package.compile_modules(
        [target], [str(src)], output_dir=str(out), reproducible=True,
        permissive=mode == "permissive", cache_dir=None if cache is None else str(cache),
        emit_manifest=sidecars, emit_oid_index=sidecars, jobs=1,
    )
    return [{"name": row["name"], "status": row["status"],
             "is_dependency": row["is_dependency"], "error": row.get("error"),
             "warnings": row.get("warnings"), "missing_dependencies": row.get("missing_dependencies"),
             "source": None} for row in rows]


def parse_one(package, path, mode):
    try:
        parsed = package.parse_mib(path.read_text(encoding="utf-8"), permissive=mode == "permissive")
    except UnicodeError:
        return {"status": "unavailable", "reason": "UTF-8 Python string entry unavailable"}
    except ValueError as exc:
        return {"status": "rejected", "reason": str(exc)[:4096]}
    return {"status": "parsed", "name": parsed["name"], "warnings": parsed.get("warnings")}


def serve(req, package):
    if req.get("protocol") != 1 or req.get("op") not in {"probe", "run"}:
        raise ValueError("invalid protocol operation")
    profile = req["profile"]["id"]
    if profile not in {LOCAL_PROFILE, COVERAGE_PROFILE}:
        return {"status": "unsupported", "reason": "Rust binding profile not implemented", "observed": {}}
    if req["op"] == "probe":
        return {"status": "ok", "reason": "", "observed": {}}
    ctx = req["context"]
    if profile == COVERAGE_PROFILE:
        if ctx.get("timing_scope", "startup-inclusive") != "startup-inclusive":
            raise ValueError("coverage is functional only")
        coverage = collect_coverage(ctx, lambda *a: compile_one(package, *a), lambda *a: parse_one(package, *a))
        return {"status": "ok", "reason": "", "observed": {"coverage": coverage}}
    # Preserve the original deliberately small hand-authored oracle and work
    # signature. Binding has no per-result missing-dependency field at v0.1.2.
    if ctx.get("timing_scope", "startup-inclusive") != "startup-inclusive":
        return {"status": "unsupported", "reason": "legacy repeated compile lacks equal-work proof", "observed": {}}
    outcomes, missing, warnings = compiler.compile_local("binding", package, ctx)
    root = Path(ctx["output"])
    documents, hashes = {}, {}
    for path in root.iterdir():
        if not path.is_file() or path.is_symlink():
            raise ValueError("unexpected output")
        raw = path.read_bytes()
        documents[path.name] = compiler.decode_native(raw)
        hashes[path.name] = compiler.sha256(raw).hexdigest()
    modules = {name: compiler.projection("binding", name, documents[name + ".json"], ctx["subjects"]) for name in ctx["subjects"]}
    return {"status": "ok", "reason": "", "observed": {"target": ctx["target"], "outcomes": outcomes,
            "missing": missing, "warnings": warnings, "modules": modules, "artifact_hashes": hashes}}


def run_cache_control(package, source, out, target, mode, state):
    """Explicit cold/warm/offline correctness helper, not a timing operation."""
    return cache_compile(lambda *a: compile_one(package, *a), source, out, target, mode, state)


def main():
    identity = {}
    try:
        req = json.load(sys.stdin)
        package = importlib.import_module(MODULE)
        identity = {"distribution": DIST, "module": MODULE, "version": version(DIST),
                    "origin": str(Path(package.__file__).resolve())}
        result = serve(req, package)
    except (ImportError, PackageNotFoundError) as exc:
        result = {"status": "unavailable", "reason": str(exc), "observed": {}}
    except (ValueError, OSError, TypeError, KeyError, RuntimeError) as exc:
        result = {"status": "error", "reason": f"{type(exc).__name__}: {exc}", "observed": {}}
    print(json.dumps({"protocol": 1, "identity": identity, **result}, allow_nan=False))


if __name__ == "__main__":
    main()
