"""Thin offline public-API adapters. Native JSON formats terminate here."""
import asyncio
import importlib
import json
import sys
import time
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.common import parse_strict_json

SIDECAR_FILENAMES = frozenset({"manifest.json", "oid_index.json"})

ENGINES = {
    "trishul_smi": ("trishul-smi", "trishul_smi"),
    "tsmi": ("trishul-smi", "trishul_smi"),
    "binding": ("trishul-smi-rust", "trishul_smi_rust.trishul_smi_rust"),
    "pysmi": ("pysmi", "pysmi"),
}


def _resolve_compile_options(ctx: dict) -> dict:
    mode = ctx.get("mode", "strict")
    if mode not in {"strict", "permissive"}:
        raise ValueError(f"unsupported SMI mode: {mode!r}")
    cache_mode = ctx.get("cache_mode", "cold")
    if cache_mode not in {"cold", "warm", "offline"}:
        raise ValueError(f"unsupported SMI cache_mode: {cache_mode!r}")
    cache_dir = None if cache_mode == "cold" else ctx.get("cache_dir")
    no_texts = bool(ctx.get("no_texts", False))
    targets = ctx.get("targets")
    if not targets:
        target = ctx.get("target")
        targets = [target] if target else []
    return {
        "mode": mode,
        "permissive": mode == "permissive",
        "cache_mode": cache_mode,
        "cache_dir": Path(cache_dir) if cache_dir else None,
        "no_texts": no_texts,
        "targets": list(targets),
    }


def compile_local(engine, package, ctx):
    src, out = Path(ctx["source"]), Path(ctx["output"])
    opts = _resolve_compile_options(ctx)
    targets = opts["targets"]
    if not targets:
        raise ValueError("at least one target module is required")

    if engine == "pysmi":
        from pysmi.codegen import JsonCodeGen
        from pysmi.compiler import MibCompiler
        from pysmi.parser import SmiV2Parser
        from pysmi.reader import FileReader
        from pysmi.writer import FileWriter
        compiler = MibCompiler(
            SmiV2Parser(),
            JsonCodeGen(),
            FileWriter(str(out)).set_options(suffix=".json"),
        )
        compiler.add_sources(FileReader(str(src)))  # no borrowers, searchers or online reader
        results = compiler.compile(*targets, genTexts=not opts["no_texts"])
        return (
            {k: str(v) for k, v in results.items()},
            [k for k, v in results.items() if getattr(v, "error", None) or str(v) == "missing"],
            None,  # no equivalent per-module warnings field
        )
    if engine in ("tsmi", "trishul_smi"):
        # Only explicitly registered readers are used by the compiler API.
        conf_kwargs = {
            "output_dir": out,
            "formats": ["json"],
            "cache_dir": opts["cache_dir"],
            "reproducible": True,
            "permissive": opts["permissive"],
        }
        if opts["no_texts"]:
            conf_kwargs["no_texts"] = True
        conf = package.CompilerConfig(**conf_kwargs)
        results = asyncio.run(
            package.MibCompiler(conf).add_reader(package.FileReader(src)).compile(*targets)
        )
        clean = [(r.name, r.status, r.missing_dependencies, r.warnings, r.error) for r in results]
    else:
        call_kwargs = {
            "output_dir": str(out),
            "reproducible": True,
            "permissive": opts["permissive"],
            "cache_dir": str(opts["cache_dir"]) if opts["cache_dir"] else None,
            "jobs": 1,
        }
        if opts["no_texts"]:
            call_kwargs["no_texts"] = True
        results = package.compile_modules(targets, [str(src)], **call_kwargs)
        clean = [
            (r["name"], r["status"], r.get("missing_dependencies"), r["warnings"], r.get("error"))
            for r in results
        ]
    outcomes, missing = {}, set()
    unknown_missing = False
    warnings = 0
    for name, status, dependencies, row_warnings, error in clean:
        if name in outcomes:
            raise ValueError("duplicate compiler module result")
        outcomes[name] = status if not error else "failed"
        if dependencies is None:
            unknown_missing = True
        else:
            missing.update(dependencies)
        warnings += len(row_warnings)
    # An absent field in one row cannot erase an explicit failure in another.
    return outcomes, (None if unknown_missing and not missing else sorted(missing)), warnings


def decode_native(raw):
    """Fail closed on ambiguous or non-finite native JSON via core.common.parse_strict_json."""
    return parse_strict_json(raw)


def extract_symbol_oids(engine, data):
    """Extract {symbol: {'oid': ...}} mapping from emitted native JSON IR."""
    if engine == "pysmi":
        objects = {k: v for k, v in data.items() if k not in ("meta", "imports")}
    else:
        objects = data.get("objects", {})
    if not isinstance(objects, dict):
        return {}
    return {
        sym: {"oid": obj.get("oid") if isinstance(obj, dict) else None}
        for sym, obj in objects.items()
    }


def projection(engine, name, data, subjects):
    if engine == "pysmi":
        if data["meta"]["module"] != name:
            raise ValueError("module/output mismatch")
        objects = {k: v for k, v in data.items() if k not in ("meta", "imports")}
    else:
        if data["module"] != name:
            raise ValueError("module/output mismatch")
        objects = data["objects"]
    result = {}
    for symbol, obj in objects.items():
        if "name" in obj and obj["name"] != symbol:
            raise ValueError("symbol/output name mismatch")
        cls = obj["class"]
        syntax = obj.get("syntax")
        if isinstance(syntax, dict):
            syntax = syntax["type"]
        # Some engines call a plain OBJECT IDENTIFIER an objectidentity. The
        # contract compares only the OID namespace role, not its source keyword.
        role = {
            "moduleidentity": "module",
            "objectidentity": "branch",
            "objectidentifier": "branch",
            "objecttype": "scalar",
        }[cls]
        if role == "scalar" and obj.get("nodetype") != "scalar":
            raise ValueError("wrong scalar node type")
        result[symbol] = [
            obj["oid"],
            role,
            syntax,
            obj.get("maxaccess", obj.get("max_access")),
            obj.get("status"),
        ]
    return {
        "symbols": result,
        "imports_local": {k: sorted(v) for k, v in data["imports"].items() if k in subjects},
    }


def _run_with_timing(engine, package, ctx):
    timing_scope = ctx.get("timing_scope", "startup-inclusive")
    if timing_scope != "steady-state":
        outcomes, missing, warnings = compile_local(engine, package, ctx)
        return outcomes, missing, warnings, None

    warmup_ops = ctx.get("warmup_ops", 0)
    measure_ops = ctx.get("measure_ops", 1)
    if type(warmup_ops) is not int or warmup_ops < 0:
        raise ValueError("warmup_ops must be a non-negative integer")
    if type(measure_ops) is not int or measure_ops < 1:
        raise ValueError("measure_ops must be a positive integer")

    for _ in range(warmup_ops):
        compile_local(engine, package, ctx)

    per_op_ns = []
    t_start = time.perf_counter_ns()
    outcomes, missing, warnings = None, None, None
    for _ in range(measure_ops):
        op_start = time.perf_counter_ns()
        outcomes, missing, warnings = compile_local(engine, package, ctx)
        per_op_ns.append(max(1, time.perf_counter_ns() - op_start))
    elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start)
    timing = {
        "scope": "steady-state",
        "elapsed_ns": elapsed_ns,
        "ops": measure_ops,
        "per_op_ns": per_op_ns,
    }
    return outcomes, missing, warnings, timing


def main():
    engine = sys.argv[1]
    dist, mod = ENGINES[engine]
    request = json.load(sys.stdin)
    identity = {}
    try:
        if request["protocol"] != 1 or request["op"] not in ("run", "probe"):
            raise ValueError("unknown operation")
        package = importlib.import_module(mod)
        identity = {
            "distribution": dist,
            "module": mod,
            "version": version(dist),
            "origin": str(Path(package.__file__).resolve()),
        }
        obs = {}
        timing = None
        if request["op"] == "run":
            ctx = request["context"]
            outcomes, missing, warnings, timing = _run_with_timing(engine, package, ctx)
            root = Path(ctx["output"])
            documents, hashes, sidecars = {}, {}, {}
            for path in sorted(root.iterdir(), key=lambda x: x.name):
                if not path.is_file():
                    continue
                raw = path.read_bytes()
                h = sha256(raw).hexdigest()
                if path.name in SIDECAR_FILENAMES:
                    sidecars[path.name] = h
                    continue
                documents[path.name] = decode_native(raw)
                hashes[path.name] = h
            subjects = ctx.get("subjects") or []
            modules = {
                name: projection(engine, name, documents[name + ".json"], subjects)
                for name in subjects
                if (name + ".json") in documents
            }
            module_records = {}
            for mod_name, status in outcomes.items():
                doc = documents.get(mod_name + ".json")
                rec = {"status": status}
                if doc is not None:
                    rec["symbols"] = extract_symbol_oids(engine, doc)
                module_records[mod_name] = rec
            obs = {
                "target": ctx.get("target", ""),
                "mode": ctx.get("mode", "strict"),
                "cache_mode": ctx.get("cache_mode", "cold"),
                "outcomes": outcomes,
                "missing": missing,
                "warnings": warnings,
                "modules": modules,
                "module_records": module_records,
                "artifact_hashes": hashes,
            }
            if sidecars:
                obs["sidecars"] = sidecars
        result = {"status": "ok", "observed": obs, "reason": ""}
        if timing is not None:
            result["timing"] = timing
    except (ImportError, PackageNotFoundError) as exc:
        result = {"status": "unavailable", "observed": {}, "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001
        result = {"status": "error", "observed": {}, "reason": f"{type(exc).__name__}: {exc}"}
    print(json.dumps({"protocol": 1, "identity": identity, **result}))


if __name__ == "__main__":
    main()
