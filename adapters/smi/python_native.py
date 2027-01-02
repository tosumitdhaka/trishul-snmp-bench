"""Untimed, installed Python TSMI coverage adapter.

The adapter reports native facts; the suite (not the participant) decides
whether source identity, absolute anchors, dependencies, and sidecars qualify.
This pilot starts a fresh native cache for EACH requested root, never shares
cache state across modes/arms, and is not the ordered historical corpus run.
"""
import asyncio
import re
from hashlib import sha256
from pathlib import Path

from core.common import filehash, read

PROFILE = "smi.compile.coverage.v1"
CACHE_MODE = "cold-per-target"
# The existing protocol carries bounded JSON receipts. Larger corpora require
# multiple independently pinned shards; do not silently truncate a request.
MAX_TARGETS = 64
MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
DIGEST = re.compile(r"[a-f0-9]{64}")
SIDECARS = {"manifest.json", "oid_index.json"}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _safe_name(value):
    _require(isinstance(value, str) and SAFE_NAME.fullmatch(value), "unsafe identifier")
    return value


def _file_in_root(root, path, limit):
    path = Path(path)
    resolved = path.resolve(strict=True)
    _require(path == resolved and resolved.is_relative_to(root) and resolved.is_file(),
             "out-of-root, non-canonical or linked path")
    _require(0 < resolved.stat().st_size <= limit, "unsupported file size")
    return resolved


def _source_witness(path, root):
    if path is None:
        return None
    path = _file_in_root(root, path, MAX_INPUT_BYTES)
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return {
        "relative_path": path.relative_to(root).as_posix(),
        "sha256": sha256(raw).hexdigest(),
        "text_sha256": sha256(text.encode()).hexdigest(),
    }


def _read_artifacts(root, out):
    artifacts = []
    documents = {}
    for path in sorted(out.iterdir()):
        _require(path.suffix == ".json", "unexpected artifact suffix")
        path = _file_in_root(out, path, MAX_ARTIFACT_BYTES)
        doc = read(path, limit=MAX_ARTIFACT_BYTES)
        _require(isinstance(doc, dict), "invalid native document")
        declared = None if path.name in SIDECARS else _safe_name(doc.get("module"))
        _require(declared is None or path.name == declared + ".json", "artifact name/header mismatch")
        relative = path.relative_to(root).as_posix()
        artifacts.append({"relative_path": relative, "sha256": filehash(path),
                          "declared_module": declared})
        documents[path.name] = doc
    return artifacts, documents


def _nodes(doc):
    result = []
    if doc is None:
        return result
    for section in ("objects", "notifications"):
        entries = doc.get(section)
        _require(isinstance(entries, dict), "missing native symbol section")
        for name, obj in sorted(entries.items()):
            _require(isinstance(obj, dict), "malformed native symbol")
            oid = obj.get("oid")
            _require(oid is None or isinstance(oid, str), "malformed native numeric OID")
            result.append({
                "section": section, "name": name, "occurrence": 0,
                "oid": oid, "anchor_verified": None,
            })
    return result


def _validate_context(ctx):
    _require(ctx.get("mode") in {"strict", "permissive"}, "explicit SMI mode required")
    _require(ctx.get("cache_mode", CACHE_MODE) == CACHE_MODE, "unsupported coverage cache mode")
    _require(ctx.get("timing_scope", "startup-inclusive") != "steady-state",
             "coverage is not a timing profile")
    _require(isinstance(ctx.get("manifest_sha256"), str)
             and DIGEST.fullmatch(ctx["manifest_sha256"]), "invalid manifest digest")
    targets = ctx.get("targets")
    _require(isinstance(targets, list) and 0 < len(targets) <= MAX_TARGETS,
             "coverage requires a nonempty bounded target batch")
    source = Path(ctx["source"])
    output = Path(ctx["output"])
    _require(source.resolve(strict=True) == source and source.is_dir(), "unsafe source root")
    _require(output.resolve(strict=True) == output and output.is_dir() and not any(output.iterdir()),
             "coverage needs empty private output")
    _require(not source.is_relative_to(output) and not output.is_relative_to(source),
             "source/output roots overlap")
    _require(all(not p.is_symlink() for p in source.rglob("*")),
             "linked entries in staged source tree")
    ids = set()
    for target in targets:
        identifier = _safe_name(target["target_id"])
        _safe_name(target["requested_name"])
        _require(identifier.casefold() not in ids, "duplicate or colliding target identifier")
        ids.add(identifier.casefold())
        rel = Path(target["relative_path"])
        _require(not rel.is_absolute() and ".." not in rel.parts and rel.as_posix() ==
                 target["relative_path"], "unsafe source-relative path")
        witness = _source_witness(source / rel, source)
        _require(witness["sha256"] == target["source_sha256"], "target source hash mismatch")
    return source, output, targets


def _result_row(row, source, out):
    _safe_name(row.name)
    _require(row.status in {"compiled", "cached", "failed", "missing"}, "unknown native status")
    _require(row.status != "cached", "unexpected hit in cold-per-target profile")
    return {
        "name": row.name, "status": row.status, "error": row.error,
        "warnings": list(row.warnings), "missing_dependencies": list(row.missing_dependencies),
        "is_dependency": bool(row.is_dependency),
        "source": _source_witness(row.source_path, source),
        "outputs": [
            _file_in_root(out, path, MAX_ARTIFACT_BYTES).relative_to(out).as_posix()
            for path in row.output_paths
        ],
    }


def observe_coverage(package, ctx):
    source, output, targets = _validate_context(ctx)
    dirs = [source, *sorted(path for path in source.rglob("*") if path.is_dir()
                            and not path.is_symlink())]
    # Read-only staged sources; all target-specific cache roots are outside the
    # artifact tree and cannot be re-used from a prior observation.
    caches = output.parent / (output.name + "-native-cache")
    caches.mkdir()
    observed = []
    for target in targets:
        target_id = target["target_id"]
        target_out = output / target_id
        target_out.mkdir()
        cache = caches / target_id
        config = package.CompilerConfig(
            output_dir=target_out, formats=["json"], cache_dir=cache,
            cache_ttl_days=0, reproducible=True, permissive=ctx["mode"] == "permissive",
            emit_manifest=True, emit_oid_index=True,
        )
        compiler = package.MibCompiler(config).add_reader(package.FileReader(*dirs))
        native = asyncio.run(compiler.compile(target["requested_name"]))
        rows = [_result_row(row, source, target_out) for row in native]
        _require(len({row["name"] for row in rows}) == len(rows), "duplicate native module result")
        roots = [row for row in rows if not row["is_dependency"]]
        direct = roots[0] if len(roots) == 1 else None
        artifacts, docs = _read_artifacts(output, target_out)
        declared = direct["name"] if direct else None
        doc = docs.get(declared + ".json") if declared else None
        witness = direct["source"] if direct else None
        source_ok = (witness["relative_path"] == target["relative_path"]
                     and witness["sha256"] == target["source_sha256"]) if witness else None
        artifact_ok = (doc is not None and doc.get("module") == declared
                       and direct["outputs"] == [declared + ".json"]) if direct else None
        if direct is None or declared != target["requested_name"] or source_ok is False:
            status = "identity_hold"
        elif direct["status"] == "compiled":
            status = "compiled" if source_ok and artifact_ok and direct["error"] is None else "identity_hold"
        elif direct["status"] == "missing":
            status = "missing"
        else:
            status = "rejected"
        # A missing/failed provider cannot be erased by a successful root.
        partial = any(row["missing_dependencies"] or row["status"] in {"failed", "missing"}
                      for row in rows if row["is_dependency"] or row["missing_dependencies"])
        observed.append({
            "target_id": target_id, "requested_name": target["requested_name"],
            "source_sha256": target["source_sha256"], "declared_module": declared,
            "status": status, "is_dependency": False if direct else None,
            "source_identity_verified": source_ok,
            "artifact_identity_verified": artifact_ok, "dependency_status": "partial" if partial else "unknown",
            "references_status": "unknown", "source_oid_count_expected": None,
            "type_only_verified": False, "nodes": _nodes(doc),
            "sidecars": None, "artifacts": artifacts, "results": rows,
        })
    return {"version": 1, "manifest_sha256": ctx["manifest_sha256"], "mode": ctx["mode"],
            "cache_mode": CACHE_MODE, "targets": observed}
