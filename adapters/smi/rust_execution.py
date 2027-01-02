"""Common local-only Rust SMI adapter contracts (not the trusted coverage oracle)."""
import re
import tempfile
from pathlib import Path

from core.common import filehash, read

COVERAGE_PROFILE = "smi.compile.coverage.v1"
LOCAL_PROFILE = "smi.v2.compile.local-dependency"
HEX = re.compile(r"[0-9a-f]{64}\Z")
TARGET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,127}\Z")
MODES = {"strict", "permissive"}
STATUSES = {"compiled", "cached", "failed", "missing"}


def local_dir(path):
    if not isinstance(path, (str, Path)):
        raise TypeError("missing local directory")
    result = Path(path)
    if not result.is_absolute() or result.is_symlink() or not result.is_dir():
        raise ValueError("require absolute local directory")
    return result.resolve(strict=True)


def safe_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError("unsafe MIB name")
    return value


def validate_mode(mode):
    if mode not in MODES:
        raise ValueError("mode must be strict or permissive")
    return mode


def result_status(rows, target):
    matches = [row for row in rows if row.get("name") == target and row.get("is_dependency") is not True]
    if len(matches) != 1:
        return "identity_hold", None
    row = matches[0]
    raw = row.get("status")
    if raw not in STATUSES:
        return "error", row
    return ("rejected" if raw == "failed" else raw), row


def verify_control_rows(rows, target, expected):
    status, _ = result_status(rows, target)
    if status != expected or not rows or any(r.get("status") != expected or r.get("missing_dependencies") for r in rows):
        raise ValueError("native cache state or dependency closure not witnessed")
    if len({r["name"] for r in rows}) != len(rows):
        raise ValueError("duplicate native cache result rows")


def control_artifacts(out, rows):
    expected = {r["name"] + ".json" for r in rows} | {"manifest.json", "oid_index.json"}
    actual = {p.name for p in out.iterdir() if p.is_file() and not p.is_symlink()}
    if expected != actual or len(actual) != len(list(out.iterdir())):
        raise ValueError("cache control output/sidecar mismatch")
    # Manifest source provenance can differ when offline. Module and numeric
    # index outputs are exact comparisons across these released-engine states.
    return {p.name: filehash(p) for p in out.iterdir() if p.name != "manifest.json"}


def cache_inventory(root, mode, rows):
    compiled = root / "compiled"
    if compiled.is_symlink() or not compiled.is_dir() or {p.name for p in root.iterdir()} != {"compiled"}:
        raise ValueError("released native cache namespace not witnessed")
    expected = {r["name"] + ".json" for r in rows}
    actual = {}
    for path in compiled.iterdir():
        if path.is_symlink() or not path.is_file() or path.name not in expected:
            raise ValueError("unexpected released native cache entry")
        entry = read(path, limit=32 << 20)
        if (entry.get("cache_schema_version") != 2 or entry.get("compile_mode") != mode.capitalize()
                or entry.get("include_texts") is not True or entry.get("module", {}).get("name") != path.stem
                or not HEX.fullmatch(str(entry.get("source_fingerprint")))):
            raise ValueError("released native cache entry identity mismatch")
        actual[path.name] = filehash(path)
    if set(actual) != expected:
        raise ValueError("native cache closure not witnessed")
    return actual


def cache_compile(compile_one, source, out, target, mode, state):
    """Correctness-only explicit cache control; prime and results never share output.

    `cold` uses a fresh, empty native cache. Warm/offline prime that cache in a
    different output directory. Offline has no reader access to the original
    source tree. The entire helper is NOT a native timing boundary.
    """
    source, out = local_dir(source), local_dir(out)
    safe_name(target)
    validate_mode(mode)
    if state not in {"cold", "warm", "offline"} or any(out.iterdir()):
        raise ValueError("invalid cache state or nonempty output")
    with tempfile.TemporaryDirectory(dir=out.parent, prefix="rust-smi-cache-") as work:
        cache = Path(work) / "native-cache"
        cache.mkdir()
        if state == "cold":
            rows = compile_one(source, out, target, mode, cache, True)
            verify_control_rows(rows, target, "compiled")
            control_artifacts(out, rows)
            cache_inventory(cache, mode, rows)
            return rows
        prime_out = Path(work) / "prime-output"
        prime_out.mkdir()
        primed = compile_one(source, prime_out, target, mode, cache, True)
        verify_control_rows(primed, target, "compiled")
        prime_artifacts = control_artifacts(prime_out, primed)
        prime_cache = cache_inventory(cache, mode, primed)
        active_source = source
        if state == "offline":
            active_source = Path(work) / "empty-offline-source"
            active_source.mkdir()
        rows = compile_one(active_source, out, target, mode, cache, True)
        verify_control_rows(rows, target, "cached")
        if control_artifacts(out, rows) != prime_artifacts or cache_inventory(cache, mode, rows) != prime_cache:
            raise ValueError("native cache hit changed module/index or cache artifact identity")
        return rows


def prepare_coverage(ctx):
    if ctx.get("coverage_version") != 1 or ctx.get("cache_mode") != "cold-per-target":
        raise ValueError("require cold-per-target coverage v1")
    source, out = local_dir(ctx["source"]), local_dir(ctx["output"])
    mode = validate_mode(ctx["mode"])
    manifest = ctx["manifest_sha256"]
    if not isinstance(manifest, str) or not HEX.fullmatch(manifest):
        raise ValueError("invalid coverage manifest hash")
    targets = ctx["targets"]
    if not isinstance(targets, list) or not targets or len(targets) > 16:
        raise ValueError("invalid target list")
    used = set()
    staged = []
    for row in targets:
        tid = row["target_id"]
        if not isinstance(tid, str) or not TARGET_ID.fullmatch(tid) or tid in used:
            raise ValueError("invalid or repeated target id")
        used.add(tid)
        target = safe_name(row["requested_name"])
        rel = Path(row["relative_path"])
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("unsafe source path")
        raw = source / rel
        # Reject redirected inputs rather than pretending the declared path was the input.
        path = raw.resolve(strict=True)
        if raw != path or not path.is_relative_to(source) or not path.is_file() or path.stat().st_size > 10 * 1024 * 1024:
            raise ValueError("invalid staged source path")
        if filehash(path) != row["source_sha256"]:
            raise ValueError("staged source hash mismatch")
        staged.append((row, target, path))
    return source, out, mode, manifest, staged


def collect_artifacts(root, out):
    artifacts = []
    for path in sorted(out.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
            raise ValueError("unexpected output artifact")
        data = read(path, limit=32 << 20)
        name = data.get("module") if isinstance(data, dict) else None
        artifacts.append({"relative_path": path.relative_to(root).as_posix(),
                          "sha256": filehash(path), "declared_module": name})
    return artifacts


def collect_coverage(ctx, compile_one, parse_one=None):
    source, out, mode, manifest, staged = prepare_coverage(ctx)
    if any(out.iterdir()):
        raise ValueError("coverage output must initially be empty")
    targets = []
    for row, target, path in staged:
        target_out = out / row["target_id"]
        target_out.mkdir()
        parse_observation = None if parse_one is None else parse_one(path, mode)
        results = compile_one(source, target_out, target, mode, None, True)
        status, root_result = result_status(results, target)
        root_result = root_result or {}
        # No claim that the engine read the requested bytes, or that a dotted
        # string is a source-anchored OID, merely from a successful compile.
        deps = root_result.get("missing_dependencies")
        dep_status = "partial" if deps or any(r["status"] in {"failed", "missing"} for r in results) else "unknown"
        targets.append({
            "target_id": row["target_id"], "requested_name": target,
            "source_sha256": row["source_sha256"], "declared_module": root_result.get("name"),
            "status": status, "is_dependency": root_result.get("is_dependency"),
            "error": root_result.get("error"), "warnings": root_result.get("warnings"),
            "source_identity_verified": None, "artifact_identity_verified": None,
            "dependency_status": dep_status, "references_status": "unknown",
            "parse": parse_observation, "results": results,
            "artifacts": collect_artifacts(out, target_out),
        })
    return {"version": 1, "manifest_sha256": manifest, "mode": mode,
            "cache_mode": "cold-per-target", "targets": targets}
