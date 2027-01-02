"""Explicitly locked native `tsmi` executable; never a PATH fallback or Python CLI."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from rust_execution import (
    HEX,
    LOCAL_PROFILE,
    cache_compile,
    local_dir,
    safe_name,
    validate_mode,
)

from core.common import filehash, parse_strict_json, run_process

NAME = "tsmi-rust-cli"
ROW = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*): (compiled|cached|failed|missing)$")
SUMMARY = re.compile(r"^Summary: (\d+) compiled, (\d+) cached, (\d+) failed, (\d+) missing$")
DIAGNOSTIC = re.compile(r"^\s*(warning|error) \(([A-Za-z][A-Za-z0-9_-]*)\): (.*)$")
VERSION = re.compile(r"^trishul-smi/(?P<version>[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?)$")


def validate_binary(binary, digest):
    path = Path(binary)
    if not path.is_absolute() or path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("require explicit executable regular native tsmi file")
    with path.open("rb") as src:
        if src.read(4) != b"\x7fELF":
            raise ValueError("require Linux native ELF executable")
    if not HEX.fullmatch(digest) or filehash(path) != digest:
        raise ValueError("native executable hash mismatch")
    return path.resolve(strict=True)


def compile_argv(binary, source, output, target, mode, cache, sidecars):
    safe_name(target)
    validate_mode(mode)
    command = [str(binary), "compile", "--mib-dir", str(source), "--output-dir", str(output),
               "--cache-dir", "" if cache is None else str(cache), "--jobs", "1", "--reproducible", "--verbose"]
    if mode == "permissive":
        command.append("--permissive")
    if sidecars:
        command.extend(["--emit-manifest", "--emit-oid-index"])
    return command + ["--", target]


def run_cli(binary, source, output, target, mode, cache, sidecars, runner=run_process):
    args = compile_argv(binary, source, output, target, mode, cache, sidecars)
    code, stdout, stderr = runner(args, b"", extra_env={"SMIPATH": ""})
    lines = stdout.decode("utf-8").splitlines()
    summaries = [m.groups() for line in lines if (m := SUMMARY.fullmatch(line))]
    parsed = {}
    for line in lines:
        match = ROW.fullmatch(line)
        if match:
            name, status = match.groups()
            if name in parsed:
                raise ValueError("duplicate CLI status row")
            parsed[name] = {"name": name, "status": status, "is_dependency": None,
                            "warnings": [], "error": None, "missing_dependencies": None}
    if len(summaries) != 1 or tuple(map(int, summaries[0])) != tuple(
        sum(row["status"] == s for row in parsed.values()) for s in ("compiled", "cached", "failed", "missing")
    ):
        raise ValueError("CLI status/summary mismatch")
    for line in stderr.decode("utf-8").splitlines():
        if not line:
            continue
        match = DIAGNOSTIC.fullmatch(line)
        if not match or match[2] not in parsed:
            raise ValueError("unattributed CLI diagnostic")
        kind, name, text = match.groups()
        if kind == "warning":
            parsed[name]["warnings"].append(text)
        else:
            parsed[name]["error"] = text
    # Rust exit 0 can coexist with missing/failed dependencies. Preserve their
    # explicit rows; do not synthesize successful results from sidecar filenames.
    if code not in {0, 1} or not parsed:
        raise ValueError(f"CLI could not produce verified result rows (exit {code})")
    if code and target in parsed and parsed[target]["status"] in {"compiled", "cached"}:
        raise ValueError("CLI exit/status contradiction")
    return list(parsed.values())


def identity(binary):
    code, stdout, stderr = run_process([str(binary), "--version"], b"", extra_env={"SMIPATH": ""})
    match = VERSION.fullmatch(stdout.decode("utf-8").strip())
    if code or stderr.strip() or not match:
        raise ValueError("unrecognized native tsmi version response")
    return {"name": NAME, "version": match.group("version"), "origin": str(binary)}


def run_check(binary, source_file, mode, runner=run_process):
    """Source-only structural check; not interchangeable with compile."""
    validate_mode(mode)
    path = Path(source_file)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("require explicit local validation source")
    args = [str(binary), "check", "--format", "json"]
    if mode == "permissive":
        args.append("--permissive")
    code, stdout, stderr = runner(args + ["--", str(path)], b"", extra_env={"SMIPATH": ""})
    if code not in {0, 1}:
        raise ValueError(f"check invocation failed (exit {code})")
    return {"exit_code": code, "report": parse_strict_json(stdout), "stderr": stderr.decode("utf-8")}


def run_lint(binary, source, target, mode, runner=run_process):
    """Read-only core-profile semantic lint, local readers and no cache."""
    validate_mode(mode)
    safe_name(target)
    source = local_dir(source)
    args = [str(binary), "lint", "--format", "json", "--profile", "core",
            "--mib-dir", str(source), "--cache-dir", ""]
    if mode == "permissive":
        args.append("--permissive")
    code, stdout, stderr = runner(args + ["--", target], b"", extra_env={"SMIPATH": ""})
    if code not in {0, 1}:
        raise ValueError(f"lint invocation failed (exit {code})")
    return {"exit_code": code, "report": parse_strict_json(stdout), "stderr": stderr.decode("utf-8")}


def run_cache_control(binary, source, out, target, mode, state):
    return cache_compile(lambda *a: run_cli(binary, *a), source, out, target, mode, state)


def serve(req, binary):
    if req.get("protocol") != 1 or req.get("op") not in {"probe", "run"}:
        raise ValueError("invalid protocol operation")
    profile = req["profile"]["id"]
    if profile != LOCAL_PROFILE:
        return {"status": "unsupported", "reason": "Rust CLI supports verified local dependency compilation", "observed": {}}
    if req["op"] == "probe":
        return {"status": "ok", "reason": "", "observed": {}}
    ctx = req["context"]
    if ctx.get("timing_scope", "startup-inclusive") != "startup-inclusive":
        return {"status": "unsupported", "reason": "CLI subprocesses are not resident steady-state", "observed": {}}
    source, out = local_dir(ctx["source"]), local_dir(ctx["output"])
    if any(out.iterdir()):
        raise ValueError("require empty output directory")
    rows = run_cli(binary, source, out, ctx["target"], "strict", None, False)
    outcomes = {row["name"]: row["status"] for row in rows}
    missing = [row["name"] for row in rows if row["status"] == "missing"]
    artifacts = {}
    for path in sorted(out.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
            raise ValueError("unexpected output artifact")
        artifacts[path.name] = filehash(path)
    return {"status": "ok", "reason": "", "observed": {"target": ctx["target"], "outcomes": outcomes,
            "missing": missing or None, "warnings": sum(len(row["warnings"]) for row in rows),
            "artifact_hashes": artifacts}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--version-json", action="store_true")
    args = parser.parse_args()
    ident = {}
    try:
        binary = validate_binary(args.binary, args.sha256)
        ident = identity(binary)
        if args.version_json:
            print(json.dumps({k: ident[k] for k in ("name", "version")}))
            return 0
        result = serve(json.load(sys.stdin), binary)
    except (ValueError, OSError, TypeError, KeyError, RuntimeError) as exc:
        result = {"status": "error", "reason": f"{type(exc).__name__}: {exc}", "observed": {}}
    print(json.dumps({"protocol": 1, "identity": ident, **result}, allow_nan=False))
    return 1 if args.version_json else 0


if __name__ == "__main__":
    raise SystemExit(main())
