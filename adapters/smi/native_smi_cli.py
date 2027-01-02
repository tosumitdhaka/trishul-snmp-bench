"""Legacy Python/other SMI CLI wrapper; native Rust requires explicit bound wrapper."""
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import common

STAGE_BY_PROFILE = {
    "smi.v2.parse": "parse",
    "smi.v2.load": "load",
    "smi.v2.emit": "emit",
    "smi.v2.compile.local-dependency": "emit",
    "smi.v2.compile.corpus": "emit",
    "smi.v2.parity.strict-permissive": "emit",
    "smi.v2.determinism.cold": "emit",
    "smi.v2.ir.validate": "emit",
}

BINARIES = {
    "tsmi-py": ("tsmi", "trishul-smi"),
    "smidump": ("smidump",),
    "pysmi-cli": ("mibdump",),
}

DEPRECATED_NATIVE = {"tsmi-rust", "trishul-smi"}
NATIVE_HINT = "Native Rust requires an explicitly SHA-bound tsmi with bind_rust_cli.py; ambiguous legacy dispatch disabled"

_VERSION_PATTERN = r"(?P<version>[0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)"


def _guard_arg(value: str, label: str) -> str:
    text = str(value)
    if not text or text.startswith("-"):
        raise ValueError(f"unsafe {label}: must not be empty or start with '-'")
    return text


def _resolve_binary(tool: str, which=shutil.which) -> str | None:
    cands = BINARIES.get(tool)
    if not cands:
        return None
    if which is shutil.which:
        interp_dir = Path(sys.executable).parent
        for cand in cands:
            local = interp_dir / cand
            if local.is_file() and os.access(local, os.X_OK):
                return str(local)
    for cand in cands:
        found = which(cand)
        if found:
            return found
    return None


def _cli_args(tool: str, binary: str, stage: str, context: dict) -> list[str]:
    source = context.get("source") or context.get("mib_dir")
    output = context.get("output")
    target = context.get("target")
    subjects = context.get("subjects")
    mib_file = context.get("mib_path", "")

    if tool == "smidump":
        fmt = "identifiers" if stage == "parse" else ("tree" if stage == "load" else "python")
        args = [binary, "-k", "-f", fmt]
        if source:
            args.extend(["-p", _guard_arg(source, "source")])
        positionals: list[str] = []
        if mib_file:
            positionals.append(_guard_arg(mib_file, "mib_path"))
        elif target:
            positionals.append(_guard_arg(target, "target"))
        if positionals:
            args.append("--")
            args.extend(positionals)
        return args

    if tool == "tsmi-py":
        args = [binary, "compile", "--cache-dir", ""]
        if source:
            args.extend(["--mib-dir", _guard_arg(source, "source")])
        if output:
            args.extend(["--output-dir", _guard_arg(output, "output")])
        positionals = []
        if subjects and isinstance(subjects, list):
            positionals.extend(_guard_arg(s, "subject") for s in subjects)
        elif target:
            positionals.append(_guard_arg(target, "target"))
        elif mib_file:
            positionals.append(_guard_arg(mib_file, "mib_path"))
        if positionals:
            args.append("--")
            args.extend(positionals)
        return args

    if tool == "pysmi-cli":
        args = [binary, "--quiet", "--destination-format=json", "--rebuild", "--disable-fuzzy-source"]
        if source:
            args.append(f"--mib-source=file://{_guard_arg(source, 'source')}")
        if output:
            args.append(f"--destination-directory={_guard_arg(output, 'output')}")
        positionals = []
        if subjects and isinstance(subjects, list):
            positionals.extend(_guard_arg(s, "subject") for s in subjects)
        elif target:
            positionals.append(_guard_arg(target, "target"))
        if positionals:
            args.extend(positionals)
        return args

    raise ValueError(NATIVE_HINT if tool in DEPRECATED_NATIVE else f"unsupported CLI tool: {tool!r}")


def _detect_version(binary: str, runner=common.run_process) -> str:
    if runner is common.run_process:
        try:
            return common.detect_cli_version([binary, "--version"], _VERSION_PATTERN)
        except (ValueError, OSError):
            return "unknown"
    try:
        code, stdout, stderr = runner([binary, "--version"], b"", extra_env={"SMIPATH": ""})
    except (ValueError, OSError):
        return "unknown"
    if code != 0:
        return "unknown"
    text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
    m = re.search(_VERSION_PATTERN, text)
    return m.group("version") if m else "unknown"


def _clear_output_dir(output: str | None) -> None:
    if not output:
        return
    p = Path(output)
    if p.is_dir():
        for child in p.iterdir():
            if child.is_file():
                child.unlink()


def _collect_output_evidence(output: str | None) -> tuple[list[str], dict[str, str], dict[str, str]]:
    if not output:
        return [], {}, {}
    p = Path(output)
    if not p.is_dir():
        return [], {}, {}
    files = sorted(p.glob("*.json"))
    emitted = [f.stem for f in files]
    outcomes = {f.stem: "compiled" for f in files}
    artifact_hashes = {f.name: common.filehash(f) for f in files}
    return emitted, outcomes, artifact_hashes


def serve(
    tool: str,
    req: dict,
    which=shutil.which,
    runner=common.run_process,
    version_runner=None,
) -> dict:
    ident: dict = {}

    def reply(status: str, reason: str = "", timing: dict | None = None, **observed) -> dict:
        out = {
            "protocol": 1,
            "status": status,
            "reason": reason,
            "identity": ident,
            "observed": observed,
        }
        if timing is not None:
            out["timing"] = timing
        return out

    if tool in DEPRECATED_NATIVE:
        return reply("unsupported", NATIVE_HINT)
    if tool not in BINARIES:
        return reply("error", f"unknown SMI CLI tool: {tool!r}")
    if not isinstance(req, dict) or type(req.get("protocol")) is not int or req["protocol"] != 1:
        return reply("error", "unsupported protocol or operation")
    if req.get("op") not in {"probe", "run"}:
        return reply("error", "unsupported protocol or operation")

    # PySMI's installed JSON CLI supplies HTTPS borrowers by default even
    # when --mib-source is explicitly local. Until a no-network, material-
    # locked CLI contract is independently verified, do not even probe/run
    # it through this adapter. The verified Python API adapter is separate.
    if tool == "pysmi-cli":
        return reply("unsupported", "PySMI CLI offline borrower contract is not qualified")

    profile_obj = req.get("profile")
    profile_id = profile_obj.get("id", "") if isinstance(profile_obj, dict) else ""
    stage = STAGE_BY_PROFILE.get(profile_id)
    if stage is None:
        return reply("unsupported", f"unknown SMI profile: {profile_id!r}")

    binary = _resolve_binary(tool, which=which)
    if not binary:
        return reply("unavailable", f"{BINARIES[tool][0]} not found on PATH")

    vrunner = version_runner if version_runner is not None else (
        runner if runner is common.run_process else None
    )
    ver = _detect_version(binary, vrunner) if vrunner is not None else "unknown"
    ident.update(name=tool, version=ver, origin=str(Path(binary).resolve()))
    if req["op"] == "probe":
        return reply("ok", stage=stage)

    ctx = req.get("context", {})
    output = ctx.get("output")
    timing_scope = ctx.get("timing_scope", "startup-inclusive")
    try:
        argv = _cli_args(tool, binary, stage, ctx)
        if timing_scope == "steady-state":
            warmup_ops = ctx.get("warmup_ops", 0)
            measure_ops = ctx.get("measure_ops", 1)
            if type(warmup_ops) is not int or warmup_ops < 0:
                return reply("error", "warmup_ops must be a non-negative integer")
            if type(measure_ops) is not int or measure_ops < 1:
                return reply("error", "measure_ops must be a positive integer")
            for _ in range(warmup_ops):
                _clear_output_dir(output)
                wcode, _, werr = runner(argv, b"", extra_env={"SMIPATH": ""})
                if wcode != 0:
                    err = werr.decode("utf-8", errors="replace").strip()
                    return reply("error", f"{tool} exited {wcode}: {err}")
            per_op_ns = []
            stdout = b""
            t_start = time.perf_counter_ns()
            for _ in range(measure_ops):
                _clear_output_dir(output)
                op_start = time.perf_counter_ns()
                code, stdout, stderr = runner(argv, b"", extra_env={"SMIPATH": ""})
                if code != 0:
                    err = stderr.decode("utf-8", errors="replace").strip()
                    return reply("error", f"{tool} exited {code}: {err}")
                per_op_ns.append(max(1, time.perf_counter_ns() - op_start))
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure_ops,
                "per_op_ns": per_op_ns,
            }
            emitted, outcomes, artifact_hashes = _collect_output_evidence(output)
            return reply(
                "ok",
                timing=timing,
                stage=stage,
                tool=tool,
                target=ctx.get("target", ""),
                output_bytes=len(stdout),
                emitted=emitted,
                outcomes=outcomes,
                artifact_hashes=artifact_hashes,
                missing=[],
                warnings=None,
                failed=[],
            )
        code, stdout, stderr = runner(argv, b"", extra_env={"SMIPATH": ""})
    except (ValueError, OSError, TypeError, KeyError) as exc:
        return reply("error", f"{type(exc).__name__}: {exc}")
    if code != 0:
        err = stderr.decode("utf-8", errors="replace").strip()
        return reply("error", f"{tool} exited {code}: {err}")
    emitted, outcomes, artifact_hashes = _collect_output_evidence(output)
    return reply(
        "ok",
        stage=stage,
        tool=tool,
        target=ctx.get("target", ""),
        output_bytes=len(stdout),
        emitted=emitted,
        outcomes=outcomes,
        artifact_hashes=artifact_hashes,
        missing=[],
        warnings=None,
        failed=[],
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    tool_arg = args[0] if args else ""
    if "--version-json" in args[1:]:
        if tool_arg in DEPRECATED_NATIVE:
            print(json.dumps({"error": NATIVE_HINT}))
            return 1
        if tool_arg not in BINARIES:
            print(json.dumps({"error": f"unknown SMI CLI tool: {tool_arg!r}"}))
            return 1
        binary = _resolve_binary(tool_arg)
        if not binary:
            print(json.dumps({"error": f"{BINARIES[tool_arg][0]} not found on PATH"}))
            return 1
        version = _detect_version(binary)
        print(json.dumps({"name": tool_arg, "version": version}))
        return 0
    try:
        req = json.load(sys.stdin)
        print(json.dumps(serve(tool_arg, req)))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({
            "protocol": 1,
            "status": "error",
            "reason": f"{type(exc).__name__}: {exc}",
            "identity": {},
            "observed": {},
        }))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
