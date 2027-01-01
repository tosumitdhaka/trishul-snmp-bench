"""Protocol-1 wrapper for native SMI CLIs (trishul-smi, smidump) with SMIPATH isolation."""
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import common

STAGE_BY_PROFILE = {
    "smi.v2.parse": "parse",
    "smi.v2.load": "load",
    "smi.v2.emit": "emit",
    "smi.v2.compile.local-dependency": "emit",
}

BINARIES = {
    "trishul-smi": "trishul-smi",
    "smidump": "smidump",
}

_VERSION_RE = re.compile(r"([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)")


def _guard_arg(value: str, label: str) -> str:
    text = str(value)
    if not text or text.startswith("-"):
        raise ValueError(f"unsafe {label}: must not be empty or start with '-'")
    return text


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

    args = [binary, stage]
    if source:
        args.extend(["--mib-dir", _guard_arg(source, "source")])
    if output:
        args.extend(["--output-dir", _guard_arg(output, "output")])
    positionals = []
    if subjects and isinstance(subjects, list):
        for s in subjects:
            positionals.append(_guard_arg(s, "subject"))
    elif target:
        positionals.append(_guard_arg(target, "target"))
    elif mib_file:
        positionals.append(_guard_arg(mib_file, "mib_path"))
    if positionals:
        args.append("--")
        args.extend(positionals)
    return args


def _detect_version(binary: str, runner=common.run_process) -> str:
    try:
        code, stdout, stderr = runner([binary, "--version"], b"", extra_env={"SMIPATH": ""})
    except (ValueError, OSError):
        return "unknown"
    text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
    m = _VERSION_RE.search(text)
    if code == 0 and m:
        return m.group(1)
    if m:
        return m.group(1)
    return "unknown"


def serve(
    tool: str,
    req: dict,
    which=shutil.which,
    runner=common.run_process,
    version_runner=None,
) -> dict:
    ident: dict = {}

    def reply(status: str, reason: str = "", **observed) -> dict:
        return {"protocol": 1, "status": status, "reason": reason,
                "identity": ident, "observed": observed}

    if tool not in BINARIES:
        return reply("error", f"unknown SMI CLI tool: {tool!r}")
    if not isinstance(req, dict) or type(req.get("protocol")) is not int or req["protocol"] != 1:
        return reply("error", "unsupported protocol or operation")
    if req.get("op") not in {"probe", "run"}:
        return reply("error", "unsupported protocol or operation")

    profile_obj = req.get("profile")
    profile_id = profile_obj.get("id", "") if isinstance(profile_obj, dict) else ""
    stage = STAGE_BY_PROFILE.get(profile_id)
    if stage is None:
        return reply("unsupported", f"unknown SMI profile: {profile_id!r}")

    binary = which(BINARIES[tool])
    if not binary:
        return reply("unavailable", f"{BINARIES[tool]} not found on PATH")

    vrunner = version_runner if version_runner is not None else (
        runner if runner is common.run_process else None
    )
    ver = _detect_version(binary, vrunner) if vrunner is not None else "unknown"
    ident.update(name=tool, version=ver, origin=str(Path(binary).resolve()))
    if req["op"] == "probe":
        return reply("ok", stage=stage)

    try:
        argv = _cli_args(tool, binary, stage, req.get("context", {}))
        code, stdout, stderr = runner(argv, b"", extra_env={"SMIPATH": ""})
    except (ValueError, OSError, TypeError, KeyError) as exc:
        return reply("error", f"{type(exc).__name__}: {exc}")
    if code != 0:
        err = stderr.decode("utf-8", errors="replace").strip()
        return reply("error", f"{tool} exited {code}: {err}")
    return reply("ok", stage=stage, tool=tool, output_bytes=len(stdout))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    tool_arg = args[0] if args else ""
    if "--version-json" in args[1:]:
        if tool_arg not in BINARIES:
            print(json.dumps({"error": f"unknown SMI CLI tool: {tool_arg!r}"}))
            return 1
        binary = shutil.which(BINARIES[tool_arg])
        if not binary:
            print(json.dumps({"error": f"{BINARIES[tool_arg]} not found on PATH"}))
            return 1
        version = _detect_version(binary)
        print(json.dumps({"name": tool_arg, "version": version}))
        return 0
    try:
        req = json.load(sys.stdin)
        print(json.dumps(serve(tool_arg, req)))
        return 0
    except Exception as exc:
        print(json.dumps({"protocol": 1, "status": "error", "reason": f"{type(exc).__name__}: {exc}",
                          "identity": {}, "observed": {}}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
