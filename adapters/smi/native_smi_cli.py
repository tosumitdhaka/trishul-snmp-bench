"""Protocol-1 wrapper for native SMI CLIs (trishul-smi, smidump) with SMIPATH isolation."""
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import common  # noqa: E402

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


def _cli_args(tool: str, binary: str, stage: str, context: dict) -> list[str]:
    mib_file = context.get("mib_path", "")
    mib_dir = context.get("mib_dir")
    if tool == "smidump":
        fmt = "identifiers" if stage == "parse" else ("tree" if stage == "load" else "python")
        args = [binary, "-k", "-f", fmt]
        if mib_dir:
            args.extend(["-p", str(mib_dir)])
        if mib_file:
            args.append(str(mib_file))
        return args
    args = [binary, stage]
    if mib_dir:
        args.extend(["--mib-dir", str(mib_dir)])
    if mib_file:
        args.append(str(mib_file))
    return args


def serve(tool: str, req: dict, which=shutil.which, runner=common.run_process) -> dict:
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

    ident.update(name=tool, version="cli", origin=str(Path(binary).resolve()))
    if req["op"] == "probe":
        return reply("ok", stage=stage)

    argv = _cli_args(tool, binary, stage, req.get("context", {}))
    try:
        code, stdout, stderr = runner(argv, b"", extra_env={"SMIPATH": ""})
    except (ValueError, OSError) as exc:
        return reply("error", f"{type(exc).__name__}: {exc}")
    if code != 0:
        err = stderr.decode("utf-8", errors="replace").strip()
        return reply("error", f"{tool} exited {code}: {err}")
    return reply("ok", stage=stage, tool=tool, output_bytes=len(stdout))


if __name__ == "__main__":
    tool_arg = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(serve(tool_arg, json.load(sys.stdin))))
