"""Protocol-1 wrapper for Trishul SNMP CLIs (tsnmp-py and tsnmp-rust)."""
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

V1_GET_INT = "snmp.v1.get.integer"
V2C_GET_INT = "snmp.v2c.get.integer"
V2C_GET_MIXED = "snmp.v2c.get.mixed"
V2C_GET_MIXED_TYPED = "snmp.v2c.get.mixed-typed"
V2C_GET_MIXED_VALUES = "snmp.v2c.get.mixed-values"
V2C_GET_BATCH20 = "snmp.v2c.get.batch20"
V2C_WALK_GETNEXT = "snmp.v2c.walk.getnext"
V2C_WALK_BULK200 = "snmp.v2c.walk.bulk200"
V3_USM_GET = "snmp.v3.usm.get"

SUPPORTED_PROFILES = {
    V1_GET_INT,
    V2C_GET_INT,
    V2C_GET_MIXED,
    V2C_GET_MIXED_TYPED,
    V2C_GET_MIXED_VALUES,
    V2C_GET_BATCH20,
    V2C_WALK_GETNEXT,
    V2C_WALK_BULK200,
    V3_USM_GET,
}

# Distinct tool identifiers for Python vs Rust CLI binaries
TOOLS = {
    "tsnmp-py": ("tsnmp", "trishul-snmp"),
    "tsnmp-rust": ("tsnmp-rust", "trishul-snmp-rust", "tsnmp"),
}

_VERSION_RE = r"(?P<version>[0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)"

_TAG_MAP = {
    "integer": "INTEGER",
    "integer32": "INTEGER",
    "octet_string": "OCTET STRING",
    "octetstring": "OCTET STRING",
    "octet string": "OCTET STRING",
    "counter32": "Counter32",
    "gauge32": "Gauge32",
    "timeticks": "TimeTicks",
    "counter64": "Counter64",
    "ipaddress": "IpAddress",
    "ip_address": "IpAddress",
    "oid": "OID",
    "object_identifier": "OID",
    "objectidentifier": "OID",
}


def _guard_arg(value: str, label: str) -> str:
    text = str(value)
    if not text or text.startswith("-"):
        raise ValueError(f"unsafe {label}: must not be empty or start with '-'")
    return text


def _resolve_binary(tool: str, which=shutil.which) -> str | None:
    if tool not in TOOLS:
        return None
    # Prefer sibling binary next to the locked venv interpreter (e.g., venv/bin/tsnmp)
    interp_dir = Path(sys.executable).parent
    for cand in TOOLS[tool]:
        local = interp_dir / cand
        if local.is_file() and os.access(local, os.X_OK):
            return str(local)
    for cand in TOOLS[tool]:
        found = which(cand)
        if found:
            return found
    return None


def _detect_version(binary: str, runner=common.run_process) -> str:
    for flag in ("version", "--version"):
        if runner is common.run_process:
            try:
                return common.detect_cli_version([binary, flag], _VERSION_RE)
            except (ValueError, OSError):
                continue
        else:
            try:
                code, stdout, stderr = runner([binary, flag], b"", extra_env={"MIBDIRS": ""})
            except (ValueError, OSError):
                continue
            if code != 0:
                continue
            text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
            m = re.search(_VERSION_RE, text)
            if m:
                return m.group("version")
    return "unknown"


def _normalize_varbinds(raw_json: bytes) -> list[list]:
    doc = common.parse_strict_json(raw_json)
    if isinstance(doc, dict):
        items = doc.get("varbinds", doc.get("results", doc.get("items", [])))
    elif isinstance(doc, list):
        items = doc
    else:
        raise TypeError("unexpected tsnmp JSON output shape")
    rows: list[list] = []
    for item in items:
        if not isinstance(item, dict):
            raise TypeError("unexpected varbind item shape")
        oid = str(item.get("oid", "")).lstrip(".")
        raw_type = str(item.get("type", item.get("value_type", item.get("tag", "")))).strip()
        tag = _TAG_MAP.get(raw_type.lower(), raw_type)
        val = item["value"] if "value" in item else item.get("display_value")
        if tag in {"INTEGER", "Counter32", "Gauge32", "TimeTicks", "Counter64"}:
            if val is None:
                raise ValueError(f"missing numeric value for {oid} ({tag})")
            val = int(str(val).strip())
        elif tag == "OCTET STRING":
            if isinstance(item.get("hex"), str):
                val = item["hex"].lower()
            elif isinstance(val, str):
                raw_hex = item.get("raw_hex")
                if isinstance(raw_hex, str):
                    val = raw_hex.lower()
                elif val.startswith(("0x", "0X")):
                    val = val[2:].replace(":", "").replace(" ", "").lower()
                else:
                    val = val.encode("utf-8").hex()
            elif isinstance(val, list):
                val = bytes(val).hex()
        elif tag == "OID":
            if val is None:
                raise ValueError(f"missing OID value for {oid}")
            val = str(val).lstrip(".")
        elif tag == "IpAddress":
            if val is None:
                raise ValueError(f"missing IpAddress value for {oid}")
            val = str(val)
        rows.append([oid, tag, val])
    return rows


def _build_argv(binary: str, profile: str, ctx: dict) -> list[str]:
    host = _guard_arg(ctx["host"], "host")
    port = str(int(ctx["port"]))
    if profile == V3_USM_GET:
        username = _guard_arg(ctx["username"], "username")
        auth_proto = str(ctx.get("auth_protocol", "none")).lower()
        if auth_proto not in {"none", "sha1", "sha256"}:
            raise ValueError(f"unsupported SNMPv3 auth_protocol: {auth_proto!r}")
        common_flags = [
            "--host", host,
            "--port", port,
            "--snmp-version", "3",
            "--username", username,
            "--auth-protocol", auth_proto,
            "--timeout", "1",
            "--retries", "0",
            "--numeric",
            "--json",
        ]
        if auth_proto != "none":
            common_flags.extend(["--auth-key", _guard_arg(ctx["auth_password"], "auth_password")])
    else:
        ver = "1" if profile == V1_GET_INT else "2c"
        community = _guard_arg(ctx.get("community", "public"), "community")
        common_flags = [
            "--host", host,
            "--port", port,
            "--snmp-version", ver,
            "--community", community,
            "--timeout", "1",
            "--retries", "0",
            "--numeric",
            "--json",
        ]
    if profile == V2C_WALK_GETNEXT:
        root = _guard_arg(ctx.get("root_oid") or ctx["oids"][0], "root_oid")
        return [binary, "walk", *common_flags, "--", root]
    if profile == V2C_WALK_BULK200:
        root = _guard_arg(ctx.get("root_oid") or ctx["oids"][0], "root_oid")
        max_rep = str(int(ctx.get("max_repetitions", 25)))
        return [binary, "bulkwalk", *common_flags, "--max-repetitions", max_rep, "--", root]
    oids = [_guard_arg(o, "oid") for o in ctx["oids"]]
    return [binary, "get", *common_flags, "--", *oids]


def serve(tool: str, req: dict, which=shutil.which, runner=common.run_process) -> dict:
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

    if tool not in TOOLS:
        return reply("error", f"unknown tsnmp CLI tool: {tool!r}")
    if not isinstance(req, dict) or type(req.get("protocol")) is not int or req["protocol"] != 1:
        return reply("error", "unsupported protocol or operation")
    if req.get("op") not in {"probe", "run"}:
        return reply("error", "unsupported protocol or operation")

    profile_obj = req.get("profile")
    profile = profile_obj.get("id", "") if isinstance(profile_obj, dict) else ""
    if profile not in SUPPORTED_PROFILES:
        return reply("unsupported", f"profile {profile} not supported by {tool}")

    binary = _resolve_binary(tool, which=which)
    if not binary:
        return reply("unavailable", f"{tool} binary not found")

    ver = _detect_version(binary, runner=runner)
    ident.update(name=tool, version=ver, origin=str(Path(binary).resolve()))
    if req["op"] == "probe":
        return reply("ok")

    ctx = req.get("context", {})
    if ctx.get("host") != "127.0.0.1" or type(ctx.get("port")) is not int or not 1 <= ctx["port"] <= 65535:
        return reply("error", "expected numeric IPv4 loopback context")
    timing_scope = ctx.get("timing_scope", "startup-inclusive")
    if timing_scope not in {"startup-inclusive", "steady-state"}:
        return reply("error", f"unsupported timing_scope: {timing_scope!r}")
    try:
        argv = _build_argv(binary, profile, ctx)
        if timing_scope == "steady-state":
            warmup = ctx.get("warmup_ops", 0)
            measure = ctx.get("measure_ops", ctx.get("count", 1))
            if type(warmup) is not int or warmup < 0:
                return reply("error", "warmup_ops must be a non-negative integer")
            if type(measure) is not int or measure < 1:
                return reply("error", "measure_ops must be a positive integer")
            for _ in range(warmup):
                wcode, _, werr = runner(argv, b"", extra_env={"MIBDIRS": ""})
                if wcode != 0:
                    return reply("error", f"{tool} exited {wcode}: {werr.decode('utf-8', errors='replace').strip()}")
            replies = []
            per_op_ns = []
            t_start = time.perf_counter_ns()
            for _ in range(measure):
                t0 = time.perf_counter_ns()
                code, stdout, stderr = runner(argv, b"", extra_env={"MIBDIRS": ""})
                dt = max(1, time.perf_counter_ns() - t0)
                if code != 0:
                    return reply("error", f"{tool} exited {code}: {stderr.decode('utf-8', errors='replace').strip()}")
                per_op_ns.append(dt)
                replies.append(_normalize_varbinds(stdout))
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure,
                "per_op_ns": per_op_ns,
            }
            return reply("ok", timing=timing, replies=replies)

        count = int(ctx.get("count", 1))
        replies = []
        for _ in range(count):
            code, stdout, stderr = runner(argv, b"", extra_env={"MIBDIRS": ""})
            if code != 0:
                return reply("error", f"{tool} exited {code}: {stderr.decode('utf-8', errors='replace').strip()}")
            replies.append(_normalize_varbinds(stdout))
        return reply("ok", replies=replies)
    except (ValueError, OSError, TypeError, KeyError) as exc:
        return reply("error", f"{type(exc).__name__}: {exc}")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    tool_arg = args[0] if args else ""
    if "--version-json" in args[1:]:
        binary = _resolve_binary(tool_arg)
        if not binary:
            print(json.dumps({"error": f"{tool_arg} not found"}))
            return 1
        print(json.dumps({"name": tool_arg, "version": _detect_version(binary)}))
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
