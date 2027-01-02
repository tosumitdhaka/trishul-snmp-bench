"""Pure-stdlib protocol-1 wrapper around Net-SNMP CLI tools."""
import json
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import common

CAPS = {
    "snmp.v1.get.integer": ("snmpget", "1"),
    "snmp.v2c.get.integer": ("snmpget", "2c"),
    "snmp.v2c.get.mixed": ("snmpget", "2c"),
    "snmp.v2c.get.mixed-typed": ("snmpget", "2c"),
    "snmp.v2c.get.batch20": ("snmpget", "2c"),
    "snmp.v2c.walk.getnext": ("snmpwalk", "2c"),
    "snmp.v2c.walk.bulk200": ("snmpbulkwalk", "2c"),
    "snmp.v2c.set.readback": ("snmpset", "2c"),
    "snmp.v3.usm.get": ("snmpget", "3"),
}
_LINE_RE = re.compile(r"^\.?([0-9]+(?:\.[0-9]+)*)\s*=\s*([A-Za-z0-9\- ]+?):\s*(.*)$")
_INT_RE = re.compile(r"^-?\d+$")
_TIMETICKS_RE = re.compile(r"^\((\d+)\)")
_QUOTED_RE = re.compile(r'^"(.*)"$')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2})*$")


def _parse_typed_value(type_tag: str, raw: str):
    tag = type_tag.strip()
    val = raw.strip()
    if tag in {"INTEGER", "Counter32", "Gauge32", "Counter64", "Unsigned32"}:
        if _INT_RE.fullmatch(val):
            return tag, int(val)
        raise ValueError(f"invalid {tag} value: {val!r}")
    if tag == "Timeticks":
        m = _TIMETICKS_RE.match(val)
        if m:
            return "TimeTicks", int(m.group(1))
        if _INT_RE.fullmatch(val):
            return "TimeTicks", int(val)
        raise ValueError(f"invalid Timeticks value: {val!r}")
    if tag == "TimeTicks":
        m = _TIMETICKS_RE.match(val)
        return "TimeTicks", int(m.group(1) if m else val)
    if tag == "STRING":
        m = _QUOTED_RE.fullmatch(val)
        return "STRING", m.group(1) if m else val
    if tag == "Hex-STRING":
        if _HEX_RE.fullmatch(val):
            return "OCTET STRING", "".join(val.split()).lower()
        return "OCTET STRING", val
    if tag == "IpAddress":
        return "IpAddress", val
    if tag == "OID":
        return "OID", val.lstrip(".")
    return tag, val


def parse_output(text: str) -> list[list]:
    """Parse numeric Net-SNMP 'OID = TYPE: VALUE' lines deterministically."""
    rows = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or "No more variables left in this MIB View" in stripped:
            continue
        match = _LINE_RE.match(stripped)
        if not match:
            raise ValueError(f"unparseable Net-SNMP output line: {stripped!r}")
        oid, raw_tag, raw_val = match.groups()
        tag, decoded = _parse_typed_value(raw_tag, raw_val)
        rows.append([oid, tag, decoded])
    return rows


def _base_flags(version: str, context: dict) -> list[str]:
    raw_timeout = context.get("timeout", 1)
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)) or raw_timeout <= 0:
        raise ValueError(f"invalid timeout: {raw_timeout!r}")
    timeout = str(raw_timeout)
    if version == "3":
        sec_level = _guard_arg(context.get("security_level", "authNoPriv"), "security_level")
        username = _guard_arg(context["username"], "username")
        flags = ["-v3", "-l", sec_level, "-u", username]
        if sec_level != "noAuthNoPriv":
            proto_map = {"sha1": "SHA", "sha256": "SHA-256"}
            proto = context.get("auth_protocol", "sha256").lower()
            if proto not in proto_map:
                raise ValueError(f"unsupported SNMPv3 auth_protocol: {proto!r}")
            flags.extend(["-a", proto_map[proto], "-A", _guard_arg(context["auth_password"], "auth_password")])
        flags.extend(["-m", "", "-On", "-r", "0", "-t", timeout])
        return flags
    return [
        f"-v{version}",
        "-c",
        _guard_arg(context["community"], "community"),
        "-m",
        "",
        "-On",
        "-r",
        "0",
        "-t",
        timeout,
    ]


_NETSNMP_VERSION_PATTERN = r"NET-SNMP version:\s*(?P<version>[0-9][0-9A-Za-z._-]*)"
_NETSNMP_VERSION_RE = re.compile(_NETSNMP_VERSION_PATTERN)


def _guard_arg(value: str, label: str) -> str:
    text = str(value)
    if not text or text.startswith("-"):
        raise ValueError(f"unsafe {label}: must not be empty or start with '-'")
    return text


def _build_argv(tool_path: str, profile_id: str, version: str, context: dict) -> list[str]:
    target = _guard_arg(f"{context['host']}:{context['port']}", "target")
    flags = _base_flags(version, context)
    if profile_id == "snmp.v2c.set.readback":
        assignments = [_guard_arg(a, "assignment") for a in context["assignments"]]
        return [tool_path, *flags, "--", target, *assignments]
    oids = [_guard_arg(o, "oid") for o in context["oids"]]
    return [tool_path, *flags, "--", target, *oids]


def _detect_version(tool_path: str, runner=common.run_process) -> str:
    if runner is common.run_process:
        try:
            return common.detect_cli_version([tool_path, "-V"], _NETSNMP_VERSION_PATTERN, timeout=10)
        except (ValueError, OSError):
            return "unknown"
    try:
        code, stdout, stderr = runner([tool_path, "-V"], timeout=10, extra_env={"MIBDIRS": ""})
    except (ValueError, OSError):
        return "unknown"
    if code != 0:
        return "unknown"
    text = (stderr + b"\n" + stdout).decode("utf-8", errors="replace")
    m = _NETSNMP_VERSION_RE.search(text)
    if m:
        return m.group("version")
    return "unknown"


def _response(
    status: str,
    reason: str = "",
    identity: dict | None = None,
    timing: dict | None = None,
    **obs,
) -> dict:
    res = {
        "protocol": 1,
        "status": status,
        "reason": reason,
        "identity": identity or {},
        "observed": obs,
    }
    if timing is not None:
        res["timing"] = timing
    return res


def serve(
    req: dict,
    which=shutil.which,
    runner=common.run_process,
    version_runner=None,
) -> dict:
    if not isinstance(req, dict) or req.get("protocol") != 1 or req.get("op") not in {"probe", "run"}:
        return _response("error", "unsupported protocol or operation")
    try:
        profile_id = req["profile"]["id"]
    except (KeyError, TypeError):
        return _response("error", "missing profile id")
    if profile_id not in CAPS:
        return _response("unsupported", "profile not implemented by netsnmp-cli")
    tool_name, version = CAPS[profile_id]
    tool_path = which(tool_name)
    if not tool_path:
        return _response("unavailable", f"{tool_name} not found on PATH")
    vrunner = version_runner if version_runner is not None else (
        runner if runner is common.run_process else None
    )
    tool_version = _detect_version(tool_path, vrunner) if vrunner is not None else "unknown"
    ident = {"name": tool_name, "version": tool_version, "origin": tool_path}
    if req["op"] == "probe":
        return _response("ok", identity=ident)
    c = req.get("context", {})
    if c.get("host") != "127.0.0.1" or type(c.get("port")) is not int or not 1 <= c["port"] <= 65535:
        return _response("error", "expected numeric IPv4 loopback context", identity=ident)
    count = c.get("count", 1)
    if type(count) is not int or count < 1:
        return _response("error", "invalid count", identity=ident)
    scope = c.get("timing_scope", "startup-inclusive")
    if scope not in {"startup-inclusive", "steady-state"}:
        return _response("error", f"unsupported timing_scope: {scope!r}", identity=ident)
    steady = scope == "steady-state"
    warmup = c.get("warmup_ops", 0) if steady else 0
    measure = c.get("measure_ops", count) if steady else count
    if type(warmup) is not int or warmup < 0:
        return _response("error", "invalid warmup_ops", identity=ident)
    if type(measure) is not int or measure < 1:
        return _response("error", "invalid measure_ops", identity=ident)
    try:
        argv = _build_argv(tool_path, profile_id, version, c)
    except (ValueError, KeyError, TypeError) as exc:
        return _response("error", f"{type(exc).__name__}: {exc}", identity=ident)

    proc_timeout = c.get("proc_timeout", 25)
    for _ in range(warmup):
        try:
            code, _stdout, stderr = runner(argv, timeout=proc_timeout, extra_env={"MIBDIRS": ""})
            if code != 0:
                err = stderr.decode("utf-8", errors="replace").strip()
                return _response("error", f"{tool_name} exited {code}: {err}", identity=ident)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return _response("error", f"{type(exc).__name__}: {exc}", identity=ident)

    replies = []
    per_op_ns = []
    t_start = time.perf_counter_ns()
    for _ in range(measure):
        try:
            t0 = time.perf_counter_ns()
            code, stdout, stderr = runner(
                argv,
                timeout=proc_timeout,
                extra_env={"MIBDIRS": ""},
            )
            dt = max(1, time.perf_counter_ns() - t0)
            if code != 0:
                err = stderr.decode("utf-8", errors="replace").strip()
                return _response("error", f"{tool_name} exited {code}: {err}", identity=ident)
            replies.append(parse_output(stdout.decode("utf-8")))
            per_op_ns.append(dt)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return _response("error", f"{type(exc).__name__}: {exc}", identity=ident)
    timing = None
    if steady:
        elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
        timing = {
            "scope": "steady-state",
            "elapsed_ns": elapsed_ns,
            "ops": measure,
            "per_op_ns": per_op_ns,
        }
    return _response("ok", identity=ident, timing=timing, replies=replies)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--version-json" in args:
        tool_name = next((a for a in args if a != "--version-json"), "snmpget")
        tool_path = shutil.which(tool_name)
        if not tool_path:
            sys.stdout.write(json.dumps({"error": f"{tool_name} not found on PATH"}) + "\n")
            return 1
        sys.stdout.write(
            json.dumps(
                {"name": tool_name, "version": _detect_version(tool_path)},
                sort_keys=True,
                separators=(",", ":"),
            ) + "\n"
        )
        return 0
    try:
        req = json.load(sys.stdin)
        sys.stdout.write(json.dumps(serve(req), sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except Exception as exc:  # noqa: BLE001 - protocol-1 boundary returns JSON error
        sys.stdout.write(
            json.dumps(
                _response("error", f"{type(exc).__name__}: {exc}"),
                sort_keys=True,
                separators=(",", ":"),
            ) + "\n"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
