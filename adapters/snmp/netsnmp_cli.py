"""Pure-stdlib protocol-1 wrapper around Net-SNMP CLI tools."""
from pathlib import Path
import json
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import common

CAPS = {
    "snmp.v2c.get.integer": ("snmpget", "2c"),
    "snmp.v2c.get.mixed": ("snmpget", "2c"),
    "snmp.v2c.get.batch20": ("snmpget", "2c"),
    "snmp.v2c.walk.bulk200": ("snmpbulkwalk", "2c"),
    "snmp.v1.get.integer": ("snmpget", "1"),
    "snmp.v2c.set.readback": ("snmpset", "2c"),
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
            return "Hex-STRING", "".join(val.split()).lower()
        return "Hex-STRING", val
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
        if not stripped:
            continue
        match = _LINE_RE.match(stripped)
        if not match:
            raise ValueError(f"unparseable Net-SNMP output line: {stripped!r}")
        oid, raw_tag, raw_val = match.groups()
        tag, decoded = _parse_typed_value(raw_tag, raw_val)
        rows.append([oid, tag, decoded])
    return rows


def _base_flags(version: str, context: dict) -> list[str]:
    timeout = str(context.get("timeout", 1))
    return [
        f"-v{version}",
        "-c",
        str(context["community"]),
        "-m",
        "",
        "-On",
        "-r",
        "0",
        "-t",
        timeout,
    ]


_NETSNMP_VERSION_RE = re.compile(r"NET-SNMP version:\s*(?P<version>[0-9][0-9A-Za-z._-]*)")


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
    try:
        code, stdout, stderr = runner([tool_path, "-V"], timeout=10, extra_env={"MIBDIRS": ""})
    except (ValueError, OSError):
        return "unknown"
    text = (stderr + b"\n" + stdout).decode("utf-8", errors="replace")
    m = _NETSNMP_VERSION_RE.search(text)
    if m:
        return m.group("version")
    return "unknown" if code != 0 else "unknown"


def _response(status: str, reason: str = "", identity: dict | None = None, **obs) -> dict:
    return {
        "protocol": 1,
        "status": status,
        "reason": reason,
        "identity": identity or {},
        "observed": obs,
    }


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
    try:
        argv = _build_argv(tool_path, profile_id, version, c)
    except (ValueError, KeyError, TypeError) as exc:
        return _response("error", f"{type(exc).__name__}: {exc}", identity=ident)
    replies = []
    for _ in range(count):
        try:
            code, stdout, stderr = runner(
                argv,
                timeout=c.get("proc_timeout", 25),
                extra_env={"MIBDIRS": ""},
            )
            if code != 0:
                err = stderr.decode("utf-8", errors="replace").strip()
                return _response("error", f"{tool_name} exited {code}: {err}", identity=ident)
            replies.append(parse_output(stdout.decode("utf-8")))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return _response("error", f"{type(exc).__name__}: {exc}", identity=ident)
    return _response("ok", identity=ident, replies=replies)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--version-json" in args:
        tool_name = next((a for a in args if a != "--version-json"), "snmpget")
        tool_path = shutil.which(tool_name)
        if not tool_path:
            sys.stdout.write(json.dumps({"error": f"{tool_name} not found on PATH"}) + "\n")
            return 1
        sys.stdout.write(
            json.dumps({"name": tool_name, "version": _detect_version(tool_path)},
                       sort_keys=True, separators=(",", ":")) + "\n"
        )
        return 0
    try:
        req = json.load(sys.stdin)
        sys.stdout.write(json.dumps(serve(req), sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except Exception as exc:
        sys.stdout.write(
            json.dumps(_response("error", f"{type(exc).__name__}: {exc}"),
                       sort_keys=True, separators=(",", ":")) + "\n"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
