"""Modular protocol-1 runner for Python SNMP adapters (pure stdlib at import time)."""
import asyncio
import importlib
import importlib.metadata
import json
import sys
import time

V2C_GET_INT = "snmp.v2c.get.integer"
V2C_GET_MIXED = "snmp.v2c.get.mixed"
V2C_GET_MIXED_TYPED = "snmp.v2c.get.mixed-typed"
V2C_GET_MIXED_VALUES = "snmp.v2c.get.mixed-values"
V2C_GET_BATCH20 = "snmp.v2c.get.batch20"
V2C_GET_CONCURRENT32 = "snmp.v2c.get.concurrent32"
V1_GET_INT = "snmp.v1.get.integer"

FLAVORS = {
    "trishul_snmp": (
        "trishul-snmp",
        "trishul_snmp",
        {
            V2C_GET_INT,
            V2C_GET_MIXED,
            V2C_GET_MIXED_TYPED,
            V2C_GET_MIXED_VALUES,
            V2C_GET_BATCH20,
            V2C_GET_CONCURRENT32,
        },
    ),
    "trishul_snmp_rust_py": (
        "trishul-snmp-rust",
        "trishul_snmp_rust.trishul_snmp_rust",
        {V2C_GET_INT, V2C_GET_MIXED_VALUES, V2C_GET_BATCH20},
    ),
    "pysnmp_v3arch": (
        "pysnmp",
        "pysnmp",
        {
            V1_GET_INT,
            V2C_GET_INT,
            V2C_GET_MIXED,
            V2C_GET_MIXED_TYPED,
            V2C_GET_MIXED_VALUES,
            V2C_GET_BATCH20,
            V2C_GET_CONCURRENT32,
        },
    ),
    "pysnmp_v1arch": (
        "pysnmp",
        "pysnmp",
        {
            V1_GET_INT,
            V2C_GET_INT,
            V2C_GET_MIXED,
            V2C_GET_MIXED_TYPED,
            V2C_GET_MIXED_VALUES,
            V2C_GET_BATCH20,
            V2C_GET_CONCURRENT32,
        },
    ),
    "puresnmp": (
        "puresnmp",
        "puresnmp",
        {V2C_GET_INT, V2C_GET_MIXED_VALUES, V2C_GET_BATCH20, V2C_GET_CONCURRENT32},
    ),
}


def _oid_tuple(oid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in oid.strip(".").split("."))


def _timing_params(c: dict) -> tuple[bool, int, int]:
    scope = c.get("timing_scope", "startup-inclusive")
    if scope == "steady-state":
        warmup = c.get("warmup_ops", 0)
        measure = c.get("measure_ops", c.get("count", 1))
        if type(warmup) is not int or warmup < 0:
            raise ValueError("warmup_ops must be a non-negative integer")
        if type(measure) is not int or measure < 1:
            raise ValueError("measure_ops must be a positive integer")
        return True, warmup, measure
    if scope != "startup-inclusive":
        raise ValueError(f"unsupported timing_scope: {scope!r}")
    return False, 0, c.get("count", 1)


def _encode_trishul_varbinds(varbinds, IntegerValue, OctetStringValue):
    rows = []
    for vb in varbinds:
        v = vb.value
        cls = type(v).__name__
        if type(v) is IntegerValue or cls == "IntegerValue":
            tag, decoded = "INTEGER", v.value
        elif type(v) is OctetStringValue or cls == "OctetStringValue":
            tag, decoded = "OCTET STRING", v.value.hex()
        elif cls == "Counter32Value":
            tag, decoded = "Counter32", int(v.value)
        elif cls == "Gauge32Value":
            tag, decoded = "Gauge32", int(v.value)
        elif cls == "TimeTicksValue":
            tag, decoded = "TimeTicks", int(v.value)
        elif cls == "Counter64Value":
            tag, decoded = "Counter64", int(v.value)
        elif cls == "IpAddressValue":
            raw = v.value
            tag = "IpAddress"
            decoded = ".".join(str(b) for b in raw) if isinstance(raw, (bytes, bytearray)) else str(raw)
        elif cls == "ObjectIdentifierValue":
            raw = v.value
            tag = "OID"
            decoded = ".".join(map(str, raw)) if isinstance(raw, (tuple, list)) else str(raw).lstrip(".")
        else:
            raise ValueError(f"unsupported value type: {cls}")
        rows.append([".".join(map(str, vb.oid)), tag, decoded])
    return rows


def _encode_pysnmp_varbinds(result, Integer32, OctetString):
    rows = []
    for oid, value in result:
        cls = type(value).__name__
        if value.tagSet == Integer32.tagSet:
            tag, decoded = "INTEGER", int(value)
        elif value.tagSet == OctetString.tagSet:
            tag, decoded = "OCTET STRING", value.asOctets().hex()
        elif cls in {"Counter32", "Gauge32", "TimeTicks", "Counter64"}:
            tag, decoded = cls, int(value)
        elif cls == "IpAddress":
            tag, decoded = "IpAddress", value.prettyPrint()
        elif cls == "ObjectIdentifier":
            tag, decoded = "OID", ".".join(map(str, value))
        else:
            raise ValueError(f"unsupported value type: {cls}")
        rows.append([".".join(map(str, oid)), tag, decoded])
    return rows


async def _run_trishul_snmp(profile: str, c: dict) -> tuple[list, dict | None]:
    from trishul_snmp import IntegerValue, OctetStringValue, V2cManager

    steady, warmup, measure = _timing_params(c)
    m = V2cManager(
        host=c["host"],
        port=c["port"],
        community=c.get("community", "public"),
        retries=0,
        timeout=1,
    )
    replies = []
    timing = None
    await m.open()
    try:
        oids = [_oid_tuple(s) for s in c["oids"]]
        if steady:
            for _ in range(warmup):
                res = await m.get(*oids)
                if int(res.error_status) or int(res.error_index):
                    raise ValueError("SNMP status/index")
            per_op_ns = []
            t_start = time.perf_counter_ns()
            for _ in range(measure):
                t0 = time.perf_counter_ns()
                res = await m.get(*oids)
                dt = max(1, time.perf_counter_ns() - t0)
                per_op_ns.append(dt)
                if int(res.error_status) or int(res.error_index):
                    raise ValueError("SNMP status/index")
                replies.append(_encode_trishul_varbinds(res.varbinds, IntegerValue, OctetStringValue))
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure,
                "per_op_ns": per_op_ns,
            }
        else:
            if profile == V2C_GET_CONCURRENT32:
                results = await asyncio.gather(*[m.get(*oids) for _ in range(measure)])
            else:
                results = [await m.get(*oids) for _ in range(measure)]
            for res in results:
                if int(res.error_status) or int(res.error_index):
                    raise ValueError("SNMP status/index")
                replies.append(_encode_trishul_varbinds(res.varbinds, IntegerValue, OctetStringValue))
    finally:
        await m.close()
    return replies, timing


def _run_trishul_rust_py(profile: str, c: dict) -> tuple[list, dict | None]:
    from trishul_snmp_rust import V2cClient

    steady, warmup, measure = _timing_params(c)
    client = V2cClient(
        c["host"],
        port=c["port"],
        community=c.get("community", "public"),
        retries=0,
        timeout=1,
    )
    replies = []
    timing = None

    def _call():
        return [client.get(c["oids"][0])] if len(c["oids"]) == 1 else client.get_many(c["oids"])

    def _decode(bindings):
        rows = []
        for oid, val in bindings:
            if type(val) is int:
                tag, decoded = "python-int", val
            elif type(val) is bytes:
                tag, decoded = "python-bytes", val.hex()
            elif type(val) is str:
                tag, decoded = "python-str", val.lstrip(".")
            else:
                raise ValueError(f"unsupported primitive: {type(val).__name__}")
            rows.append([oid.strip("."), tag, decoded])
        return rows

    try:
        if steady:
            for _ in range(warmup):
                _call()
            per_op_ns = []
            t_start = time.perf_counter_ns()
            for _ in range(measure):
                t0 = time.perf_counter_ns()
                bindings = _call()
                dt = max(1, time.perf_counter_ns() - t0)
                per_op_ns.append(dt)
                replies.append(_decode(bindings))
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure,
                "per_op_ns": per_op_ns,
            }
        else:
            for _ in range(measure):
                replies.append(_decode(_call()))
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            close()
    return replies, timing


async def _run_pysnmp_v3arch(profile: str, c: dict) -> tuple[list, dict | None]:
    import pysnmp.hlapi.v3arch.asyncio as api
    from pysnmp.proto.rfc1902 import Integer32, OctetString

    steady, warmup, measure = _timing_params(c)
    engine = api.SnmpEngine()
    timing = None
    try:
        mp = 0 if profile == V1_GET_INT else 1
        auth = api.CommunityData(c.get("community", "public"), mpModel=mp)
        transport = await api.UdpTransportTarget.create((c["host"], c["port"]), timeout=1, retries=0)
        objs = [api.ObjectType(api.ObjectIdentity(oid)) for oid in c["oids"]]
        replies = []
        if steady:
            for _ in range(warmup):
                indication, status, index, _result = await api.get_cmd(
                    engine, auth, transport, api.ContextData(), *objs, lookupMib=False
                )
                if indication is not None or int(status) or int(index):
                    raise ValueError("SNMP indication/status/index")
            per_op_ns = []
            t_start = time.perf_counter_ns()
            for _ in range(measure):
                t0 = time.perf_counter_ns()
                indication, status, index, result = await api.get_cmd(
                    engine, auth, transport, api.ContextData(), *objs, lookupMib=False
                )
                dt = max(1, time.perf_counter_ns() - t0)
                per_op_ns.append(dt)
                if indication is not None or int(status) or int(index):
                    raise ValueError("SNMP indication/status/index")
                replies.append(_encode_pysnmp_varbinds(result, Integer32, OctetString))
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure,
                "per_op_ns": per_op_ns,
            }
        else:
            if profile == V2C_GET_CONCURRENT32:
                raw_results = await asyncio.gather(*[
                    api.get_cmd(engine, auth, transport, api.ContextData(), *objs, lookupMib=False)
                    for _ in range(measure)
                ])
            else:
                raw_results = [
                    await api.get_cmd(engine, auth, transport, api.ContextData(), *objs, lookupMib=False)
                    for _ in range(measure)
                ]
            for indication, status, index, result in raw_results:
                if indication is not None or int(status) or int(index):
                    raise ValueError("SNMP indication/status/index")
                replies.append(_encode_pysnmp_varbinds(result, Integer32, OctetString))
        return replies, timing
    finally:
        engine.close_dispatcher()


async def _run_pysnmp_v1arch(profile: str, c: dict) -> tuple[list, dict | None]:
    import pysnmp.hlapi.v1arch.asyncio as api
    from pysnmp.proto.rfc1902 import Integer32, Null, OctetString

    steady, warmup, measure = _timing_params(c)
    dispatcher = api.SnmpDispatcher()
    timing = None
    try:
        mp = 0 if profile == V1_GET_INT else 1
        auth = api.CommunityData(c.get("community", "public"), mpModel=mp)
        transport = await api.UdpTransportTarget.create((c["host"], c["port"]), timeout=1, retries=0)
        binds = [(_oid_tuple(s), Null("")) for s in c["oids"]]
        replies = []
        if steady:
            for _ in range(warmup):
                indication, status, index, _result = await api.get_cmd(
                    dispatcher, auth, transport, *binds, lookupMib=False
                )
                if indication is not None or int(status) or int(index):
                    raise ValueError("SNMP indication/status/index")
            per_op_ns = []
            t_start = time.perf_counter_ns()
            for _ in range(measure):
                t0 = time.perf_counter_ns()
                indication, status, index, result = await api.get_cmd(
                    dispatcher, auth, transport, *binds, lookupMib=False
                )
                dt = max(1, time.perf_counter_ns() - t0)
                per_op_ns.append(dt)
                if indication is not None or int(status) or int(index):
                    raise ValueError("SNMP indication/status/index")
                replies.append(_encode_pysnmp_varbinds(result, Integer32, OctetString))
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure,
                "per_op_ns": per_op_ns,
            }
        else:
            if profile == V2C_GET_CONCURRENT32:
                raw_results = await asyncio.gather(*[
                    api.get_cmd(dispatcher, auth, transport, *binds, lookupMib=False)
                    for _ in range(measure)
                ])
            else:
                raw_results = [
                    await api.get_cmd(dispatcher, auth, transport, *binds, lookupMib=False)
                    for _ in range(measure)
                ]
            for indication, status, index, result in raw_results:
                if indication is not None or int(status) or int(index):
                    raise ValueError("SNMP indication/status/index")
                replies.append(_encode_pysnmp_varbinds(result, Integer32, OctetString))
        return replies, timing
    finally:
        dispatcher.close()


async def _run_puresnmp(profile: str, c: dict) -> tuple[list, dict | None]:
    from puresnmp import V2C, Client, PyWrapper

    steady, warmup, measure = _timing_params(c)
    client = PyWrapper(Client(c["host"], V2C(c.get("community", "public")), port=c["port"]))
    timing = None

    def _decode(values):
        if len(values) != len(c["oids"]):
            raise ValueError(f"puresnmp reply length mismatch: {len(values)} != {len(c['oids'])}")
        rows = []
        for oid, val in zip(c["oids"], values, strict=True):
            if type(val) is int:
                tag, decoded = "python-int", val
            elif isinstance(val, (bytes, bytearray)):
                tag, decoded = "python-bytes", bytes(val).hex()
            elif type(val).__name__ == "timedelta":
                tag, decoded = "python-int", round(val.total_seconds() * 100)
            elif type(val).__name__ in {"IPv4Address", "IPv6Address"}:
                tag, decoded = "python-str", str(val)
            elif type(val) is str:
                tag, decoded = "python-str", val.lstrip(".")
            else:
                raise ValueError(f"unsupported primitive: {type(val).__name__}")
            rows.append([oid.strip("."), tag, decoded])
        return rows

    replies = []
    if steady:
        for _ in range(warmup):
            await client.multiget(c["oids"])
        per_op_ns = []
        t_start = time.perf_counter_ns()
        for _ in range(measure):
            t0 = time.perf_counter_ns()
            values = await client.multiget(c["oids"])
            dt = max(1, time.perf_counter_ns() - t0)
            per_op_ns.append(dt)
            replies.append(_decode(values))
        elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
        timing = {
            "scope": "steady-state",
            "elapsed_ns": elapsed_ns,
            "ops": measure,
            "per_op_ns": per_op_ns,
        }
    else:
        if profile == V2C_GET_CONCURRENT32:
            batches = await asyncio.gather(*[client.multiget(c["oids"]) for _ in range(measure)])
        else:
            batches = [await client.multiget(c["oids"]) for _ in range(measure)]
        for values in batches:
            replies.append(_decode(values))
    return replies, timing


RUNNERS = {
    "trishul_snmp": lambda p, c: asyncio.run(_run_trishul_snmp(p, c)),
    "trishul_snmp_rust_py": _run_trishul_rust_py,
    "pysnmp_v3arch": lambda p, c: asyncio.run(_run_pysnmp_v3arch(p, c)),
    "pysnmp_v1arch": lambda p, c: asyncio.run(_run_pysnmp_v1arch(p, c)),
    "puresnmp": lambda p, c: asyncio.run(_run_puresnmp(p, c)),
}


def serve(flavor: str, req: dict) -> dict:
    ident = {}

    def reply(status: str, reason: str = "", timing: dict | None = None, **observed) -> dict:
        res = {
            "protocol": 1,
            "status": status,
            "reason": reason,
            "identity": ident,
            "observed": observed,
        }
        if timing is not None:
            res["timing"] = timing
        return res

    if flavor not in FLAVORS:
        return reply("error", f"unknown adapter flavor: {flavor!r}")
    if not isinstance(req, dict) or type(req.get("protocol")) is not int or req["protocol"] != 1:
        return reply("error", "unsupported protocol or operation")
    if req.get("op") not in {"probe", "run"}:
        return reply("error", "unsupported protocol or operation")

    profile_obj = req.get("profile")
    if not isinstance(profile_obj, dict) or not isinstance(profile_obj.get("id"), str):
        return reply("error", "missing profile.id")
    profile = profile_obj["id"]

    dist, module, supported = FLAVORS[flavor]
    try:
        loaded = importlib.import_module(module)
        version = importlib.metadata.version(dist)
        ident.update(distribution=dist, version=version, module=module, origin=loaded.__file__)
    except (ImportError, importlib.metadata.PackageNotFoundError) as exc:
        return reply("unavailable", f"{dist} not installed: {exc}")

    if profile not in supported:
        return reply("unsupported", f"profile {profile} not supported by {flavor}")
    if req["op"] == "probe":
        return reply("ok")

    try:
        result = RUNNERS[flavor](profile, req["context"])
        if isinstance(result, tuple) and len(result) == 2:
            replies, timing = result
        else:
            replies, timing = result, None
        return reply("ok", timing=timing, replies=replies)
    except Exception as exc:  # noqa: BLE001 - protocol-1 boundary returns JSON error
        return reply("error", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    flavor_arg = sys.argv[1] if len(sys.argv) > 1 else ""
    payload = json.load(sys.stdin)
    print(json.dumps(serve(flavor_arg, payload)))
