"""Modular protocol-1 runner for Python SNMP adapters (pure stdlib at import time)."""
import asyncio
import importlib
import importlib.metadata
import json
import sys

V2C_GET_INT = "snmp.v2c.get.integer"
V2C_GET_MIXED = "snmp.v2c.get.mixed"
V2C_GET_MIXED_VALUES = "snmp.v2c.get.mixed-values"
V2C_GET_BATCH20 = "snmp.v2c.get.batch20"
V2C_GET_CONCURRENT32 = "snmp.v2c.get.concurrent32"
V1_GET_INT = "snmp.v1.get.integer"

FLAVORS = {
    "trishul_snmp": (
        "trishul-snmp",
        "trishul_snmp",
        {V2C_GET_INT, V2C_GET_MIXED, V2C_GET_BATCH20, V2C_GET_CONCURRENT32},
    ),
    "trishul_snmp_rust_py": (
        "trishul-snmp-rust",
        "trishul_snmp_rust.trishul_snmp_rust",
        {V2C_GET_INT, V2C_GET_MIXED_VALUES, V2C_GET_BATCH20},
    ),
    "pysnmp_v3arch": (
        "pysnmp",
        "pysnmp",
        {V2C_GET_INT, V2C_GET_MIXED, V2C_GET_BATCH20, V2C_GET_CONCURRENT32, V1_GET_INT},
    ),
    "pysnmp_v1arch": (
        "pysnmp",
        "pysnmp",
        {V2C_GET_INT, V2C_GET_MIXED, V2C_GET_BATCH20, V2C_GET_CONCURRENT32, V1_GET_INT},
    ),
    "puresnmp": (
        "puresnmp",
        "puresnmp",
        {V2C_GET_INT, V2C_GET_MIXED_VALUES, V2C_GET_BATCH20, V2C_GET_CONCURRENT32},
    ),
}


def _oid_tuple(oid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in oid.strip(".").split("."))


def _encode_trishul_varbinds(varbinds, IntegerValue, OctetStringValue):
    rows = []
    for vb in varbinds:
        v = vb.value
        if type(v) is IntegerValue:
            tag, decoded = "INTEGER", v.value
        elif type(v) is OctetStringValue:
            tag, decoded = "OCTET STRING", v.value.hex()
        else:
            raise ValueError(f"unsupported value type: {type(v).__name__}")
        rows.append([".".join(map(str, vb.oid)), tag, decoded])
    return rows


def _encode_pysnmp_varbinds(result, Integer32, OctetString):
    rows = []
    for oid, value in result:
        if value.tagSet == Integer32.tagSet:
            tag, decoded = "INTEGER", int(value)
        elif value.tagSet == OctetString.tagSet:
            tag, decoded = "OCTET STRING", value.asOctets().hex()
        else:
            raise ValueError(f"unsupported value type: {type(value).__name__}")
        rows.append([".".join(map(str, oid)), tag, decoded])
    return rows


async def _run_trishul_snmp(profile: str, c: dict) -> list:
    from trishul_snmp import V2cManager, IntegerValue, OctetStringValue
    m = V2cManager(host=c["host"], port=c["port"], community=c.get("community", "public"),
                   retries=0, timeout=1)
    replies = []
    await m.open()
    try:
        oids = [_oid_tuple(s) for s in c["oids"]]
        count = c.get("count", 1)
        if profile == V2C_GET_CONCURRENT32:
            results = await asyncio.gather(*[m.get(*oids) for _ in range(count)])
        else:
            results = [await m.get(*oids) for _ in range(count)]
        for res in results:
            if int(res.error_status) or int(res.error_index):
                raise ValueError("SNMP status/index")
            replies.append(_encode_trishul_varbinds(res.varbinds, IntegerValue, OctetStringValue))
    finally:
        await m.close()
    return replies


def _run_trishul_rust_py(profile: str, c: dict) -> list:
    from trishul_snmp_rust import V2cClient
    client = V2cClient(c["host"], port=c["port"], community=c.get("community", "public"),
                       retries=0, timeout=1)
    replies = []
    try:
        for _ in range(c.get("count", 1)):
            bindings = ([client.get(c["oids"][0])] if len(c["oids"]) == 1
                        else client.get_many(c["oids"]))
            rows = []
            for oid, val in bindings:
                if type(val) is int:
                    tag, decoded = "python-int", val
                elif type(val) is bytes:
                    tag, decoded = "python-bytes", val.hex()
                else:
                    raise ValueError(f"unsupported primitive: {type(val).__name__}")
                rows.append([oid.strip("."), tag, decoded])
            replies.append(rows)
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            close()
    return replies


async def _run_pysnmp_v3arch(profile: str, c: dict) -> list:
    import pysnmp.hlapi.v3arch.asyncio as api
    from pysnmp.proto.rfc1902 import Integer32, OctetString
    engine = api.SnmpEngine()
    try:
        mp = 0 if profile == V1_GET_INT else 1
        auth = api.CommunityData(c.get("community", "public"), mpModel=mp)
        transport = await api.UdpTransportTarget.create((c["host"], c["port"]), timeout=1, retries=0)
        objs = [api.ObjectType(api.ObjectIdentity(oid)) for oid in c["oids"]]
        count = c.get("count", 1)
        if profile == V2C_GET_CONCURRENT32:
            raw_results = await asyncio.gather(*[
                api.get_cmd(engine, auth, transport, api.ContextData(), *objs, lookupMib=False)
                for _ in range(count)
            ])
        else:
            raw_results = [
                await api.get_cmd(engine, auth, transport, api.ContextData(), *objs, lookupMib=False)
                for _ in range(count)
            ]
        replies = []
        for indication, status, index, result in raw_results:
            if indication is not None or int(status) or int(index):
                raise ValueError("SNMP indication/status/index")
            replies.append(_encode_pysnmp_varbinds(result, Integer32, OctetString))
        return replies
    finally:
        engine.close_dispatcher()


async def _run_pysnmp_v1arch(profile: str, c: dict) -> list:
    import pysnmp.hlapi.v1arch.asyncio as api
    from pysnmp.proto.rfc1902 import Integer32, Null, OctetString
    dispatcher = api.SnmpDispatcher()
    try:
        mp = 0 if profile == V1_GET_INT else 1
        auth = api.CommunityData(c.get("community", "public"), mpModel=mp)
        transport = await api.UdpTransportTarget.create((c["host"], c["port"]), timeout=1, retries=0)
        binds = [(_oid_tuple(s), Null("")) for s in c["oids"]]
        count = c.get("count", 1)
        if profile == V2C_GET_CONCURRENT32:
            raw_results = await asyncio.gather(*[
                api.get_cmd(dispatcher, auth, transport, *binds, lookupMib=False)
                for _ in range(count)
            ])
        else:
            raw_results = [
                await api.get_cmd(dispatcher, auth, transport, *binds, lookupMib=False)
                for _ in range(count)
            ]
        replies = []
        for indication, status, index, result in raw_results:
            if indication is not None or int(status) or int(index):
                raise ValueError("SNMP indication/status/index")
            replies.append(_encode_pysnmp_varbinds(result, Integer32, OctetString))
        return replies
    finally:
        dispatcher.close()


async def _run_puresnmp(profile: str, c: dict) -> list:
    from puresnmp import Client, PyWrapper, V2C
    client = PyWrapper(Client(c["host"], V2C(c.get("community", "public")), port=c["port"]))
    count = c.get("count", 1)
    if profile == V2C_GET_CONCURRENT32:
        batches = await asyncio.gather(*[client.multiget(c["oids"]) for _ in range(count)])
    else:
        batches = [await client.multiget(c["oids"]) for _ in range(count)]
    replies = []
    for values in batches:
        if len(values) != len(c["oids"]):
            raise ValueError(f"puresnmp reply length mismatch: {len(values)} != {len(c['oids'])}")
        rows = []
        for oid, val in zip(c["oids"], values, strict=True):
            if type(val) is int:
                tag, decoded = "python-int", val
            elif isinstance(val, (bytes, bytearray)):
                tag, decoded = "python-bytes", bytes(val).hex()
            else:
                raise ValueError(f"unsupported primitive: {type(val).__name__}")
            rows.append([oid.strip("."), tag, decoded])
        replies.append(rows)
    return replies


RUNNERS = {
    "trishul_snmp": lambda p, c: asyncio.run(_run_trishul_snmp(p, c)),
    "trishul_snmp_rust_py": _run_trishul_rust_py,
    "pysnmp_v3arch": lambda p, c: asyncio.run(_run_pysnmp_v3arch(p, c)),
    "pysnmp_v1arch": lambda p, c: asyncio.run(_run_pysnmp_v1arch(p, c)),
    "puresnmp": lambda p, c: asyncio.run(_run_puresnmp(p, c)),
}


def serve(flavor: str, req: dict) -> dict:
    ident = {}

    def reply(status: str, reason: str = "", **observed) -> dict:
        return {"protocol": 1, "status": status, "reason": reason,
                "identity": ident, "observed": observed}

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
        replies = RUNNERS[flavor](profile, req["context"])
        return reply("ok", replies=replies)
    except Exception as exc:
        return reply("error", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    flavor_arg = sys.argv[1] if len(sys.argv) > 1 else ""
    payload = json.load(sys.stdin)
    print(json.dumps(serve(flavor_arg, payload)))
