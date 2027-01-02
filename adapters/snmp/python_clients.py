"""Modular protocol-1 runner for Python SNMP adapters (pure stdlib at import time)."""
import asyncio
import importlib
import importlib.metadata
import json
import sys
import time

V1_GET_INT = "snmp.v1.get.integer"
V2C_GET_INT = "snmp.v2c.get.integer"
V2C_GET_MIXED = "snmp.v2c.get.mixed"
V2C_GET_MIXED_TYPED = "snmp.v2c.get.mixed-typed"
V2C_GET_MIXED_VALUES = "snmp.v2c.get.mixed-values"
V2C_GET_BATCH20 = "snmp.v2c.get.batch20"
V2C_GET_CONCURRENT32 = "snmp.v2c.get.concurrent32"
V2C_WALK_GETNEXT = "snmp.v2c.walk.getnext"
V2C_WALK_BULK200 = "snmp.v2c.walk.bulk200"
V2C_SET_READBACK = "snmp.v2c.set.readback"
V1_TRAP_SEND = "snmp.v1.trap.send"
V2C_TRAP_SEND = "snmp.v2c.trap.send"
V2C_INFORM_SEND = "snmp.v2c.inform.send"
V3_USM_GET = "snmp.v3.usm.get"

FLAVORS = {
    "trishul_snmp": (
        "trishul-snmp",
        "trishul_snmp",
        {
            V1_GET_INT,
            V2C_GET_INT,
            V2C_GET_MIXED,
            V2C_GET_MIXED_TYPED,
            V2C_GET_MIXED_VALUES,
            V2C_GET_BATCH20,
            V2C_GET_CONCURRENT32,
            V2C_WALK_GETNEXT,
            V2C_WALK_BULK200,
            V2C_SET_READBACK,
            V1_TRAP_SEND,
            V2C_TRAP_SEND,
            V2C_INFORM_SEND,
            V3_USM_GET,
        },
    ),
    "trishul_snmp_rust_py": (
        "trishul-snmp-rust",
        "trishul_snmp_rust.trishul_snmp_rust",
        {
            V2C_GET_INT,
            V2C_GET_MIXED_VALUES,
            V2C_GET_BATCH20,
            V2C_GET_CONCURRENT32,
            V2C_WALK_GETNEXT,
            V2C_WALK_BULK200,
            V3_USM_GET,
        },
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
            V3_USM_GET,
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
    import trishul_snmp as t

    IntegerValue = t.IntegerValue
    OctetStringValue = t.OctetStringValue
    steady, warmup, measure = _timing_params(c)
    host = c["host"]
    port = c["port"]
    community = c.get("community", "public")

    if profile in {V1_TRAP_SEND, V2C_TRAP_SEND, V2C_INFORM_SEND}:
        notifier_cls = t.V1Notifier if profile == V1_TRAP_SEND else t.V2cNotifier
        n = notifier_cls(host=host, port=port, community=community)
        replies = []
        timing = None
        await n.open()
        try:
            async def _send_once():
                if profile == V1_TRAP_SEND:
                    await n.send_trap((1, 3, 6, 1, 4, 1, 99999), generic_trap=6, specific_trap=1)
                    return [["1.3.6.1.4.1.99999", "INTEGER", 1]]
                if profile == V2C_TRAP_SEND:
                    await n.send_trap((1, 3, 6, 1, 6, 3, 1, 1, 5, 3))
                    return [["1.3.6.1.6.3.1.1.5.3", "INTEGER", 1]]
                res = await n.send_inform((1, 3, 6, 1, 6, 3, 1, 1, 5, 3))
                if int(res.error_status) or int(res.error_index):
                    raise ValueError("SNMP inform status/index")
                return _encode_trishul_varbinds(res.varbinds, IntegerValue, OctetStringValue)

            if steady:
                for _ in range(warmup):
                    await _send_once()
                per_op_ns = []
                t_start = time.perf_counter_ns()
                for _ in range(measure):
                    t0 = time.perf_counter_ns()
                    row = await _send_once()
                    per_op_ns.append(max(1, time.perf_counter_ns() - t0))
                    replies.append(row)
                elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
                timing = {"scope": "steady-state", "elapsed_ns": elapsed_ns, "ops": measure, "per_op_ns": per_op_ns}
            else:
                for _ in range(measure):
                    replies.append(await _send_once())
        finally:
            await n.close()
        return replies, timing

    if profile == V3_USM_GET:
        proto_map = {
            "none": t.AuthProtocol.NONE,
            "sha1": t.AuthProtocol.SHA1,
            "sha256": t.AuthProtocol.SHA256,
        }
        ap = proto_map[c.get("auth_protocol", "none").lower()]
        pw = c.get("auth_password", "")
        user = t.UsmUser(
            username=c["username"],
            auth_protocol=ap,
            auth_key=pw.encode("utf-8") if ap != t.AuthProtocol.NONE else b"",
        )
        m = t.V3Manager(host=host, port=port, user=user, retries=0, timeout=1.0)
    else:
        mgr_cls = t.V1Manager if profile == V1_GET_INT else t.V2cManager
        m = mgr_cls(host=host, port=port, community=community, retries=0, timeout=1)
    replies = []
    timing = None
    await m.open()
    try:
        async def _op_once():
            if profile == V2C_WALK_GETNEXT:
                root = _oid_tuple(c.get("root_oid") or c["oids"][0])
                vbs = await m.walk(root, bulk=False)
                return _encode_trishul_varbinds(vbs, IntegerValue, OctetStringValue)
            if profile == V2C_WALK_BULK200:
                root = _oid_tuple(c.get("root_oid") or c["oids"][0])
                vbs = await m.bulkwalk(root, max_repetitions=int(c.get("max_repetitions", 25)))
                return _encode_trishul_varbinds(vbs, IntegerValue, OctetStringValue)
            if profile == V2C_SET_READBACK:
                raw_assign = c.get("assignments") or [c["oids"][0], "i", "42"]
                triples = (
                    [raw_assign[i : i + 3] for i in range(0, len(raw_assign), 3)]
                    if raw_assign and isinstance(raw_assign[0], str)
                    else raw_assign
                )
                vbs_in = []
                for oid_s, vtype, val in triples:
                    vt = str(vtype).lower()
                    if vt in {"i", "integer"}:
                        vbs_in.append((_oid_tuple(oid_s), IntegerValue(int(val))))
                    else:
                        raw = bytes.fromhex(val) if vt == "x" else str(val).encode("utf-8")
                        vbs_in.append((_oid_tuple(oid_s), OctetStringValue(raw)))
                res = await m.set(*vbs_in)
                if int(res.error_status) or int(res.error_index):
                    raise ValueError("SNMP SET status/index")
                readback = await m.get(*[oid for oid, _ in vbs_in])
                if int(readback.error_status) or int(readback.error_index):
                    raise ValueError("SNMP SET readback GET status/index")
                return _encode_trishul_varbinds(readback.varbinds, IntegerValue, OctetStringValue)
            oids = [_oid_tuple(s) for s in c["oids"]]
            res = await m.get(*oids)
            if int(res.error_status) or int(res.error_index):
                raise ValueError("SNMP status/index")
            return _encode_trishul_varbinds(res.varbinds, IntegerValue, OctetStringValue)

        if steady:
            if profile == V2C_GET_CONCURRENT32:
                concurrency = int(c.get("concurrency", 32))
                for _ in range(warmup):
                    await asyncio.gather(*[_op_once() for _ in range(concurrency)])
                per_op_ns = []
                t_start = time.perf_counter_ns()
                for _ in range(measure):
                    t0 = time.perf_counter_ns()
                    batch_rows = list(await asyncio.gather(*[_op_once() for _ in range(concurrency)]))
                    per_op_ns.append(max(1, time.perf_counter_ns() - t0))
                    replies.extend(batch_rows)
            else:
                for _ in range(warmup):
                    await _op_once()
                per_op_ns = []
                t_start = time.perf_counter_ns()
                for _ in range(measure):
                    t0 = time.perf_counter_ns()
                    row = await _op_once()
                    per_op_ns.append(max(1, time.perf_counter_ns() - t0))
                    replies.append(row)
            elapsed_ns = max(sum(per_op_ns), time.perf_counter_ns() - t_start, 1)
            timing = {
                "scope": "steady-state",
                "elapsed_ns": elapsed_ns,
                "ops": measure,
                "per_op_ns": per_op_ns,
            }
        else:
            if profile == V2C_GET_CONCURRENT32:
                replies = list(await asyncio.gather(*[_op_once() for _ in range(measure)]))
            else:
                replies = [await _op_once() for _ in range(measure)]
    finally:
        await m.close()
    return replies, timing


def _run_trishul_rust_py(profile: str, c: dict) -> tuple[list, dict | None]:
    steady, warmup, measure = _timing_params(c)
    if profile == V3_USM_GET:
        from trishul_snmp_rust import V3Client
        auth_proto = c.get("auth_protocol", "none").lower()
        auth_key = c.get("auth_password") if auth_proto != "none" else None
        client = V3Client(
            c["host"],
            port=c["port"],
            username=c["username"],
            auth_protocol=auth_proto,
            auth_key=auth_key,
            priv_protocol="none",
            priv_key=None,
            timeout=1.0,
            retries=0,
        )
    else:
        from trishul_snmp_rust import V2cClient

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
        if profile == V2C_WALK_GETNEXT:
            return client.walk(c.get("root_oid") or c["oids"][0])
        if profile == V2C_WALK_BULK200:
            return client.bulkwalk(
                c.get("root_oid") or c["oids"][0],
                int(c.get("max_repetitions", 25)),
            )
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
        if profile == V3_USM_GET:
            auth_proto = c.get("auth_protocol", "none").lower()
            proto_map = {
                "none": api.usmNoAuthProtocol,
                "sha1": api.usmHMACSHAAuthProtocol,
                "sha256": api.usmHMAC192SHA256AuthProtocol,
            }
            auth = api.UsmUserData(
                c["username"],
                authKey=c.get("auth_password") if auth_proto != "none" else None,
                authProtocol=proto_map[auth_proto],
                privProtocol=api.usmNoPrivProtocol,
            )
        else:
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
