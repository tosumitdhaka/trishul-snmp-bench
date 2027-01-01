"""Local public-API drivers; a probe and each run use the manifest-selected interpreter."""
import asyncio
import importlib
import importlib.metadata
import json
import sys

ROLES = {"manager": ("trishul-snmp", "trishul_snmp"),
         "dispatcher": ("pysnmp", "pysnmp"),
         "binding": ("trishul-snmp-rust", "trishul_snmp_rust.trishul_snmp_rust")}
SINGLE = "snmp.v2c.get.integer"
MIXED = "snmp.v2c.get.mixed"
MIXED_VALUES = "snmp.v2c.get.mixed-values"


async def manager(c):
    from trishul_snmp import V2cManager, IntegerValue, OctetStringValue
    m = V2cManager(host=c["host"], port=c["port"], community=c["community"],
                   retries=0, timeout=1)
    replies = []
    oids = [tuple(map(int, s.split("."))) for s in c["oids"]]
    await m.open()
    try:
        for _ in range(c["count"]):
            result = await m.get(*oids)
            if int(result.error_status) or int(result.error_index):
                raise ValueError("SNMP status/index")
            rows = []
            for vb in result.varbinds:
                v = vb.value
                if type(v) is IntegerValue:
                    tag, value = "INTEGER", v.value
                elif type(v) is OctetStringValue:
                    tag, value = "OCTET STRING", v.value.hex()
                else:
                    raise ValueError("unknown result type")
                rows.append([".".join(map(str, vb.oid)), tag, value])
            replies.append(rows)
    finally:
        await m.close()
    return replies


async def dispatcher(c):
    import pysnmp.hlapi.v1arch.asyncio as api
    from pysnmp.proto.rfc1902 import Null, Integer32, OctetString
    d = api.SnmpDispatcher()
    try:
        auth = api.CommunityData(c["community"], mpModel=1)
        transport = await api.UdpTransportTarget.create((c["host"], c["port"]), timeout=1, retries=0)
        binds = [(tuple(map(int, s.split("."))), Null("")) for s in c["oids"]]
        replies = []
        for _ in range(c["count"]):
            indication, status, index, result = await api.get_cmd(d, auth, transport, *binds, lookupMib=False)
            if indication is not None or int(status) or int(index):
                raise ValueError("SNMP indication/status/index")
            rows = []
            for oid, value in result:
                if value.tagSet == Integer32.tagSet:
                    tag, decoded = "INTEGER", int(value)
                elif value.tagSet == OctetString.tagSet:
                    tag, decoded = "OCTET STRING", value.asOctets().hex()
                else:
                    raise ValueError("unknown result type")
                rows.append([".".join(map(str, oid)), tag, decoded])
            replies.append(rows)
        return replies
    finally:
        d.close()


def binding(c):
    from trishul_snmp_rust import V2cClient
    m = V2cClient(c["host"], port=c["port"], community=c["community"], retries=0, timeout=1)
    replies = []
    try:
        for _ in range(c["count"]):
            bindings = ([m.get(c["oids"][0])] if len(c["oids"]) == 1
                        else m.get_many(c["oids"]))
            rows = []
            for oid, val in bindings:
                if type(val) is int:
                    tag, value = "python-int", val
                elif type(val) is bytes:
                    tag, value = "python-bytes", val.hex()
                else:
                    raise ValueError("unsupported Python primitive")
                # Wire evidence supplies ASN.1 tags for primitive-only APIs.
                rows.append([oid.strip("."), tag, value])
            replies.append(rows)
    finally:
        close = getattr(m, "close", None)
        if callable(close):
            close()
    return replies


def serve(role, req):
    ident = {}
    def result(status, reason="", **obs):
        return dict(protocol=1, status=status, reason=reason, identity=ident, observed=obs)
    if req.get("protocol") != 1 or req["op"] not in {"probe", "run"}:
        return result("error", "unsupported protocol or operation")
    dist, module = ROLES[role]
    try:
        loaded = importlib.import_module(module)
        ident.update(distribution=dist, version=importlib.metadata.version(dist),
                     module=module, origin=loaded.__file__)
        profile = req["profile"]["id"]
        if profile not in ({SINGLE, MIXED_VALUES} if role == "binding" else {SINGLE, MIXED, MIXED_VALUES}):
            return result("unsupported", "strict mixed requires public ASN.1 tags; binding exposes primitives"
                          if role == "binding" and profile == MIXED else "profile not implemented by adapter")
        if req["op"] == "probe":
            return result("ok")
        c = req["context"]
        if (c["host"] != "127.0.0.1" or type(c["port"]) is not int or not 1 <= c["port"] <= 65535
            or c["count"] != 2 or len(c["oids"]) != (1 if profile == SINGLE else 2)):
            raise ValueError("expected numeric IPv4 loopback pilot context")
        if role == "binding":
            replies = binding(c)
        else:
            replies = asyncio.run((manager if role == "manager" else dispatcher)(c))
        return result("ok", replies=replies)
    except (ImportError, importlib.metadata.PackageNotFoundError) as exc:
        return result("unavailable", str(exc))
    except Exception as exc:
        return result("error", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    print(json.dumps(serve(sys.argv[1], json.load(sys.stdin))))
