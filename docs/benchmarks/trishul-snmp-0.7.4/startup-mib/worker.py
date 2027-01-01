"""Fresh startup and symbolic lookup diagnostic; no external SNMP traffic."""

import asyncio
import importlib
import sys
from pathlib import Path

from fixture import generate
from mib import measure
from spec import base, clock, elapsed


async def startup(arm):
    out = {}

    def sync(name, fn):
        b = base.usage()
        t = clock()
        v = fn()
        out[name] = {"ns": elapsed(t), "before": b, "after": base.usage()}
        return v

    root = sync(
        "root_import", lambda: importlib.import_module("trishul_snmp" if arm == "T" else "pysnmp")
    )
    if arm == "T":
        # Resolve the lazy public manager export; root import alone is not usable.
        api = sync("api_import", lambda: root.V2cManager)
        manager = sync(
            "construct",
            lambda: api(host=base.HOST, port=161, community=base.COMMUNITY, retries=0, timeout=2),
        )
        b = base.usage()
        t = clock()
        await manager.open()
        out["ready"] = {"ns": elapsed(t), "before": b, "after": base.usage()}
        out["root_version"] = root.__version__
        measured = base.usage()
        await manager.close()
    else:
        arch = "v1arch" if arm == "D" else "v3arch"
        api = sync("api_import", lambda: importlib.import_module(f"pysnmp.hlapi.{arch}.asyncio"))

        def construct():
            eng = api.SnmpDispatcher() if arm == "D" else api.SnmpEngine()
            auth = api.CommunityData(base.COMMUNITY, mpModel=1)
            context = None if arm == "D" else api.ContextData()
            return eng, auth, context

        eng, auth, ctx = sync("construct", construct)
        b = base.usage()
        t = clock()
        target = await api.UdpTransportTarget.create((base.HOST, 161), retries=0, timeout=2)
        out["ready"] = {"ns": elapsed(t), "before": b, "after": base.usage()}
        base.need(target.transport_address[:2] == (base.HOST, 161), "target")
        out["root_version"] = root.__version__
        measured = base.usage()
        if arm == "D":
            eng.close()
        else:
            eng.close_dispatcher()
    return out, measured


async def work(profile, arm, cpu, smoke):
    if profile == "startup":
        result, measured = await startup(arm)
    else:
        root = Path.cwd() / "synthetic-fixture"
        assets = generate(root)
        result = await measure(root, arm, smoke)
        result["fixture"] = assets
        measured = base.usage()
    result["done"] = True
    result["usage"] = measured
    result["end_guard"] = base.proof(cpu)
    result["packages"] = base.installed("T" if arm == "T" else "D")
    result["python"] = list(sys.version_info[:3])
    base.emit(result)


def main(profile, arm, cpu, smoke):
    guard = base.proof(cpu)
    negative = base.negative_cap()
    base.emit({"ready": True, "guard": guard, "negative_cap": negative, "usage": base.usage()})
    base.need(base.line(sys.stdin) == "go", "controller")
    asyncio.run(work(profile, arm, cpu, smoke))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]), bool(int(sys.argv[4])))
