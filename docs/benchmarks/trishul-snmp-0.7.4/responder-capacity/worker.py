"""Benchmark peer subprocess. Loopback-only, ordinary GETs of synthetic integer leaves."""

import asyncio
import hashlib
import socket
import struct
import sys
import time

from design import ROOT, key, target, value
from support import clocks, delta, header, mem, p


def lookup(n, mode, cls):
    data = {key(i): cls(value(i)) for i in range(n)} if mode == "preloaded" else None

    def get(oid):
        oid = tuple(oid)
        if data is not None:
            return data.get(oid)
        if oid[:-1] == ROOT and 1 <= oid[-1] <= n:
            return cls(value(oid[-1] - 1))
        return None

    p.need(
        (data is None or len(data) == n)
        and get(key(0)) == cls(value(0))
        and get(key(n - 1)) == cls(value(n - 1))
        and get(key(n)) is None,
        "table-domain bounds",
    )
    return get


async def read_cmd():
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    def receive():
        loop.remove_reader(sys.stdin)
        try:
            future.set_result(p.line(sys.stdin))
        except Exception as e:
            future.set_exception(e)

    loop.add_reader(sys.stdin, receive)
    return await future


async def serve(cpu, arm, mode, n):
    h = header(cpu, arm)
    t = clocks()
    if arm == "T":
        from trishul_snmp import IntegerValue, V2cResponder

        class Source:
            lookup_exact = staticmethod(lookup(n, mode, IntegerValue))

            def lookup_next(self, oid):
                raise RuntimeError("GET-only declared workload")

        server = V2cResponder(host=p.HOST, port=0, communities=[p.COMMUNITY], source=Source())
        await server.open()
        port = server.local_address[1]
        task = asyncio.create_task(server.serve_forever())
        await asyncio.sleep(0)
    else:
        from pysnmp.carrier.asyncio.dgram import udp
        from pysnmp.entity import config, engine
        from pysnmp.entity.rfc3413 import cmdrsp, context
        from pysnmp.proto.rfc1902 import Integer32
        from pysnmp.proto.rfc1905 import noSuchInstance
        from pysnmp.smi.instrum import AbstractMibInstrumController

        fn = lookup(n, mode, Integer32)

        class Source(AbstractMibInstrumController):
            def read_variables(self, *varbinds, **kwargs):
                results = []
                for oid, _ in varbinds:
                    v = fn(oid)
                    results.append((oid, noSuchInstance if v is None else v))
                return results

        eng = engine.SnmpEngine()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((p.HOST, 0))
        sock.setblocking(False)
        port = sock.getsockname()[1]
        trans = udp.UdpAsyncioTransport().open_server_mode(sock=sock)
        config.add_transport(eng, udp.DOMAIN_NAME, trans)
        config.add_v1_system(eng, "bench", p.COMMUNITY)
        ctx = context.SnmpContext(eng)
        ctx.unregister_context_name(b"")
        ctx.register_context_name(b"", Source())
        responder = cmdrsp.GetCommandResponder(eng, ctx)
        # UDP socket already bound. Wait for asyncio's public datagram endpoint.
        for _ in range(500):
            if trans.transport is not None:
                break
            await asyncio.sleep(0.001)
        p.need(trans.transport is not None, "PySNMP listener did not bind")
    setup_ns = delta(t)
    p.emit(
        {
            "header": h,
            "port": port,
            "setup_ns": setup_ns,
            "ready_kib": mem(),
            "usage": p.usage(),
            "guard": p.proof(cpu),
        }
    )
    try:
        while True:
            op = await read_cmd()
            p.need(op in ("snap", "stop"), "bad control")
            if arm == "T":
                p.need(not task.done(), "responder terminated")
            p.emit({"kib": mem(), "usage": p.usage(), "guard": p.proof(cpu)})
            if op == "stop":
                break
    finally:
        if arm == "T":
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await server.close()
        else:
            responder.close(eng)
            eng.close_dispatcher()


async def poll(cpu, port, n):
    h = header(cpu, "T")
    from trishul_snmp import IntegerValue, V2cManager

    m = V2cManager(host=p.HOST, port=port, community=p.COMMUNITY, timeout=2, retries=0)
    await m.open()
    bound = []
    for idx in (0, n - 1):
        r = await m.get(key(idx))
        p.need(
            int(r.error_status) == r.error_index == 0 and len(r.varbinds) == 1,
            "boundary GET status",
        )
        b = r.varbinds[0]
        p.need(
            b.oid == key(idx) and type(b.value) is IntegerValue and b.value.value == value(idx),
            "boundary GET type/oid/value",
        )
        bound.append([b.oid[-1], b.value.value])
    p.emit({"header": h, "ready_kib": mem(), "usage": p.usage(), "boundary_probes": bound})
    try:
        while True:
            cmd = await read_cmd()
            if cmd == "stop":
                p.emit({"kib": mem(), "usage": p.usage(), "guard": p.proof(cpu)})
                return
            c, seconds, max_each = cmd
            # Non-statistical smoke uses a fixed count. Full run admits until a common
            # monotonic deadline; no admitted request cancelled or dropped by controller.
            start = clocks()
            deadline = start[0] + int(seconds * 1e9)

            async def stream(lane, c=c, max_each=max_each, deadline=deadline, start=start):
                samples = []
                receipt = hashlib.sha256()
                j = 0
                while True:
                    oid = key(target(lane + j * c, n))
                    s = time.perf_counter_ns()
                    if j >= max_each if max_each else s >= deadline:
                        break
                    status = "V"
                    try:
                        resp = await m.get(oid)
                        dt = time.perf_counter_ns() - s
                        if int(resp.error_status) or resp.error_index:
                            status = "S"
                        elif (
                            len(resp.varbinds) != 1
                            or resp.varbinds[0].oid != oid
                            or type(resp.varbinds[0].value) is not IntegerValue
                            or resp.varbinds[0].value.value != value(oid[-1] - 1)
                        ):
                            status = "B"
                        else:
                            b = resp.varbinds[0]
                            receipt.update(struct.pack(">IIII", j, b.oid[-1], 2, b.value.value))
                    except Exception as exc:
                        dt = time.perf_counter_ns() - s
                        if (
                            isinstance(exc, TimeoutError)
                            or type(exc).__name__ == "RequestTimeoutError"
                        ):
                            status = "T"
                        else:
                            status = "E:" + type(exc).__name__
                    samples.append([s - start[0], dt, status])
                    j += 1
                return {"samples": samples, "typed_receipt": receipt.hexdigest()}

            lanes = await asyncio.gather(*(stream(i) for i in range(c)))
            span = delta(start)
            p.emit(
                {
                    "lanes": lanes,
                    "span_ns": span,
                    "kib": mem(),
                    "usage": p.usage(),
                    "guard": p.proof(cpu),
                }
            )
    finally:
        await m.close()


if __name__ == "__main__":
    cpu = int(sys.argv[1])
    if sys.argv[2] == "serve":
        asyncio.run(serve(cpu, sys.argv[3], sys.argv[4], int(sys.argv[5])))
    else:
        asyncio.run(poll(cpu, int(sys.argv[3]), int(sys.argv[4])))
