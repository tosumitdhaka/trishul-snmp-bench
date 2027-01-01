"""Public symbolic MIB resolution and a separate successful-read / loop-lag census."""

import asyncio
import runpy
import sys
import threading
import time
from collections import Counter
from pathlib import Path

from spec import (
    FIRST,
    MODULES,
    SYMBOLS,
    base,
    clock,
    elapsed,
    hot_shape,
    module,
    oid,
    symbol,
    target,
)


class TLookup:
    def __init__(self, root):
        from trishul_snmp import load_bundle

        self.bundle = load_bundle(root / "json", lazy=True)

    def resolve(self, m, s):
        return self.bundle.resolve(target(m, s))

    def preload(self):
        return sum(len(x.objects) for x in self.bundle.modules.values())


class PLookup:
    def __init__(self, root):
        from pysnmp.smi import builder, view
        from pysnmp.smi.rfc1902 import ObjectIdentity

        self.builder = builder.MibBuilder()
        self.builder.add_mib_sources(builder.DirMibSource(str(root / "compiled")))
        self.view = view.MibViewController(self.builder)
        self.identity = ObjectIdentity

    def resolve(self, m, s):
        obj = self.identity(module(m), symbol(s), 0).resolve_with_mib(self.view, ignoreErrors=False)
        return tuple(obj.get_oid())

    def preload(self):
        self.builder.load_modules(*(module(m) for m in range(MODULES)))
        self.view.index_mib()
        return sum(
            sum(symbol(s) in self.builder.mibSymbols[module(m)] for s in range(SYMBOLS))
            for m in range(MODULES)
        )


class Census:
    """Separate instrumented benchmark; no hooks installed during native latency runs."""

    def __init__(self, root, arm):
        self.root = root.resolve()
        self.arm = arm
        self.loop_id = threading.get_ident()
        self.threads = {self.loop_id: "loop"}
        self.active = False
        self.events = Counter()
        self.original = []

    def short(self, path):
        if not isinstance(path, (str, bytes, Path)):
            return None
        try:
            p = Path(path.decode() if isinstance(path, bytes) else path)
        except (TypeError, UnicodeError):
            return None
        # No paths retained in public output. Exact scope: generated fixture
        # files and PySNMP shipped MIB source/bytecode/support paths.
        if str(p).startswith(str(self.root) + "/"):
            return "fixture:" + p.name
        parts = p.parts
        if "pysnmp" in parts and "mibs" in parts:
            return "pysnmp-mib:" + p.name
        return None

    def event(self, kind, path):
        if not self.active:
            return
        name = self.short(path)
        if name is None:
            return
        ident = threading.get_ident()
        label = self.threads.setdefault(ident, "worker-" + str(len(self.threads)))
        self.events[kind, name, label] += 1

    def hook(self, event, args):
        if event == "open" and args:
            self.event("audit-open", args[0])

    def install(self):
        sys.addaudithook(self.hook)
        for method in ("read_bytes", "read_text"):
            orig = getattr(Path, method)

            def wrapped(p, *a, _orig=orig, _method=method, **kw):
                v = _orig(p, *a, **kw)
                self.event("path-" + _method + "-success", p)
                return v

            setattr(Path, method, wrapped)
            self.original.append((Path, method, orig))
        if self.arm == "P":
            from pysnmp.smi import builder

            for cls in (builder.DirMibSource, builder.ZipMibSource):
                orig = cls._get_data

                def read(src, f, *a, _orig=orig, **kw):
                    v = _orig(src, f, *a, **kw)
                    self.event("mib-source-read-success", Path(src._srcName) / f)
                    return v

                cls._get_data = read
                self.original.append((cls, "_get_data", orig))
            orig = runpy.run_path

            def exec_path(path, *a, **kw):
                v = orig(path, *a, **kw)
                self.event("runpy-module-execution-success", path)
                return v

            runpy.run_path = exec_path
            self.original.append((runpy, "run_path", orig))

    def start(self):
        self.events.clear()
        self.active = True

    def snapshot(self):
        self.active = False
        return [
            {"mechanism": k, "artifact": name, "thread": th, "count": n}
            for (k, name, th), n in sorted(self.events.items())
        ]

    def restore(self):
        self.active = False
        for obj, k, orig in reversed(self.original):
            setattr(obj, k, orig)
        # Audit hooks cannot be removed, but the hook is inactive from here.


async def lag(census, fn):
    loop = asyncio.get_running_loop()
    dt = 0.001
    observed = []
    handle = None
    active = True

    def tick(deadline):
        nonlocal handle
        now = loop.time()
        if len(observed) < 8192:
            observed.append((deadline, now))
        skipped = max(0, int((now - deadline) // dt))
        if active:
            nxt = deadline + (skipped + 1) * dt
            handle = loop.call_at(nxt, tick, nxt)

    deadline = loop.time() + dt
    handle = loop.call_at(deadline, tick, deadline)
    await asyncio.sleep(0.004)
    census.start()
    start = loop.time()
    t = clock()
    try:
        result = await fn()
        length = elapsed(t)
        end = loop.time()
    finally:
        reads = census.snapshot()
        await asyncio.sleep(0.006)
        active = False
        handle.cancel()
    inside = [(d, a) for d, a in observed if start <= d <= end]
    diffs = [max(0, round((a - d) * 1e9)) for d, a in inside]
    return result, {
        "wall_cpu_ns": length,
        "scheduled_callbacks": len(inside),
        "max_late_ns": max(diffs) if diffs else None,
        "missed_1ms_deadlines": sum(x // 1000000 for x in diffs),
        "callback_lateness_ns": diffs,
        "io": reads,
    }


def checked(fn):
    got = fn()
    base.need(got == oid(*FIRST), "wrong first symbolic OID")
    return list(got)


def phase(fn):
    before = base.usage()
    t = clock()
    v = fn()
    d = elapsed(t)
    return v, {"ns": d, "before": before, "after": base.usage()}


def steady(obj, smoke):
    warm, n, count = hot_shape(smoke)
    before = base.usage()
    out = []
    for j in range(warm + n):
        t = clock()
        result = [obj.resolve(0, s) for s in range(count)]
        dt = elapsed(t)
        base.need(result == [oid(0, s) for s in range(count)], "wrong warm symbolic OID")
        if j >= warm:
            out.append(dt)
    return {
        "samples": out,
        "count": count,
        "warm": warm,
        "before": before,
        "after": base.usage(),
        "semantic_sha256": base.digest([oid(0, s) for s in range(count)]),
    }


async def measure(root, arm, smoke):
    cls = TLookup if arm == "T" else PLookup
    # Import usable symbolic API modules outside first catalog timing. Neither
    # import installs a synthetic module in a fresh private builder.
    if arm == "T":
        from trishul_snmp import load_bundle

        base.need(callable(load_bundle), "bundle")
    else:
        from pysnmp.smi import builder, view
        from pysnmp.smi.rfc1902 import ObjectIdentity

        base.need(
            callable(builder.MibBuilder)
            and callable(view.MibViewController)
            and callable(ObjectIdentity),
            "builder",
        )
    # First true process-local catalog and qualified lookup.
    cold, s1 = phase(lambda: cls(root))
    val, s2 = phase(lambda: checked(lambda: cold.resolve(*FIRST)))
    hot = steady(cold, smoke)
    # Fresh catalog instance, in a now warm runtime, explicit full materialization.
    fresh, s3 = phase(lambda: cls(root))
    n, s4 = phase(fresh.preload)
    base.need(n == MODULES * SYMBOLS, "preload all symbols")
    val2, s5 = phase(lambda: checked(lambda: fresh.resolve(*FIRST)))
    hot2 = steady(fresh, smoke)
    # Independent instrumented census: each lookup uses its own fresh catalog.
    cen = Census(root, arm)
    cen.install()
    try:

        async def positive():
            time.sleep(0.025)

        async def negative():
            await asyncio.sleep(0.025)

        _, positive_lag = await lag(cen, positive)
        _, negative_lag = await lag(cen, negative)
        cen.start()
        z = cls(root)
        setup_reads = cen.snapshot()

        async def sync_resolve():
            return checked(lambda: z.resolve(*FIRST))

        v, sync_lag = await lag(cen, sync_resolve)
        cen.start()
        q = cls(root)
        preload_setup_reads = cen.snapshot()

        async def preload():
            return q.preload()

        n, pre_lag = await lag(cen, preload)
        base.need(n == MODULES * SYMBOLS, "instrumented preload")

        async def ready():
            return checked(lambda: q.resolve(*FIRST))

        v2, ready_lag = await lag(cen, ready)
        cen.start()
        thread_obj = cls(root)
        thread_setup_reads = cen.snapshot()

        async def offload():
            return await asyncio.to_thread(lambda: checked(lambda: thread_obj.resolve(*FIRST)))

        v3, thread_lag = await lag(cen, offload)
    finally:
        cen.restore()
    return {
        "uninst": {
            "setup": s1,
            "first": s2,
            "steady": hot,
            "preload_setup": s3,
            "preload": s4,
            "preloaded_first": s5,
            "preloaded_steady": hot2,
            "first_oid": val,
            "preloaded_oid": val2,
            "preloaded_symbols": MODULES * SYMBOLS,
        },
        "census": {
            "positive_control": positive_lag,
            "negative_control": negative_lag,
            "cold_setup_io": setup_reads,
            "cold_sync": sync_lag,
            "preload_setup_io": preload_setup_reads,
            "preload": pre_lag,
            "preloaded_lookup": ready_lag,
            "thread_setup_io": thread_setup_reads,
            "cold_thread": thread_lag,
            "resolved": [v, v2, v3],
            "preloaded_symbols": n,
        },
    }
