"""Untimed functional census of a default no-bundle numeric GET, with a positive symbolic control."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from fixture import generate
from mib import Census
from spec import FIRST, HERE, base, files, oid, target

OBJECT = (1, 3, 6, 1, 4, 1, 32473, 7, 1, 0)
VALUE = 42017


class DefaultCensus(Census):
    def short(self, path):
        v = super().short(path)
        if v:
            return v
        if not isinstance(path, (str, bytes, Path)):
            return None
        try:
            p = Path(path.decode() if isinstance(path, bytes) else path)
        except (TypeError, UnicodeError):
            return None
        # The installed loader consumes JSON module/index/manifest artifacts via
        # Path.read_bytes. Also observe MIB-like paths outside the known synthetic
        # fixture without publishing user/host paths or unknown filenames.
        suffix = p.suffix.lower()
        if suffix in (".json", ".mib", ".smi", ".asn", ".asn1", ".my"):
            return "other-artifact:" + suffix
        if "trishul_snmp" in p.parts and "mib" in p.parts and suffix in (".py", ".pyc"):
            # Python implementation module imports are not compiled MIB artifacts.
            return "trishul-mib-code:" + p.name
        return None


async def peer(cpu):
    guard = base.proof(cpu)
    negative = base.negative_cap()
    from trishul_snmp import IntegerValue, V2cResponder

    async with V2cResponder(
        host=base.HOST,
        port=0,
        communities=[base.COMMUNITY],
        objects=[(OBJECT, IntegerValue(VALUE))],
    ) as s:
        base.emit({"port": s.local_address[1], "guard": guard, "negative_cap": negative})
        handled = await asyncio.wait_for(s.serve(count=1), 5)
        base.need(handled == 1, "peer count")
        base.emit({"handled": handled, "guard": base.proof(cpu), "packages": base.installed("T")})


async def worker(cpu):
    guard = base.proof(cpu)
    negative = base.negative_cap()
    port = base.line(sys.stdin)
    root = Path.cwd() / "synthetic-control"
    assets = generate(root)
    census = DefaultCensus(root, "T")
    census.install()
    try:
        census.start()
        from trishul_snmp import IntegerValue, V2cManager

        api_import = census.snapshot()
        census.start()
        # No bundle argument. Default manager with an explicit numeric target.
        manager = V2cManager(
            host=base.HOST, port=port, community=base.COMMUNITY, timeout=2, retries=0
        )
        construct = census.snapshot()
        census.start()
        await manager.open()
        opened = census.snapshot()
        try:
            census.start()
            result = await manager.get(OBJECT)
            get = census.snapshot()
            base.need(
                int(result.error_status) == result.error_index == 0 and len(result.varbinds) == 1,
                "typed GET status/count",
            )
            b = result.varbinds[0]
            base.need(
                type(b.value) is IntegerValue and b.oid == OBJECT and b.value.value == VALUE,
                "typed numeric reply",
            )
        finally:
            await manager.close()
        # Known positive control, independent of default-manager request.
        census.start()
        from trishul_snmp import load_bundle

        m = load_bundle(root / "json", lazy=True)
        setup = census.snapshot()
        census.start()
        got = m.resolve(target(*FIRST))
        symbolic = census.snapshot()
        base.need(got == oid(*FIRST), "symbolic positive OID")
    finally:
        census.restore()
    base.emit(
        {
            "guard": guard,
            "negative_cap": negative,
            "end_guard": base.proof(cpu),
            "packages": base.installed("T"),
            "typed_numeric_reply": [OBJECT, "integer", VALUE],
            "default_bundle_argument": "omitted",
            "positive_oid": got,
            "fixture": assets,
            "phases": {
                "public_api_import": api_import,
                "default_construct": construct,
                "open": opened,
                "first_numeric_get": get,
                "positive_lazy_catalog_setup": setup,
                "positive_cold_symbolic": symbolic,
            },
        }
    )


def parent(trishul, output, cpus):
    client, fixture, controller = cpus
    base.limit(controller)
    initial = base.proof(controller)
    negative = base.negative_cap()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        def child(mode, cpu):
            home = root / mode
            home.mkdir()
            env = {
                "HOME": str(home),
                "TMPDIR": str(home),
                "PATH": os.defpath,
                "LANG": "C.UTF-8",
                "PYTHONHASHSEED": "0",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
            }
            return subprocess.Popen(
                [trishul, "-s", str(HERE / "numeric_probe.py"), "--role", mode, "--cpu", str(cpu)],
                text=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                cwd=home,
                env=env,
                preexec_fn=lambda: base.limit(cpu),
            )

        f = child("peer", fixture)
        w = None
        try:
            hello = base.line(f.stdout)
            port = hello.pop("port")
            w = child("worker", client)
            w.stdin.write(str(port) + "\n")
            w.stdin.flush()
            res = base.line(w.stdout)
            end = base.line(f.stdout)
            base.need(w.wait(timeout=10) == f.wait(timeout=10) == 0, "probe process failed")
            c = {
                "profile": "untimed-default-numeric-census",
                "caps": cpus,
                "files": files(),
                "controller": {
                    "guard": initial,
                    "end_guard": base.proof(controller),
                    "negative_cap": negative,
                },
                "peer": {"initial": hello, "final": end},
                "client": res,
            }
            with open(output, "x") as out:
                out.write(json.dumps(c, sort_keys=True, indent=2) + "\n")
        finally:
            for p in (w, f):
                if p is not None:
                    if p.poll() is None:
                        p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                    p.stdin.close()
                    p.stdout.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--role", choices=("peer", "worker"))
    p.add_argument("--cpu", type=int)
    p.add_argument("--trishul")
    p.add_argument("--output")
    p.add_argument("--cpus")
    a = p.parse_args()
    if a.role:
        asyncio.run(peer(a.cpu) if a.role == "peer" else worker(a.cpu))
    else:
        ids = sorted(os.sched_getaffinity(0))
        cpus = [int(x) for x in a.cpus.split(",")] if a.cpus else ids[:3]
        base.need(
            len(cpus) == len(set(cpus)) == 3 and set(cpus) <= set(ids),
            "three distinct allowed CPUs",
        )
        base.need(
            a.trishul and a.output and not Path(a.output).exists(), "new output and measured venv"
        )
        parent(str(Path(a.trishul).absolute()), a.output, cpus)
