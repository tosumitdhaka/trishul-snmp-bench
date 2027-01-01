"""Stock public adapters for owned results; no pooling or on-wire OID fabrication."""

import importlib.util

from bridge import COMMUNITY, HOST, TIMEOUT, need
from integrity import COMMON


def old(name):
    path = COMMON / "adapters" / (name + ".py")
    spec = importlib.util.spec_from_file_location("neutral_v1_" + name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.Adapter


class Public:
    def __init__(self, backend):
        self.backend = backend
        if backend == "pure":
            from puresnmp import V2C, Client, ObjectIdentifier
            from x690.types import Integer

            self.client, self.auth, self.oid, self.integer = Client, V2C, ObjectIdentifier, Integer
        elif backend == "rust":
            from trishul_snmp_rust import V2cClient

            self.client = V2cClient
        else:
            family = "pysnmp" if backend == "pysnmp" else "trishul"
            self.legacy = old(family)("v1arch" if family == "pysnmp" else "manager")

    async def open(self, port):
        if self.backend == "pure":
            self.m = self.client(HOST, self.auth(COMMUNITY), port=port)
            self.m.configure(timeout=TIMEOUT, retries=1)  # stock sender counts total ATTEMPTS
        elif self.backend == "rust":
            self.m = self.client(HOST, port=port, community=COMMUNITY, timeout=TIMEOUT, retries=0)
        else:
            await self.legacy.open(HOST, port, COMMUNITY, TIMEOUT, 0)

    def operation(self, s):
        if self.backend in ("pure", "rust"):
            text = ".".join(map(str, s["oids"][0]))
            if self.backend == "pure":
                oid = self.oid(text)

                async def call():
                    return await self.m.get(oid)
            elif s["op"] == "bulk":

                async def call():
                    return self.m.bulkwalk(text, max_repetitions=8)
            else:

                async def call():
                    return self.m.get(text)

            return call
        return self.legacy.operation(s)

    def rows(self, s, raw, case):
        if self.backend == "pure":
            need(type(raw) is self.integer, "stock value tag")
            yield (None, "INTEGER", raw.pythonize())
            return
        if self.backend == "rust":
            for oid, val in raw if s["op"] == "bulk" else [raw]:
                need(type(val) is int, "native int-only output")
                yield (tuple(int(a) for a in oid.strip(".").split(".")), "INTEGER", val)
            return
        if case != "mixed-rep25":
            yield from self.legacy.rows(s, raw)
            return
        if self.backend == "pysnmp":
            from pysnmp.proto import rfc1902 as r

            mapping = {
                cls.tagSet: tag
                for cls, tag in (
                    (r.Integer32, "INTEGER"),
                    (r.OctetString, "OCTET STRING"),
                    (r.Counter32, "Counter32"),
                    (r.Counter64, "Counter64"),
                    (r.Gauge32, "Gauge32"),
                    (r.TimeTicks, "TimeTicks"),
                    (r.ObjectIdentifier, "OBJECT IDENTIFIER"),
                )
            }
            for err, status, idx, vbs in raw:
                need(err is None and int(status) == int(idx) == 0, "mixed pysnmp status")
                for oid, val in vbs:
                    tag = mapping[val.tagSet]
                    value = (
                        val.asOctets()
                        if tag == "OCTET STRING"
                        else tuple(val)
                        if tag == "OBJECT IDENTIFIER"
                        else int(val)
                    )
                    yield (tuple(oid), tag, value)
        else:
            import trishul_snmp as t

            types = {
                getattr(t, k): v
                for k, v in (
                    ("IntegerValue", "INTEGER"),
                    ("OctetStringValue", "OCTET STRING"),
                    ("Counter32Value", "Counter32"),
                    ("Counter64Value", "Counter64"),
                    ("Gauge32Value", "Gauge32"),
                    ("TimeTicksValue", "TimeTicks"),
                    ("ObjectIdentifierValue", "OBJECT IDENTIFIER"),
                )
            }
            for vb in raw:
                yield (tuple(vb.oid), types[type(vb.value)], vb.value.value)

    async def close(self):
        if self.backend == "rust":
            self.m.close()
        elif self.backend != "pure":
            await self.legacy.close()
