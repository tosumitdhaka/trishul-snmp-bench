"""Native typed model adapters; preparation/normalization are not timed."""

from spec import base, expected


class Trishul:
    def __init__(self):
        import trishul_snmp as t
        from trishul_snmp.wire.message import SnmpMessage, decode_message, encode_message
        from trishul_snmp.wire.pdu import Pdu, PduType, RawVarBind

        self.Message, self.Pdu, self.PduType, self.VarBind = SnmpMessage, Pdu, PduType, RawVarBind
        self.encode = encode_message
        self.decode = decode_message
        self.types = {
            "null": t.NullValue,
            "integer": t.IntegerValue,
            "octet-string": t.OctetStringValue,
            "object-identifier": t.ObjectIdentifierValue,
            "counter32": t.Counter32Value,
            "counter64": t.Counter64Value,
            "gauge32": t.Gauge32Value,
            "timeticks": t.TimeTicksValue,
            "ip-address": t.IpAddressValue,
        }

    def model(self, case):
        version, comm, name, h, rows = expected(case)
        bs = tuple(
            self.VarBind(
                oid,
                self.types[k]()
                if k == "null"
                else self.types[k](bytes.fromhex(v) if k == "octet-string" else v),
            )
            for oid, k, v in rows
        )
        if version == 0:
            p = self.Pdu(
                self.PduType.TRAP,
                0,
                0,
                0,
                bs,
                enterprise=h[0],
                agent_addr=h[1],
                generic_trap=h[2],
                specific_trap=h[3],
                timestamp=h[4],
            )
        else:
            p = self.Pdu(self.PduType[name], *h, bs)
        return self.Message(version, comm, p)

    def normalize(self, obj, case):
        p = obj.pdu
        h = (
            (p.enterprise, p.agent_addr, p.generic_trap, p.specific_trap, p.timestamp)
            if obj.version == 0
            else (p.request_id, p.error_status, p.error_index)
        )
        rows = []
        for b in p.varbinds:
            k = b.value.type_name
            v = None if k == "null" else b.value.value
            if k == "octet-string":
                v = v.hex()
            rows.append((b.oid, k, v))
        return (obj.version, obj.community, p.pdu_type.name, h, tuple(rows))

    def decoder(self, case):
        return lambda data: self.decode(data)


class PySNMP:
    def __init__(self):
        from pyasn1.codec.ber import decoder, encoder
        from pysnmp.proto.api import v1, v2c

        self.v1, self.v2 = v1, v2c
        self.encode = encoder.encode
        self.raw_decode = decoder.decode
        self.tags = {
            x.tagSet: k
            for x, k in [
                (v2c.Integer32, "integer"),
                (v2c.Null, "null"),
                (v2c.OctetString, "octet-string"),
                (v2c.ObjectIdentifier, "object-identifier"),
                (v2c.Counter32, "counter32"),
                (v2c.Counter64, "counter64"),
                (v2c.Gauge32, "gauge32"),
                (v2c.TimeTicks, "timeticks"),
                (v2c.IpAddress, "ip-address"),
            ]
        }

    def model(self, case):
        version, comm, name, h, rows = expected(case)
        m = self.v1 if version == 0 else self.v2
        if version == 0:
            cls = {
                "integer": m.Integer,
                "null": m.Null,
                "octet-string": m.OctetString,
                "object-identifier": m.ObjectIdentifier,
                "counter32": m.Counter,
                "gauge32": m.Gauge,
                "timeticks": m.TimeTicks,
                "ip-address": m.IpAddress,
            }
            # Assign required valid native v1 fields explicitly. The convenience
            # set_defaults() resolves the machine hostname, which is irrelevant here.
            p = m.TrapPDU()
            p["enterprise"] = m.ObjectIdentifier(h[0])
            p["agent-addr"]["internet"] = m.IpAddress(h[1])
            p["generic-trap"] = h[2]
            p["specific-trap"] = h[3]
            p["time-stamp"] = h[4]
            api = m.apiTrapPDU
        else:
            cls = {
                "integer": m.Integer32,
                "null": m.Null,
                "octet-string": m.OctetString,
                "object-identifier": m.ObjectIdentifier,
                "counter32": m.Counter32,
                "counter64": m.Counter64,
                "gauge32": m.Gauge32,
                "timeticks": m.TimeTicks,
                "ip-address": m.IpAddress,
            }
            p = {"GET": m.GetRequestPDU, "RESPONSE": m.ResponsePDU, "SNMPV2_TRAP": m.SNMPv2TrapPDU}[
                name
            ]()
            api = m.apiPDU
            api.set_defaults(p)
            api.set_request_id(p, h[0])
            api.set_error_status(p, h[1])
            api.set_error_index(p, h[2])
        api.set_varbinds(
            p,
            [
                (oid, cls[k]("" if k == "null" else bytes.fromhex(v) if k == "octet-string" else v))
                for oid, k, v in rows
            ],
        )
        obj = m.Message()
        m.apiMessage.set_defaults(obj)
        m.apiMessage.set_community(obj, comm)
        m.apiMessage.set_pdu(obj, p)
        return obj

    def decoder(self, case):
        # Construct one native ASN.1 message schema per case outside timed decode.
        schema = (self.v1 if case.startswith("v1") else self.v2).Message()
        return lambda data: self.raw_decode(data, asn1Spec=schema)

    def normalize(self, result, case):
        obj, rest = result
        base.need(not rest, "trailing bytes")
        m = self.v1 if case.startswith("v1") else self.v2
        p = m.apiMessage.get_pdu(obj)
        version = int(m.apiMessage.get_version(obj))
        comm = m.apiMessage.get_community(obj).asOctets().decode("ascii")
        if version == 0:
            base.need(p.tagSet == m.TrapPDU.tagSet, "wrong native v1 tag")
            a = m.apiTrapPDU
            name = "TRAP"
            h = (
                tuple(a.get_enterprise(p)),
                a.get_agent_address(p).prettyPrint(),
                int(a.get_generic_trap(p)),
                int(a.get_specific_trap(p)),
                int(a.get_timestamp(p)),
            )
        else:
            a = m.apiPDU
            name = {
                m.GetRequestPDU.tagSet: "GET",
                m.ResponsePDU.tagSet: "RESPONSE",
                m.SNMPv2TrapPDU.tagSet: "SNMPV2_TRAP",
            }[p.tagSet]
            h = (int(a.get_request_id(p)), int(a.get_error_status(p)), int(a.get_error_index(p)))
        rows = []
        for oid, v in a.get_varbinds(p):
            k = self.tags[v.tagSet]
            if k == "null":
                val = None
            elif k == "object-identifier":
                val = tuple(v)
            elif k == "octet-string":
                val = v.asOctets().hex()
            elif k == "ip-address":
                val = v.prettyPrint()
            else:
                val = int(v)
            rows.append((tuple(oid), k, val))
        return version, comm, name, h, tuple(rows)
