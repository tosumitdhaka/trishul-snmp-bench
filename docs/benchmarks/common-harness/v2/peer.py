"""Synthetic v2c peer: immediate transcript hashing or bounded post-window replay."""

import json
import selectors
import socket
import sys
import time

from bridge import HOST, ROOT, Wire, emit, need, resources, ticks
from bridge import respond as old_response
from process import memory
from profiles import respond as mixed_response
from quiet import check as empty
from quiet import socket_quiet

MAX_EXCHANGES, MAX_CAPTURE_BYTES, MAX_ROWS = 8192, 12 << 20, 65536


class Witness:
    def __init__(self, mode, respond, identities=None):
        self.mode, self.respond = mode, respond
        self.identities = {} if identities is None else identities
        self.saved = []
        self.wire = Wire()
        self.ports = {}
        self.chains = {}
        self.bytes = self.rows = self.n = 0

    def add(self, request, response, port, event):
        self.bytes += len(request) + len(response)
        self.rows += len(event[-1])
        self.n += 1
        need(
            self.n <= MAX_EXCHANGES and self.bytes <= MAX_CAPTURE_BYTES and self.rows <= MAX_ROWS,
            "capture budget",
        )
        if self.mode == "deferred":
            self.saved.append(
                (request, response, port)
            )  # immutable bytes, no in-window serialization
        else:
            self.note(port, event)

    def note(self, port, event):
        port = self.identities.setdefault(port, len(self.identities) + 1)
        self.ports[port] = self.ports.get(port, 0) + 1
        oid = event[3][0]
        chain = oid[-2] if tuple(oid[:-2]) == (*ROOT, 9) else 0
        self.chains.setdefault(chain, set()).add(port)
        self.wire.add(event)

    def finish(self):
        for req, sent, port in self.saved:
            reply, e = self.respond(req)
            need(reply == sent, "wire replay differs from sent bytes")
            self.note(port, e)
        return {
            "wire": self.wire.result(),
            "exchanges": self.n,
            "byte_count": self.bytes,
            "wire_rows": self.rows,
            "source_counts": sorted(self.ports.items()),
            "chain_sources": sorted((k, sorted(v)) for k, v in self.chains.items()),
        }


def snap(cpu):
    return {
        "wall_ns": time.monotonic_ns(),
        "cpu_ns": time.process_time_ns(),
        "memory_kib": memory(),
        "tick": ticks(cpu),
    }


def main():
    cpu = int(sys.argv[1])
    mode, case = sys.argv[2:4]
    if mode == "native":
        from native_proxy import serve

        return serve(cpu, case, json.loads(sys.argv[4]), sys.argv[5], sys.argv[6])
    need(mode in ("immediate", "deferred"), "capture mode")
    respond = mixed_response if case == "mixed-rep25" else old_response
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, selectors.DefaultSelector() as sel:
        start = memory()
        s.bind((HOST, 0))
        sel.register(s, selectors.EVENT_READ)
        sel.register(sys.stdin, selectors.EVENT_READ)
        emit({"port": s.getsockname()[1], "guard": resources(cpu), "entry_kib": start})
        witness = None
        identities = {}
        while True:
            for k, _ in sel.select():
                if k.fileobj is s:
                    data, addr = s.recvfrom(65535)
                    need(witness is not None and addr[0] == HOST, "traffic outside fixture window")
                    reply, event = respond(data)
                    need(s.sendto(reply, addr) == len(reply), "send incomplete")
                    witness.add(data, reply, addr[1], event)
                else:
                    line = sys.stdin.readline()
                    if not line:
                        return
                    cmd = json.loads(line)
                    if cmd == "begin":
                        need(witness is None, "duplicate begin")
                        q0 = empty(socket_quiet(s))
                        witness = Witness(mode, respond, identities)
                        begin = snap(cpu)
                        emit({"begin": begin})
                    elif cmd == "end":
                        need(witness is not None, "end before begin")
                        end = snap(cpu)  # BEFORE deferred oracle/serialization
                        emit(
                            {
                                "before": begin,
                                "after": end,
                                "quiet": [q0, socket_quiet(s)],
                                "proof": witness.finish(),
                                "after_validation_kib": memory(),
                                "guard": resources(cpu),
                            }
                        )
                        witness = None
                    elif cmd == "stop":
                        need(witness is None, "unfinished window")
                        emit({"stopped": True, "guard": resources(cpu), "quiet": socket_quiet(s)})
                        return
                    else:
                        raise ValueError("unknown control command")


if __name__ == "__main__":
    main()
