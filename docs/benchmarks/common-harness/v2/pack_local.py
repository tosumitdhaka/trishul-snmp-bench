"""Deterministic local gzip option. Hashes are byte identities, not signatures."""

import argparse
import gzip
import hashlib
import json
import os
import tempfile
from pathlib import Path

from journal import encode, put, require

LIMIT = 128 << 20


def copy(src, dst, limit):
    h = hashlib.sha256()
    n = 0
    while chunk := src.read(65536):
        n += len(chunk)
        require(n <= limit, "byte ceiling")
        h.update(chunk)
        if dst is not None:
            dst.write(chunk)
    return {"bytes": n, "sha256": h.hexdigest()}


def pack(raw, folder):
    folder.mkdir()
    arc = folder / "payload.gz"
    with (
        raw.open("rb") as inp,
        arc.open("xb") as out,
        gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0, compresslevel=9) as g,
    ):
        original = copy(inp, g, LIMIT)
    with arc.open("rb") as inp:
        compressed = copy(inp, None, LIMIT + 65536)
    meta = {"schema": "bounded-local-gzip/1", "plain": original, "gzip": compressed}
    put(folder / "manifest.json", encode(meta))
    return meta


def unpack(folder, out):
    m = json.loads((folder / "manifest.json").read_bytes())
    require(m["schema"] == "bounded-local-gzip/1", "schema")
    limit = m["plain"]["bytes"]
    require(type(limit) is int and 0 <= limit <= LIMIT, "claimed size")
    with (folder / "payload.gz").open("rb") as inp:
        require(copy(inp, None, LIMIT + 65536) == m["gzip"], "compressed identity")
        inp.seek(0)
        fd, tmp = tempfile.mkstemp(dir=out.parent)
        try:
            with os.fdopen(fd, "wb") as dst, gzip.GzipFile(fileobj=inp) as g:
                require(copy(g, dst, limit) == m["plain"], "uncompressed identity")
            os.link(tmp, out)
        finally:
            os.unlink(tmp)
    return m


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("pack", "unpack"))
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    a = p.parse_args()
    print(
        json.dumps(
            (pack if a.action == "pack" else unpack)(a.source, a.destination), sort_keys=True
        )
    )
