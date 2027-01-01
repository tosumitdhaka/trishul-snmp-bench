"""Inspectable column-table serialization of the historical neutral JSONL shards."""

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "evidence"))
from unpack import canonical, unpack  # noqa: E402

SCHEMA = "neutral-sample-columns/1"
MAX_PART = 240_000
MAX_PARTS = 64
MAX_MAP = 512_000
MAX_ROWS = 12
BASE = {"ns", "phase", "result_sha256", "rows"}
BATCH = BASE | {"slot", "window_ns"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, maximum):
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    require(len(data) <= maximum, "byte ceiling")
    return data


def record(line):
    obj = json.loads(line)
    require(canonical(obj) == line, "noncanonical record")
    require(type(obj) is list and obj, "record shape")
    return obj


def sample(row, digests):
    require(type(row) is dict and set(row) in (BASE, BATCH), "sample columns")
    require(all(type(row[k]) is int and row[k] >= 0 for k in ("rows", "slot") if k in row),
            "sample count/slot")
    for k in ("ns", "window_ns"):
        if k in row:
            require(type(row[k]) is list and len(row[k]) == 2 and
                    all(type(v) is int and 0 <= v < 1 << 63 for v in row[k]), "sample clock")
    require(row["phase"] in ("timed", "warmup") and
            type(row["result_sha256"]) is int and 0 <= row["result_sha256"] < len(digests),
            "sample phase/digest index")


def table(rows, indices):
    require(type(rows) is list and 1 <= len(rows) <= MAX_ROWS, "sample row ceiling")
    rows = [{**r, "result_sha256": indices[r["result_sha256"]]} for r in rows]
    for r in rows:
        sample(r, indices)
    keys = sorted(rows[0])
    require(all(set(r) == set(keys) for r in rows), "mixed table schema")
    const = {k: rows[0][k] for k in keys if all(r[k] == rows[0][k] for r in rows)}
    cols = [k for k in keys if k not in const]
    return ["samples-table", const, cols, [[r[k] for k in cols] for r in rows]]


def expand(obj, digests, indices):
    require(len(obj) == 4, "table shape")
    _, const, cols, rows = obj
    require(type(const) is dict and type(cols) is list and all(type(k) is str for k in cols)
            and len(cols) == len(set(cols)) and not set(cols) & set(const)
            and set(cols) | set(const) in (BASE, BATCH), "table columns")
    require(type(rows) is list and 1 <= len(rows) <= MAX_ROWS, "sample row ceiling")
    expanded = []
    for values in rows:
        require(type(values) is list and len(values) == len(cols), "table row cardinality")
        r = {**const, **dict(zip(cols, values, strict=True))}
        sample(r, digests)
        r["result_sha256"] = digests[r["result_sha256"]]
        expanded.append(r)
    require(table(expanded, indices) == obj, "noncanonical table constants/columns")
    return canonical(["samples", expanded])


def original(manifest):
    data = read(manifest, 32_000)
    meta = json.loads(data)
    parts = meta["parts"]
    require(meta["schema"] == "neutral-evidence-lines/1" and
            type(parts) is list and 0 < len(parts) <= MAX_PARTS and
            type(meta["raw_bytes"]) is int and 0 < meta["raw_bytes"] <= MAX_PARTS * MAX_PART,
            "original manifest bounds")
    for i, p in enumerate(parts, 1):
        require(set(p) == {"file", "lines", "bytes", "sha256"} and
                p["file"] == f"part-{i:04d}.jsonl" and
                type(p["bytes"]) is int and 0 < p["bytes"] <= MAX_PART and
                type(p["lines"]) is int and 0 < p["lines"] <= 4096 and
                re.fullmatch(r"[0-9a-f]{64}", p["sha256"]), "original part manifest")
    return data, meta


def validate_part(data, p):
    require(len(data) == p["bytes"] and sha(data) == p["sha256"] and
            data.count(b"\n") == p["lines"], "original part bytes/hash/line count")


def pack(manifest, output):
    """Private migration tool: original raw shards -> new separate readable folder."""
    manifest_data, meta = original(manifest)
    # All source shards must match before emitting a new folder.
    digests = set()
    for p in meta["parts"]:
        data = read(manifest.parent / p["file"], MAX_PART)
        validate_part(data, p)
        for line in data.splitlines(keepends=True):
            obj = record(line)
            if obj[0] == "samples":
                digests.update(r["result_sha256"] for r in obj[1])
    digests = sorted(digests)
    indices = {d:i for i,d in enumerate(digests)}
    output.mkdir()
    (output / "manifest.json").write_bytes(manifest_data)
    parts = []
    for p in meta["parts"]:
        lines = read(manifest.parent / p["file"], MAX_PART).splitlines(keepends=True)
        encoded = b"".join(canonical(table(obj[1], indices)) if obj[0] == "samples" else line
                           for line in lines for obj in [record(line)])
        name = p["file"].replace(".jsonl", ".columns.jsonl")
        require(len(encoded) <= MAX_PART, "compact part byte ceiling")
        (output / name).write_bytes(encoded)
        parts.append({"original": p["file"], "file": name, "bytes": len(encoded),
                      "sha256": sha(encoded)})
    mapping = {"schema": SCHEMA, "original_manifest_sha256": sha(manifest_data),
               "result_sha256_dictionary": digests, "parts": parts}
    (output / "compact.json").write_bytes(canonical(mapping))
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        restore_parts(output / "manifest.json", folder)
        require(unpack(folder / "manifest.json") == unpack(manifest), "exact raw restoration")


def restore_parts(manifest, output):
    original_data, meta = original(manifest)
    encoded = read(manifest.parent / "compact.json", MAX_MAP)
    mapping = json.loads(encoded)
    require(canonical(mapping) == encoded, "noncanonical compact mapping")
    require(set(mapping) == {"schema", "original_manifest_sha256", "result_sha256_dictionary", "parts"}
            and mapping["schema"] == SCHEMA and mapping["original_manifest_sha256"] == sha(original_data),
            "compact manifest")
    digests = mapping["result_sha256_dictionary"]
    require(type(digests) is list and 0 < len(digests) <= 4096 and
            all(type(d) is str and re.fullmatch(r"[0-9a-f]{64}", d) for d in digests) and
            digests == sorted(set(digests)), "digest dictionary")
    indices = {d:i for i,d in enumerate(digests)}
    parts = mapping["parts"]
    require(type(parts) is list and len(parts) == len(meta["parts"]), "compact shard count")
    names = set()
    for p, q in zip(meta["parts"], parts, strict=True):
        name = p["file"].replace(".jsonl", ".columns.jsonl")
        require(set(q) == {"original", "file", "bytes", "sha256"} and
                q["original"] == p["file"] and q["file"] == name,
                "compact shard order/name")
        names.add(name)
    require({x.name for x in manifest.parent.glob("*.jsonl")} == names, "compact shard inventory")
    for p, q in zip(meta["parts"], parts, strict=True):
        data = read(manifest.parent / q["file"], MAX_PART)
        require(type(q["bytes"]) is int and len(data) == q["bytes"] and sha(data) == q["sha256"],
                "compact part identity")
        out = bytearray()
        for line in data.splitlines(keepends=True):
            obj = record(line)
            if obj[0] == "samples-table":
                line = expand(obj, digests, indices)
            else:
                require(obj[0] in ("header", "job", "cell"), "unknown record")
            require(len(out) + len(line) <= p["bytes"], "expanded byte ceiling")
            out.extend(line)
        validate_part(out, p)
        with (output / p["file"]).open("xb") as f:
            f.write(out)
    with (output / "manifest.json").open("xb") as f:
        f.write(original_data)


def restore(manifest, output):
    require(not output.exists(), "output exists")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        restore_parts(manifest, root)
        raw = unpack(root / "manifest.json")
    with output.open("xb") as f:
        f.write(raw)
    return {"bytes": len(raw), "sha256": sha(raw)}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest", type=Path)
    p.add_argument("new_raw", type=Path)
    a = p.parse_args()
    print(json.dumps(restore(a.manifest, a.new_raw), sort_keys=True))
