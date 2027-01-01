"""Exercise actual specialist replayers on corrupted copies, never original raw."""

import gzip
import json
import tempfile
from pathlib import Path
from subprocess import CalledProcessError


def poisoned(profile, raw, kind):
    if profile == "capacity":
        with gzip.open(raw, "rt") as src:
            lines = src.readlines()
        data = json.loads(lines[0])
        header = data["header"]
    else:
        data = json.loads(raw.read_text())
        header = data
    if kind == "identity":
        header["derivative"] = "0" * 64
    elif kind == "cap":
        if profile in ("heavy", "notification-send", "notification-listen"):
            guard = header["controller"]["guard"]
        elif profile == "collector":
            guard = header["controller"]["before"]["limits"]
        elif profile == "v3":
            guard = header["rows"][0]["worker"]["guard"]
        else:
            guard = header["guard"]
        guard["as_bytes"] = [1073741824, 2147483648]
    else:
        raise ValueError("negative category")
    if profile == "capacity":
        lines[0] = json.dumps(data, separators=(",", ":")) + "\n"
        return gzip.compress("".join(lines).encode(), mtime=0)
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()


def reject_corruptions(profile, study, raw, oracle):
    with tempfile.TemporaryDirectory() as d:
        for kind in ("identity", "cap"):
            out = Path(d) / raw.name
            out.write_bytes(poisoned(profile, raw, kind))
            try:
                oracle(profile, study, out)
            except CalledProcessError:
                continue
            raise ValueError("specialist accepted corrupted " + kind)
    return 2
