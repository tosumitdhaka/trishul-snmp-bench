"""Write-once compressed JSONL with streaming integrity and completion checks.

Keeps at most a single synthetic trial in memory instead of materializing all
requests in the 1 GiB controller. SHA256 is an integrity checksum, not a signature.
"""

import gzip
import hashlib
import json
import os
import tempfile
from pathlib import Path

from support import p


def finish_archive(path, head, trials):
    dst = Path(path)
    sha = hashlib.sha256()
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=".responder-raw-", dir=dst.parent, delete=False
        ) as f:
            tmp = f.name
            with gzip.GzipFile(fileobj=f, filename="", mode="wb", mtime=0, compresslevel=1) as g:
                g.write((p.pack({"header": head}) + "\n").encode())
                for trial in trials:
                    with gzip.open(trial, "rb") as raw:
                        for chunk in iter(lambda: raw.read(256 * 1024), b""):
                            sha.update(chunk)
                            g.write(chunk)
                g.write(
                    (
                        p.pack({"complete": len(trials), "trial_sha256": sha.hexdigest()}) + "\n"
                    ).encode()
                )
        os.link(tmp, dst)  # fail closed if destination exists
    finally:
        if tmp:
            os.unlink(tmp)


def replay_stream(path, check):
    with gzip.open(path, "rb") as f:
        first = json.loads(next(f))
        p.need(set(first) == {"header"}, "bad archive header")

        def trials():
            sha = hashlib.sha256()
            for n, b in enumerate(f):
                item = json.loads(b)
                if "complete" in item:
                    p.need(
                        item == {"complete": n, "trial_sha256": sha.hexdigest()} and not f.read(1),
                        "bad footer/trailing data",
                    )
                    return
                sha.update(b)
                yield item
            raise ValueError("missing completion footer")

        return check(first["header"], trials())
