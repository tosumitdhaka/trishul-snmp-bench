"""OPTIONAL private provisioning, not a global install. No bootstrap/install scripts execute."""

import argparse
import hashlib
import json
import os
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from journal import require

DATE = "2025-03-18"
VERSION = "1.85.1"
TARGET = "x86_64-unknown-linux-gnu"
LOCK = {
    "rustc": "92a5c532b9e87912190128704e0d65825912e3b08a6ee9203c4068d6d1df62c4",
    "rust-std": "0aaeffba85359503f874315cd08e0ae8490275d14b41470d36d4fa57fd085916",
}


def provision(dest):
    dest.mkdir()
    cap = 900 << 20
    used = 0
    require(shutil.disk_usage(dest).free > cap + (200 << 20), "insufficient toolchain space")
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        for name, digest in LOCK.items():
            root = f"{name}-{VERSION}-{TARGET}"
            file = root + ".tar.xz"
            path = Path(tmp) / file
            url = f"https://static.rust-lang.org/dist/{DATE}/{file}"
            total = 0
            h = hashlib.sha256()
            with urllib.request.urlopen(url, timeout=45) as r, path.open("xb") as out:
                require(r.geturl() == url, "unexpected origin")
                while b := r.read(256 << 10):
                    total += len(b)
                    require(total <= 105 << 20, "archive byte bound")
                    h.update(b)
                    out.write(b)
            require(h.hexdigest() == digest, "official archive checksum")
            component = "rustc" if name == "rustc" else "rust-std-" + TARGET
            prefix = root + "/" + component + "/"
            with tarfile.open(path, mode="r|xz") as tar:
                for member in tar:
                    if not member.name.startswith(prefix):
                        continue
                    rel = Path(member.name[len(prefix) :])
                    if rel.is_absolute() or ".." in rel.parts:
                        raise ValueError("archive path")
                    if str(rel) != "bin/rustc" and rel.parts[:1] != ("lib",):
                        continue
                    dst = dest / rel
                    if member.isdir():
                        dst.mkdir(exist_ok=True, parents=True)
                        continue
                    if member.issym():
                        require(
                            not os.path.isabs(member.linkname)
                            and ".." not in Path(member.linkname).parts,
                            "unsafe link",
                        )
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.symlink_to(member.linkname)
                        continue
                    require(member.isfile(), "unsupported archive entry")
                    used += member.size
                    require(used <= cap, "expanded bytes")
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as inp, dst.open("xb") as out:
                        shutil.copyfileobj(inp, out, 256 << 10)
                    if member.mode & 0o111:
                        dst.chmod(0o755)
    return {"version": VERSION, "target": TARGET, "xz_sha256": LOCK, "expanded_bytes": used}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("new_private_directory", type=Path)
    a = p.parse_args()
    print(json.dumps(provision(a.new_private_directory), sort_keys=True))
