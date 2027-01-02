"""Export fixed, capped evidence files without following links from the benchmark."""

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

files = {
    "summary.md": 262144,
    "summary.json": 1 << 20,
    "rows.csv": 2 << 20,
    "events.jsonl": 16 << 20,
    "correctness.json": 2 << 20,
    "stage.json": 65536,
}


def verified_build(root, arm):
    """Hash actual sealed build artifacts as the unprivileged exporter."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    wd = os.open(root / ("build-" + arm), flags | os.O_DIRECTORY)
    try:
        fd = os.open("build.json", flags | os.O_NONBLOCK, dir_fd=wd)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 65536:
                raise ValueError("invalid build receipt")
            raw = source.read(65537)
            if len(raw) != info.st_size:
                raise ValueError("changed build receipt")
        receipt = json.loads(raw)
        if (set(receipt) != {"version", "wheel_sha256", "sdist_sha256", "runtime_files",
                             "python_sha256", "common_dependency_lock", "source_sha"}
                or not all(re.fullmatch(r"[0-9a-f]{64}", receipt[k]) for k in
                           ("wheel_sha256", "sdist_sha256", "python_sha256", "common_dependency_lock"))
                or not re.fullmatch(r"[0-9a-f]{40}", receipt["source_sha"])
                or not re.fullmatch(r"[A-Za-z0-9.!+-]{1,64}", receipt["version"])
                or type(receipt["runtime_files"]) is not int or not 0 < receipt["runtime_files"] < 2000):
            raise ValueError("invalid build receipt shape")
        directory = os.open("dist", flags | os.O_DIRECTORY, dir_fd=wd)
        try:
            names = os.listdir(directory)
            wheels = [n for n in names if n.endswith(".whl")]
            sdists = [n for n in names if n.endswith(".tar.gz")]
            if len(names) > 128 or len(wheels) != 1 or len(sdists) != 1:
                raise ValueError("unexpected build artifacts")
            verified = {}
            for kind, filename in (("wheel", wheels[0]), ("sdist", sdists[0])):
                fd = os.open(filename, flags | os.O_NONBLOCK, dir_fd=directory)
                with os.fdopen(fd, "rb") as source:
                    info = os.fstat(source.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 256 << 20:
                        raise ValueError("invalid artifact")
                    digest = hashlib.sha256()
                    remaining = info.st_size
                    while part := source.read(min(1 << 20, remaining + 1)):
                        remaining -= len(part)
                        if remaining < 0:
                            raise ValueError("artifact grew during capture")
                        digest.update(part)
                    h = digest.hexdigest()
                    if remaining or os.fstat(source.fileno()).st_size != info.st_size or receipt[kind + "_sha256"] != h:
                        raise ValueError("build artifact hash differs")
                verified[kind + "_sha256"] = h
                verified[kind + "_bytes"] = info.st_size
            return {"build": receipt, "verified_artifacts": verified}
        finally:
            os.close(directory)
    finally:
        os.close(wd)


def main(root, name):
    if name in ("build-A.json", "build-B.json"):
        print(json.dumps(verified_build(root, name[6]), sort_keys=True, allow_nan=False))
        return
    if name not in files:
        raise ValueError("unsupported receipt")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(root / "measure", flags | os.O_DIRECTORY)
    try:
        if name not in {"correctness.json", "stage.json"}:
            child = os.open("receipts", flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(name, flags | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or not 0 < s.st_size <= files[name]:
                raise ValueError("invalid receipt")
            data = stream.read(files[name] + 1)
            if len(data) != s.st_size:
                raise ValueError("receipt size changed")
            sys.stdout.buffer.write(data)
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]), sys.argv[2])
    except (OSError, ValueError, IndexError, KeyError, TypeError):
        raise SystemExit(3) from None
