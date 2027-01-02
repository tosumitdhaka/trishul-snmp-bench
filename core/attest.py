"""Run by the selected isolated interpreter. No project imports or network."""
import hashlib
import importlib
import importlib.metadata as md
import json
import re
import sys
import sysconfig
import zipfile
from pathlib import Path, PurePosixPath


def name(s):
    return re.sub(r"[-_.]+", "-", s).lower()


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def stable(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def inventory(d):
    base = Path(d.locate_file("")).resolve()
    if not d.files:
        raise ValueError("distribution missing installation records")
    rows = {}
    for f in d.files:
        p = Path(d.locate_file(f)).resolve()
        if p.suffix == ".pyc" or "__pycache__" in p.parts:
            continue
        if not p.is_relative_to(base):
            # Entry scripts with rewritten interpreter shebangs are not import artifacts.
            if ".dist-info/" in str(f) or ".." not in f.parts:
                raise ValueError("installed file outside distribution root")
            continue
        rows[str(f)] = sha(p)
    return rows


def match_wheel(path, dist, rows):
    wheel_rows = {}
    with zipfile.ZipFile(path) as z:
        for entry in z.infolist():
            if entry.is_dir():
                continue
            parts = PurePosixPath(entry.filename).parts
            if not parts or parts[0].startswith("/") or ".." in parts:
                raise ValueError("invalid wheel member")
            if parts[0].endswith(".data"):
                if len(parts) < 3 or parts[1] not in ("purelib", "platlib"):
                    raise ValueError("unsupported wheel data layout")
                parts = parts[2:]
            key = "/".join(parts)
            if key.endswith(".dist-info/RECORD"):
                continue
            with z.open(entry) as src:
                h = hashlib.file_digest(src, "sha256").hexdigest()
            if key in wheel_rows or rows.get(key) != h:
                raise ValueError("wheel/installed file mismatch")
            wheel_rows[key] = h
    installed_only = set(rows) - set(wheel_rows)
    allowed = {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json", "uv_cache.json"}
    if any(not (".dist-info/" in k and k.rsplit("/", 1)[1] in allowed) for k in installed_only):
        raise ValueError("wheel does not cover installed distribution")
    if not any(k.endswith(".dist-info/METADATA") for k in wheel_rows):
        raise ValueError("wheel missing distribution metadata")


def _check_site_packages(dists):
    tracked = set()
    for d, rows in dists.values():
        base = Path(d.locate_file("")).resolve()
        for rel in rows:
            tracked.add((base / rel).resolve())
    paths = sysconfig.get_paths()
    site_dirs = list(dict.fromkeys(
        Path(paths[k]).resolve() for k in ("purelib", "platlib") if paths.get(k)
    ))
    for site_dir in site_dirs:
        if not site_dir.is_dir():
            continue
        for entry in site_dir.rglob("*"):
            if not entry.is_file() and not entry.is_symlink():
                continue
            parts = entry.relative_to(site_dir).parts
            if "__pycache__" in parts or entry.suffix == ".pyc":
                continue
            if len(parts) >= 2 and parts[-2].endswith(".dist-info") and parts[-1] == "RECORD":
                continue
            if entry.resolve() not in tracked:
                raise ValueError("untracked file in site-packages: " + entry.relative_to(site_dir).as_posix())


def inspect(items):
    dists = {}
    for d in md.distributions():
        key = name(d.metadata["Name"])
        if key in dists:
            raise ValueError("ambiguous duplicate distribution")
        dists[key] = (d, inventory(d))
    _check_site_packages(dists)
    result = []
    for item in items:
        d, rows = dists[name(item["distribution"])]
        names = [item["module"], *item.get("modules", [])]
        roots = Path(d.locate_file("")).resolve()
        origins = {}
        for n in names:
            obj = importlib.import_module(n)
            path = Path(obj.__file__).resolve()
            if rows.get(path.relative_to(roots).as_posix()) != sha(path):
                raise ValueError("module not owned by distribution")
            origins[n] = str(path)
        if "wheel" in item:
            match_wheel(item["wheel"]["path"], d, rows)
        result.append({"version": d.version, "tree_sha256": stable(rows), "origins": origins})
    dep = [(k, d.version, stable(rows)) for k, (d, rows) in sorted(dists.items())]
    return {"packages": result, "environment_sha256": stable(dep)}


if __name__ == "__main__":
    try:
        print(json.dumps(inspect(json.load(sys.stdin))))
    except Exception as exc:  # noqa: BLE001 - top-level isolated JSON error boundary
        print(json.dumps({"error": type(exc).__name__ + ": " + str(exc)[:256]}))
