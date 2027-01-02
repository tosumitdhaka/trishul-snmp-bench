"""Manifest-driven local benchmark pilot; no automatic package installation."""
import argparse
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

from core.common import read
from core.identity import inspect
from core.manifest import load


def _pack_evidence(manifest_path: Path, receipt_path: Path, out_path: Path, compare_path: Path | None) -> dict:
    if out_path.exists():
        raise ValueError("evidence pack destination already exists")
    files: list[tuple[str, bytes]] = []
    for name, src in (("manifest.json", manifest_path), ("receipt.json", receipt_path)):
        files.append((name, src.read_bytes()))
    if compare_path is not None:
        files.append(("compare.json", compare_path.read_bytes()))
    checksum_lines = [
        f"{hashlib.sha256(raw).hexdigest()}  {name}" for name, raw in files
    ]
    replay_txt = (
        b"Offline replay command:\n"
        b"  python3 -B bench.py replay manifest.json receipt.json\n"
        b"Compare command:\n"
        b"  python3 -B bench.py compare manifest.json receipt.json\n"
    )
    files.append(("REPLAY.txt", replay_txt))
    files.append(("checksums.sha256", ("\n".join(checksum_lines) + "\n").encode("utf-8")))
    with tarfile.open(out_path, "w:gz") as tf:
        for name, raw in files:
            info = tarfile.TarInfo(name=f"evidence-pack/{name}")
            info.size = len(raw)
            info.mtime = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    pack_sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    return {
        "packed": True,
        "archive": str(out_path),
        "sha256": pack_sha,
        "files": [name for name, _ in files],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    subs = ap.add_subparsers(dest="cmd", required=True)
    for name in ("inspect", "lock", "plan", "run", "replay", "compare", "pack"):
        p = subs.add_parser(name)
        p.add_argument("file", type=Path)
        if name == "run":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--warmup", type=int, default=0)
            p.add_argument("--repeats", type=int, default=1)
            p.add_argument("--order", choices=("balanced-serial", "serial"), default="balanced-serial")
            p.add_argument("--drift-control", dest="drift_control", default=None)
        if name in ("replay", "compare", "pack"):
            p.add_argument("receipt", type=Path)
        if name in ("replay", "compare"):
            p.add_argument("--artifact-dir", type=Path, default=None)
        if name == "compare":
            p.add_argument("--pair", nargs=2, type=Path, action="append",
                           metavar=("MANIFEST", "RECEIPT"), default=[])
        if name == "pack":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--compare", type=Path, default=None)
    args = ap.parse_args()
    if args.cmd in ("inspect", "lock"):
        result, _ = inspect(read(args.file), args.file.absolute().parent)
    elif args.cmd == "plan":
        result = load(args.file)[0]
    elif args.cmd == "pack":
        result = _pack_evidence(args.file, args.receipt, args.out, args.compare)
    else:
        from core.driver import dispatch
        result = dispatch(args)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    if args.cmd == "run":
        statuses = [status for _, status in result["status"]]
        if (not any(s.endswith("_ok") for s in statuses)
                or any(s in {"mismatch", "error", "blocked"} for s in statuses)
                or result.get("required_arms_failed")):
            sys.exit(1)
    elif args.cmd == "compare" and (result.get("verdict") == "HOLD" or not result.get("valid", True)):
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, RuntimeError, TypeError, ImportError) as exc:
        sys.exit("bench: " + str(exc))
