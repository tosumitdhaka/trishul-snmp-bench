"""Manifest-driven local benchmark pilot; no automatic package installation."""
import argparse
import json
import sys
from pathlib import Path

from core.common import read
from core.identity import inspect
from core.manifest import load


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    subs = ap.add_subparsers(dest="cmd", required=True)
    for name in ("inspect", "lock", "plan", "run", "replay", "compare"):
        p = subs.add_parser(name)
        p.add_argument("file", type=Path)
        if name == "run":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--warmup", type=int, default=0)
            p.add_argument("--repeats", type=int, default=1)
            p.add_argument("--order", choices=("balanced-serial", "serial"), default="balanced-serial")
            p.add_argument("--drift-control", dest="drift_control", default=None)
        if name in ("replay", "compare"):
            p.add_argument("receipt", type=Path)
            p.add_argument("--artifact-dir", type=Path, default=None)
        if name == "compare":
            p.add_argument("--require-qualified", action="store_true",
                           help="fail unless independent release qualification is present")
            p.add_argument("--pair", nargs=2, type=Path, action="append",
                           metavar=("MANIFEST", "RECEIPT"), default=[])
    args = ap.parse_args()
    if args.cmd in ("inspect", "lock"):
        result, _ = inspect(read(args.file), args.file.absolute().parent)
    elif args.cmd == "plan":
        result = load(args.file)[0]
    else:
        from core.driver import dispatch
        result = dispatch(args)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    if args.cmd == "compare" and (
        result["qualification"] == "HOLD" or (args.require_qualified and not result["qualified"])
    ):
        sys.exit(1)
    if args.cmd == "run":
        statuses = [status for _, status in result["status"]]
        if not any(s.endswith("_ok") for s in statuses) or any(
                s in {"mismatch", "error", "blocked"} for s in statuses):
            sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, RuntimeError, TypeError, ImportError) as exc:
        sys.exit("bench: " + str(exc))
