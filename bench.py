"""Manifest-driven local benchmark pilot; no automatic package installation."""
import argparse
import json
from pathlib import Path
import sys
from core.common import read
from core.identity import inspect
from core.manifest import load


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    subs = ap.add_subparsers(dest="cmd", required=True)
    for name in ("inspect","plan","run","replay"):
        p = subs.add_parser(name)
        p.add_argument("file", type=Path)
        if name == "run":
            p.add_argument("--out", type=Path, required=True)
        if name == "replay":
            p.add_argument("receipt", type=Path)
    args = ap.parse_args()
    if args.cmd == "inspect":
        result, _ = inspect(read(args.file), args.file.absolute().parent)
    elif args.cmd == "plan":
        result = load(args.file)[0]
    else:
        from core.driver import dispatch
        result = dispatch(args)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    if args.cmd == "run":
        statuses = [status for _, status in result["status"]]
        if not any(s.endswith("_ok") for s in statuses) or any(
                s in {"mismatch","error","blocked"} for s in statuses):
            sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, RuntimeError, TypeError, ImportError) as exc:
        sys.exit("bench: " + str(exc))
