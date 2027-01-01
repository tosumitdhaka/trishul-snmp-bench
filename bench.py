#!/usr/bin/env python3
"""Shared suite registry and execution entrypoint; profile semantics stay in the suite."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def registry():
    suites = {}
    for path in sorted((ROOT / "suites").glob("*/suite.json")):
        entry = json.loads(path.read_text())
        if entry.get("schema") != "trishul-bench-suite/1" or entry.get("id") != path.parent.name:
            raise ValueError(f"Malformed suite descriptor: {path.name}")
        if entry["id"] in suites:
            raise ValueError("Duplicate suite")
        suites[entry["id"]] = entry
    return suites


def main(argv):
    suites = registry()
    if not argv or argv[0] in {"-h", "--help", "list"}:
        print("Usage: python3 -B bench.py list | verify | SUITE ACTION [ARGS]")
        for key, entry in suites.items():
            print(f"{key}: {entry['name']}; actions: {', '.join(entry['actions'])}")
        print("verify: offline reference evidence only; no live timing")
        return 0
    command, *args = argv
    if command == "verify":
        target = ROOT / "tools/verify_reference.py"
    elif command in suites and args:
        action, *args = args
        entry = suites[command]["actions"].get(action)
        if entry is None:
            print("Use 'list' for the suite's actions.", file=sys.stderr)
            return 2
        target = (ROOT / entry["script"]).resolve()
        if not args:
            args = entry.get("default_args", [])
        prefix = entry.get("prefix_args", [])
        if not isinstance(prefix, list) or not all(isinstance(x, str) for x in prefix):
            raise ValueError("Malformed action prefix")
        args = [*prefix, *args]
    else:
        print("Use 'list' for available suite commands.", file=sys.stderr)
        return 2
    if not target.is_relative_to(ROOT) or target.suffix != ".py" or not target.is_file():
        print("The suite descriptor does not identify a local Python entrypoint.", file=sys.stderr)
        return 2
    return subprocess.run([sys.executable, "-B", str(target), *args], cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
