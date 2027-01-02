"""Bind the native-only CLI descriptor and draft executable identity to one ELF.

Output JSON contains a generated descriptor and inspect input. Write the descriptor
at a fresh chosen location and feed identity to `bench.py inspect` to finish the
lock. No PATH lookup, implicit download, or wrapping a Python `tsmi` entrypoint.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from rust_cli import identity, validate_binary


def bind(binary, sha256, runtime):
    path = validate_binary(binary, sha256)
    ident = identity(path)
    python = Path(runtime)
    if not python.is_absolute() or not python.is_file():
        raise ValueError("require explicit interpreter")
    script = str(HERE / "rust_cli.py")
    args = ["-I", "-B", script, "--binary", str(path), "--sha256", sha256]
    descriptor = json.loads((HERE / "tsmi_rust_cli.json").read_text())
    descriptor["argv"] = ["{runtime}", *args]
    descriptor["files"] = [str(HERE / f) for f in descriptor["files"]]
    return {"descriptor": descriptor, "identity": {"runtime": str(python), "executable": {
        "name": ident["name"], "version": ident["version"], "version_mode": "wrapper",
        "target": str(path), "target_sha256": sha256, "version_args": [*args, "--version-json"]}}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--runtime", required=True)
    args = parser.parse_args()
    print(json.dumps(bind(args.binary, args.sha256, args.runtime), indent=2))


if __name__ == "__main__":
    main()
