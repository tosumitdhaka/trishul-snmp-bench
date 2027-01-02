"""Build a manifest from user-selected local installs and the public inspect command."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from copy import deepcopy
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arms", type=Path, default=HERE/"arms.json", help="external arm/material lock")
    parser.add_argument("--venvs", type=Path, required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--standards", type=Path, required=True, help="directory of the three locked .txt files")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--required-arms", nargs="*", default=None)
    args = parser.parse_args()
    if args.out.exists():
        raise ValueError("output already exists")
    suite = ROOT / "suites" / "smi"
    oracle = suite / "oracle.json"
    standards = args.standards.resolve(strict=True)
    def relative(path):
        return os.path.relpath(path, args.out.absolute().parent)
    profile = {"suite": relative(suite / "suite.json"), "oracle": relative(oracle),
               "id": "smi.v2.compile.local-dependency",
               "params": {"standards_dir": os.path.relpath(standards, oracle.parent)}}
    arms = []
    config = json.loads(args.arms.read_text())
    for arm in config["arms"]:
        if arm["adapter"] not in {"trishul_smi", "trishul_smi_rust_py", "pysmi"}:
            raise ValueError("no SMI driver for requested adapter")
        runtime = (args.venvs / arm["runtime"]).absolute()
        packages = [deepcopy(config["materials"][p]) for p in arm["packages"]]
        for pkg in packages:
            wheel = pkg["wheel"]
            wheel["path"] = str((args.wheelhouse / wheel.pop("filename")).absolute())
        with tempfile.TemporaryDirectory() as temp:
            draft = Path(temp) / "build.json"
            draft.write_text(json.dumps({"runtime": str(runtime), "packages": packages}))
            lock = json.loads(subprocess.check_output([sys.executable, "-B", str(ROOT/"bench.py"),
                                                      "inspect", str(draft)]))
        lock["runtime"] = relative(runtime)
        for pkg in lock["packages"]:
            pkg["wheel"]["path"] = relative(pkg["wheel"]["path"])
        arms.append({"id": arm["id"], "adapter": relative(ROOT / "adapters" / "smi" /
                     (arm["adapter"] + ".json")), "identity": lock})
    pins = [{"path": relative((suite / "fixtures" if n.endswith(".mib") else standards) / n),
             "sha256": h} for n, h in json.loads(oracle.read_text())["sources"].items()]
    result = {"schema": 1, "profile": profile, "arms": arms, "inputs": pins, "controls": {"mode": "functional"}}
    if args.required_arms:
        result["required_arms"] = list(args.required_arms)
    # Invoke actual plan, validating all local pins before exposing a manifest.
    with tempfile.NamedTemporaryFile(dir=args.out.absolute().parent, mode="w", encoding="utf-8") as tmp:
        json.dump(result, tmp)
        tmp.flush()
        subprocess.run([sys.executable, "-B", str(ROOT / "bench.py"), "plan", tmp.name],
                       check=True, stdout=subprocess.DEVNULL)
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
