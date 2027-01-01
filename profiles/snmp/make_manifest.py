"""Materialize host-local arms from explicit pins; neither downloads nor installs anything."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile", choices=["integer", "mixed", "mixed-values"])
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument("--venvs", type=Path, required=True)
    p.add_argument("--arms", type=Path, default=HERE / "arms.json")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    arms = []
    for arm in json.loads(args.arms.read_text(encoding="utf-8"))["arms"]:
        # Keep the venv interpreter path; resolving its symlink may select the
        # system prefix and therefore attest a completely different install.
        identity = {"runtime": str((args.venvs / arm["runtime"]).absolute()),
                    "packages": arm["packages"]}
        for package in identity["packages"]:
            wheel = package["wheel"]
            wheel["path"] = str((args.wheelhouse / wheel.pop("filename")).resolve(strict=True))
        with tempfile.TemporaryDirectory() as d:
            draft = Path(d) / "identity.json"
            draft.write_text(json.dumps(identity), encoding="utf-8")
            checked = subprocess.run([sys.executable, "-B", str(ROOT / "bench.py"), "inspect", str(draft)],
                                     text=True, stdout=subprocess.PIPE, check=True)
        descriptor = ROOT / "adapters" / "snmp" / (arm["adapter"] + ".json")
        arms.append({"id":arm["id"], "adapter":str(descriptor), "identity":json.loads(checked.stdout)})
    suite = ROOT / "suites" / "snmp"
    manifest = {"schema":1, "profile":{"id":"snmp.v2c.get." + args.profile,
                "suite":str(suite / "suite.json"), "oracle":str(suite / "oracle.json"), "params":{}},
                "controls":{"mode":"functional"}, "arms":arms}
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
