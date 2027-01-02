"""Materialize host-local arms from explicit pins; neither downloads nor installs anything."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

PROFILE_ALIASES = {
    "integer": "snmp.v2c.get.integer",
    "mixed": "snmp.v2c.get.mixed",
    "mixed-typed": "snmp.v2c.get.mixed-typed",
    "mixed-values": "snmp.v2c.get.mixed-values",
    "serial500": "snmp.v2c.get.serial500",
    "batch10": "snmp.v2c.get.batch10",
    "batch20": "snmp.v2c.get.batch20",
    "concurrent32": "snmp.v2c.get.concurrent32",
    "toobig": "snmp.v2c.get.toobig",
    "walk.getnext": "snmp.v2c.walk.getnext",
    "walk.bulk200": "snmp.v2c.walk.bulk200",
    "set.readback": "snmp.v2c.set.readback",
    "v1.get.integer": "snmp.v1.get.integer",
    "v3.usm.get": "snmp.v3.usm.get",
    "usm": "snmp.v3.usm.get",
}


def _resolve_profile_id(name: str) -> str:
    if name in PROFILE_ALIASES:
        return PROFILE_ALIASES[name]
    if name.startswith("snmp."):
        return name
    raise ValueError(f"unknown SNMP profile: {name!r}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile", help="Profile alias (e.g. integer, mixed-typed, mixed-values, batch20) or full snmp.* id")
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument("--venvs", type=Path, required=True)
    p.add_argument("--arms", type=Path, default=HERE / "arms.json")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--transport", choices=["udp", "udp6", "tcp"], default=None)
    p.add_argument("--allow-ephemeral-ports", action="store_true")
    p.add_argument("--timing-scope", choices=["startup-inclusive", "steady-state"], default=None)
    p.add_argument("--warmup-ops", type=int, default=None)
    p.add_argument("--measure-ops", type=int, default=None)
    p.add_argument("--cpu", type=int, default=0)
    p.add_argument("--required-arms", nargs="*", default=None)
    args = p.parse_args()

    profile_id = _resolve_profile_id(args.profile)
    params: dict = {}
    if args.transport is not None:
        params["transport"] = args.transport
    if args.allow_ephemeral_ports:
        params["allow_ephemeral_ports"] = True
    if args.timing_scope is not None:
        params["timing_scope"] = args.timing_scope
    if args.warmup_ops is not None:
        params["warmup_ops"] = args.warmup_ops
    if args.measure_ops is not None:
        params["measure_ops"] = args.measure_ops

    arms = []
    for arm in json.loads(args.arms.read_text(encoding="utf-8"))["arms"]:
        # Keep the venv interpreter path; resolving its symlink may select the
        # system prefix and therefore attest a completely different install.
        identity = {
            "runtime": str((args.venvs / arm["runtime"]).absolute()),
            "packages": arm["packages"],
        }
        for package in identity["packages"]:
            wheel = package["wheel"]
            wheel["path"] = str((args.wheelhouse / wheel.pop("filename")).resolve(strict=True))
        with tempfile.TemporaryDirectory() as d:
            draft = Path(d) / "identity.json"
            draft.write_text(json.dumps(identity), encoding="utf-8")
            checked = subprocess.run(
                [sys.executable, "-B", str(ROOT / "bench.py"), "inspect", str(draft)],
                text=True,
                stdout=subprocess.PIPE,
                check=True,
            )
        out_dir = args.out.absolute().parent
        def _rel(target: Path | str, base_dir: Path = out_dir) -> str:
            return os.path.relpath(Path(target).absolute(), base_dir)
        lock = json.loads(checked.stdout)
        lock["runtime"] = _rel(identity["runtime"])
        for pkg in lock.get("packages", []):
            pkg["wheel"]["path"] = _rel(pkg["wheel"]["path"])
        descriptor = ROOT / "adapters" / "snmp" / (arm["adapter"] + ".json")
        arms.append({"id": arm["id"], "adapter": _rel(descriptor), "identity": lock})

    out_dir = args.out.absolute().parent
    def _rel_path(target: Path) -> str:
        return os.path.relpath(target.absolute(), out_dir)
    suite = ROOT / "suites" / "snmp"
    controls: dict = {"mode": "functional"}
    if args.timing_scope == "steady-state":
        controls = {
            "mode": "controlled",
            "cpu": args.cpu,
            "timing_scope": "steady-state",
            "warmup_ops": args.warmup_ops or 0,
            "measure_ops": args.measure_ops or 1,
        }
    manifest: dict = {
        "schema": 1,
        "profile": {
            "id": profile_id,
            "suite": _rel_path(suite / "suite.json"),
            "oracle": _rel_path(suite / "oracle.json"),
            "params": params,
        },
        "controls": controls,
        "arms": arms,
    }
    if args.required_arms:
        manifest["required_arms"] = list(args.required_arms)
    with tempfile.NamedTemporaryFile(dir=out_dir, mode="w", encoding="utf-8") as tmp:
        json.dump(manifest, tmp)
        tmp.flush()
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "bench.py"), "plan", tmp.name],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
