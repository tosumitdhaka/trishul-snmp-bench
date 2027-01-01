"""Recompute a NEW full-run CSV from explicit raw input; never overwrites frozen references."""

import argparse
import importlib.util
import json
import sys
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile", choices=["codec", "startup", "mib"])
    p.add_argument(
        "study", type=Path, help="trusted release study root containing codec/ and startup-mib/"
    )
    p.add_argument("raw", type=Path)
    p.add_argument("csv", type=Path, help="new output CSV (exclusive creation)")
    a = p.parse_args()
    folder = (a.study / ("codec" if a.profile == "codec" else "startup-mib")).resolve()
    sys.path.insert(0, str(folder))
    spec = importlib.util.spec_from_file_location("validated_profile_replay", folder / "replay.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    data = json.loads(a.raw.read_bytes())
    if data["profile"] != a.profile or data["smoke"] is not False:
        raise ValueError("not the requested full profile")
    result = mod.validate(data)
    csv = mod.csvtext(data)
    with a.csv.open("x", newline="") as out:
        out.write(csv)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
