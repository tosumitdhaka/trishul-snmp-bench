"""Trusted offline two-module SMIv2 semantic profile. No participant imports."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def config(profile):
    require(profile["id"] == "smi.v2.compile.local-dependency", "unknown SMI capability")
    lock = json.loads(Path(profile["oracle"]).read_text(encoding="utf-8"))
    for name in lock["sources"]:
        require(name.isascii() and name.replace("-", "").replace(".", "").isalnum()
                and Path(name).suffix in {".mib", ".txt"}, "invalid fixture filename")
    return lock


@contextmanager
def prepare(profile, workdir):
    lock = config(profile)
    oracle_dir = Path(profile["oracle"]).parent
    standards = oracle_dir / profile["params"]["standards_dir"]
    root = Path(workdir) / "mib-input"
    root.mkdir()
    out = Path(workdir) / "mib-output"
    out.mkdir()
    # Stage only the exact closure, not arbitrary siblings in the external tree.
    for name, expected in lock["sources"].items():
        src = (Path(__file__).parent / "fixtures" if name.endswith(".mib") else standards) / name
        content = src.read_bytes()
        require(sha256(content).hexdigest() == expected, f"changed source: {name}")
        (root / name).write_bytes(content)

    class Session:
        context = {"source": str(root), "output": str(out), "target": lock["target"],
                   "subjects": sorted(lock["modules"])}

        def finish(self):
            return {"sources": {p.name: digest(p) for p in root.iterdir()},
                    "outputs": {p.name: digest(p) for p in out.iterdir() if p.is_file()}}

    yield Session()


def verify(profile, fixture, observed):
    """Functional projection only. Never combine cross-engine elapsed times here."""
    lock = config(profile)
    require(fixture["sources"] == lock["sources"], "source identity mismatch")
    require(observed["modules"] == lock["modules"], "symbol/import projection mismatch")
    require(observed["target"] == lock["target"], "requested target mismatch")
    outcomes = observed["outcomes"]
    names = {Path(n).stem for n in lock["sources"]}
    require(set(lock["modules"]) <= set(outcomes) <= names, "wrong compiled module set")
    require(all(v == "compiled" for v in outcomes.values()), "non-compiled module")
    require(observed["missing"] in ([], None) and (observed["warnings"] is None or
            type(observed["warnings"]) is int and observed["warnings"] == 0),
            "incomplete/diagnostic-bearing result")
    require(set(fixture["outputs"]) == {n + ".json" for n in outcomes},
            "unexpected output or missing compiled artifact")
    require(all(len(v) == 64 and set(v) <= set("0123456789abcdef")
                for v in fixture["outputs"].values()), "invalid native artifact fingerprint")
    require(observed["artifact_hashes"] == fixture["outputs"], "artifact evidence mismatch")
    return {"modules": observed["modules"], "target": lock["target"],
            "compiled": sorted(outcomes), "supplied_not_emitted": sorted(names - set(outcomes)),
            "warnings": observed["warnings"], "reported_missing": observed["missing"], "comparison": "functional-only"}
