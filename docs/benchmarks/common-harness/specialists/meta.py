"""Versioned specialist launch contract and independent hosted source inventory."""

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMMON = HERE.parent
sys.path.insert(0, str(COMMON))
from configuration import load_config  # noqa: E402
from contract import digest, need, sha  # noqa: E402
from install import get_or_fetch  # noqa: E402

SCHEMA = "neutral-specialist-smoke/1"
ORIGINAL_PATH = "docs/benchmarks/trishul-snmp-0.7.4_vs_pysnmp-7.1.38"
canonical = COMMON.parent / "trishul-snmp-0.7.4"
PARENT = (
    canonical
    if (canonical / "protocol.py").is_file()
    else COMMON.parent / "trishul-snmp-0.7.4_vs_pysnmp-7.1.38"
)
ANCHOR = json.loads((HERE / "sources.json").read_text())
PROFILES = {
    "capacity": ("responder-capacity", ["T", "P"], "F"),
    "wide": ("wide-table", ["T", "D", "E"], "F"),
    "heavy": ("heavy", ["T", "D", "E"], "F"),
    "notification-send": ("notifications", ["T", "D", "E"], "F"),
    "notification-listen": ("notifications", ["T", "E"], "F"),
    "collector": ("collector", ["T", "E"], "F"),
    "v3": ("v3", ["T", "E"], "netsnmp"),
}
ROLE = {"T": "local", "P": "runtime", "F": "fixture"}


def git_blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


def source(profile, root=None):
    root = PARENT if root is None else root
    folder = PROFILES[profile][0]
    files = {
        k: v
        for k, v in ANCHOR["blobs"].items()
        if "/" not in k
        or k.startswith(folder + "/")
        or (profile == "wide" and k == "responder-capacity/support.py")
    }
    values = {}
    for file, h in files.items():
        data = (root / file).read_bytes()
        need(git_blob(data) == h, "pinned specialist source drift: " + file)
        values[file] = data.decode()
    return values


def config(path):
    path = path.resolve()
    c = json.loads(path.read_text())
    need(
        set(c) == {"schema", "participants", "fixtures", "trials"} and c["schema"] == SCHEMA,
        "specialist config",
    )
    p = load_config(path.parent / c["participants"])
    arms = {a["id"]: a for a in p["participants"]}
    need(
        set(c["fixtures"]) == {"python"} and c["fixtures"]["python"] in arms,
        "separate fixed fixture",
    )
    f = arms[c["fixtures"]["python"]]
    need(api(f) == "T", "fixed peer must match reviewed pure-Python fixture API")
    ids = set()
    for t in c["trials"]:
        need(
            set(t) == {"id", "trishul", "pysnmp", "profiles"}
            and t["trishul"] in arms
            and t["pysnmp"] in arms,
            "trial roles",
        )
        need(
            t["id"] not in ids and t["id"].replace("-", "").replace("_", "").isalnum(),
            "unique trial ID",
        )
        ids.add(t["id"])
        need(
            t["profiles"]
            and len(t["profiles"]) == len(set(t["profiles"]))
            and set(t["profiles"]) <= set(PROFILES),
            "profile IDs",
        )
    need(ids, "no trials")
    return c, arms


def api(a):
    names = {r["package"] for r in a["wheels"]}
    if names == {"trishul-snmp"} and a["variant"] == "manager":
        return "T"
    if names == {"pysnmp", "pyasn1"} and a["variant"] in ("v1arch", "v3arch"):
        return "P"
    # PyO3/sync or unsupported distribution API must never be disguised as T/P.
    return None


def arch_payload(files):
    out = sorted([n, v] for n, v in files.items() if ".dist-info/" not in n)
    return [len(out), digest(out)]


def lock(roles, profile, old, cache, allow):
    from install import audit_wheel

    rows = []
    closure = {}
    for role, a in roles.items():
        closure[role] = []
        for wheel in a["wheels"]:
            _, files = get_or_fetch(wheel, cache, allow)
            rows.append(
                {
                    "package": wheel["package"],
                    "version": wheel["version"],
                    "file": wheel["file"],
                    "sha256": wheel["sha256"],
                    "role": ROLE[role],
                    "payload": arch_payload(files),
                }
            )
            closure[role].append(wheel)
    if profile == "v3":
        add = json.loads(old["v3/additional.lock.json"])
        for r in add["extra"]:
            wheel = {k: v for k, v in r.items() if k != "payload"}
            wheel["source"] = "pypi"
            p, files = get_or_fetch(wheel, cache, allow)
            need(arch_payload(files) == r["payload"], "locked v3 dependency payload")
            audit_wheel(p, wheel)
            for role in closure:
                closure[role].append(wheel)
    return rows, closure


def descriptor(profile, trial, roles, rows, orig, interpreter, fixture):
    return {
        "schema": SCHEMA,
        "source_anchor": ANCHOR["capacity_commit"]
        if profile == "capacity"
        else (ANCHOR["wide_commit"] if profile == "wide" else ANCHOR["commit"]),
        "original_source_path": ORIGINAL_PATH,
        "profile": profile,
        "trial": trial,
        "roles": {r: {"id": a["id"], "wheels": a["wheels"]} for r, a in roles.items()},
        "runtime_paths": PROFILES[profile][1],
        "fixture_role": fixture,
        "interpreter": interpreter,
        "original": {k: sha(v.encode()) for k, v in orig.items()},
        "role_lock": rows,
    }
