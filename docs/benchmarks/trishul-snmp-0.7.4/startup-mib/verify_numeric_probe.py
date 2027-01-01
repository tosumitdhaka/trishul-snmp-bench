"""Verify frozen untimed default numeric MIB-read census (stdlib only)."""

import hashlib
import json
import tempfile
from pathlib import Path

from fixture import generate
from spec import FIRST, HERE, base, files, oid

PHASES = (
    "public_api_import",
    "default_construct",
    "open",
    "first_numeric_get",
    "positive_lazy_catalog_setup",
    "positive_cold_symbolic",
)
VALID = ("audit-open", "path-read_bytes-success", "path-read_text-success")


def guard(g, c):
    base.need(
        g["cpu"] == c
        and g["as_bytes"] == [base.CAP, base.CAP]
        and type(g["threads"]) is int
        and g["threads"] > 0,
        "cap/affinity",
    )


def census(rows):
    totals = {"artifact_read_success": 0, "artifact_audit_open": 0, "code_audit_open": 0}
    keys = set()
    for r in rows:
        k = r["mechanism"], r["artifact"], r["thread"]
        base.need(
            k not in keys
            and k[0] in VALID
            and k[2] in ("loop", "worker-1")
            and type(r["count"]) is int
            and r["count"] > 0,
            "invalid census row",
        )
        keys.add(k)
        name = r["artifact"]
        kind = name.split(":", 1)[0]
        base.need(
            kind in ("fixture", "other-artifact", "trishul-mib-code")
            and "/" not in name
            and "\\" not in name,
            "unsafe artifact label",
        )
        if kind == "trishul-mib-code":
            if k[0] == "audit-open":
                totals["code_audit_open"] += r["count"]
        elif k[0] == "audit-open":
            totals["artifact_audit_open"] += r["count"]
        else:
            totals["artifact_read_success"] += r["count"]
    return totals


def validate(d):
    base.need(
        d["profile"] == "untimed-default-numeric-census" and d["files"] == files(),
        "source identity",
    )
    client, peer, ctrl = d["caps"]
    base.need(len({client, peer, ctrl}) == 3, "distinct CPUs")
    c = d["client"]
    p = d["peer"]
    w = d["controller"]
    for q, a in ((w, ctrl), (c, client), (p["initial"], peer)):
        guard(q["guard"], a)
        base.need(q["negative_cap"] == "ENOMEM", "negative cap")
    guard(w["end_guard"], ctrl)
    guard(c["end_guard"], client)
    guard(p["final"]["guard"], peer)
    lock = json.loads((HERE.parent / "wheels.lock").read_bytes())
    wanted = {r["package"]: [r["version"], *r["payload"]] for r in lock if r["role"] == "local"}
    base.need(
        c["packages"] == p["final"]["packages"] == wanted and p["final"]["handled"] == 1,
        "installed package/peer result",
    )
    base.need(
        c["default_bundle_argument"] == "omitted"
        and c["typed_numeric_reply"] == [[1, 3, 6, 1, 4, 1, 32473, 7, 1, 0], "integer", 42017],
        "numeric typed result",
    )
    base.need(c["positive_oid"] == list(oid(*FIRST)), "positive symbolic lookup")
    with tempfile.TemporaryDirectory() as td:
        base.need(c["fixture"] == generate(Path(td) / "fixture"), "positive fixture identity")
    base.need(set(c["phases"]) == set(PHASES), "census boundaries")
    summary = {n: census(c["phases"][n]) for n in PHASES}
    for n in ("public_api_import", "default_construct", "open", "first_numeric_get"):
        q = summary[n]
        base.need(
            q["artifact_read_success"] == q["artifact_audit_open"] == 0,
            "frozen default artifact observation changed",
        )
    base.need(
        summary["public_api_import"]["code_audit_open"] == 7, "implementation code open count"
    )
    base.need(
        summary["positive_lazy_catalog_setup"]["artifact_read_success"] == 2
        and summary["positive_cold_symbolic"]["artifact_read_success"] == 1,
        "known positive artifact reads",
    )
    expected = {
        "positive_lazy_catalog_setup": {"fixture:manifest.json", "fixture:oid_index.json"},
        "positive_cold_symbolic": {"fixture:BENCH-00-MIB.json"},
    }
    for n, artifacts in expected.items():
        rows = [r for r in c["phases"][n] if r["mechanism"] == "path-read_bytes-success"]
        base.need(
            {r["artifact"] for r in rows} == artifacts
            and all(r["thread"] == "loop" and r["count"] == 1 for r in rows),
            "positive successful read/thread",
        )
    return summary


def main():
    h = json.loads((HERE / "numeric-probe.sha256.json").read_bytes())
    base.need(
        set(h)
        == {
            "numeric_probe.py",
            "numeric-default-probe.json",
            "verify_numeric_probe.py",
            "test_numeric_probe.py",
        },
        "manifest keys",
    )
    for n, v in h.items():
        base.need(
            hashlib.sha256((HERE / n).read_bytes()).hexdigest() == v, "probe artifact hash " + n
        )
    print(
        json.dumps(
            validate(json.loads((HERE / "numeric-default-probe.json").read_bytes())),
            sort_keys=True,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
