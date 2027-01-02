"""Optional isolated downstream-consumer correctness proof, NOT a timer.

Run with a separate sealed Python SNMP 0.7.3 venv: python -I -B consumer_probe.py
... . Never install into a SMI arm or transfer a raw bundle into public receipts.
Independent caller supplies the previously verified bundle inventory commitment.
Profiles, query IDs and output fields are fixed; hashes commit the raw answers
without exporting MIB names, descriptions, paths, errors, or source text.
"""
import argparse
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import os
import re
import stat
import sys
import zipfile
from itertools import islice
from pathlib import Path

VERSION = "0.7.3"
COMMIT = "6458689a3c2ac7f6f902d695d03af66d651ec919"
WHEEL_SHA = "ce15bc0fc00640e5ae559915ebdf7679368c0600bbab16e3413ccf62f7a15c59"
WHEEL_SIZE = 133205
PAYLOAD_SHA = "b33f483d4b609570062ed04066aa23454331af1615bdb14d0529b65967b70900"
WHEEL_URL = ("https://files.pythonhosted.org/packages/8b/a1/"
             "2ae0b38a2c2992449c1173246dedddac6302c207f4cab71a28f6bbe00334/"
             "trishul_snmp-0.7.3-py3-none-any.whl")
MAX_FILES, MAX_FILE, MAX_TOTAL = 10000, 128 << 20, 1 << 30
KEY = "1.3.6.1.4.1.32473.99.7"
ANCHOR = "1.3.6.1.4.1.32473.88"
OLD, NEW = "Z-CONSUMER-MIB::oldReading", "A-CONSUMER-MIB::newReading"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode()


def h(value):
    return hashlib.sha256(value).hexdigest()


def commit(label, value):
    return h(b"TSMI-PYTHON-CONSUMER-V1\0" + label.encode("ascii") + b"\0" + canonical(value))


def sha(value, size=64):
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{size}}}", value) is not None


def safe_name(name):
    return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,240}\.json", name) is not None and not name.startswith(".")


def read_regular(path, limit, *, unique=True):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        need(stat.S_ISREG(meta.st_mode) and (not unique or meta.st_nlink == 1)
             and 0 <= meta.st_size <= limit, "unsafe_file")
        data = stream.read(meta.st_size + 1)
        need(len(data) == meta.st_size, "changed_file")
        return data


def strict_json(raw):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            need(key not in obj, "duplicate_key")
            obj[key] = value
        return obj
    def bad(_):
        raise ValueError("nonfinite")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad)


def directory(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir(),
         "unsafe_directory")
    return path


def files_sha(files):
    """Matches the existing ordered artifact_witness.files [filename, SHA] pairs."""
    need(isinstance(files, list) and 2 < len(files) <= MAX_FILES, "inventory_count")
    need(all(isinstance(x, list) and len(x) == 2 and safe_name(x[0]) and sha(x[1])
             for x in files), "inventory_row")
    need(files == sorted(files) and len({x[0] for x in files}) == len(files), "inventory_order")
    return commit("bundle-files", files)


def inventory(bundle):
    root = directory(bundle)
    files, sidecars, total = [], {}, 0
    paths = list(islice(root.iterdir(), MAX_FILES + 1))
    need(len(paths) <= MAX_FILES, "inventory_count")
    for path in sorted(paths):
        need(len(files) < MAX_FILES and safe_name(path.name), "unexpected_bundle_entry")
        raw = read_regular(path, MAX_FILE)
        total += len(raw)
        need(total <= MAX_TOTAL, "bundle_size")
        files.append([path.name, h(raw)])
        if path.name in {"manifest.json", "oid_index.json"}:
            sidecars[path.name] = strict_json(raw)
    need(set(sidecars) == {"manifest.json", "oid_index.json"}, "missing_sidecar")
    manifest = sidecars["manifest.json"]
    index = sidecars["oid_index.json"]
    need(isinstance(manifest, dict) and manifest.get("schema_version") == "1.1"
         and isinstance(manifest.get("modules"), list), "unsupported_manifest")
    need(isinstance(index, dict) and index.get("schema_version") == "1.1"
         and isinstance(index.get("oids"), dict), "unsupported_index")
    modules = manifest["modules"]
    need(all(isinstance(row, dict) and isinstance(row.get("module"), str)
             and safe_name(row.get("file")) for row in modules), "bad_module_entries")
    names = [row["file"] for row in modules]
    owners = [row["module"] for row in modules]
    need(len(set(names)) == len(set(owners)) == len(modules) > 0 and
         set(names) | set(sidecars) == {x[0] for x in files} and not set(names) & set(sidecars),
         "manifest_inventory_mismatch")
    return {"files_sha256": files_sha(files), "files": len(files), "modules": len(modules),
            "bytes": total}, index["oids"]


def verify_consumer(wheel):
    """Before importing consumer code, verify pinned wheel and installed payload."""
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.prefix != sys.base_prefix,
         "consumer_requires_isolated_venv")
    data = read_regular(Path(wheel), WHEEL_SIZE, unique=False)
    need(len(data) == WHEEL_SIZE and h(data) == WHEEL_SHA, "consumer_wrong_wheel")
    dist = importlib.metadata.distribution("trishul-snmp")
    need(dist.version == VERSION and all("; extra ==" in dep for dep in (dist.requires or [])),
         "consumer_distribution")
    pkg = Path(dist.locate_file("trishul_snmp")).absolute()
    need(pkg.is_relative_to(Path(sys.prefix).absolute()) and pkg.resolve(strict=True) == pkg,
         "consumer_location")
    spec = importlib.util.find_spec("trishul_snmp")
    need(spec is not None and spec.origin is not None and
         Path(spec.origin).resolve(strict=True) == pkg / "__init__.py", "consumer_import")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        members = [n for n in z.namelist() if n.startswith("trishul_snmp/") and not n.endswith("/")]
        need(len(members) == len(set(members)) == 51, "consumer_members")
        expected = {n: h(z.read(n)) for n in members}
        need(commit("wheel-payload", expected) == PAYLOAD_SHA, "consumer_payload_lock")
        need(dist.read_text("METADATA") == z.read("trishul_snmp-0.7.3.dist-info/METADATA").decode(),
             "consumer_metadata")
    actual = {}
    for p in pkg.rglob("*"):
        need(not p.is_symlink(), "consumer_symlink")
        if p.is_file():
            rel = p.relative_to(pkg.parent).as_posix()
            # Bytecode is not from the signed wheel; disallow here, even if unrelated
            # tools previously invoked the venv without -B.
            need(rel in expected, "consumer_unexpected_file")
            actual[rel] = h(read_regular(p, 2 << 20, unique=False))
    need(actual == expected, "consumer_payload_mismatch")
    return {"version": VERSION, "source_commit": COMMIT, "wheel_sha256": WHEEL_SHA,
            "installed_files": len(actual), "payload_sha256": commit("wheel-payload", actual)}


def q(id_, kind, target, *, expect=None, owner=None, reads=None, priming=None, typed=None):
    return {"id": id_, "kind": kind, "target": target, "expect": expect or "ok",
            "owner": owner, "reads": reads, "priming": priming, "typed": typed}


def plan(profile):
    # A/B both execute the same fixed queries; real vendor names never enter receipts.
    unique = [q("anchor", "numeric", ANCHOR, owner="Q-CONSUMER-MIB::anchor", reads=1),
              q("exact", "numeric", KEY, owner=OLD, reads=1),
              q("instance", "typed", KEY + ".0", owner=OLD, reads=1,
                typed=["INTEGER", "volts", "on", "on(1)", 1]),
              q("qualified", "qualified_typed", OLD + ".0", owner=OLD, reads=1,
                typed=["INTEGER", "volts", "on", "on(1)", 1])]
    profiles = {
        "synthetic-unique": unique,
        "synthetic-collision": [
            q("anchor", "numeric", ANCHOR, owner="Q-CONSUMER-MIB::anchor", reads=1),
            q("cold", "typed", KEY + ".0", owner=NEW, reads="all",
              typed=["INTEGER", "degrees", "fault", "fault(1)", 1]),
            q("old-warm", "typed", KEY + ".0", owner=OLD, reads=1, priming=OLD,
              typed=["INTEGER", "volts", "on", "on(1)", 1]),
            q("old-qualified", "qualified", OLD, owner=OLD, reads=1),
            q("new-qualified", "qualified", NEW, owner=NEW, reads=1)],
        "synthetic-ancestor": [
            q("cold-prefix", "numeric", KEY, owner="P-CONSUMER-MIB::ancestor", reads=1),
            q("warm-exact", "typed", KEY + ".0", owner=OLD, reads=1, priming=OLD,
              typed=["INTEGER", "volts", "on", "on(1)", 1])],
        "synthetic-missing": [
            q("anchor", "numeric", ANCHOR, owner="Q-CONSUMER-MIB::anchor", reads=1),
            q("missing-qualified", "qualified", "MISSING-CONSUMER-MIB::orphan",
              expect="unknown_symbol", reads=0),
            q("missing-numeric", "numeric", KEY, expect="unknown_oid", reads="all")],
        "synthetic-partial": [
            q("partial-qualified", "qualified", "PARTIAL-CONSUMER-MIB::orphan",
              owner="PARTIAL-CONSUMER-MIB::orphan", reads=1),
            q("partial-numeric", "numeric", "9", owner="PARTIAL-CONSUMER-MIB::orphan",
              reads="all")],
        "real-vrrp-fs": [
            q("vrrp-root", "numeric", "1.3.6.1.2.1.68", owner="VRRP-MIB::vrrpMIB", reads=1),
            q("vrrp-scalar", "numeric", "1.3.6.1.2.1.68.1.1", owner="VRRP-MIB::vrrpNodeVersion", reads=1),
            q("vrrp-instance", "typed", "1.3.6.1.2.1.68.1.1.0",
              owner="VRRP-MIB::vrrpNodeVersion", reads=1),
            q("fs-root", "numeric", "1.3.6.1.4.1.52642"),
            q("fs-products", "numeric", "1.3.6.1.4.1.52642.1"),
            q("fs-switch", "numeric", "1.3.6.1.4.1.52642.1.1"),
            q("vrrp-root-qualified", "qualified", "VRRP-MIB::vrrpMIB"),
            q("vrrp-scalar-qualified", "qualified", "VRRP-MIB::vrrpNodeVersion"),
            q("fs-products-qualified", "qualified", "FS-SMI::products"),
            q("fs-switch-qualified", "qualified", "FS-SMI::switch")],
        "real-nscrtv": [q("system", "numeric", "1.3.6.1.4.1.17409.2.3.1.7"),
                        q("alarm", "numeric", "1.3.6.1.4.1.17409.2.2.11.1.2.1")],
        "real-zyxel": [q("series", "numeric", "1.3.6.1.4.1.890.1.5.13")],
    }
    need(profile in profiles, "unknown_profile")
    return profiles[profile]


def context(value):
    need(type(value) is dict and set(value) == {
        "producer", "version", "source_commit", "artifact_sha256", "source_manifest_sha256",
        "mode", "batch", "profile"}, "context_fields")
    need(value["producer"] in {"python", "rust"} and
         isinstance(value["version"], str) and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", value["version"])
         and sha(value["source_commit"], 40) and sha(value["artifact_sha256"])
         and sha(value["source_manifest_sha256"]) and value["mode"] in {"strict", "permissive"}
         and type(value["batch"]) is int and 0 <= value["batch"] <= 9, "context_values")
    need(isinstance(value["profile"], str), "profile_type")
    plan(value["profile"])
    fixed = {"real-vrrp-fs": ("strict", 3), "real-nscrtv": ("permissive", 7),
             "real-zyxel": ("permissive", 9)}
    if value["profile"] in fixed:
        need((value["mode"], value["batch"]) == fixed[value["profile"]], "real_batch_identity")
    return value


def projection(match):
    return [match.module, match.symbol, list(match.matched_oid), list(match.suffix),
            match.class_name, match.object_type, match.nodetype]


def owner_hash(name):
    return commit("qualified-owner", name)


def observe(bundle_path, row, lazy, modules):
    from trishul_snmp import IntegerValue, load_bundle
    from trishul_snmp.errors import (
        BundleValidationError,
        InvalidOidError,
        UnknownOidError,
        UnknownSymbolError,
    )
    from trishul_snmp.mib.render import enrich_varbinds
    from trishul_snmp.wire.message import SnmpMessage, decode_message, encode_message
    from trishul_snmp.wire.pdu import Pdu, PduType, RawVarBind

    def typed_vb(bundle, arcs):
        # Exercise actual BER decode of a fixed typed response, not MIB-derived
        # wire construction. No sockets and no device traffic.
        packed = encode_message(SnmpMessage(version=1, community="fixture",
            pdu=Pdu(pdu_type=PduType.RESPONSE, request_id=1, error_status=0, error_index=0,
                    varbinds=(RawVarBind(oid=arcs, value=IntegerValue(1)),))))
        raw = decode_message(packed).pdu.varbinds
        need(len(raw) == 1 and raw[0].oid == arcs and isinstance(raw[0].value, IntegerValue)
             and raw[0].value.value == 1, "typed_wire_mismatch")
        return enrich_varbinds(bundle, raw)[0]

    state, loaded, owner, out, typed, exact, oid = "ok", [0, 0, 0], None, None, None, None, None
    bundle = None
    def count():
        return len(bundle._registry._modules)
    try:
        bundle = load_bundle(bundle_path, lazy=lazy)
        loaded[0] = count()
        if row["priming"]:
            bundle.resolve(row["priming"])
        loaded[1] = count()
        if row["kind"] in {"qualified", "qualified_typed"}:
            oid = bundle.resolve(row["target"])
            module, symbol = row["target"].split("::")
            symbol = symbol.split(".", 1)[0]
            node = bundle.resolve_node(module, symbol)
            need(node is not None and node.module == module and node.name == symbol,
                 "qualified_identity_mismatch")
            suffix = row["target"].split("::")[1].split(".")[1:]
            need(oid == node.oid + tuple(map(int, suffix)), "qualified_numeric_mismatch")
            owner = f"{node.module}::{node.name}"
            out = [list(oid), list(node.oid), node.syntax, node.units, node.enums, node.constraints]
            exact = True
            if row["kind"] == "qualified_typed":
                vb = typed_vb(bundle, oid)
                typed = [node.syntax, vb.units, vb.enum_label, vb.display_value, vb.value.value]
                out.extend([typed, vb.display_name, None if vb.match is None else projection(vb.match)])
        else:
            match = bundle.lookup(row["target"])
            owner = f"{match.module}::{match.symbol}"
            exact = not bool(match.suffix)
            oid = match.matched_oid
            out = projection(match)
            metadata = bundle.lookup_metadata(row["target"])
            out.append(None if metadata is None else [metadata.syntax, metadata.units, metadata.enums])
            if row["kind"] == "typed":
                arcs = tuple(map(int, row["target"].split(".")))
                varbind = typed_vb(bundle, arcs)
                typed = [metadata.syntax if metadata else None, varbind.units, varbind.enum_label,
                         varbind.display_value, varbind.value.value]
                out.extend([typed, varbind.display_name,
                            None if varbind.match is None else projection(varbind.match)])
    except (UnknownOidError, UnknownSymbolError, InvalidOidError, BundleValidationError) as e:
        state = {UnknownOidError: "unknown_oid", UnknownSymbolError: "unknown_symbol",
                 InvalidOidError: "invalid_oid", BundleValidationError: "bundle_invalid"}.get(type(e), "bundle_invalid")
    if bundle is not None:
        loaded[2] = count()
    # Bind expected synthetic and representative anchors without outputting raw values.
    owner_code = owner_hash(owner) if owner is not None else None
    typed_code = commit("typed", typed) if typed is not None else None
    out_code = commit("answer", out) if state == "ok" else None
    return {"id": row["id"], "lazy": lazy, "status": state, "loaded": loaded,
            "owner_sha256": owner_code if state == "ok" else None,
            "answer_sha256": out_code, "typed_sha256": typed_code if state == "ok" else None,
            "exact": exact if state == "ok" else None,
            "oid_sha256": commit("numeric-oid", list(oid)) if state == "ok" else None}


def validate_rows(rows, profile, modules):
    specs = [(lazy, row) for lazy in (False, True) for row in plan(profile)]
    need(isinstance(rows, list) and len(rows) == len(specs), "row_count")
    expectations = []
    for (lazy, spec), row in zip(specs, rows, strict=True):
        need(type(row) is dict and set(row) == {"id", "lazy", "status", "loaded",
             "owner_sha256", "answer_sha256", "typed_sha256", "exact", "oid_sha256"}, "row_fields")
        need(row["id"] == spec["id"] and row["lazy"] is lazy and row["status"] in {
             "ok", "unknown_oid", "unknown_symbol", "invalid_oid", "bundle_invalid"}, "row_identity")
        loaded = row["loaded"]
        need(isinstance(loaded, list) and len(loaded) == 3 and
             all(type(n) is int and 0 <= n <= modules for n in loaded) and
             loaded == sorted(loaded), "row_loaded")
        ok = row["status"] == "ok"
        need((ok and sha(row["owner_sha256"]) and sha(row["answer_sha256"]) and
              type(row["exact"]) is bool and sha(row["oid_sha256"]) and
              (sha(row["typed_sha256"]) if spec["kind"] in {"typed", "qualified_typed"} else row["typed_sha256"] is None))
             or (not ok and all(row[k] is None for k in
                                  ("owner_sha256", "answer_sha256", "typed_sha256", "exact", "oid_sha256"))),
             "row_fields_status")
        meets = row["status"] == spec["expect"] and (
            spec["owner"] is None or row["owner_sha256"] == owner_hash(spec["owner"]))
        # Prime only in lazy mode. For the collision old-warm/ancestor warm probe,
        # eager lookup always chooses the lexical first owner.
        if not lazy and spec["priming"] == OLD:
            meets = ok and row["owner_sha256"] == owner_hash(NEW)
        if spec["typed"] is not None:
            expected_typed = (["INTEGER", "degrees", "fault", "fault(1)", 1]
                              if not lazy and spec["priming"] == OLD else spec["typed"])
            meets = meets and row["typed_sha256"] == commit("typed", expected_typed)
        if not lazy and profile == "synthetic-ancestor" and spec["id"] == "cold-prefix":
            meets = ok and row["owner_sha256"] == owner_hash(NEW) and row["exact"]
        if lazy and profile == "synthetic-ancestor" and spec["id"] == "cold-prefix":
            meets = meets and not row["exact"]
        if lazy:
            # The intermediate count is sampled after the explicit prime, not
            # after lookup. Nonprimed queries must stay cold up to that point.
            meets = meets and loaded[:2] == [0, 1 if spec["priming"] else 0]
            if ok:
                # Every successful fresh lazy observation reads at least its
                # selected object owner. Numeric lookup may read additional
                # modules; do not impose an arbitrary upper bound.
                meets = meets and loaded[2] >= 1
                if spec["kind"] == "qualified":
                    meets = meets and loaded[2] == 1
            if spec["reads"] is not None:
                meets = meets and loaded[2] == (
                    modules if spec["reads"] == "all" else spec["reads"])
        else:
            meets = meets and loaded == [modules] * 3
        if ok:
            if spec["kind"] in {"qualified", "qualified_typed"}:
                # Qualified resolution reports explicit identity, rather than
                # the later numeric enrichment's instance suffix.
                qualified_module, qualified_symbol = spec["target"].split("::", 1)
                qualified_owner = f"{qualified_module}::{qualified_symbol.split('.', 1)[0]}"
                meets = meets and row["exact"] and row["owner_sha256"] == owner_hash(qualified_owner)
                if profile == "real-vrrp-fs":
                    witness = {
                        "vrrp-root-qualified": "1.3.6.1.2.1.68",
                        "vrrp-scalar-qualified": "1.3.6.1.2.1.68.1.1",
                        "fs-products-qualified": "1.3.6.1.4.1.52642.1",
                        "fs-switch-qualified": "1.3.6.1.4.1.52642.1.1",
                    }[spec["id"]]
                    meets = meets and row["oid_sha256"] == commit(
                        "numeric-oid", list(map(int, witness.split("."))))
            else:
                # Opaque match-OID commitment is independently checkable:
                # exact numeric matches must equal the requested OID;
                # nonexact matches must denote a nonempty proper prefix.
                query = list(map(int, spec["target"].split(".")))
                legal = [commit("numeric-oid", query[:i]) for i in range(1, len(query) + 1)]
                meets = meets and row["oid_sha256"] in legal and (
                    row["exact"] == (row["oid_sha256"] == legal[-1]))
        if profile == "synthetic-partial":
            meets = meets and row["exact"] and row["oid_sha256"] == commit("numeric-oid", [9])
        if profile.startswith("synthetic-") and ok and profile != "synthetic-partial":
            if spec["kind"] in {"qualified", "qualified_typed"}:
                expected_oid = KEY + (".0" if spec["target"].endswith(".0") else "")
            elif spec["id"] == "anchor":
                expected_oid = ANCHOR
            elif lazy and profile == "synthetic-ancestor" and spec["id"] == "cold-prefix":
                expected_oid = KEY.rsplit(".", 1)[0]
            else:
                expected_oid = KEY
            meets = meets and row["oid_sha256"] == commit("numeric-oid", list(map(int, expected_oid.split("."))))
        expectations.append(bool(meets))
    return expectations


def index_policy(profile, index):
    # Omission is intentional and is not a guarantee of safe consumer behavior.
    if profile == "synthetic-unique":
        return KEY in index
    if profile in {"synthetic-collision", "synthetic-ancestor"}:
        return KEY not in index
    if profile == "synthetic-partial":
        return "9" not in index
    return True


def validate_expected_bundle(expected_bundle):
    """Validate caller-supplied, independently reconstructed bundle summary."""
    need(type(expected_bundle) is dict and set(expected_bundle) == {"bundle", "index_policy_met"}
         and type(expected_bundle["index_policy_met"]) is bool, "expected_bundle_fields")
    summary = expected_bundle["bundle"]
    need(type(summary) is dict and set(summary) == {"files_sha256", "files", "modules", "bytes"}
         and sha(summary["files_sha256"]) and
         all(type(summary[k]) is int for k in ("files", "modules", "bytes"))
         and 2 < summary["files"] <= MAX_FILES and summary["modules"] == summary["files"] - 2
         and 0 < summary["bytes"] <= MAX_TOTAL, "expected_bundle_summary")
    return expected_bundle


def expected_bundle_from_disk(bundle, profile, expected_inventory):
    """Auditor runs on immutable arm output bound by independent artifact_witness.files.

    Do not create this expected input from the consumer receipt. The caller must
    compute expected_inventory from the independently verified ordered artifact
    witness, then independently bind the exact sealed bundle bytes before launch.
    """
    plan(profile)
    need(sha(expected_inventory), "expected_inventory")
    summary, index = inventory(bundle)
    need(summary["files_sha256"] == expected_inventory, "bundle_inventory_mismatch")
    return validate_expected_bundle({"bundle": summary, "index_policy_met": index_policy(profile, index)})


def probe(bundle, wheel, ctx, expected_bundle):
    ctx = context(ctx)
    expected = validate_expected_bundle(expected_bundle)
    profile = ctx["profile"]
    consumer = verify_consumer(wheel)
    before = expected_bundle_from_disk(bundle, profile, expected["bundle"]["files_sha256"])
    need(before == expected, "bundle_summary_mismatch")
    rows = [observe(bundle, row, lazy, before["bundle"]["modules"]) for lazy in (False, True) for row in plan(profile)]
    checks = validate_rows(rows, profile, before["bundle"]["modules"])
    after = expected_bundle_from_disk(bundle, profile, expected["bundle"]["files_sha256"])
    need(after == expected, "bundle_mutated")
    result = {"schema": 1, "context": ctx, "consumer": consumer, "bundle": before["bundle"],
              "plan_sha256": commit("query-plan", plan(profile)), "rows": rows,
              "index_policy_met": before["index_policy_met"],
              "checks": len(checks), "expectations_met": sum(checks), "no_timing": True,
              "known_negative_queries": known_negatives(profile),
              "status": ("OBSERVED_PENDING_REVIEW" if all(checks) and before["index_policy_met"]
                         else "HOLD")}
    result["evidence_sha256"] = commit("consumer-evidence", result)
    return result


def known_negatives(profile):
    return {"synthetic-collision": ["cold", "old-warm"],
            "synthetic-ancestor": ["cold-prefix", "warm-exact"],
            "synthetic-partial": ["partial-qualified", "partial-numeric"]}.get(profile, [])


def validate_receipt(result, expected_context, expected_bundle):
    expected = validate_expected_bundle(expected_bundle)
    need(type(result) is dict and set(result) == {"schema", "context", "consumer", "bundle",
         "plan_sha256", "rows", "index_policy_met", "checks", "expectations_met", "no_timing",
         "known_negative_queries", "status", "evidence_sha256"}, "receipt_fields")
    need(type(result["schema"]) is int and result["schema"] == 1 and result["no_timing"] is True
         and context(result["context"]) == context(expected_context), "receipt_identity")
    consumer = result["consumer"]
    need(consumer == {"version": VERSION, "source_commit": COMMIT,
         "wheel_sha256": WHEEL_SHA, "installed_files": 51, "payload_sha256": PAYLOAD_SHA},
         "receipt_consumer")
    bundle = result["bundle"]
    observed_bundle = validate_expected_bundle({"bundle": bundle, "index_policy_met": result["index_policy_met"]})
    need(observed_bundle == expected, "receipt_bundle_summary_mismatch")
    profile = expected_context["profile"]
    need(result["plan_sha256"] == commit("query-plan", plan(profile))
         and type(result["index_policy_met"]) is bool, "receipt_plan")
    checks = validate_rows(result["rows"], profile, bundle["modules"])
    need(type(result["checks"]) is int and type(result["expectations_met"]) is int
         and result["checks"] == len(checks) and result["expectations_met"] == sum(checks),
         "receipt_expectations")
    need(result["known_negative_queries"] == known_negatives(profile) and result["status"] ==
         ("OBSERVED_PENDING_REVIEW" if result["index_policy_met"] and all(checks) else "HOLD"),
         "receipt_disposition")
    need(result["evidence_sha256"] == commit("consumer-evidence", {
         k: v for k, v in result.items() if k != "evidence_sha256"}), "receipt_digest")
    # This is schema/expectation verification only; not independent confirmation of observation.
    return result["index_policy_met"] and all(checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--expected-bundle", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = probe(args.bundle, args.wheel, strict_json(read_regular(args.context, 8192)),
                       strict_json(read_regular(args.expected_bundle, 8192)))
        print(canonical(result).decode())
        return 0 if result["status"] == "OBSERVED_PENDING_REVIEW" else 2
    # Privacy boundary: any upstream exception may contain raw bundle content or paths.
    except Exception:  # noqa: BLE001
        # Never expose even the string of an upstream parser/validation error.
        print('{"status":"HOLD","reason":"consumer_probe_failed"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
