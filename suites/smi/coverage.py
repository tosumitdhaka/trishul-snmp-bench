"""Independent, cold-per-target coverage pilot (not a timing workload).

Only hand-oracle fixtures are qualified in v1. Numeric text alone is never
an absolute-anchor witness. Keep unknown/partial evidence as distinct counts.
"""
import json
import os
import stat
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import islice
from pathlib import Path, PurePosixPath

from core.common import digest, parse_strict_json

PROFILE = "smi.compile.coverage.v1"
CACHE_MODE = "cold-per-target"
MAX_FILE_BYTES = 2 << 20
MAX_FILES = 128
MAX_TOTAL_BYTES = 8 << 20
MAX_TOTAL_FILES = 128
MAX_FIXTURE_BYTES = 1 << 20
STATUSES = {"compiled", "cached", "rejected", "missing", "identity_hold", "unavailable", "error"}


def _need(condition, detail):
    if not condition:
        raise ValueError(detail)


def _safe_component(value):
    return (isinstance(value, str) and 1 <= len(value) <= 128
            and value.isascii() and not value.startswith(("-", "."))
            and all(c.isalnum() or c in "._-" for c in value))


def _sha(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _safe_path(value):
    return (isinstance(value, str) and not PurePosixPath(value).is_absolute()
            and value == PurePosixPath(value).as_posix()
            and all(_safe_component(part) for part in PurePosixPath(value).parts))


def _absolute_oid(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 1536:
        return False
    parts = value.split(".")
    if not 2 <= len(parts) <= 128 or not all(
        1 <= len(p) <= 10 and p.isascii() and p.isdigit()
        and (len(p) == 1 or not p.startswith("0")) for p in parts
    ):
        return False
    arcs = [int(p) for p in parts]
    return (arcs[0] <= 2 and (arcs[0] == 2 or arcs[1] < 40)
            and all(a <= 4294967295 for a in arcs))


def target_manifest(lock):
    """Derive the fixed small target order from a locally trusted oracle."""
    sources = lock["sources"]
    modules = lock["modules"]
    _need(isinstance(sources, dict) and isinstance(modules, dict) and modules,
          "coverage oracle requires source files and modules")
    _need(len(sources) <= MAX_FILES and all(_safe_component(k) and _sha(v)
          for k, v in sources.items()), "invalid coverage source lock")
    stems = [Path(k).stem.casefold() for k in sources]
    _need(len(stems) == len(set(stems)), "casefold duplicate coverage source stem")
    rows = []
    for name in sorted(modules):
        path = name + ".mib"
        _need(_safe_component(name) and path in sources, "unlocked coverage target")
        spec = modules[name]
        symbols = spec.get("symbols")
        _need(isinstance(symbols, dict), "coverage oracle missing symbol map")
        rows.append({"target_id": name, "requested_name": name,
                     "relative_path": path, "source_sha256": sources[path],
                     "declared_module": name, "source_oid_count_expected": len(symbols)})
    _need(len(rows) <= 16, "v1 supports only a bounded hand-oracle pilot")
    return rows


def context(lock, mode, source, output):
    _need(mode in ("strict", "permissive"), "explicit coverage mode required")
    targets = target_manifest(lock)
    # Bind every staged source, not just direct targets.
    return {"coverage_version": 1, "manifest_sha256": digest({
                "sources": lock["sources"], "targets": targets}),
            "mode": mode, "cache_mode": CACHE_MODE, "targets": targets,
            "source": str(source), "output": str(output)}


def _bounded_entries(path, count):
    with os.scandir(path) as entries:
        values = list(islice(entries, count + 1))
    _need(len(values) <= count, "too many staged/output files")
    return sorted((Path(e.path) for e in values), key=lambda p: p.name)


def _read(path, remaining=MAX_TOTAL_BYTES):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    _need(not path.is_symlink(), "unexpected coverage artifact")
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unexpected coverage artifact")
        _need(0 <= info.st_size <= min(MAX_FILE_BYTES, remaining), "coverage artifact exceeds bound")
        raw = stream.read(info.st_size + 1)
        _need(len(raw) == info.st_size, "coverage artifact changed while reading")
    return raw


def _module_projection(data):
    """Retain native section identity, including dual TRAP/NOTIFICATION names."""
    _need(isinstance(data, dict) and _safe_component(data.get("module")),
          "missing native module identity")
    imports = data.get("imports")
    _need(isinstance(imports, dict) and all(
        isinstance(k, str) and isinstance(v, list) and all(isinstance(x, str) for x in v)
        for k, v in imports.items()), "invalid import map")
    nodes = []
    for section in ("objects", "notifications", "traps"):
        values = data.get(section, {})
        _need(isinstance(values, dict), "invalid native section")
        for name, val in sorted(values.items()):
            _need(isinstance(name, str) and isinstance(val, dict), "invalid native node")
            syntax = val.get("syntax")
            if isinstance(syntax, dict):
                syntax = syntax.get("type")
            nodes.append({
                "section": section, "name": name, "occurrence": 0,
                "oid": val.get("oid"), "class": val.get("class"),
                "syntax": syntax, "access": val.get("max_access", val.get("maxaccess")),
                "status": val.get("status"), "nodetype": val.get("nodetype"),
            })
    types = data.get("types", {})
    _need(isinstance(types, dict), "invalid type map")
    return {"module": data["module"], "imports": imports, "nodes": nodes,
            "types": sorted(types)}


def collect(lock, root, out):
    """Read actual files independently. No participant-supplied IR is trusted."""
    wanted = target_manifest(lock)
    ids = {t["target_id"] for t in wanted}
    source_files = _bounded_entries(root, min(MAX_FILES, MAX_TOTAL_FILES))
    remaining = MAX_TOTAL_BYTES
    files_left = MAX_TOTAL_FILES - len(source_files)
    source_hashes = {}
    for path in source_files:
        data = _read(path, remaining)
        remaining -= len(data)
        source_hashes[path.name] = sha256(data).hexdigest()
    bundle_dirs = _bounded_entries(out, len(ids))
    bundles = {}
    for folder in bundle_dirs:
        _need(folder.name in ids and folder.is_dir() and not folder.is_symlink(),
              "unexpected coverage output directory")
        inventory, modules, sidecars = {}, {}, {}
        files = _bounded_entries(folder, min(MAX_FILES, files_left))
        files_left -= len(files)
        for path in files:
            _need(_safe_component(path.name) and path.suffix == ".json",
                  "unexpected coverage output file")
            raw = _read(path, remaining)
            remaining -= len(raw)
            data = parse_strict_json(raw)
            inventory[folder.name + "/" + path.name] = sha256(raw).hexdigest()
            if path.name == "manifest.json":
                _need(isinstance(data, dict) and isinstance(data.get("modules"), list),
                      "invalid output manifest")
                sidecars["manifest"] = data["modules"]
            elif path.name == "oid_index.json":
                _need(isinstance(data, dict) and isinstance(data.get("oids"), dict),
                      "invalid OID index")
                # Keep compact ownership rows only, never arbitrary text descriptions.
                sidecars["oid_index"] = {oid: [v.get("module"), v.get("object")]
                    for oid, v in data["oids"].items() if isinstance(v, dict)}
                _need(len(sidecars["oid_index"]) == len(data["oids"]), "malformed OID index")
            else:
                module = _module_projection(data)
                _need(path.stem == module["module"] and module["module"] not in modules,
                      "module filename/declared identity mismatch")
                modules[module["module"]] = module
        bundles[folder.name] = {"artifacts": inventory, "modules": modules, "sidecars": sidecars}
    fixture = {"sources": source_hashes, "coverage_bundles": bundles}
    _need(len(json.dumps(fixture, ensure_ascii=True, allow_nan=False,
                         separators=(",", ":")).encode()) <= MAX_FIXTURE_BYTES,
          "coverage fixture projection exceeds bound")
    return fixture


def _module_matches(name, spec, modules):
    module = modules.get(name)
    if not isinstance(module, dict):
        return False, 0, len(spec["symbols"])
    expected = spec["symbols"]
    actual = module["nodes"]
    # Preserve duplicate section/name records even if names coincide.
    keys = [(n["section"], n["name"], n["occurrence"]) for n in actual]
    _need(len(keys) == len(set(keys)), "duplicate native node identity")
    byname = defaultdict(list)
    for node in actual:
        byname[node["name"]].append(node)
    anchored = 0
    for symbol, fields in expected.items():
        if len(byname[symbol]) != 1:
            continue
        node = byname[symbol][0]
        if _absolute_oid(fields[0]) and node["oid"] == fields[0]:
            anchored += 1
    roles = {"moduleidentity": "module", "objectidentity": "branch",
             "objectidentifier": "branch", "objecttype": "scalar"}
    semantic = (anchored == len(expected) == len(actual))
    for symbol, fields in expected.items():
        if len(byname[symbol]) != 1:
            semantic = False
            continue
        n = byname[symbol][0]
        role = roles.get(n["class"], n["class"])
        value = [n["oid"], role, n["syntax"], n["access"], n["status"]]
        if value != fields or (role == "scalar" and n["nodetype"] != "scalar"):
            semantic = False
    for provider, members in spec.get("imports_local", {}).items():
        if provider not in modules or sorted(module["imports"].get(provider, [])) != sorted(members):
            semantic = False
    if not expected:
        # A real type-only module requires an independent nonempty type oracle.
        semantic = semantic and bool(spec.get("types")) and module["types"] == sorted(spec["types"])
    return semantic, anchored, len(expected)


def _index_matches(lock, bundle):
    modules = bundle["modules"]
    allowed_modules = {Path(path).stem for path in lock["sources"]}
    if not set(modules) <= allowed_modules:
        return False, 0
    sidecars = bundle["sidecars"]
    manifest = sidecars.get("manifest")
    index = sidecars.get("oid_index")
    if not isinstance(manifest, list) or not isinstance(index, dict):
        return False, 0
    if any(not isinstance(r, dict) for r in manifest):
        return False, 0
    names = [r.get("module") for r in manifest]
    if (len(names) != len(set(names)) or set(names) != set(modules)
            or any(r.get("file") != r.get("module", "") + ".json" for r in manifest)):
        return False, 0
    owners = defaultdict(set)
    for module, data in modules.items():
        for n in data["nodes"]:
            if _absolute_oid(n["oid"]):
                owners[n["oid"]].add((module, n["section"], n["name"], n["occurrence"]))
    # Test every oracle-witnessed OID in the bundle, including dependency roots.
    ambiguous = {oid for oid, candidates in owners.items() if len(candidates) > 1}
    for module, spec in lock["modules"].items():
        if module not in modules:
            continue
        for symbol, fields in spec["symbols"].items():
            oid = fields[0]
            candidates = owners.get(oid, set())
            if len(candidates) != 1:
                if len(candidates) > 1:
                    ambiguous.add(oid)
                    if oid in index:
                        return False, len(ambiguous)
                else:
                    return False, len(ambiguous)
            elif index.get(oid) != [module, symbol]:
                return False, len(ambiguous)
    # No routing for invalid/nonexistent nodes; preserve omitted ambiguities.
    for oid, pair in index.items():
        candidates = owners.get(oid, set())
        if len(candidates) != 1:
            return False, len(ambiguous)
        owner = next(iter(candidates))
        if not isinstance(pair, list) or pair != [owner[0], owner[2]]:
            return False, len(ambiguous)
    return True, len(ambiguous)


def _native_evidence(row, target, status, source_lock):
    """Require typed explicit native result evidence; null is not a missing key."""
    flags = ("source_identity_verified", "artifact_identity_verified")
    typed_flags = all(k in row and (row[k] is None or type(row[k]) is bool) for k in flags)
    results = row.get("results")
    valid = typed_flags and isinstance(results, list) and bool(results)
    partial = False
    witness = None
    successful = set()
    direct = []
    names = set()
    if not valid:
        return False, witness, partial, successful
    for r in results:
        if not isinstance(r, dict):
            return False, witness, partial, successful
        name = r.get("name")
        state = r.get("status")
        deps = r.get("missing_dependencies")
        if (not _safe_component(name) or name in names
                or type(r.get("is_dependency")) is not bool
                or not isinstance(state, str) or state not in {"compiled", "cached", "failed", "missing", "skipped"}
                or "source" not in r or "missing_dependencies" not in r or "error" not in r
                or "warnings" not in r
                or (r["warnings"] is not None and (not isinstance(r["warnings"], list)
                    or not all(isinstance(w, str) for w in r["warnings"])))
                or (r["error"] is not None and not isinstance(r["error"], str))
                or (deps is not None and (not isinstance(deps, list)
                    or not all(isinstance(d, str) and d for d in deps)))):
            return False, witness, partial, successful
        names.add(name)
        if not r["is_dependency"]:
            direct.append(r)
        if state in {"compiled", "cached"}:
            successful.add(name)
        if state != "compiled" or deps or r["error"] is not None:
            partial = True
        source = r["source"]
        if source is not None and (not isinstance(source, dict)
                or not _safe_path(source.get("relative_path"))
                or source_lock.get(source["relative_path"]) != source.get("sha256")):
            return False, witness, partial, successful
    if len(direct) != 1 or direct[0]["name"] != target["requested_name"]:
        return False, witness, partial, successful
    d = direct[0]
    normalized = "rejected" if d["status"] == "failed" else d["status"]
    if normalized != status or (status in {"compiled", "cached"} and d["error"] is not None):
        return False, witness, partial, successful
    source = d["source"]
    if source is not None:
        witness = (source["relative_path"] == target["relative_path"]
                   and source["sha256"] == target["source_sha256"])
        if not witness:
            return False, witness, partial, successful
    # Native bindings may explicitly lack path/dep fields. The independent
    # hand-oracle fixture witness is still narrow, not native source proof.
    if row["source_identity_verified"] is not witness:
        return False, witness, partial, successful
    if row["artifact_identity_verified"] is False:
        return False, witness, partial, successful
    if (row["artifact_identity_verified"] is True and status in {"compiled", "cached"}
            and d.get("outputs") != [target["requested_name"] + ".json"]):
        return False, witness, partial, successful
    if any(row.get(k) not in ("complete", "partial", "unknown")
           for k in ("dependency_status", "references_status")):
        return False, witness, partial, successful
    return True, witness, partial, successful


def evaluate(lock, mode, fixture, observed):
    """Derive coverage counts from raw root outcomes and independent disk evidence."""
    expected_context = context(lock, mode, "", "")
    targets = expected_context["targets"]
    ledger = observed.get("coverage", {})
    if not isinstance(ledger, dict):
        ledger = {}
    raw_rows = ledger.get("targets")
    if not isinstance(raw_rows, list):
        raw_rows = []
    raw_ids = [r.get("target_id") if isinstance(r, dict) else None for r in raw_rows]
    expected_ids = [t["target_id"] for t in targets]
    transport_ok = (
        ledger.get("manifest_sha256") == expected_context["manifest_sha256"]
        and ledger.get("mode") == mode and ledger.get("cache_mode") == CACHE_MODE
        and fixture.get("sources") == lock["sources"] and raw_ids == expected_ids
        and ledger.get("version", ledger.get("coverage_version")) == 1
    )
    bundles = fixture["coverage_bundles"]
    report, counts = [], Counter()
    for t in targets:
        tid, name = t["target_id"], t["requested_name"]
        matches = [r for r in raw_rows if isinstance(r, dict) and r.get("target_id") == tid]
        row = matches[0] if len(matches) == 1 else {}
        status = row.get("status")
        status = status if isinstance(status, str) and status in STATUSES else "missing_evidence"
        raw_identity = (row.get("requested_name") == name
                        and row.get("source_sha256") == t["source_sha256"]
                        and row.get("declared_module") == name
                        and row.get("is_dependency") is False)
        raw_compile = status in ("compiled", "cached")
        valid_native, native_source_witness, native_partial, native_successes = _native_evidence(
            row, t, status, lock["sources"])
        raw_identity = raw_identity and valid_native
        bundle = bundles.get(tid, {"artifacts": {}, "modules": {}, "sidecars": {}})
        semantic, anchored, expected_count = _module_matches(name, lock["modules"][name], bundle["modules"])
        closure_ok = (set(bundle["modules"]) == native_successes
                      and all(_module_matches(n, spec, bundle["modules"])[0]
                              for n, spec in lock["modules"].items() if n in bundle["modules"]))
        index_ok, ambiguous = _index_matches(lock, bundle)
        items = row.get("artifacts")
        hashes = {}
        artifacts_ok = isinstance(items, list)
        if artifacts_ok:
            for a in items:
                if (not isinstance(a, dict) or not _safe_path(a.get("relative_path"))
                        or not a["relative_path"].startswith(tid + "/")
                        or not _sha(a.get("sha256")) or a["relative_path"] in hashes):
                    artifacts_ok = False
                    break
                hashes[a["relative_path"]] = a["sha256"]
        artifacts_ok = artifacts_ok and hashes == bundle["artifacts"]
        # This proof is limited to uniquely staged hand-oracle targets; native
        # source fingerprint alone isn't a proof for arbitrary same-name variants.
        identity = transport_ok and raw_identity and artifacts_ok and name in bundle["modules"]
        evidence_complete = identity
        if not matches:
            category = "missing_evidence"
        elif not transport_ok or not raw_identity or (raw_compile and not identity):
            category = "identity_hold"
        elif not raw_compile:
            category = status
        elif not evidence_complete or status != "compiled":
            category = "compiled_unknown"
        elif (not semantic or not closure_ok or not index_ok or ambiguous or native_partial
              or row.get("dependency_status") == "partial"
              or row.get("references_status") == "partial"):
            category = "compiled_partial"
        elif expected_count == 0:
            category = "verified_type_only"
        else:
            category = "verified_usable"
        counts[category] += 1
        report.append({"target_id": tid, "status": status, "raw_compile": raw_compile,
                       "category": category, "fixture_identity": identity,
                       "native_source_witness": native_source_witness, "semantic": semantic,
                       "dependency_oracle": closure_ok, "index": index_ok,
                       "expected_oid_nodes": expected_count,
                       "anchored_oid_nodes": anchored, "ambiguous_owner_keys": ambiguous,
                       "type_only_scope": "source-locked-name-presence" if expected_count == 0 else None})
    verified = counts["verified_usable"] + counts["verified_type_only"]
    return {"comparison": "coverage-only",
            "qualification": "GO" if transport_ok and verified == len(targets) else "HOLD",
            "manifest_sha256": expected_context["manifest_sha256"], "mode": mode,
            "cache_mode": CACHE_MODE, "target_count": len(targets),
            "raw_compiled_or_cached": sum(r["raw_compile"] for r in report),
            "verified_usable": counts["verified_usable"], "verified_type_only": counts["verified_type_only"],
            "counts": dict(sorted(counts.items())), "targets": report}
