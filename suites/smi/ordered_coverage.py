"""Untimed, source-locked ordered MIB batch proof (local pilot).

Derived from the reviewed TSMI v0.6.4 correctness method at ac7fbbb4.
Unlike the small hand-oracle profile, cache survives ordered batch boundaries.
No coverage result is a performance sample or an independent semantics GO.
"""
import gzip
import json
import os
import stat
import zlib
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import islice
from pathlib import Path

from core.artifacts import put_artifact, verify_artifact
from core.common import digest, parse_strict_json
from suites.smi.coverage import _absolute_oid, _safe_component, _safe_path, _sha
from suites.smi.ordered_structure import VERSION as STRUCTURAL_VERSION
from suites.smi.ordered_structure import project_structural, replay_structural

PROFILE = "smi.compile.ordered-batch.v1"
CACHE_MODE = "ordered-warm-batches"
CORPUS_COMMIT = "511b1b61a75a7b485be817f888434a9ac23a628b"
ARCHIVE_SHA256 = "9cd6b8b9e24fec81396c8d857350b83b4185062d053f3426cbcafedd34415f68"
MANIFEST_SHA256 = "e1cf72bf236d437afddcc8885e692c8eeca77e6baf2843ab376115931b1c2b45"
MAX_FILE = 128 << 20
MAX_TOTAL = 1 << 30
MAX_DOC = 256 << 20
MAX_PACKED = 120 << 20
MAX_FILES = 10000
MAX_CHECKPOINT = 32 << 20
STATES = {"compiled", "cached", "failed", "missing", "skipped"}
SUCCESS = {"compiled", "cached"}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode()


def commit(label, value):
    """Distinct schema domain; never relabel the historic V1 commitment."""
    return sha256(b"TSMI-ORDERED-CORRECTNESS-V1\0" + label.encode("ascii") + b"\0" + canonical(value)).hexdigest()


def read_regular(path, limit):
    # Reviewed bounded no-follow reader; raw product artifacts stay local.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 <= st.st_size <= limit,
             "unsafe or oversized native artifact")
        raw = stream.read(st.st_size + 1)
        need(len(raw) == st.st_size, "native artifact changed while reading")
    return raw


def decode_json(raw):
    # Core parser is strict; its ordinary protocol limit does not apply to
    # separately capped local artifact files.
    return parse_strict_json(raw, limit=MAX_DOC)


def source_text_hash(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return sha256(text.encode("utf-8")).hexdigest()


def manifest_hash(manifest):
    # Preserve the actual historic manifest serialization (not the receipt format).
    return sha256((json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False)
                   + "\n").encode()).hexdigest()


def bind_librenms(root, archive_sha256):
    """Reconstruct exact historical selection after authenticated archive staging."""
    need(archive_sha256 == ARCHIVE_SHA256, "unverified corpus archive")
    root = Path(root).resolve(strict=True)
    paths = list(islice(root.rglob("*"), 6001))
    need(len(paths) <= 6000 and all(not p.is_symlink() and (p.is_dir() or p.is_file())
                                     for p in paths), "unsafe corpus inventory")
    dirs = ["."] + sorted(p.relative_to(root).as_posix() for p in paths if p.is_dir())
    rank = {d: i for i, d in enumerate(dirs)}
    files, byname = [], defaultdict(list)
    for p in sorted((x for x in paths if x.is_file()),
                    key=lambda x: (rank[x.parent.relative_to(root).as_posix()], x.name)):
        need(not p.suffix and _safe_path(p.relative_to(root).as_posix()), "invalid source path")
        raw = read_regular(p, 47947619)
        row = {"path": p.relative_to(root).as_posix(), "bytes": len(raw),
               "sha256": sha256(raw).hexdigest()}
        files.append(row)
        byname[p.name].append(row)
    need(len(files) == 4984 and len(dirs) == 418
         and sum(r["bytes"] for r in files) == 433878906, "corpus inventory drift")
    chosen = [{"aliases": [r["path"] for r in byname[n]], "name": n, **byname[n][0]}
              for n in sorted(byname)]
    manifest = {"archive_sha256": ARCHIVE_SHA256, "commit": CORPUS_COMMIT,
                "directory_order": dirs, "extension_order": ["", ".mib", ".txt", ".my"],
                "files": files, "targets": [r for r in chosen if r["bytes"] <= 10 << 20],
                "oversize": [r for r in chosen if r["bytes"] > 10 << 20]}
    need(len(manifest["targets"]) == 4820 and len(manifest["oversize"]) == 2
         and manifest_hash(manifest) == MANIFEST_SHA256, "pinned target manifest drift")
    return manifest


def make_plan(manifest, mode, identity, *, synthetic_batch_size=None, known_anchors=None, grammar_lock=None,
              proof_schema=3):
    """Freeze source, target order, arm build and mode; synthetic is a separate cohort."""
    need(mode in {"strict", "permissive"}, "invalid mode")
    need(type(proof_schema) is int and proof_schema in (2, 3), "invalid proof schema")
    if proof_schema == 3:
        validate_anchors(known_anchors or {})
    need(isinstance(identity, dict) and set(identity) == {
        "producer", "version", "source_commit", "artifact_sha256", "runtime_lock_sha256"},
        "missing exact arm identity")
    need(identity["producer"] in {"python", "rust-native", "rust-pyo3"}
         and _safe_component(identity["version"])
         and isinstance(identity["source_commit"], str) and len(identity["source_commit"]) == 40
         and all(c in "0123456789abcdef" for c in identity["source_commit"])
         and _sha(identity["artifact_sha256"]) and _sha(identity["runtime_lock_sha256"]),
         "invalid arm identity")
    mh = manifest_hash(manifest)
    names = [r["name"] for r in manifest["targets"]]
    need(names and len(set(names)) == len(names) and all(_safe_component(n) for n in names),
         "duplicate/invalid target identity")
    if synthetic_batch_size is None:
        need(mh == MANIFEST_SHA256 and len(names) == 4820, "noncanonical full corpus")
        cohort, size = "librenms-4820", 500
    else:
        need(type(synthetic_batch_size) is int and 1 <= synthetic_batch_size <= 16
             and len(names) <= 16 and mh != MANIFEST_SHA256, "invalid synthetic-only schedule")
        cohort, size = "synthetic-ordered", synthetic_batch_size
    batches = [names[i:i+size] for i in range(0, len(names), size)]
    need(len(batches) <= 10, "too many batches")
    plan = {"version": 1, "profile": PROFILE, "cohort": cohort, "mode": mode,
            "cache_mode": CACHE_MODE, "manifest_sha256": mh, "identity": dict(identity),
            "batches": batches, "schedule_sha256": commit("ordered_targets", batches),
            "anchor_lock_sha256": anchor_hash(known_anchors or {})}
    if proof_schema == 3:
        plan.update(version=2, proof_schema=3)
    if identity["producer"] == "python":
        validate_grammar_lock(grammar_lock)
        plan["grammar_lock"] = grammar_lock
    else:
        need(grammar_lock is None, "grammar lock only applicable to Python")
    return plan


def validate_plan(plan, manifest, anchors):
    """Re-derive the entire trusted plan; a self-consistent digest is not authority."""
    need(isinstance(plan, dict) and type(plan.get("version")) is int and plan["version"] in (1, 2)
         and plan.get("profile") == PROFILE and plan.get("cache_mode") == CACHE_MODE
         and plan.get("cohort") in {"synthetic-ordered", "librenms-4820"}, "invalid ordered plan")
    batches = plan.get("batches")
    need(isinstance(batches, list) and batches and all(isinstance(b, list) and b for b in batches),
         "invalid batch schedule")
    size = len(batches[0]) if plan["cohort"] == "synthetic-ordered" else None
    expected = make_plan(manifest, plan.get("mode"), plan.get("identity"), synthetic_batch_size=size,
                         known_anchors=anchors, grammar_lock=plan.get("grammar_lock"),
                         proof_schema=3 if plan["version"] == 2 else 2)
    need(canonical(plan) == canonical(expected), "noncanonical ordered plan")
    return expected


def validate_anchors(anchors):
    """Schema 3 anchors are locked source/OID pairs; plain strings are legacy hints only."""
    need(isinstance(anchors, dict), "invalid independent anchor oracle")
    for key, value in anchors.items():
        need(isinstance(key, tuple) and len(key) == 3 and key[1] in ("objects", "notifications")
             and _safe_component(key[0]) and _safe_component(key[2]), "invalid independent anchor identity")
        need(_absolute_oid(value) if isinstance(value, str) else
             isinstance(value, dict) and set(value) == {"oid", "source_sha256"}
             and _absolute_oid(value["oid"]) and _sha(value["source_sha256"]),
             "invalid independent anchor source/OID")


def proof_schema(plan):
    return 3 if plan["version"] == 2 else 2


def validate_grammar_lock(lock):
    need(isinstance(lock, dict) and set(lock) == {"python_version", "lark_version", "sources"}
         and lock["python_version"] == "3.12.16" and lock["lark_version"] == "1.3.1"
         and isinstance(lock["sources"], dict) and set(lock["sources"]) == {"smiv1", "smiv2"}
         and all(_sha(v) for v in lock["sources"].values()), "unsupported Python grammar lock")



def anchor_hash(anchors):
    return commit("independent_anchor_oracle", [list(k)+[v] for k, v in sorted(anchors.items())])


def source_witness(root, rel, files):
    need(_safe_path(rel) and rel in files, "unlocked source path")
    p = root / rel
    need(p.resolve(strict=True) == p, "redirected source")
    raw = read_regular(p, 47947619)
    expected = files[rel]
    h = sha256(raw).hexdigest()
    need(h == expected["sha256"] and len(raw) == expected["bytes"], "source bytes mismatch")
    return {"relative_path": rel, "sha256": h, "text_sha256": source_text_hash(raw)}


def cache_inventory(root, producer, mode):
    """Actual native cache inventory; no raw cache JSON enters public receipt."""
    if producer == "rust-pyo3":
        # PyO3 full-source/dependency evidence is deliberately unsupported.
        need(not list(root.iterdir()), "unexpected unsupported binding cache")
        return []
    ns, schema = ("compiled-python", 4) if producer == "python" else ("compiled", 2)
    top = list(islice(root.iterdir(), 2))
    if not top:
        return []
    need(len(top) == 1 and top[0].name == ns and top[0].is_dir()
         and not top[0].is_symlink(), "foreign cache namespace")
    rows, total = [], 0
    files = sorted(islice(top[0].iterdir(), MAX_FILES + 1))
    need(len(files) <= MAX_FILES, "cache file count bound")
    for p in files:
        need(_safe_component(p.name) and p.suffix == ".json", "cache filename")
        raw = read_regular(p, min(MAX_FILE, MAX_TOTAL-total))
        total += len(raw)
        entry = decode_json(raw)
        name = entry.get("name") if producer == "python" else entry["module"]["name"]
        fp = entry["source_fingerprint"]
        if producer == "python":
            suffix = ":permissive" if mode == "permissive" else ""
            need(isinstance(fp, str) and fp.endswith(suffix)
                 and _sha(fp.removesuffix(suffix)), "cache mode/fingerprint")
        else:
            need(entry["compile_mode"].lower() == mode and entry["include_texts"] is True
                 and _sha(fp), "cache mode/fingerprint")
        need(_safe_component(name) and (producer == "python" or name == p.stem)
             and type(entry["cache_schema_version"]) is int
             and entry["cache_schema_version"] == schema, "cache name/schema")
        row = {"relative_path": f"{ns}/{p.name}", "sha256": sha256(raw).hexdigest(),
               "bytes": len(raw), "declared_module": name, "source_fingerprint": fp,
               "schema": schema, "mode": mode}
        if producer == "rust-native":
            row["include_texts"] = True
        rows.append(row)
    return rows


def safe_id(value):
    """Keep bounded identifiers only; all other structural values are committed, not leaked."""
    return value if _safe_component(value) else {"opaque_sha256": commit("identifier", value)}


def artifact_witness(output, expected_version, producer, known_anchors, mode, *, structural=False):
    """Independent native sidecar reconstruction, preserving all owner occurrences."""
    expected_producer_version = expected_version if producer == "python" else "trishul-smi/" + expected_version
    rawhash, modules, owners, fields, refs = {}, {}, [], [], []
    manifest = index = None
    files = sorted(islice(output.iterdir(), MAX_FILES + 1))
    total = 0
    need(len(files) <= MAX_FILES, "output file count bound")
    for p in files:
        need(_safe_component(p.name) and p.suffix == ".json", "unexpected output filename")
        raw = read_regular(p, min(MAX_FILE, MAX_TOTAL-total))
        total += len(raw)
        obj = decode_json(raw)
        need(isinstance(obj, dict) and obj.get("producer_version") == expected_producer_version
             and obj.get("schema_version") == "1.1" and obj.get("generated_by") == "trishul-smi"
             and obj.get("generated_at") == "1970-01-01T00:00:00Z",
             "wrong artifact producer version")
        rawhash[p.name] = sha256(raw).hexdigest()
        if p.name == "manifest.json":
            manifest = obj
            continue
        if p.name == "oid_index.json":
            index = obj
            continue
        n = obj.get("module")
        need(_safe_component(n) and p.name == n + ".json" and n not in modules, "module identity")
        need((obj.get("compile_mode") == "permissive" if mode == "permissive"
              else "compile_mode" not in obj), "emitted module compile mode mismatch")
        warnings = obj.get("warnings", [])
        need(isinstance(warnings, list) and all(isinstance(w, str) for w in warnings),
             "invalid module warning inventory")
        need(producer != "python" or mode != "strict" or "warnings" not in obj,
             "strict Python module warning inventory mismatch")
        modules[n] = obj
        # Only hashes of arbitrary data. No descriptions, enum text, warnings or display hints.
        fields.append([n, commit("module_fields_without_producer_version",
                                 {k: v for k, v in obj.items() if k != "producer_version"})])
        for section in ("objects", "notifications"):
            entries = obj.get(section, {})
            need(isinstance(entries, dict), "native node map")
            for symbol, entry in entries.items():
                oid = entry.get("oid")
                oid_path = entry.get("oid_path")
                emitted = (isinstance(oid, str) and isinstance(oid_path, list) and bool(oid_path)
                           and all(type(x) is int and 0 <= x < 2**32 for x in oid_path)
                           and oid == ".".join(map(str, oid_path)))
                absolute_syntax = emitted and _absolute_oid(oid)
                anchor = ("verified" if absolute_syntax and known_anchors.get((n, section, symbol)) == oid
                          else "unknown" if absolute_syntax else "unresolved")
                index_entry = {"module": n, "object": symbol, "class": entry.get("class"),
                               "object_type": entry.get("object_type")}
                if entry.get("object_type") == "OBJECT-TYPE":
                    index_entry["nodetype"] = entry.get("nodetype", "scalar")
                owners.append([n, section, safe_id(symbol), oid if emitted else None,
                               commit("oid_path", oid_path), anchor,
                               commit("typed_index_entry", index_entry)])
                for key in ("index", "augments", "members", "enterprise"):
                    if key in entry and entry[key] not in (None, []):
                        refs.append([n, section, safe_id(symbol), key, commit("reference", entry[key])])
    # Exact provider/descriptor witness screen. A missing artifact can be
    # an intentionally implicit standard; report it as a screen, not a parser defect.
    screens = {}
    node_counts = Counter(r[0] for r in owners)
    unresolved_counts = Counter(r[0] for r in owners if r[5] == "unresolved")
    unknown_counts = Counter(r[0] for r in owners if r[5] == "unknown")
    for name, module in modules.items():
        missing = sorted((safe_id(k) for k in module.get("imports", {}) if k not in modules), key=canonical)
        unresolved_refs = 0
        reference_items = 0
        for section in ("objects", "notifications"):
            for entry in module.get(section, {}).values():
                for field in ("index", "augments", "members", "enterprise"):
                    if entry.get(field) in (None, []):
                        continue
                    items = entry[field] if isinstance(entry[field], list) else [entry[field]]
                    for item in items:
                        reference_items += 1
                        if isinstance(item, dict):
                            target, provider = item.get("object"), item.get("module")
                            candidates = [provider] if isinstance(provider, str) else []
                        elif isinstance(item, str):
                            target = item
                            if target in module.get("objects", {}) or target in module.get("notifications", {}):
                                candidates = [name]
                            else:
                                candidates = [p for p, symbols in module.get("imports", {}).items()
                                              if target in symbols]
                        else:
                            target, candidates = None, []
                        found = sum(target in modules[p].get(sec, {}) for p in candidates if p in modules
                                    for sec in ("objects", "notifications")) if isinstance(target, str) else 0
                        if found != 1 or len(candidates) != 1:
                            unresolved_refs += 1
        screens[name] = {"missing_provider_artifacts": missing, "reference_items": reference_items,
                         "missing_reference_witnesses": unresolved_refs,
                         "oid_nodes": node_counts[name],
                         "unresolved_oid_nodes": unresolved_counts[name],
                         "unknown_anchor_nodes": unknown_counts[name]}
    grouped = defaultdict(list)
    ambiguous_by_module = defaultdict(set)
    for n, sec, sym, oid, _, _, entry_hash in owners:
        if oid is not None:
            grouped[oid].append([n, sec, sym, entry_hash])
    for oid, candidates in grouped.items():
        if len(candidates) > 1:
            for candidate in candidates:
                ambiguous_by_module[candidate[0]].add(oid)
    for name, screen in screens.items():
        screen["ambiguous_owned_keys"] = len(ambiguous_by_module[name])
    singleton = {oid: v[0][3] for oid, v in grouped.items() if len(v) == 1}
    if modules:
        need(isinstance(manifest, dict) and isinstance(index, dict), "missing sidecars")
        need(manifest.get("sidecars") == {"oid_index": "oid_index.json"}, "manifest sidecar link mismatch")
        entries = manifest["modules"]
        need(len(entries) == len(modules)
             and {r["module"]: r["file"] for r in entries}
             == {n: n + ".json" for n in modules}, "manifest ownership mismatch")
        for row in entries:
            mod = modules[row["module"]]
            if mode == "permissive":
                need(row.get("compile_mode") == mode and type(row.get("warning_count")) is int
                     and row["warning_count"] == len(mod.get("warnings", [])),
                     "manifest mode/warning inventory mismatch")
            else:
                need("compile_mode" not in row and "warning_count" not in row,
                     "strict manifest mode/warning mismatch")
        observed = {oid: commit("typed_index_entry", r) for oid, r in index["oids"].items()}
        need(observed == singleton, "singleton index disagrees with emitted owners")
    else:
        need(not rawhash, "sidecar without modules")
    owners.sort(key=canonical)
    out = {"mode": mode, "manifest_sidecars": {"oid_index": "oid_index.json"} if modules else {},
            "module_mode_rows": [[n, v.get("compile_mode"), len(v.get("warnings", [])),
                                  len(v.get("warnings", [])) if mode == "permissive" else None]
                                 for n, v in sorted(modules.items())],
            "files": [[n, h] for n, h in sorted(rawhash.items())],
            "modules": [[n, sorted((safe_id(k) for k in v.get("imports", {})), key=canonical),
                         len(v.get("types", {}))] for n, v in sorted(modules.items())],
            "module_field_commitments": sorted(fields), "owners": owners,
            "reference_commitments": sorted(refs, key=canonical), "necessary_screens": screens,
            "singleton_index_sha256": commit("emitted_singleton_index", singleton),
            "unique_keys": len(singleton), "ambiguous_keys": len(grouped)-len(singleton)}
    if structural:
        out["structural_projection"] = project_structural(modules)
    return out


def structural_screens(artifacts, rows, providers, anchors, *, replay=False):
    # Exact closed rows: do not let optional historical projections shrink
    # the required schema-3 typed commitments. Legacy annotations remain
    # distinguishable from authoritative source-bound anchor counts.
    owners = artifacts["owners"]
    refs = artifacts["reference_commitments"]
    modules = artifacts["modules"]
    need(isinstance(owners, list) and all(isinstance(row, list) and len(row) == 7
         and _sha(row[4]) and row[5] in ("verified", "unknown", "unresolved")
         and _sha(row[6]) for row in owners)
         and isinstance(refs, list) and all(isinstance(row, list) and len(row) == 5
             and row[3] in ("index", "augments", "members", "enterprise")
             and _sha(row[4]) for row in refs)
         and isinstance(modules, list) and all(isinstance(row, list) and len(row) == 3
             and type(row[2]) is int and row[2] >= 0 for row in modules),
         "incomplete structural witness rows")
    need(isinstance(artifacts.get("structural_projection"), dict)
         and isinstance(artifacts.get("necessary_screens"), dict)
         and (not replay or isinstance(artifacts.get("structural_screens"), dict)),
         "missing structural proof")
    for module, section, symbol, oid, _, anchor, _ in owners:
        expected = ("verified" if _absolute_oid(oid) and isinstance(symbol, str)
                    and anchors.get((module, section, symbol)) == oid
                    else "unknown" if _absolute_oid(oid) else "unresolved")
        need(anchor == expected, "legacy anchor annotation drift")
    return replay_structural(artifacts["structural_projection"], rows, providers, anchors,
                             expected_modules=modules, expected_owners=owners,
                             expected_refs=refs, expected_legacy_screens=artifacts["necessary_screens"],
                             expected_screens=artifacts["structural_screens"] if replay else None)


def canonical_providers(manifest):
    dirs = {name: i for i, name in enumerate(manifest["directory_order"])}
    suffixes = {ext: i for i, ext in enumerate(manifest.get("extension_order", ["", ".mib", ".txt", ".my"]))}
    selected = {}
    for row in sorted(manifest["files"], key=lambda v: (
            dirs.get(Path(v["path"]).parent.as_posix(), len(dirs)),
            suffixes.get(Path(v["path"]).suffix, len(suffixes)), v["path"])):
        path = Path(row["path"])
        selected.setdefault(path.stem, row["path"])
    return selected


def verify_provider_choices(rows, providers):
    for row in rows:
        if row["source"] is None:
            continue
        request = row["requested_name"] or row["name"]
        expected = providers.get(request)
        need(expected is not None and expected == row["source"]["relative_path"],
             "unproven selected provider path")


def result_witnesses(observed, root, files, expected_targets):
    """Bind direct and dependency results to actual pinned source bytes."""
    results = observed.get("results")
    need(isinstance(results, list) and len(results) <= MAX_FILES, "missing result ledger")
    rows, names, outputs = [], set(), set()
    for r in results:
        name, status = r.get("name"), r.get("status")
        need(_safe_component(name) and name not in names and status in STATES
             and type(r.get("is_dependency")) is bool, "invalid native result identity")
        names.add(name)
        source = r.get("source")
        if source is not None:
            need(isinstance(source, dict) and source_witness(root, source.get("relative_path"), files) == source,
                 "native source/raw/text hash mismatch")
        deps = r.get("missing_dependencies")
        need("source" in r and "missing_dependencies" in r
             and (deps is None or isinstance(deps, list) and all(isinstance(d, str) for d in deps)),
             "incomplete native field shape")
        files_out = r.get("outputs")
        need(isinstance(files_out, list) and (files_out == [name + ".json"] if status in SUCCESS else not files_out),
             "native result/output mismatch")
        need(not set(files_out) & outputs, "duplicate output owner")
        outputs.update(files_out)
        requested_name = r.get("requested_name", name if not r["is_dependency"] else None)
        need(requested_name is None or _safe_component(requested_name), "invalid requested alias")
        need(type(r.get("diagnostics_truncated", False)) is bool, "invalid diagnostic completeness flag")
        rows.append({"name": name, "status": status, "is_dependency": r["is_dependency"], "source": source,
                     "requested_name": requested_name,
                     "missing_dependencies": None if deps is None else [safe_id(d) for d in deps],
                     "diagnostic_sha256": commit("native_diagnostics", [r.get("error"), r.get("warnings")]),
                     "diagnostics_truncated": r.get("diagnostics_truncated", False),
                     "outputs": files_out})
    return rows, bind_targets(rows, expected_targets), outputs


def bind_targets(rows, expected_targets):
    # Independently compare every rooted selected identity, never convert an incidental dependency to a root.
    target_rows = []
    for target in expected_targets:
        requested = target["requested_name"]
        matches = [r for r in rows if not r["is_dependency"] and
                   (r["requested_name"] == requested or r["name"] == requested)]
        direct = matches[0] if len(matches) == 1 else None
        selected = direct["source"] if direct else None
        exact = bool(direct and selected == {"relative_path": target["relative_path"],
                                            "sha256": target["source_sha256"],
                                            "text_sha256": target["text_sha256"]})
        status = direct["status"] if direct else "unreported"
        target_rows.append({"target_id": target["target_id"], "declared": direct["name"] if direct else None,
                            "status": status, "source": selected, "identity": "verified" if exact else "hold",
                            "exact_compile": exact and status in SUCCESS,
                            "native_missing_dependencies": direct["missing_dependencies"] if direct else None})
    return target_rows


def summarize(payload):
    rows = payload["targets"]
    own = payload["artifacts"]["owners"]
    screens = payload["artifacts"]["necessary_screens"]
    imports = {n: names for n, names, _ in payload["artifacts"]["modules"]}
    partial = closure_partial = 0

    def flagged(screen):
        return bool(screen["missing_provider_artifacts"] or screen["missing_reference_witnesses"]
                    or screen["unresolved_oid_nodes"] or screen["ambiguous_owned_keys"])

    for row in rows:
        if not row["exact_compile"]:
            continue
        screen = screens[row["declared"]]
        direct_flag = bool(row["native_missing_dependencies"] or flagged(screen))
        partial += direct_flag
        todo, visited, closure_flag = [row["declared"]], set(), direct_flag
        while todo:
            name = todo.pop()
            if name in visited:
                continue
            visited.add(name)
            if name not in screens:
                closure_flag = True
                continue
            closure_flag |= flagged(screens[name])
            todo.extend(p for p in imports.get(name, []) if isinstance(p, str))
        closure_partial += closure_flag
    totals = {"requested": len(rows),
            "raw_compile": sum(r["status"] in SUCCESS for r in rows),
            "exact_compile": sum(r["exact_compile"] for r in rows),
            "identity_hold": sum(r["identity"] != "verified" for r in rows),
            "exact_compile_screen_flagged": partial,
            "exact_compile_closure_screen_flagged": closure_partial,
            "exact_compile_missing_dependency_unknown": sum(
                r["exact_compile"] and r["native_missing_dependencies"] is None for r in rows),
            "raw_status_counts": dict(sorted(Counter(r["status"] for r in rows).items())),
            "parsed_only_cache_witnesses": sum(
                r["declared_module"] in {x["name"] for x in payload["results"] if x["status"] == "failed"}
                for r in payload["parsed_cache_witnesses"]),
            "truncated_diagnostic_rows": sum(r["diagnostics_truncated"] for r in payload["results"]),
            "emitted_numeric_nodes": sum(r[3] is not None for r in own),
            "anchored_nodes": sum(r[5] == "verified" for r in own),
            "unresolved_nodes": sum(r[5] == "unresolved" for r in own),
            "unknown_anchor_nodes": sum(r[5] == "unknown" for r in own),
            "ambiguous_keys": payload["artifacts"]["ambiguous_keys"]}
    if payload["schema"] == 3:
        structural = payload["artifacts"]["structural_screens"]
        counts = Counter()
        for screen in structural["modules"].values():
            counts.update(screen["counts"])
        totals.update(legacy_anchored_nodes=totals["anchored_nodes"],
                      anchored_nodes=counts["verified_anchor_nodes"],
                      unknown_anchor_nodes=counts["unknown_anchor_nodes"],
                      structural_screen_flagged_modules=len(structural["flagged_modules"]),
                      structural_closure_screen_flagged_modules=len(structural["closure_flagged_modules"]),
                      structural_exact_compile_screen_flagged=sum(
                          row["exact_compile"] and row["declared"] in structural["flagged_modules"] for row in rows),
                      structural_exact_compile_closure_screen_flagged=sum(
                          row["exact_compile"] and row["declared"] in structural["closure_flagged_modules"] for row in rows))
    return totals


def grammar_inventory(home, sources, grammar_lock):
    """Exact historical Lark parser/options/header witness, never unpickle cache."""
    validate_grammar_lock(grammar_lock)
    need(isinstance(sources, dict) and set(sources) == {"smiv1", "smiv2"},
         "missing installed grammar source witnesses")
    home = Path(home)
    directory = home / ".cache/trishul-smi/lark"
    current = home
    for part in (".cache", "trishul-smi", "lark"):
        current = current / part
        if current.exists() or current.is_symlink():
            need(current.is_dir() and not current.is_symlink()
                 and current.resolve(strict=True) == current, "redirected grammar cache path")
    expected = {}
    for dialect, path in sources.items():
        normalized = read_regular(Path(path), 1 << 20).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").encode()
        h = sha256(normalized).hexdigest()
        need(h == grammar_lock["sources"][dialect], "installed grammar source drift")
        name = f"{dialect}_py312_lark1.3.1_{h[:12]}.lalr"
        path = directory / name
        opts = f"parserlalrpropagate_positionsFalsecache{path}1.3.1(3, 12)"
        expected[name] = (h, sha256(normalized + opts.encode()).hexdigest(),
                          sha256(str(path).encode()).hexdigest())
    if not directory.exists():
        return []
    paths = sorted(islice(directory.iterdir(), 3))
    need(len(paths) <= 2, "unexpected grammar cache entries")
    result = []
    for p in paths:
        need(p.name in expected, "foreign grammar cache entry")
        h, header, path_hash = expected[p.name]
        raw = read_regular(p, MAX_FILE)
        need(raw[:65] == (header + "\n").encode("ascii"), "grammar cache header mismatch")
        result.append({"relative_path": p.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                       "header_sha256": header, "cache_path_sha256": path_hash, "grammar_source_sha256": h})
    return result


def check_grammar_rows(rows, lock, previous):
    """Public replay checks shape/lock and immutable predecessors, not re-opening private HOME."""
    validate_grammar_lock(lock)
    need(isinstance(rows, list) and len(rows) <= 2, "grammar receipt shape")
    expected = {f"{d}_py312_lark1.3.1_{h[:12]}.lalr": h for d, h in lock["sources"].items()}
    byname = {}
    for row in rows:
        need(isinstance(row, dict) and set(row) == {"relative_path", "bytes", "sha256",
             "header_sha256", "cache_path_sha256", "grammar_source_sha256"}, "grammar row shape")
        name = row["relative_path"]
        need(name in expected and name not in byname and row["grammar_source_sha256"] == expected[name]
             and type(row["bytes"]) is int and 65 <= row["bytes"] <= MAX_FILE
             and all(_sha(row[k]) for k in ("sha256", "header_sha256", "cache_path_sha256")),
             "invalid grammar row evidence")
        byname[name] = row
    need([r["relative_path"] for r in rows] == sorted(byname)
         and all(byname.get(r["relative_path"]) == r for r in previous), "grammar predecessor drift")


def bind_parsed_cache_witnesses(parsed, result_rows, cache, root, files, providers, mode):
    """Parsed-but-dependency-blocked AST cache is evidence, not compile success."""
    need(isinstance(parsed, list) and len(parsed) <= MAX_FILES, "missing parsed cache trace")
    byname = {r["name"]: r for r in result_rows}
    entries = {r["relative_path"]: r for r in cache}
    need(len(entries) == len(cache), "repeated cache inventory path")
    new_sources, alias_keys = defaultdict(set), {}
    seen = set()
    for row in parsed:
        need(isinstance(row, dict) and set(row) == {"requested_name", "declared_module", "source",
             "parse_status", "source_fingerprint", "cache_keys"}, "parsed cache witness shape")
        req, declared = row["requested_name"], row["declared_module"]
        source = row["source"]
        native = byname.get(declared)
        need(_safe_component(req) and _safe_component(declared) and (req, declared) not in seen
             and row["parse_status"] == "parsed" and isinstance(source, dict)
             and providers.get(req) == source.get("relative_path")
             and source_witness(root, source.get("relative_path"), files) == source,
             "parsed cache raw/text source witness mismatch")
        seen.add((req, declared))
        need(native is not None and native["source"] == source
             and (native["status"] in SUCCESS or
                  native["status"] == "failed" and native["missing_dependencies"]),
             "parsed cache trace not bound to actual result")
        fp = source["text_sha256"] + (":permissive" if mode == "permissive" else "")
        need(fp == row["source_fingerprint"], "parsed cache mode/source fingerprint")
        keys = row["cache_keys"]
        expected_paths = {f"compiled-python/{name}.json" for name in {req, declared}}
        need(isinstance(keys, list) and keys and len(set(keys)) == len(keys)
             and set(keys) <= expected_paths, "parsed cache keys")
        for key in keys:
            entry = entries.get(key)
            need(entry is not None and entry["declared_module"] == declared
                 and entry["source_fingerprint"] == fp and entry["schema"] == 4
                 and entry["mode"] == mode, "unbound parsed cache entry")
            alias_keys[key] = (declared, source["text_sha256"])
        new_sources[declared].add((source["relative_path"], source["text_sha256"]))
    return new_sources, alias_keys


def check_cache_rows(cache, producer, mode):
    """Replay the actual native namespace/schema/path inventory before trusting lineage."""
    need(isinstance(cache, list) and len(cache) <= MAX_FILES, "invalid cache row inventory")
    if producer == "rust-pyo3":
        need(not cache, "unsupported binding cache rows")
        return
    ns, schema = ("compiled-python", 4) if producer == "python" else ("compiled", 2)
    fields = {"relative_path", "sha256", "bytes", "declared_module", "source_fingerprint", "schema", "mode"}
    if producer == "rust-native":
        fields.add("include_texts")
    paths, total = [], 0
    for row in cache:
        need(isinstance(row, dict) and set(row) == fields, "invalid cache row shape")
        rel, fp = row["relative_path"], row["source_fingerprint"]
        filename = rel.split("/")[-1] if isinstance(rel, str) else None
        need(_safe_component(filename) and filename.endswith(".json") and rel == f"{ns}/{filename}"
             and _safe_component(row["declared_module"]) and _sha(row["sha256"])
             and type(row["bytes"]) is int and 0 < row["bytes"] <= MAX_FILE
             and type(row["schema"]) is int and row["schema"] == schema and row["mode"] == mode,
             "invalid cache namespace/schema/path")
        suffix = ":permissive" if producer == "python" and mode == "permissive" else ""
        need(isinstance(fp, str) and fp.endswith(suffix) and _sha(fp.removesuffix(suffix))
             and (producer == "python" or row["include_texts"] is True
                  and Path(filename).stem == row["declared_module"]), "invalid cache fingerprint/producer")
        total += row["bytes"]
        paths.append(rel)
    need(total <= MAX_TOTAL and paths == sorted(set(paths)), "duplicate/unsorted/oversized cache rows")


def validate_cache_witnesses(cache, producer, mode, witnesses, alias_keys):
    need(producer == "rust-pyo3" or {r["declared_module"] for r in cache} == set(witnesses),
         "incomplete cache witness inventory")
    for row in cache:
        fp = row["source_fingerprint"]
        if producer == "python" and mode == "permissive":
            fp = fp.removesuffix(":permissive")
        choices = witnesses[row["declared_module"]]
        need(len(choices) == 1 and next(iter(choices))[1] == fp, "cache entry lacks exclusive witnessed source")
        if producer == "python" and Path(row["relative_path"]).stem != row["declared_module"]:
            need(alias_keys.get(row["relative_path"]) == (row["declared_module"], fp),
                 "unwitnessed Python cache alias")


class OrderedSession:
    """Local trusted controller boundary, not a hosted launcher.

    Caller executes a previously qualified offline adapter between begin/finish.
    Each mode and arm owns a new cache and stable process HOME for the full plan.
    """
    def __init__(self, plan, manifest, root, cache_root, artifact_dir, known_anchors=None,
                 *, python_home=None, grammar_sources=None):
        self.plan, self.manifest = plan, manifest
        self.anchors = known_anchors or {}
        validate_plan(plan, manifest, self.anchors)
        self.root, self.cache, self.evidence = (Path(p).resolve(strict=True)
                                                for p in (root, cache_root, artifact_dir))
        roots = (self.root, self.cache, self.evidence)
        need(all(p.is_dir() for p in roots) and all(
            not a.is_relative_to(b) and not b.is_relative_to(a)
            for i, a in enumerate(roots) for b in roots[i+1:]), "shared or invalid arm paths")
        self.cache_inode = (self.cache.stat().st_dev, self.cache.stat().st_ino)
        self.home = None
        self.home_inode = None
        self.grammar_sources = None
        if plan["identity"]["producer"] == "python":
            need(python_home is not None and grammar_sources is not None, "Python needs stable HOME and grammar sources")
            self.home = Path(python_home)
            need(self.home.is_absolute() and self.home.resolve(strict=True) == self.home
                 and self.home.is_dir() and all(not self.home.is_relative_to(p) and not p.is_relative_to(self.home)
                                                for p in roots), "unsafe stable Python HOME")
            self.home_inode = (self.home.stat().st_dev, self.home.stat().st_ino)
            self.grammar_sources = {k: Path(p).resolve(strict=True) for k, p in grammar_sources.items()}
            need(all(not p.is_relative_to(self.home) and all(not p.is_relative_to(r) for r in roots)
                     for p in self.grammar_sources.values()), "grammar sources inside writable arm paths")
            grammar_inventory(self.home, self.grammar_sources, plan["grammar_lock"])
        else:
            need(python_home is None and grammar_sources is None, "unexpected Python grammar state")

        self.files = {f["path"]: f for f in manifest["files"]}
        self.targets = {t["name"]: t for t in manifest["targets"]}
        self.providers = canonical_providers(manifest)
        need(len(self.files) == len(manifest["files"]) and len(self.targets) == len(manifest["targets"]),
             "duplicate manifest rows")
        self.previous = []
        self.previous_grammar = []
        self.witnesses = defaultdict(set)
        self.alias_keys = {}
        self.receipts = []
        self.active = None
        self.active_inode = None
        self.binding = self._checkpoint_binding()

    def begin(self, output):
        need(self.active is None and len(self.receipts) < len(self.plan["batches"]), "batch order")
        current_inode = (self.cache.stat().st_dev, self.cache.stat().st_ino)
        need(self.cache.resolve(strict=True) == self.cache and current_inode == self.cache_inode,
             "persistent cache replaced")
        producer = self.plan["identity"]["producer"]
        mode = self.plan["mode"]
        need(cache_inventory(self.cache, producer, mode) == self.previous, "cache predecessor drift")
        out = Path(output).resolve(strict=True)
        need(out.is_dir() and not any(out.iterdir()) and all(
            not out.is_relative_to(p) and not p.is_relative_to(out)
            for p in (self.root, self.cache, self.evidence)), "nonempty/shared batch output")
        if self.home is not None:
            need(self.home.resolve(strict=True) == self.home
                 and (self.home.stat().st_dev, self.home.stat().st_ino) == self.home_inode
                 and grammar_inventory(self.home, self.grammar_sources, self.plan["grammar_lock"]) == self.previous_grammar,
                 "Python grammar predecessor drift")
        ctx = self._context(out)
        self.active = (out, ctx)
        self.active_inode = (out.stat().st_dev, out.stat().st_ino)
        return ctx

    def _context(self, out):
        batch = len(self.receipts)
        targets = []
        for name in self.plan["batches"][batch]:
            source = source_witness(self.root, self.targets[name]["path"], self.files)
            targets.append({"target_id": name, "requested_name": name,
                            "relative_path": source["relative_path"], "source_sha256": source["sha256"],
                            "text_sha256": source["text_sha256"]})
        ctx = {"version": 1, "mode": self.plan["mode"], "batch": batch,
               "manifest_sha256": self.plan["manifest_sha256"], "cache_mode": CACHE_MODE,
               "source": str(self.root), "output": str(out), "cache_root": str(self.cache),
               "ordered_reader_dirs": self.manifest["directory_order"], "targets": targets}
        if self.home is not None:
            need(not out.is_relative_to(self.home) and not self.home.is_relative_to(out), "output overlaps HOME")
            ctx.update(home=str(self.home), cache_before_sha256=digest(self.previous),
                       grammar_before=self.previous_grammar)
        return ctx

    def finish(self, observed):
        need(self.active is not None, "no active batch")
        out, ctx = self.active
        need(self.binding == self._checkpoint_binding(), "arm binding changed")
        need(out.resolve(strict=True) == out and (out.stat().st_dev, out.stat().st_ino) == self.active_inode
             and self.cache.resolve(strict=True) == self.cache
             and (self.cache.stat().st_dev, self.cache.stat().st_ino) == self.cache_inode,
             "output or cache root replaced during native execution")
        batch = observed.get("batch")
        need(isinstance(batch, dict) and all(batch.get(k) == ctx[k]
             for k in ("version", "mode", "batch", "manifest_sha256", "cache_mode"))
             and batch.get("requested") == [t["target_id"] for t in ctx["targets"]],
             "batch target/mode/order mismatch")
        need(batch.get("cache_before_sha256") == digest(self.previous), "reported cache predecessor drift")
        rows, targets, outputs = result_witnesses(batch, self.root, self.files, ctx["targets"])
        verify_provider_choices(rows, self.providers)
        schema = proof_schema(self.plan)
        artifacts = artifact_witness(out, self.plan["identity"]["version"],
                                     self.plan["identity"]["producer"], self.anchors, self.plan["mode"],
                                     structural=schema == 3)
        actual = dict(artifacts["files"])
        need({r["relative_path"]: r["sha256"] for r in batch["artifacts"]} == actual
             and len(batch["artifacts"]) == len(actual)
             and (set(actual) - {"manifest.json", "oid_index.json"}) == outputs,
             "artifact hash/inventory mismatch")
        witnesses = defaultdict(set, {k: set(v) for k, v in self.witnesses.items()})
        alias_keys = dict(self.alias_keys)
        for row in rows:
            if row["status"] in SUCCESS and row["source"] is not None:
                witnesses[row["name"]].add((row["source"]["relative_path"], row["source"]["text_sha256"]))
        producer = self.plan["identity"]["producer"]
        mode = self.plan["mode"]
        cache = cache_inventory(self.cache, producer, mode)
        need(batch.get("cache") == cache, "native cache inventory mismatch")
        parsed = []
        grammar = []
        if producer == "python":
            parsed = batch.get("parsed_cache_witnesses")
            new_sources, new_aliases = bind_parsed_cache_witnesses(
                parsed, rows, cache, self.root, self.files, self.providers, mode)
            for name, sources in new_sources.items():
                witnesses[name].update(sources)
            alias_keys.update(new_aliases)
            need(self.home is not None and self.home.resolve(strict=True) == self.home
                 and (self.home.stat().st_dev, self.home.stat().st_ino) == self.home_inode,
                 "grammar HOME replaced")
            grammar = grammar_inventory(self.home, self.grammar_sources, self.plan["grammar_lock"])
            check_grammar_rows(grammar, self.plan["grammar_lock"], self.previous_grammar)
            need(batch.get("grammar_before_sha256") == digest(self.previous_grammar)
                 and batch.get("grammar") == grammar, "native grammar receipt mismatch")
            need(not (cache or parsed) or bool(grammar), "missing Python parser grammar evidence")
        if schema == 3:
            check_cache_rows(cache, producer, mode)
        validate_cache_witnesses(cache, producer, mode, witnesses, alias_keys)
        if schema == 3:
            artifacts["structural_screens"] = structural_screens(artifacts, rows, self.providers, self.anchors)
        payload = {"schema": schema, "plan_sha256": commit("plan", self.plan), "batch": ctx["batch"],
                   "targets": targets, "results": rows, "artifacts": artifacts,
                   "cache_before_sha256": digest(self.previous), "cache": cache,
                   "parsed_cache_witnesses": parsed, "grammar": grammar,
                   "grammar_before_sha256": digest(self.previous_grammar),
                   "grammar_home_sha256": sha256(str(self.home).encode()).hexdigest() if self.home else None,
                   "no_timing": True}
        raw = canonical(payload)
        need(len(raw) <= MAX_DOC, "sanitized batch document cap")
        packet = gzip.compress(raw, compresslevel=6, mtime=0)
        need(len(packet) + sum(r["bytes"] for r in self.receipts) <= MAX_PACKED,
             "sanitized cumulative export cap")
        filename = f"{commit('plan', self.plan)[:16]}-batch-{ctx['batch']:02d}.json.gz"
        rec = put_artifact(self.evidence, filename, packet, max_bytes=MAX_PACKED)
        rec["batch"] = ctx["batch"]
        rec["cache_after_sha256"] = digest(cache)
        rec["grammar_after_sha256"] = digest(grammar)
        rec["summary"] = summarize(payload)
        self.receipts.append(rec)
        self.previous = cache
        self.previous_grammar = grammar
        self.witnesses = witnesses
        self.alias_keys = alias_keys
        self.active = None
        self.active_inode = None
        return rec

    def _checkpoint_binding(self):
        roots = {"source": self.root, "cache": self.cache, "evidence": self.evidence}
        if self.home is not None:
            roots["home"] = self.home
        paths = {k: str(p) for k, p in roots.items()}
        inodes = {k: [p.stat().st_dev, p.stat().st_ino] for k, p in roots.items()}
        return {"paths": paths, "inodes": inodes, "grammar_sources":
                {k: str(v) for k, v in (self.grammar_sources or {}).items()}}

    def _audit_fd(self, directory):
        """Open the trusted auditor's private directory, never an arm-owned path."""
        path = Path(directory)
        need(path.is_absolute() and path.resolve(strict=True) == path, "unsafe audit checkpoint path")
        protected = [self.root, self.cache] + ([self.home] if self.home else [])
        if self.active is not None:
            protected.append(self.active[0])
        need(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in protected),
             "audit checkpoint overlaps worker-owned path")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            st = os.fstat(fd)
            need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                 and not stat.S_IMODE(st.st_mode) & 0o077, "audit checkpoint directory not private to auditor")
        except BaseException:
            os.close(fd)
            raise
        return fd

    def save_checkpoint(self, directory):
        """Persist only trusted producer-independent audit state between worker phases."""
        need(self.binding == self._checkpoint_binding(), "arm binding changed before checkpoint")
        if self.active is not None:
            out = self.active[0]
            need(out.resolve(strict=True) == out and (out.stat().st_dev, out.stat().st_ino) == self.active_inode,
                 "active output identity changed before checkpoint")
        state = {"schema": 1, "plan_sha256": commit("plan", self.plan),
                 "binding": self.binding, "previous": self.previous,
                 "previous_grammar": self.previous_grammar,
                 "witnesses": [[k, [list(v) for v in sorted(values)]]
                               for k, values in sorted(self.witnesses.items())],
                 "alias_keys": [[k, list(v)] for k, v in sorted(self.alias_keys.items())],
                 "receipts": self.receipts,
                 "active": None if self.active is None else {
                     "context": self.active[1], "output_inode": list(self.active_inode)}}
        raw = canonical({"state": state, "sha256": commit("private_checkpoint", state)})
        need(len(raw) <= MAX_CHECKPOINT, "private checkpoint too large")
        fd = self._audit_fd(directory)
        try:
            # Interrupted write remains an explicit blocker; never auto-reuse it.
            handle = os.open("checkpoint.next", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            with os.fdopen(handle, "wb") as out:
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())
            os.replace("checkpoint.next", "checkpoint.json", src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            os.close(fd)

    @classmethod
    def restore(cls, plan, manifest, root, cache_root, artifact_dir, audit_directory,
                known_anchors=None, *, python_home=None, grammar_sources=None):
        """Resume an audit-owned phase; callers must quiesce worker UIDs before audit."""
        self = cls(plan, manifest, root, cache_root, artifact_dir, known_anchors,
                   python_home=python_home, grammar_sources=grammar_sources)
        fd = self._audit_fd(audit_directory)
        try:
            need("checkpoint.next" not in os.listdir(fd), "unfinished checkpoint write")
            handle = os.open("checkpoint.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_NONBLOCK", 0), dir_fd=fd)
            with os.fdopen(handle, "rb") as stream:
                st = os.fstat(stream.fileno())
                need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                     and not stat.S_IMODE(st.st_mode) & 0o077 and 0 < st.st_size <= MAX_CHECKPOINT,
                     "unsafe audit checkpoint file")
                raw = stream.read(st.st_size + 1)
                need(len(raw) == st.st_size, "checkpoint changed while reading")
        finally:
            os.close(fd)
        envelope = decode_json(raw)
        state = envelope.get("state")
        need(set(envelope) == {"state", "sha256"} and canonical(envelope) == raw
             and envelope["sha256"] == commit("private_checkpoint", state)
             and set(state) == {"schema", "plan_sha256", "binding", "previous",
                                "previous_grammar", "witnesses", "alias_keys", "receipts", "active"}
             and state["schema"] == 1 and state["plan_sha256"] == commit("plan", self.plan)
             and state["binding"] == self._checkpoint_binding(), "checkpoint binding/integrity mismatch")
        receipts = state["receipts"]
        need(isinstance(receipts, list) and len(receipts) <= len(plan["batches"])
             and sum(r["bytes"] for r in receipts) <= MAX_PACKED
             and [r["batch"] for r in receipts] == list(range(len(receipts)))
             and all(verify_artifact(self.evidence, r) for r in receipts), "checkpoint artifact/order mismatch")
        if proof_schema(plan) == 3:
            # Historical structural-v1 chunks cannot be mixed into a new v2
            # session. Verify sealed actual bytes before any next native call.
            for rec in receipts:
                packet = read_regular(self.evidence/rec["name"], MAX_PACKED)
                need(len(packet) == rec["bytes"] and sha256(packet).hexdigest() == rec["sha256"],
                     "checkpoint chunk changed")
                payload = unpack(packet)
                need(isinstance(payload, dict) and type(payload.get("schema")) is int and payload["schema"] == 3
                     and payload.get("plan_sha256") == state["plan_sha256"]
                     and type(payload.get("batch")) is int and payload["batch"] == rec["batch"]
                     and isinstance(payload.get("artifacts"), dict), "checkpoint structural protocol provenance")
                for key in ("structural_projection", "structural_screens"):
                    item = payload["artifacts"].get(key)
                    need(isinstance(item, dict) and type(item.get("version")) is int
                         and item["version"] == STRUCTURAL_VERSION, "checkpoint structural protocol mismatch")
        self.receipts = receipts
        self.previous, self.previous_grammar = state["previous"], state["previous_grammar"]
        if receipts:
            need(receipts[-1]["cache_after_sha256"] == digest(self.previous)
                 and receipts[-1]["grammar_after_sha256"] == digest(self.previous_grammar),
                 "checkpoint predecessor mismatch")
        else:
            need(self.previous == self.previous_grammar == [] and not state["witnesses"]
                 and not state["alias_keys"], "nonempty initial checkpoint predecessor")
        for declared, witnesses in state["witnesses"]:
            need(_safe_component(declared) and declared not in self.witnesses, "checkpoint witness shape")
            for rel, text_hash in witnesses:
                need(source_witness(self.root, rel, self.files)["text_sha256"] == text_hash,
                     "checkpoint source witness mismatch")
                self.witnesses[declared].add((rel, text_hash))
        self.alias_keys = {k: tuple(v) for k, v in state["alias_keys"]}
        need(len(self.alias_keys) == len(state["alias_keys"]), "repeated checkpoint alias")
        if proof_schema(plan) == 3:
            check_cache_rows(self.previous, plan["identity"]["producer"], plan["mode"])
        validate_cache_witnesses(self.previous, plan["identity"]["producer"], plan["mode"],
                                 self.witnesses, self.alias_keys)
        if self.home is not None:
            check_grammar_rows(self.previous_grammar, plan["grammar_lock"], [])
        active = state["active"]
        if active is not None:
            need(len(receipts) < len(plan["batches"]), "checkpoint active after terminal batch")
            out = Path(active["context"]["output"])
            roots = (self.root, self.cache, self.evidence)
            need(out.is_absolute() and out.resolve(strict=True) == out and out.is_dir()
                 and all(not out.is_relative_to(p) and not p.is_relative_to(out) for p in roots)
                 and [out.stat().st_dev, out.stat().st_ino] == active["output_inode"]
                 and canonical(self._context(out)) == canonical(active["context"]),
                 "checkpoint active context/output identity mismatch")
            self.active = (out, active["context"])
            self.active_inode = tuple(active["output_inode"])
            ad = self._audit_fd(audit_directory)
            os.close(ad)
        else:
            need(cache_inventory(self.cache, plan["identity"]["producer"], plan["mode"]) == self.previous,
                 "checkpoint actual cache predecessor mismatch")
            if self.home is not None:
                need(grammar_inventory(self.home, self.grammar_sources, plan["grammar_lock"])
                     == self.previous_grammar, "checkpoint actual grammar predecessor mismatch")
        return self

    def receipt(self):
        need(self.active is None, "cannot finalize an active batch")
        return receipt_summary(self.plan, self.receipts)


def receipt_summary(plan, records):
    totals = Counter()
    by_status = Counter()
    for r in records:
        for k, value in r["summary"].items():
            if k == "raw_status_counts":
                by_status.update(value)
            else:
                totals[k] += value
    totals = dict(totals)
    totals["raw_status_counts"] = dict(sorted(by_status.items()))
    complete = len(records) == len(plan["batches"])
    return {"schema": proof_schema(plan), "comparison": "coverage-only", "plan_sha256": commit("plan", plan),
            "cohort": plan["cohort"], "mode": plan["mode"], "audited_batches": len(records),
            "status": "COLLECTED_PENDING_REVIEW" if complete and not (totals.get("identity_hold")
                      or totals.get("truncated_diagnostic_rows"))
                      else "HOLD",
            "semantic_qualified": False, "no_timing": True, "totals": totals, "chunks": records}


def unpack(packet):
    # Single bounded canonical gzip stream; no arbitrary metadata or trailing members.
    need(18 <= len(packet) <= MAX_PACKED and packet[:9] == b"\x1f\x8b\x08\0\0\0\0\0\0"
         and packet[9] in (*range(14), 255),
         "invalid gzip header")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = d.decompress(packet, MAX_DOC + 1)
    need(len(raw) <= MAX_DOC and d.eof and not d.unused_data and not d.unconsumed_tail
         and not d.flush(), "invalid or oversized gzip")
    obj = decode_json(raw)
    # Stored packet bytes are independently SHA-bound. zlib versions and
    # legitimate OS byte values can differ when re-encoding identical JSON.
    need(canonical(obj) == raw, "noncanonical compressed evidence")
    return obj


def replay(plan, receipt, artifact_dir, manifest, source_root, anchors=None):
    """Check chunk/plan/receipt chain and independently reconstruct public projections.

    Raw bundle/cache bytes are intentionally not public; replay verifies their
    prior trusted collector commitments, not a new native source observation.
    """
    anchors = anchors or {}
    validate_plan(plan, manifest, anchors)
    source_root = Path(source_root).resolve(strict=True)
    files = {r["path"]: r for r in manifest["files"]}
    wanted = {r["name"]: r for r in manifest["targets"]}
    providers = canonical_providers(manifest)
    records = receipt["chunks"]
    need(isinstance(records, list) and len(records) <= len(plan["batches"])
         and sum(r["bytes"] for r in records) <= MAX_PACKED, "chunk inventory bound")
    previous = []
    previous_grammar = []
    home_hash = None
    alias_keys = {}
    source_cache = {}
    witnesses = defaultdict(set)
    for batch, rec in enumerate(records):
        need(rec["batch"] == batch and verify_artifact(Path(artifact_dir), rec), "chunk hash/order")
        packet = read_regular(Path(artifact_dir)/rec["name"], MAX_PACKED)
        need(sha256(packet).hexdigest() == rec["sha256"] and len(packet) == rec["bytes"], "chunk changed")
        payload = unpack(packet)
        schema = proof_schema(plan)
        need(type(payload["schema"]) is int and payload["schema"] == schema
             and payload["plan_sha256"] == commit("plan", plan)
             and payload["batch"] == batch and payload["cache_before_sha256"] == digest(previous)
             and payload["grammar_before_sha256"] == digest(previous_grammar)
             and payload["no_timing"] is True, "chunk provenance/lineage mismatch")
        need([r["target_id"] for r in payload["targets"]] == plan["batches"][batch],
             "target membership/order")
        batch_targets = []
        for name in plan["batches"][batch]:
            rel = wanted[name]["path"]
            if rel not in source_cache:
                source_cache[rel] = source_witness(source_root, rel, files)
            w = source_cache[rel]
            batch_targets.append({"target_id": name, "requested_name": name, "relative_path": rel,
                                  "source_sha256": w["sha256"], "text_sha256": w["text_sha256"]})
        verify_provider_choices(payload["results"], providers)
        for row in payload["results"]:
            if row["source"] is not None:
                rel = row["source"]["relative_path"]
                if rel not in source_cache:
                    source_cache[rel] = source_witness(source_root, rel, files)
                need(source_cache[rel] == row["source"], "replay source identity drift")
                if row["status"] in SUCCESS:
                    witnesses[row["name"]].add((rel, row["source"]["text_sha256"]))
        need(bind_targets(payload["results"], batch_targets) == payload["targets"],
             "replay target ledger mismatch")
        producer = plan["identity"]["producer"]
        if schema == 3:
            check_cache_rows(payload["cache"], producer, plan["mode"])
        if producer == "python":
            parsed_sources, parsed_aliases = bind_parsed_cache_witnesses(
                payload["parsed_cache_witnesses"], payload["results"], payload["cache"],
                source_root, files, providers, plan["mode"])
            for name, sources in parsed_sources.items():
                witnesses[name].update(sources)
            alias_keys.update(parsed_aliases)
            check_grammar_rows(payload["grammar"], plan["grammar_lock"], previous_grammar)
            need(_sha(payload["grammar_home_sha256"])
                 and (home_hash is None or home_hash == payload["grammar_home_sha256"]),
                 "grammar HOME lineage drift")
            home_hash = payload["grammar_home_sha256"]
            need(not (payload["cache"] or payload["parsed_cache_witnesses"]) or bool(payload["grammar"]),
                 "missing replay grammar evidence")
        else:
            need(payload["grammar_home_sha256"] is None and payload["grammar"] == []
                 and payload["parsed_cache_witnesses"] == [], "unexpected non-Python grammar or parser trace")
        validate_cache_witnesses(payload["cache"], producer, plan["mode"], witnesses, alias_keys)
        art = payload["artifacts"]
        need(art["mode"] == plan["mode"] and art["manifest_sidecars"]
             == ({"oid_index": "oid_index.json"} if art["modules"] else {}),
             "replay emitted mode/sidecar link mismatch")
        mode_rows = art["module_mode_rows"]
        need([row[0] for row in mode_rows] == [row[0] for row in art["modules"]],
             "repeated/missing replay mode rows")
        for _, module_mode, warning_count, manifest_count in mode_rows:
            need(type(warning_count) is int and warning_count >= 0
                 and (module_mode == "permissive" and type(manifest_count) is int and manifest_count == warning_count
                      if plan["mode"] == "permissive" else module_mode is None and manifest_count is None),
                 "replay mode/warning inventory mismatch")
        if schema == 3:
            structural_screens(art, payload["results"], providers, anchors, replay=True)
        groups = defaultdict(list)
        for n, sec, symbol, oid, _, anchor, entry_hash in payload["artifacts"]["owners"]:
            need(_sha(entry_hash), "missing typed index commitment")
            if oid is not None:
                groups[oid].append([n, sec, symbol, entry_hash])
            if anchor == "verified":
                need(isinstance(symbol, str) and anchors.get((n, sec, symbol)) == oid
                     and _absolute_oid(oid), "unwitnessed absolute anchor")
        singles = {oid: v[0][3] for oid, v in groups.items() if len(v) == 1}
        witness = payload["artifacts"]
        need(witness["singleton_index_sha256"] == commit("emitted_singleton_index", singles)
             and witness["unique_keys"] == len(singles)
             and witness["ambiguous_keys"] == len(groups)-len(singles), "owner/index accounting")
        need(summarize(payload) == rec["summary"]
             and rec["cache_after_sha256"] == digest(payload["cache"])
             and rec["grammar_after_sha256"] == digest(payload["grammar"]), "summary/predecessor drift")
        previous = payload["cache"]
        previous_grammar = payload["grammar"]
    need(receipt_summary(plan, records) == receipt, "receipt summary/provenance mismatch")
    return receipt



def compare_collected(left, right, manifest, source_root, anchors=None):
    """Compare actually collected sets, excluding identity HOLDs from parity claims.

    Each tuple is (plan, compact receipt, artifact directory), independently
    replayed. The result is correctness/descriptive, never release/perf GO.
    """
    lp, lr, ld = left
    rp, rr, rd = right
    need(proof_schema(lp) == proof_schema(rp) and all(lp[k] == rp[k] for k in ("manifest_sha256", "mode", "cohort",
                                      "batches", "schedule_sha256", "anchor_lock_sha256")),
         "incomparable ordered corpus plans")
    replay(lp, lr, ld, manifest, source_root, anchors)
    replay(rp, rr, rd, manifest, source_root, anchors)

    def load_rows(receipt, folder):
        seen, module_hashes, indices = {}, {}, {}
        for rec in receipt["chunks"]:
            packet = read_regular(Path(folder)/rec["name"], MAX_PACKED)
            need(sha256(packet).hexdigest() == rec["sha256"], "changed comparison chunk")
            batch = unpack(packet)
            for row in batch["targets"]:
                seen[row["target_id"]] = row
            for module, h in batch["artifacts"]["module_field_commitments"]:
                module_hashes[(rec["batch"], module)] = h
            indices[rec["batch"]] = (batch["artifacts"]["singleton_index_sha256"],
                                     batch["artifacts"]["ambiguous_keys"])
        return seen, module_hashes, indices

    a, am, ai = load_rows(lr, ld)
    b, bm, bi = load_rows(rr, rd)
    cells = Counter(dict.fromkeys(("identity_or_missing_hold", "both_exact_compile",
                                    "left_only", "right_only", "both_not_compiled"), 0))
    gained, lost = [], []
    for n in (name for batch in lp["batches"] for name in batch):
        x, y = a.get(n), b.get(n)
        if x is None or y is None or x["identity"] != "verified" or y["identity"] != "verified":
            cells["identity_or_missing_hold"] += 1
        elif x["exact_compile"] and y["exact_compile"]:
            cells["both_exact_compile"] += 1
        elif x["exact_compile"]:
            cells["left_only"] += 1
            lost.append(n)
        elif y["exact_compile"]:
            cells["right_only"] += 1
            gained.append(n)
        else:
            cells["both_not_compiled"] += 1
    common = am.keys() & bm.keys()
    return {"comparison": "coverage-only", "status": "HOLD" if cells["identity_or_missing_hold"] or lr["status"] == "HOLD" or rr["status"] == "HOLD"
            else "DESCRIPTIVE", "semantic_qualified": False, "performance_qualified": False,
            "counts": dict(sorted(cells.items())), "gained": gained, "lost": lost,
            "common_module_batch_occurrences": len(common),
            "equal_module_field_commitments": sum(am[k] == bm[k] for k in common),
            "equal_typed_singleton_index_batches": sum(ai[k] == bi[k] for k in ai.keys() & bi.keys())}
