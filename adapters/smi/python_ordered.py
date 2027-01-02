"""Independent installed Python SMI ordered-batch child, correctness only.

The public compile path, one ordered multi-root call and stable HOME grammar
header check follow the successful v0.6.4 corpus proof (run 53279967828):
child.py SHA256 fb4cf03680589a058c99874796a26848e620d4ed1aeaa1fd8b573280933ad4c4
corpus_job.py SHA256 d898e1571f6113d0166c4eee9ecac2360c4cd4a7b9eb90370457ea4ee6873f05
Derived from Trishul SMI (Copyright (c) 2026 GhaatakJi, MIT).
The trusted caller owns the source manifest, cache and private HOME across
batches, verifies the before/after receipts, and separately reads native
output/cache files. No native JSON or raw diagnostics are exported here.
"""
import asyncio
import importlib.metadata
import importlib.resources
import logging
import os
import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.common import digest, encode, parse_strict_json
from suites.smi.coverage import _safe_component, _safe_path, _sha
from suites.smi.ordered_coverage import (
    CACHE_MODE,
    MAX_FILE,
    MAX_FILES,
    MAX_TOTAL,
    PROFILE,
    cache_inventory,
    commit,
    decode_json,
    read_regular,
    source_text_hash,
)

MAX_REQUEST = 4 << 20
MAX_REPLY = 64 << 20
MAX_SOURCE = 47947619
VERSION_SUPPORT = {"0.6.3", "0.6.4"}


class ProofError(ValueError):
    """Only our fixed predeclared stage labels may reach the outer receipt."""


def require(condition, reason):
    if not condition:
        raise ProofError(reason)


def directory(value):
    p = Path(value)
    require(p.is_absolute() and p.resolve(strict=True) == p and p.is_dir(), "unsafe directory")
    return p


def source_witness(root, path, limit=MAX_SOURCE):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path and
            path.is_relative_to(root), "foreign or redirected source")
    rel = path.relative_to(root).as_posix()
    require(_safe_path(rel), "unsafe source path")
    raw = read_regular(path, limit)
    return {"relative_path": rel, "sha256": sha256(raw).hexdigest(),
            "text_sha256": source_text_hash(raw)}


def preflight(ctx):
    require(type(ctx.get("version")) is int and ctx["version"] == 1 and
            ctx.get("cache_mode") == CACHE_MODE, "invalid ordered batch context")
    batch, mode = ctx.get("batch"), ctx.get("mode")
    require(type(batch) is int and 0 <= batch <= 9 and mode in {"strict", "permissive"} and
            _sha(ctx.get("manifest_sha256")) and _sha(ctx.get("cache_before_sha256")),
            "invalid batch identity")
    source, out, cache = (directory(ctx[k]) for k in ("source", "output", "cache_root"))
    # Do not fall back to a machine's pre-existing HOME or another arm.
    require("HOME" in os.environ, "private HOME must be explicit")
    home = directory(os.environ["HOME"])
    require(ctx.get("home") == str(home), "private HOME differs from trusted arm context")
    roots = [source, out, cache, home]
    require(all(not a.is_relative_to(b) and not b.is_relative_to(a)
                for i, a in enumerate(roots) for b in roots[i+1:]), "isolated roots required")
    require(not any(out.iterdir()), "nonempty output root")
    require(batch != 0 or (not any(cache.iterdir()) and not any(home.iterdir())), "fresh roots required")
    require(isinstance(ctx.get("grammar_before"), list), "missing trusted grammar predecessor")
    for i, path in enumerate(source.rglob("*")):
        require(i < 6000 and not path.is_symlink() and (path.is_dir() or path.is_file()),
                "unsafe staged source inventory")
    ordered = ctx.get("ordered_reader_dirs")
    require(isinstance(ordered, list) and 0 < len(ordered) <= 5000, "missing ordered readers")
    readers = []
    for rel in ordered:
        require(rel == "." or _safe_path(rel), "unsafe reader path")
        p = directory(source if rel == "." else source / rel)
        require(p not in readers and p.is_relative_to(source), "foreign/duplicate reader")
        readers.append(p)
    targets = ctx.get("targets")
    require(isinstance(targets, list) and 1 <= len(targets) <= 500, "batch roots outside 1..500")
    names, expected, ids, seen_ids = [], {}, [], set()
    for target in targets:
        name, identifier = target["requested_name"], target["target_id"]
        require(_safe_component(name) and _safe_component(identifier) and name not in expected and
                identifier not in seen_ids, "duplicate/unsafe target")
        rel = target["relative_path"]
        require(_safe_path(rel), "unsafe target source path")
        path = source / rel
        raw = source_witness(source, path, 10 << 20)
        require(raw == {"relative_path": rel, "sha256": target["source_sha256"],
                        "text_sha256": target["text_sha256"]} and
                any(path.is_relative_to(reader) for reader in readers), "staged target identity mismatch")
        names.append(name)
        ids.append(identifier)
        seen_ids.add(identifier)
        expected[name] = raw
    return {"source": source, "out": out, "cache": cache, "home": home,
            "readers": readers, "names": names, "expected": expected, "ids": ids}


def grammar_inventory(home):
    """Hash the actual LALR bytes and validate the pinned path-sensitive header.

    Never unpickle or inspect grammar cache payloads here. A later batch may
    load a preceding grammar only after its *actual bytes* match the trusted
    predecessor in addition to this header. Canonical arm HOME is invariant.
    """
    lark_version = importlib.metadata.version("lark")
    py = sys.version_info[:2]
    require(sys.version_info[:3] == (3, 12, 16) and lark_version == "1.3.1",
            "unsupported ordered grammar toolchain")
    folder = home / ".cache/trishul-smi/lark"
    for part in (home / ".cache", home / ".cache/trishul-smi", folder):
        require(not part.is_symlink(), "linked grammar location")
    if not folder.exists():
        return []
    directory(folder)
    grammar_pkg = importlib.resources.files("trishul_smi.parser.grammar")
    expected = {}
    for dialect in ("smiv1", "smiv2"):
        source = (grammar_pkg / f"{dialect}.lark").read_text(encoding="utf-8").encode("utf-8")
        source_hash = sha256(source).hexdigest()
        name = f"{dialect}_py{py[0]}{py[1]}_lark{lark_version}_{source_hash[:12]}.lalr"
        p = folder / name
        # Same pinned options, checksum prefix and absolute path as the
        # historical successful v0.6.4 gate, not a new grammar-cache format.
        header = sha256(source + f"parserlalrpropagate_positionsFalsecache{p}{lark_version}{py}"
                        .encode()).hexdigest()
        expected[name] = (source_hash, header, sha256(str(p).encode()).hexdigest())
    rows = []
    for p in sorted(folder.iterdir()):
        require(p.name in expected, "foreign grammar artifact")
        raw = read_regular(p, MAX_FILE)
        source_hash, header, path_hash = expected[p.name]
        require(len(raw) > 65 and raw[:65] == (header + "\n").encode("ascii"), "grammar header drift")
        rows.append({"relative_path": p.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                     "header_sha256": header, "cache_path_sha256": path_hash,
                     "grammar_source_sha256": source_hash})
    return rows


def validate_grammar_predecessor(ctx, rows):
    require(rows == ctx["grammar_before"] and (ctx["batch"] != 0 or not rows),
            "grammar predecessor drift")


def validate_grammar_transition(before, after):
    entries = {r["relative_path"]: r for r in after}
    require(all(entries.get(row["relative_path"]) == row for row in before), "prior grammar mutated")


def diagnostic(value, scope):
    if value is None:
        return None
    normalized = str(value)
    for name in ("source", "out", "cache", "home"):
        normalized = normalized.replace(str(scope[name]), "<" + name + ">")
    return {"sha256": commit("python_native_diagnostic", normalized)}


def native_output(scope, path):
    root = scope["out"]
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path and path.parent == root and
            _safe_component(path.name) and path.suffix == ".json", "unexpected native output")
    return path.name


def artifact_inventory(scope, version):
    files = sorted(scope["out"].iterdir())
    require(len(files) <= MAX_FILES, "artifact count bound")
    result, size = [], 0
    for path in files:
        rel = native_output(scope, path)
        raw = read_regular(path, min(MAX_FILE, MAX_TOTAL - size))
        size += len(raw)
        obj = decode_json(raw)
        require(obj.get("generated_by") == "trishul-smi" and
                obj.get("producer_version") == version and obj.get("schema_version") == "1.1" and
                obj.get("generated_at") == "1970-01-01T00:00:00Z", "artifact metadata mismatch")
        declared = None if rel in {"manifest.json", "oid_index.json"} else obj.get("module")
        require(declared is None and rel in {"manifest.json", "oid_index.json"} or
                _safe_component(declared) and rel == declared + ".json", "artifact identity mismatch")
        result.append({"relative_path": rel, "sha256": sha256(raw).hexdigest(),
                       "declared_module": declared})
    return result


def ordered_batch(package, ctx, version):
    from trishul_smi.config import validate_mib_name

    scope = preflight(ctx)
    for name in scope["names"]:
        validate_mib_name(name)
    before = cache_inventory(scope["cache"], "python", ctx["mode"])
    require(digest(before) == ctx["cache_before_sha256"] and (ctx["batch"] != 0 or not before),
            "native cache predecessor drift")
    grammar_before = grammar_inventory(scope["home"])
    validate_grammar_predecessor(ctx, grammar_before)
    # Resolve alias identities with the same transient trace hook as the
    # successful historic proof. This does not patch installed source files
    # or change parser/resolver behavior.
    from trishul_smi.resolver import resolver as resolver_impl
    from trishul_smi.resolver.resolver import MibResolver

    observed_aliases = {}
    fetched = {}
    parsed = {}
    original = MibResolver.resolve
    original_parse = resolver_impl._parse_wave_batch

    class TraceReader(package.FileReader):
        async def fetch_with_source(self, name):
            text, path = await super().fetch_with_source(name)
            witness = source_witness(scope["source"], path)
            require(witness["text_sha256"] == sha256(text.encode()).hexdigest(),
                    "reader decoded source mismatch")
            fetched.setdefault(name, []).append(witness)
            return text, path

    def capture_parsed(*args, **kwargs):
        result = original_parse(*args, **kwargs)
        for name, value in result.items():
            if not isinstance(value, Exception):
                require(_safe_component(name) and _safe_component(value.name), "invalid parsed identity")
                parsed.setdefault(name, []).append(value.name)
        return result

    async def capture_aliases(resolver, names):
        result = await original(resolver, names)
        observed_aliases.update(result.aliases)
        return result

    config = package.CompilerConfig(
        output_dir=scope["out"], cache_dir=scope["cache"], emit_manifest=True,
        emit_oid_index=True, reproducible=True, no_texts=False,
        permissive=ctx["mode"] == "permissive", cache_ttl_days=7,
    )
    # Historical correctness profile used normal TTL=7, not #107's timing
    # profile TTL=0. The trusted caller must bound total run lifetime.
    compiler = package.MibCompiler(config).add_reader(TraceReader(*scope["readers"]))
    with (patch.object(MibResolver, "resolve", capture_aliases),
          patch.object(resolver_impl, "_parse_wave_batch", capture_parsed)):
        native = asyncio.run(compiler.compile(*scope["names"]))
    rows = []
    for item in native:
        require(_safe_component(item.name) and item.status in {"compiled", "cached", "failed", "missing"}
                and type(item.is_dependency) is bool and isinstance(item.missing_dependencies, list)
                and all(isinstance(dep, str) for dep in item.missing_dependencies), "unknown native result")
        source = source_witness(scope["source"], item.source_path) if item.source_path else None
        match = [name for name, expected in scope["expected"].items()
                 if not item.is_dependency and expected == source and
                 (item.name == name or observed_aliases.get(name) == item.name)]
        requested = match[0] if len(match) == 1 else None
        outputs = [native_output(scope, p) for p in item.output_paths]
        require(outputs == [item.name + ".json"] if item.status in {"compiled", "cached"}
                else not outputs, "native status/output contradiction")
        warning_count = len(item.warnings)
        rows.append({"name": item.name, "requested_name": requested, "status": item.status,
                     "is_dependency": bool(item.is_dependency), "source": source,
                     "error": diagnostic(item.error, scope),
                     "warnings": [diagnostic(w, scope) for w in item.warnings[:100]],
                     "warning_count": warning_count, "diagnostics_truncated": warning_count > 100,
                     "missing_dependencies": list(item.missing_dependencies), "outputs": outputs})
    require(len(rows) <= MAX_FILES and len({r["name"] for r in rows}) == len(rows),
            "duplicate/excess native results")
    grammar = grammar_inventory(scope["home"])
    validate_grammar_transition(grammar_before, grammar)
    aliases = [[a, b] for a, b in sorted(observed_aliases.items())
               if _safe_component(a) and _safe_component(b)]
    cache = cache_inventory(scope["cache"], "python", ctx["mode"])
    # Parsed AST cache entries are not proof of a compiled root. In particular,
    # an unresolved provider can block output after an otherwise valid parse.
    # Bind the actual transient parser return and decoded reader source to
    # native cache rows while retaining the native failed result unchanged.
    parsed_cache_witnesses = []
    for name, declarations in sorted(parsed.items()):
        require(len(set(declarations)) == 1 and bool(fetched.get(name)), "unbound parsed result")
        declare = declarations[0]
        source = fetched[name][0]
        require(all(s == source for s in fetched[name]), "nonexclusive parsed source")
        fingerprint = source["text_sha256"] + (":permissive" if ctx["mode"] == "permissive" else "")
        keys = [r["relative_path"] for r in cache
                if r["declared_module"] == declare and r["source_fingerprint"] == fingerprint and
                Path(r["relative_path"]).stem in {name, declare}]
        if not keys:
            # A real parser return need not persist a cache row. Do not invent one.
            continue
        native_rows = [r for r in rows if r["name"] == declare and r["source"] == source]
        require(len(native_rows) == 1 and (native_rows[0]["status"] in {"compiled", "cached"} or
                native_rows[0]["status"] == "failed" and native_rows[0]["missing_dependencies"]),
                "parsed cache has no supported native result identity")
        parsed_cache_witnesses.append({"requested_name": name, "declared_module": declare,
                                       "source": source, "parse_status": "parsed",
                                       "source_fingerprint": fingerprint, "cache_keys": keys})
    return {"version": 1, "mode": ctx["mode"], "batch": ctx["batch"],
            "manifest_sha256": ctx["manifest_sha256"], "cache_mode": CACHE_MODE,
            "requested": scope["ids"], "results": rows, "cache_before_sha256": digest(before),
            "cache": cache, "parsed_cache_witnesses": parsed_cache_witnesses,
            "artifacts": artifact_inventory(scope, version), "grammar_before_sha256": digest(grammar_before),
            "grammar": grammar, "resolved_aliases": aliases}


def _network_audit(event, args):
    if event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
                 "socket.gethostbyaddr"} or (event == "socket.connect" and
                                             getattr(args[0], "family", None) in (2, 10)):
        raise RuntimeError("ordered offline reader network access denied")


def main():
    # Like the earlier verified child, deny socket access through the Python
    # API as a defense in depth. Hosted launcher must also isolate networking.
    sys.addaudithook(_network_audit)
    identity = {}
    try:
        request = parse_strict_json(sys.stdin.buffer.read(MAX_REQUEST + 1), limit=MAX_REQUEST)
        require(__debug__ and request.get("protocol") == 1 and request.get("op") in {"probe", "run"} and
                request.get("profile", {}).get("id") == PROFILE, "unsupported ordered request")
        import trishul_smi as package

        version = importlib.metadata.version("trishul-smi")
        origin = Path(package.__file__).resolve(strict=True)
        require(version in VERSION_SUPPORT and origin.is_relative_to(Path(sys.prefix).resolve()),
                "unqualified installed Python release")
        identity = {"distribution": "trishul-smi", "module": "trishul_smi", "version": version,
                    "origin": str(origin)}
        logging.disable(logging.CRITICAL)
        observed = {} if request["op"] == "probe" else {
            "batch": ordered_batch(package, request["context"], version)}
        payload = {"protocol": 1, "identity": identity, "status": "ok", "reason": "", "observed": observed}
        raw = encode(payload)
        require(len(raw) <= MAX_REPLY, "local result bound")
    except ProofError as exc:
        raw = encode({"protocol": 1, "identity": identity, "status": "error",
                      "reason": "ordered Python proof: " + str(exc), "observed": {}})
    except Exception:  # noqa: BLE001 - fail closed; no raw vendor exception exported
        raw = encode({"protocol": 1, "identity": identity, "status": "error",
                      "reason": "ordered Python native/controller exception", "observed": {}})
    sys.stdout.buffer.write(raw + b"\n")


if __name__ == "__main__":
    main()
