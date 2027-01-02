"""Pure-stdlib SMI parity fixtures, SARIF validator, determinism, and OID-lookup verifiers."""
from hashlib import sha256

SARIF_LEVELS = frozenset({"error", "warning", "note", "none"})

PARITY_FIXTURES = {
    "smiv1_trap_type": {
        "dialect": "SMIv1",
        "rfc": "RFC1215",
        "module": "SYNTH-V1-TRAP-MIB",
        "mib": (
            "SYNTH-V1-TRAP-MIB DEFINITIONS ::= BEGIN\n"
            "IMPORTS enterprises FROM RFC1155-SMI;\n"
            "synthRoot OBJECT IDENTIFIER ::= { enterprises 99999 }\n"
            "synthTrap TRAP-TYPE ENTERPRISE synthRoot ::= 1\n"
            "END\n"
        ),
        "expects_symbols": ["synthRoot", "synthTrap"],
    },
    "smiv2_table_index_augments": {
        "dialect": "SMIv2",
        "rfc": "RFC2578",
        "module": "SYNTH-AUGMENTS-MIB",
        "mib": (
            "SYNTH-AUGMENTS-MIB DEFINITIONS ::= BEGIN\n"
            "IMPORTS\n"
            "    MODULE-IDENTITY, OBJECT-TYPE, Integer32, enterprises\n"
            "        FROM SNMPv2-SMI;\n\n"
            "synthAugmentsMib MODULE-IDENTITY\n"
            '    LAST-UPDATED "202701010000Z"\n'
            '    ORGANIZATION "Synthetic Benchmark Org"\n'
            '    CONTACT-INFO "bench@example.invalid"\n'
            '    DESCRIPTION  "Minimal RFC 2578 INDEX and AUGMENTS fixture."\n'
            "    ::= { enterprises 99998 }\n\n"
            "synthBaseTable OBJECT-TYPE\n"
            "    SYNTAX      SEQUENCE OF SynthBaseEntry\n"
            "    MAX-ACCESS  not-accessible\n"
            "    STATUS      current\n"
            '    DESCRIPTION "Base table for AUGMENTS parity test."\n'
            "    ::= { synthAugmentsMib 1 }\n\n"
            "synthBaseEntry OBJECT-TYPE\n"
            "    SYNTAX      SynthBaseEntry\n"
            "    MAX-ACCESS  not-accessible\n"
            "    STATUS      current\n"
            '    DESCRIPTION "Base table row entry."\n'
            "    INDEX       { synthIdx }\n"
            "    ::= { synthBaseTable 1 }\n\n"
            "SynthBaseEntry ::= SEQUENCE {\n"
            "    synthIdx Integer32\n"
            "}\n\n"
            "synthIdx OBJECT-TYPE\n"
            "    SYNTAX      Integer32 (1..100)\n"
            "    MAX-ACCESS  not-accessible\n"
            "    STATUS      current\n"
            '    DESCRIPTION "Row index for base table."\n'
            "    ::= { synthBaseEntry 1 }\n\n"
            "synthExtTable OBJECT-TYPE\n"
            "    SYNTAX      SEQUENCE OF SynthExtEntry\n"
            "    MAX-ACCESS  not-accessible\n"
            "    STATUS      current\n"
            '    DESCRIPTION "Extension table augmenting synthBaseTable."\n'
            "    ::= { synthAugmentsMib 2 }\n\n"
            "synthExtEntry OBJECT-TYPE\n"
            "    SYNTAX      SynthExtEntry\n"
            "    MAX-ACCESS  not-accessible\n"
            "    STATUS      current\n"
            '    DESCRIPTION "Extension row entry augmenting synthBaseEntry."\n'
            "    AUGMENTS    { synthBaseEntry }\n"
            "    ::= { synthExtTable 1 }\n\n"
            "SynthExtEntry ::= SEQUENCE {\n"
            "    synthExtVal Integer32\n"
            "}\n\n"
            "synthExtVal OBJECT-TYPE\n"
            "    SYNTAX      Integer32\n"
            "    MAX-ACCESS  read-only\n"
            "    STATUS      current\n"
            '    DESCRIPTION "Augmented integer column value."\n'
            "    ::= { synthExtEntry 1 }\n"
            "END\n"
        ),
        "expects_symbols": [
            "synthAugmentsMib",
            "synthBaseTable",
            "synthBaseEntry",
            "synthIdx",
            "synthExtTable",
            "synthExtEntry",
            "synthExtVal",
        ],
    },
    "textual_convention": {
        "dialect": "SMIv2",
        "rfc": "RFC2579",
        "module": "SYNTH-TC-MIB",
        "mib": (
            "SYNTH-TC-MIB DEFINITIONS ::= BEGIN\n"
            "IMPORTS\n"
            "    MODULE-IDENTITY, enterprises\n"
            "        FROM SNMPv2-SMI\n"
            "    TEXTUAL-CONVENTION\n"
            "        FROM SNMPv2-TC;\n\n"
            "synthTcMib MODULE-IDENTITY\n"
            '    LAST-UPDATED "202701010000Z"\n'
            '    ORGANIZATION "Synthetic Benchmark Org"\n'
            '    CONTACT-INFO "bench@example.invalid"\n'
            '    DESCRIPTION  "Minimal RFC 2579 TEXTUAL-CONVENTION fixture."\n'
            "    ::= { enterprises 99997 }\n\n"
            "SynthLabel ::= TEXTUAL-CONVENTION\n"
            '    DISPLAY-HINT "64a"\n'
            "    STATUS       current\n"
            '    DESCRIPTION  "Human-readable synthetic label up to 64 octets."\n'
            "    SYNTAX       OCTET STRING (SIZE (0..64))\n"
            "END\n"
        ),
        "expects_symbols": ["synthTcMib", "SynthLabel"],
    },
    "malformed_strict_edge": {
        "dialect": "SMIv2",
        "rfc": "RFC2578",
        "module": "SYNTH-MALFORMED-MIB",
        "mib": (
            "SYNTH-MALFORMED-MIB DEFINITIONS ::= BEGIN\n"
            "brokenObj OBJECT-TYPE SYNTAX UNKNOWN-TYPE ::= { missingRoot 1 }\n"
            "END\n"
        ),
        "expects_strict_error": True,
    },
}


def _has_nonempty_diagnostic(diags: list) -> bool:
    for item in diags:
        if isinstance(item, str) and item.strip():
            return True
        if isinstance(item, dict) and item:
            return True
    return False


def check_strict_permissive_parity(strict_obs: dict, permissive_obs: dict) -> dict:
    """Verify strict mode rejects malformed input while permissive records diagnostics honestly."""
    if not isinstance(strict_obs, dict) or not isinstance(permissive_obs, dict):
        raise ValueError("observations must be dicts")  # noqa: TRY004

    strict_diags = strict_obs.get("diagnostics", [])
    if not isinstance(strict_diags, list):
        raise ValueError("strict diagnostics must be a list")  # noqa: TRY004
    if strict_obs.get("status") != "error":
        raise ValueError("strict mode failed to reject malformed construct")

    perm_diags = permissive_obs.get("diagnostics")
    if not isinstance(perm_diags, list) or not _has_nonempty_diagnostic(perm_diags):
        raise ValueError("permissive mode must record at least one non-empty diagnostic")

    if "total_symbols" not in permissive_obs or "resolved_oids" not in permissive_obs:
        raise ValueError("permissive_obs must explicitly include total_symbols and resolved_oids")

    total = permissive_obs["total_symbols"]
    resolved = permissive_obs["resolved_oids"]
    if type(total) is not int or type(resolved) is not int or total < 0 or resolved < 0:
        raise ValueError("total_symbols and resolved_oids must be non-negative ints")
    if resolved > total:
        raise ValueError("resolved_oids cannot exceed total_symbols")
    if total > 0 and resolved == 0:
        raise ValueError("permissive mode silently returned 0 resolved OIDs")

    return {
        "strict_rejected": True,
        "permissive_diagnostics": len(perm_diags),
        "total_symbols": total,
        "resolved_oids": resolved,
        "parity_ok": True,
    }


def validate_sarif_diagnostics(sarif_doc: dict) -> dict:
    """Validate minimal SARIF v2.1.0 schema for benchmark diagnostics."""
    if not isinstance(sarif_doc, dict) or sarif_doc.get("version") != "2.1.0":
        raise ValueError("SARIF version must be '2.1.0'")
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF runs must be a non-empty list")

    result_count = 0
    for idx, run in enumerate(runs):
        if not isinstance(run, dict):
            raise ValueError(f"SARIF run[{idx}] must be a dict")  # noqa: TRY004
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        if not isinstance(driver, dict) or not isinstance(driver.get("name"), str) or not driver["name"].strip():
            raise ValueError(f"SARIF run[{idx}] missing tool.driver.name")
        results = run.get("results")
        if not isinstance(results, list):
            raise ValueError(f"SARIF run[{idx}] results must be a list")  # noqa: TRY004
        for ridx, result in enumerate(results):
            if not isinstance(result, dict):
                raise ValueError(f"SARIF run[{idx}].results[{ridx}] must be a dict")  # noqa: TRY004
            rule_id = result.get("ruleId")
            level = result.get("level")
            msg = result.get("message")
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError(f"SARIF run[{idx}].results[{ridx}] missing ruleId")
            if level not in SARIF_LEVELS:
                raise ValueError(f"SARIF run[{idx}].results[{ridx}] invalid level: {level!r}")
            if not isinstance(msg, dict) or not isinstance(msg.get("text"), str) or not msg["text"].strip():
                raise ValueError(f"SARIF run[{idx}].results[{ridx}] missing message.text")
            result_count += 1

    return {"valid": True, "run_count": len(runs), "result_count": result_count}


def verify_cold_determinism(run_outputs: list[bytes]) -> dict:
    """Verify byte-for-byte determinism across >= 2 cold compiler runs."""
    if not isinstance(run_outputs, list) or len(run_outputs) < 2:
        raise ValueError("at least 2 cold run outputs are required")
    digests = []
    for idx, payload in enumerate(run_outputs):
        if not isinstance(payload, (bytes, bytearray)):
            raise ValueError(f"run_outputs[{idx}] must be bytes")  # noqa: TRY004
        digests.append(sha256(payload).hexdigest())

    baseline = digests[0]
    for idx, digest in enumerate(digests[1:], start=1):
        if digest != baseline:
            raise ValueError(f"non-deterministic cold run at index {idx}: {digest} != {baseline}")
    return {"deterministic": True, "runs": len(run_outputs), "sha256": baseline}


def verify_downstream_oid_lookup(
    compiled_oid_map: dict[str, str],
    queries: list[tuple[str, str]],
) -> dict:
    """Verify bidirectional forward (symbol->OID) and reverse (OID->symbol) lookup consistency."""
    if not isinstance(compiled_oid_map, dict) or not isinstance(queries, list) or not queries:
        raise ValueError("compiled_oid_map must be a dict and queries a non-empty list")

    forward: dict[str, str] = {}
    reverse: dict[str, str] = {}
    for sym, oid in compiled_oid_map.items():
        if not isinstance(sym, str) or not sym or not isinstance(oid, str) or not oid:
            raise ValueError("compiled_oid_map entries must map non-empty strings to non-empty strings")
        if oid in reverse and reverse[oid] != sym:
            raise ValueError(f"duplicate OID mapping for {oid}: {reverse[oid]!r} vs {sym!r}")
        forward[sym] = oid
        reverse[oid] = sym

    for sym, expected_oid in queries:
        got_oid = forward.get(sym)
        if got_oid != expected_oid:
            raise ValueError(f"forward lookup mismatch for {sym!r}: got {got_oid!r}, expected {expected_oid!r}")
        got_sym = reverse.get(expected_oid)
        if got_sym != sym:
            raise ValueError(f"reverse lookup mismatch for {expected_oid!r}: got {got_sym!r}, expected {sym!r}")

    return {"verified": len(queries), "bidirectional_ok": True}


def verify_downstream_bundle_interop(bundle_dir, expected_queries: list[dict]) -> dict:
    """Load emitted JSON IR files from a bundle directory and verify typed symbol + OID lookup.

    Excludes sidecar files (``manifest.json``, ``oid_index.json``), parses each emitted module
    JSON, builds a unified OID lookup map, and validates each query's ``module``, ``symbol``,
    ``oid``, and optional ``syntax``, ``max_access``, and ``enum`` mappings.
    """
    import json
    from pathlib import Path

    root = Path(bundle_dir)
    if not root.is_dir():
        raise ValueError(f"bundle directory does not exist: {root}")
    if not isinstance(expected_queries, list) or not expected_queries:
        raise ValueError("expected_queries must be a non-empty list")

    sidecars = {"manifest.json", "oid_index.json"}
    modules: dict[str, dict] = {}
    oid_map: dict[str, str] = {}
    loaded_sidecars: list[str] = []

    for path in sorted(root.glob("*.json")):
        if path.name in sidecars:
            loaded_sidecars.append(path.name)
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError(f"bundle file {path.name} is not a JSON object")  # noqa: TRY004
        if "meta" in doc and isinstance(doc["meta"], dict) and "module" in doc["meta"]:
            mod_name = doc["meta"]["module"]
            objects = {k: v for k, v in doc.items() if k not in ("meta", "imports")}
        elif "module" in doc and isinstance(doc.get("objects"), dict):
            mod_name = doc["module"]
            objects = doc["objects"]
        else:
            raise ValueError(f"unrecognized emitted IR schema in {path.name}")
        modules[mod_name] = objects
        for sym, obj in objects.items():
            if isinstance(obj, dict) and isinstance(obj.get("oid"), str) and obj["oid"]:
                oid_map[f"{mod_name}::{sym}"] = obj["oid"]

    if not modules:
        raise ValueError("bundle directory contained no emitted module JSON files")

    pair_queries: list[tuple[str, str]] = []
    for query in expected_queries:
        mod = query["module"]
        sym = query["symbol"]
        expected_oid = query["oid"]
        if mod not in modules:
            raise ValueError(f"module {mod!r} not found in emitted bundle")
        if sym not in modules[mod]:
            raise ValueError(f"symbol {mod}::{sym} not found in emitted bundle")
        obj = modules[mod][sym]
        if obj.get("oid") != expected_oid:
            raise ValueError(
                f"OID mismatch for {mod}::{sym}: got {obj.get('oid')!r}, expected {expected_oid!r}"
            )
        if "syntax" in query:
            syntax = obj.get("syntax")
            got_syntax = syntax.get("type") if isinstance(syntax, dict) else syntax
            if got_syntax != query["syntax"]:
                raise ValueError(
                    f"syntax mismatch for {mod}::{sym}: got {got_syntax!r}, expected {query['syntax']!r}"
                )
        if "max_access" in query:
            got_access = obj.get("max_access", obj.get("maxaccess"))
            if got_access != query["max_access"]:
                raise ValueError(
                    f"max_access mismatch for {mod}::{sym}: got {got_access!r}, expected {query['max_access']!r}"
                )
        if "enum" in query:
            syntax = obj.get("syntax")
            enums = syntax.get("constraints", {}).get("enumeration") if isinstance(syntax, dict) else None
            if enums is None and isinstance(obj.get("enums"), dict):
                enums = obj["enums"]
            if not isinstance(enums, dict):
                raise ValueError(f"missing enum table for {mod}::{sym}")
            for k, v in query["enum"].items():
                if str(enums.get(str(k), enums.get(k))) != str(v):
                    raise ValueError(f"enum mismatch for {mod}::{sym}[{k}]: got {enums.get(k)!r}, expected {v!r}")
        pair_queries.append((f"{mod}::{sym}", expected_oid))

    lookup_report = verify_downstream_oid_lookup(oid_map, pair_queries)
    return {
        "modules_loaded": len(modules),
        "sidecars_present": sorted(loaded_sidecars),
        "queries_verified": lookup_report["verified"],
        "bidirectional_ok": lookup_report["bidirectional_ok"],
    }
