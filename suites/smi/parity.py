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
            "IMPORTS MODULE-IDENTITY, OBJECT-TYPE, Integer32 FROM SNMPv2-SMI;\n"
            "synthBaseTable OBJECT-TYPE SYNTAX SEQUENCE OF SynthBaseEntry INDEX { synthIdx }\n"
            "synthExtEntry OBJECT-TYPE AUGMENTS { synthBaseEntry }\n"
            "END\n"
        ),
        "expects_symbols": ["synthBaseTable", "synthExtEntry"],
    },
    "textual_convention": {
        "dialect": "SMIv2",
        "rfc": "RFC2579",
        "module": "SYNTH-TC-MIB",
        "mib": (
            "SYNTH-TC-MIB DEFINITIONS ::= BEGIN\n"
            "IMPORTS TEXTUAL-CONVENTION FROM SNMPv2-TC;\n"
            'SynthLabel ::= TEXTUAL-CONVENTION DISPLAY-HINT "64a" STATUS current SYNTAX OCTET STRING\n'
            "END\n"
        ),
        "expects_symbols": ["SynthLabel"],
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


def check_strict_permissive_parity(strict_obs: dict, permissive_obs: dict) -> dict:
    """Verify strict mode rejects malformed input while permissive records diagnostics honestly."""
    if not isinstance(strict_obs, dict) or not isinstance(permissive_obs, dict):
        raise ValueError("observations must be dicts")

    strict_diags = strict_obs.get("diagnostics", [])
    strict_rejected = strict_obs.get("status") == "error" or bool(strict_diags)
    if not strict_rejected:
        raise ValueError("strict mode failed to reject malformed construct")

    perm_diags = permissive_obs.get("diagnostics", [])
    if not isinstance(perm_diags, list) or not perm_diags:
        raise ValueError("permissive mode must record diagnostics for malformed construct")

    total = permissive_obs.get("total_symbols", 0)
    resolved = permissive_obs.get("resolved_oids", 0)
    if type(total) is not int or type(resolved) is not int or total < 0 or resolved < 0:
        raise ValueError("total_symbols and resolved_oids must be non-negative ints")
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
            raise ValueError(f"SARIF run[{idx}] must be a dict")
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        if not isinstance(driver, dict) or not isinstance(driver.get("name"), str) or not driver["name"].strip():
            raise ValueError(f"SARIF run[{idx}] missing tool.driver.name")
        results = run.get("results")
        if not isinstance(results, list):
            raise ValueError(f"SARIF run[{idx}] results must be a list")
        for ridx, result in enumerate(results):
            if not isinstance(result, dict):
                raise ValueError(f"SARIF run[{idx}].results[{ridx}] must be a dict")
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
            raise ValueError(f"run_outputs[{idx}] must be bytes")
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
