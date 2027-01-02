"""Canonical neutral SMI IR validator and structural tree differ."""


def _validate_oid(oid: object, label: str) -> tuple[int, ...]:
    if not isinstance(oid, str) or not oid:
        raise ValueError(f"{label}: OID must be a non-empty string")
    if oid.startswith(".") or oid.endswith("."):
        raise ValueError(f"{label}: OID must not have leading or trailing dots: {oid!r}")
    parts = oid.split(".")
    if len(parts) < 2:
        raise ValueError(f"{label}: OID must have at least 2 arcs: {oid!r}")
    arcs = []
    for part in parts:
        if not (part.isascii() and part.isdigit()):
            raise ValueError(f"{label}: OID arc must be ASCII digits: {oid!r}")
        if len(part) > 1 and part.startswith("0"):
            raise ValueError(f"{label}: OID arc must not have leading zeros: {oid!r}")
        arcs.append(int(part))
    if arcs[0] > 2:
        raise ValueError(f"{label}: first OID arc must be <= 2: {oid!r}")
    if arcs[0] < 2 and arcs[1] >= 40:
        raise ValueError(f"{label}: second OID arc must be < 40 when first arc < 2: {oid!r}")
    return tuple(arcs)


def validate_ir_document(doc: dict) -> dict:
    """Validate canonical neutral SMI IR document shape, OIDs, symbols, and diagnostics."""
    if not isinstance(doc, dict):
        raise ValueError("IR document must be a dict")  # noqa: TRY004
    for field in ("schema_version", "modules", "nodes", "diagnostics"):
        if field not in doc:
            raise ValueError(f"IR document missing required field: {field}")

    modules = doc["modules"]
    nodes = doc["nodes"]
    diagnostics = doc["diagnostics"]
    if not isinstance(modules, list):
        raise ValueError("modules must be a list")  # noqa: TRY004
    if not isinstance(nodes, list):
        raise ValueError("nodes must be a list")  # noqa: TRY004
    if not isinstance(diagnostics, list):
        raise ValueError("diagnostics must be a list")  # noqa: TRY004

    seen_symbols = set()
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise ValueError(f"nodes[{idx}] must be a dict")  # noqa: TRY004
        module = node.get("module")
        symbol = node.get("symbol")
        kind = node.get("kind")
        if not isinstance(module, str) or not module:
            raise ValueError(f"nodes[{idx}]: module must be a non-empty string")
        if not isinstance(symbol, str) or not symbol:
            raise ValueError(f"nodes[{idx}]: symbol must be a non-empty string")
        if not isinstance(kind, str) or not kind:
            raise ValueError(f"nodes[{idx}]: kind must be a non-empty string")
        key = (module, symbol)
        if key in seen_symbols:
            raise ValueError(f"duplicate (module, symbol) key: {key}")
        seen_symbols.add(key)

        arcs = _validate_oid(node.get("oid"), f"nodes[{idx}]")
        if "parent_oid" in node and node["parent_oid"] is not None:
            parent_arcs = _validate_oid(node["parent_oid"], f"nodes[{idx}].parent_oid")
            if len(parent_arcs) >= len(arcs) or arcs[: len(parent_arcs)] != parent_arcs:
                raise ValueError(
                    f"nodes[{idx}]: parent_oid {node['parent_oid']!r} is not a strict prefix of {node['oid']!r}"
                )

    for idx, diag in enumerate(diagnostics):
        if not isinstance(diag, dict):
            raise ValueError(f"diagnostics[{idx}] must be a dict")  # noqa: TRY004
        if not isinstance(diag.get("severity"), str) or not diag["severity"]:
            raise ValueError(f"diagnostics[{idx}]: severity must be a non-empty string")
        if not isinstance(diag.get("message"), str) or not diag["message"]:
            raise ValueError(f"diagnostics[{idx}]: message must be a non-empty string")
        if "line" in diag and diag["line"] is not None:
            line = diag["line"]
            if type(line) is not int or line < 0:
                raise ValueError(f"diagnostics[{idx}]: line must be a non-negative integer")

    return {
        "valid": True,
        "module_count": len(modules),
        "node_count": len(nodes),
        "diagnostic_count": len(diagnostics),
    }


def _node_map(doc: dict) -> dict[tuple[str, str], tuple[str, str]]:
    return {
        (n["module"], n["symbol"]): (n["oid"], n["kind"])
        for n in doc["nodes"]
    }


def diff_ir_trees(expected_doc: dict, actual_doc: dict) -> dict:
    """Compare (module, symbol) -> (oid, kind) maps between expected and actual IR docs."""
    validate_ir_document(expected_doc)
    validate_ir_document(actual_doc)

    exp = _node_map(expected_doc)
    act = _node_map(actual_doc)

    missing = sorted(list(k) for k in exp.keys() - act.keys())
    extra = sorted(list(k) for k in act.keys() - exp.keys())
    oid_mismatches = []
    kind_mismatches = []
    for key in sorted(exp.keys() & act.keys()):
        exp_oid, exp_kind = exp[key]
        act_oid, act_kind = act[key]
        if exp_oid != act_oid:
            oid_mismatches.append({"key": list(key), "expected": exp_oid, "actual": act_oid})
        if exp_kind != act_kind:
            kind_mismatches.append({"key": list(key), "expected": exp_kind, "actual": act_kind})

    return {
        "equal": not (missing or extra or oid_mismatches or kind_mismatches),
        "missing": missing,
        "extra": extra,
        "oid_mismatches": oid_mismatches,
        "kind_mismatches": kind_mismatches,
    }
