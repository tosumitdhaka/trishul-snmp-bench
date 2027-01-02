"""Pure-stdlib SMIv2 OID completeness, case-collision, module classification, and bootstrap accounting."""

SIDECAR_FILENAMES = frozenset({"manifest.json", "oid_index.json"})

MODULE_STATUSES = frozenset({
    "accepted",
    "cached",
    "partial",
    "rejected",
    "missing",
    "identity-unverified",
    "type-only-na",
    "excluded-oversized",
    "excluded-collision",
})


def _require_str_list(values, name, *, allow_empty=True):
    if not isinstance(values, list):
        raise ValueError(f"{name} must be a list of non-empty strings")  # noqa: TRY004
    if not allow_empty and not values:
        raise ValueError(f"{name} must be a non-empty list")
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name} entries must be non-empty strings")
    return values


def _is_numeric_oid(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    parts = value.split(".")
    if len(parts) < 2:
        return False
    return all(part.isascii() and part.isdigit() for part in parts)


def compute_oid_completeness(symbols: dict[str, dict], *, allow_type_only: bool = False) -> dict:
    """Measure absolute numeric OID resolution completeness across extracted symbols.

    An empty symbol mapping never silently scores 1.0: unless ``allow_type_only=True``
    (for pure TEXTUAL-CONVENTION / type-only modules that define no OID-bearing symbols),
    an empty symbol set is treated as an explicit failure (``completeness_ratio=0.0``,
    ``all_resolved=False``, ``zero_oid_failure=True``).
    """
    if not isinstance(symbols, dict):
        raise ValueError("symbols must be a dict mapping symbol name to metadata dict")  # noqa: TRY004

    resolved_oids = 0
    unresolved_names: list[str] = []

    for name, meta in symbols.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("symbol names must be non-empty strings")
        if not isinstance(meta, dict):
            raise ValueError(f"metadata for symbol {name!r} must be a dict")  # noqa: TRY004
        if _is_numeric_oid(meta.get("oid")):
            resolved_oids += 1
        else:
            unresolved_names.append(name)

    total_symbols = len(symbols)
    unresolved_oids = total_symbols - resolved_oids
    empty_symbols = total_symbols == 0

    if empty_symbols:
        if allow_type_only:
            completeness_ratio = None
            all_resolved = None
            zero_oid_failure = False
            classification = "type-only-na"
        else:
            completeness_ratio = 0.0
            all_resolved = False
            zero_oid_failure = True
            classification = "empty-failure"
    else:
        completeness_ratio = round(resolved_oids / total_symbols, 6)
        all_resolved = unresolved_oids == 0
        zero_oid_failure = resolved_oids == 0
        if zero_oid_failure:
            classification = "zero-oid-partial"
        elif unresolved_oids > 0:
            classification = "partial"
        else:
            classification = "complete"

    return {
        "total_symbols": total_symbols,
        "resolved_oids": resolved_oids,
        "unresolved_oids": unresolved_oids,
        "unresolved_names": sorted(unresolved_names),
        "completeness_ratio": completeness_ratio,
        "all_resolved": all_resolved,
        "empty_symbols": empty_symbols,
        "zero_oid_failure": zero_oid_failure,
        "classification": classification,
    }


def classify_module_outcome(record: dict) -> dict:
    """Classify a single compiled MIB module record into a canonical coverage status.

    Modules that emitted JSON with ``total_symbols > 0`` and ``resolved_oids == 0``
    (e.g. ``0/98`` or ``0/370``) are strictly classified as ``"partial"``, never
    ``"accepted"``. Pure type-only modules with no OID-bearing symbols are classified
    as ``"type-only-na"`` rather than failures.
    """
    if not isinstance(record, dict):
        raise ValueError("module record must be a dict")  # noqa: TRY004

    raw_status = str(record.get("status", "missing")).strip().lower()
    if raw_status in {"excluded-oversized", "excluded-collision", "missing", "rejected"}:
        return {"status": raw_status, "oid_completeness": None}

    if record.get("identity_verified") is False:
        return {"status": "identity-unverified", "oid_completeness": None}

    is_type_only = bool(record.get("type_only", False))
    symbols = record.get("symbols")
    if isinstance(symbols, dict):
        oid_stats = compute_oid_completeness(symbols, allow_type_only=is_type_only)
    elif "total_symbols" in record and "resolved_oids" in record:
        total = record["total_symbols"]
        resolved = record["resolved_oids"]
        if type(total) is not int or type(resolved) is not int or total < 0 or resolved < 0 or resolved > total:
            raise ValueError("invalid total_symbols/resolved_oids counts")
        if total == 0:
            oid_stats = compute_oid_completeness({}, allow_type_only=is_type_only)
        else:
            unresolved = total - resolved
            oid_stats = {
                "total_symbols": total,
                "resolved_oids": resolved,
                "unresolved_oids": unresolved,
                "unresolved_names": [],
                "completeness_ratio": round(resolved / total, 6),
                "all_resolved": unresolved == 0,
                "empty_symbols": False,
                "zero_oid_failure": resolved == 0,
                "classification": (
                    "zero-oid-partial" if resolved == 0 else ("partial" if unresolved > 0 else "complete")
                ),
            }
    else:
        oid_stats = None

    if is_type_only and (oid_stats is None or oid_stats["total_symbols"] == 0):
        return {"status": "type-only-na", "oid_completeness": oid_stats}

    if oid_stats is not None and (oid_stats["zero_oid_failure"] or oid_stats["unresolved_oids"] > 0):
        return {"status": "partial", "oid_completeness": oid_stats}

    if raw_status == "cached":
        return {"status": "cached", "oid_completeness": oid_stats}
    if raw_status in {"accepted", "compiled", "ok"}:
        return {"status": "accepted", "oid_completeness": oid_stats}
    if raw_status == "partial":
        return {"status": "partial", "oid_completeness": oid_stats}
    return {"status": "rejected", "oid_completeness": oid_stats}


def detect_case_collisions(filenames: list[str]) -> list[list[str]]:
    """Return sorted groups of distinct filenames/module names that collide case-insensitively."""
    _require_str_list(filenames, "filenames", allow_empty=True)
    buckets: dict[str, set[str]] = {}
    for name in filenames:
        buckets.setdefault(name.casefold(), set()).add(name)
    collisions = [sorted(group) for group in buckets.values() if len(group) > 1]
    return sorted(collisions)


def compute_bootstrap_accounting(
    all_sources: list[str],
    target_modules: list[str],
    compiled_modules: list[str],
    standard_modules: list[str] | None = None,
) -> dict:
    """Separate supplied/standard bootstrap MIBs from compiled target modules."""
    _require_str_list(all_sources, "all_sources", allow_empty=False)
    _require_str_list(target_modules, "target_modules", allow_empty=False)
    _require_str_list(compiled_modules, "compiled_modules", allow_empty=True)
    if standard_modules is None:
        standards: list[str] = []
    else:
        standards = _require_str_list(standard_modules, "standard_modules", allow_empty=True)

    target_set = set(target_modules)
    compiled_set = set(compiled_modules)

    return {
        "total_supplied": len(all_sources),
        "standard_count": len(standards),
        "target_count": len(target_modules),
        "compiled_count": len(compiled_modules),
        "compiled_targets": sorted(target_set & compiled_set),
        "missing_targets": sorted(target_set - compiled_set),
        "extra_compiled": sorted(compiled_set - target_set),
        "case_collisions": detect_case_collisions(all_sources),
    }
