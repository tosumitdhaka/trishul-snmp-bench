"""Pure-stdlib SMIv2 OID completeness, case-collision, and bootstrap accounting."""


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
    if not 2 <= len(parts) <= 128 or not all(
        1 <= len(p) <= 10 and p.isascii() and p.isdigit()
        and (len(p) == 1 or not p.startswith("0")) for p in parts
    ):
        return False
    arcs = [int(part) for part in parts]
    return (arcs[0] <= 2 and (arcs[0] == 2 or arcs[1] < 40)
            and all(arc <= 4294967295 for arc in arcs))


def compute_oid_completeness(symbols: dict[str, dict]) -> dict:
    """Screen dotted OID syntax; only independent source/anchor proof establishes resolution."""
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
    completeness_ratio = round(resolved_oids / total_symbols, 6) if total_symbols > 0 else 1.0

    return {
        "total_symbols": total_symbols,
        "resolved_oids": resolved_oids,
        "unresolved_oids": unresolved_oids,
        "unresolved_names": sorted(unresolved_names),
        "completeness_ratio": completeness_ratio,
        "all_resolved": unresolved_oids == 0,
        "zero_oid_failure": total_symbols > 0 and resolved_oids == 0,
    }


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
