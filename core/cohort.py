"""Apples-to-apples benchmark cohort identifiers and validation."""
import re

PYTHON_SNMP_TYPED = "python-snmp-typed"
PYTHON_SNMP_VALUES = "python-snmp-values"
RUST_SNMP_NATIVE = "rust-snmp-native"
CLI_SNMP = "cli-snmp"
PYTHON_SMI = "python-smi"
RUST_SMI_LIB = "rust-smi-lib"
NATIVE_SMI_CLI = "native-smi-cli"

KNOWN_COHORTS = frozenset({
    PYTHON_SNMP_TYPED,
    PYTHON_SNMP_VALUES,
    RUST_SNMP_NATIVE,
    CLI_SNMP,
    PYTHON_SMI,
    RUST_SMI_LIB,
    NATIVE_SMI_CLI,
})

_SLUG = re.compile(r"[a-z0-9-]+\Z")


def validate_cohort(value: str) -> str:
    """Validate that a cohort is a non-empty lowercase slug ([a-z0-9-]+)."""
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        raise ValueError(f"invalid cohort identifier: {value!r}")
    return value


def infer_cohort(suite_name: str, interface: str, capability: str | None = None) -> str:
    """Derive a deterministic default cohort for v0.1.0 descriptors without 'cohort'."""
    suite = (suite_name or "").lower()
    iface = (interface or "").lower()
    cap = (capability or "").lower()
    if "smi" in suite:
        if iface == "native-executable":
            return NATIVE_SMI_CLI
        return PYTHON_SMI
    if "snmp" in suite:
        if iface == "native-executable":
            return CLI_SNMP
        if iface == "python-native-binding" or "values" in cap:
            return PYTHON_SNMP_VALUES
        if iface == "python-api" or "typed" in cap:
            return PYTHON_SNMP_TYPED
        return PYTHON_SNMP_VALUES
    if iface == "native-executable":
        return CLI_SNMP
    if iface in ("python-api", "python-native-binding"):
        return PYTHON_SNMP_VALUES
    raise ValueError(f"cannot infer cohort for suite={suite_name!r}, interface={interface!r}")


def group_by_cohort(rows: list[dict]) -> dict[str, list[dict]]:
    """Group result rows by their validated 'cohort' field, preserving row order."""
    groups: dict[str, list[dict]] = {}
    for row in rows:
        if not isinstance(row, dict) or "cohort" not in row:
            raise ValueError("row missing required cohort field")
        cohort = validate_cohort(row["cohort"])
        groups.setdefault(cohort, []).append(row)
    return groups


def require_single_cohort(rows: list[dict]) -> str:
    """Return the sole cohort for rows, or raise ValueError if empty or mixed."""
    groups = group_by_cohort(rows)
    if not groups:
        raise ValueError("cannot determine cohort of empty row list")
    if len(groups) > 1:
        names = ", ".join(sorted(groups))
        raise ValueError(f"cross-cohort comparison rejected: {names}")
    return next(iter(groups))
