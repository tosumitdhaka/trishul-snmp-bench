"""Apples-to-apples benchmark cohort identifiers and validation."""
import re

# Canonical v0.2.0 cohort slugs (<domain>-<runtime>[-<variant>])
SNMP_PYTHON_TYPED = "snmp-python-typed"
SNMP_PYTHON_VALUES = "snmp-python-values"
SNMP_PYTHON_PYO3 = "snmp-python-pyo3"
SNMP_PYTHON_V1ARCH = "snmp-python-v1arch"
SNMP_PYTHON_V3ARCH = "snmp-python-v3arch"
SNMP_RUST_NATIVE = "snmp-rust-native"
SNMP_CLI = "snmp-cli"
SMI_PYTHON = "smi-python"
SMI_PYTHON_PYO3 = "smi-python-pyo3"
SMI_RUST_LIB = "smi-rust-lib"
SMI_CLI = "smi-cli"

KNOWN_COHORTS = frozenset({
    SNMP_PYTHON_TYPED,
    SNMP_PYTHON_VALUES,
    SNMP_PYTHON_PYO3,
    SNMP_PYTHON_V1ARCH,
    SNMP_PYTHON_V3ARCH,
    SNMP_RUST_NATIVE,
    SNMP_CLI,
    SMI_PYTHON,
    SMI_PYTHON_PYO3,
    SMI_RUST_LIB,
    SMI_CLI,
})

# Temporary deprecated Wave 1 transition aliases (removed in integration cleanup after Wave 2).
PYTHON_SNMP_TYPED = "python-snmp-typed"
PYTHON_SNMP_VALUES = "python-snmp-values"
RUST_SNMP_NATIVE = "rust-snmp-native"
CLI_SNMP = "cli-snmp"
PYTHON_SMI = "python-smi"
RUST_SMI_LIB = "rust-smi-lib"
NATIVE_SMI_CLI = "native-smi-cli"

_SLUG = re.compile(r"[a-z0-9-]+\Z")


def validate_cohort(value: str) -> str:
    """Validate that a cohort is a non-empty lowercase slug ([a-z0-9-]+)."""
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        raise ValueError(f"invalid cohort identifier: {value!r}")
    return value


def infer_cohort(suite_name: str, interface: str, capability: str | None = None) -> str:
    """Derive a canonical cohort for unambiguous suites, or fail closed with ValueError."""
    suite = (suite_name or "").lower()
    iface = (interface or "").lower()
    cap = (capability or "").lower()
    if "smi" in suite:
        if iface == "native-executable":
            return SMI_CLI
        if iface == "python-native-binding":
            return SMI_PYTHON_PYO3
        if iface == "python-api":
            return SMI_PYTHON
        raise ValueError(f"cannot infer cohort for suite={suite_name!r}, interface={interface!r}")
    if "snmp" in suite:
        if iface == "native-executable":
            return SNMP_CLI
        if iface == "python-native-binding":
            return SNMP_PYTHON_PYO3
        if iface == "python-api":
            if "values" in cap:
                return SNMP_PYTHON_VALUES
            return SNMP_PYTHON_TYPED
        raise ValueError(f"cannot infer cohort for suite={suite_name!r}, interface={interface!r}")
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
