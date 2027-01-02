"""Apples-to-apples benchmark cohort identifiers and validation."""
import re

# Canonical v0.2.0 3-class symmetric cohort slugs (<domain>-<class>)
# Primary classes (symmetric across SNMP and SMI):
#   1. *-python  (in-process Python API libraries: pure-Python + PyO3 wrappers head-to-head)
#   2. *-rust    (compiled standalone native Rust binaries/libraries)
#   3. *-cli     (external OS CLI executables)
SNMP_PYTHON = "snmp-python"
SNMP_PYTHON_TYPED = "snmp-python-typed"    # sub-branch of snmp-python (ASN.1/SMI typed objects)
SNMP_PYTHON_VALUES = "snmp-python-values"  # sub-branch of snmp-python (plain Python primitives)
SNMP_RUST = "snmp-rust"
SNMP_CLI = "snmp-cli"

SMI_PYTHON = "smi-python"
SMI_RUST = "smi-rust"
SMI_CLI = "smi-cli"

# Sub-branch cohorts mapped to their parent primary class
COHORT_BRANCHES = {
    SNMP_PYTHON_TYPED: SNMP_PYTHON,
    SNMP_PYTHON_VALUES: SNMP_PYTHON,
}

PRIMARY_COHORTS = frozenset({
    SNMP_PYTHON,
    SNMP_RUST,
    SNMP_CLI,
    SMI_PYTHON,
    SMI_RUST,
    SMI_CLI,
})

KNOWN_COHORTS = PRIMARY_COHORTS | frozenset(COHORT_BRANCHES)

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
        if iface in ("python-api", "python-native-binding"):
            return SMI_PYTHON
        raise ValueError(f"cannot infer cohort for suite={suite_name!r}, interface={interface!r}")
    if "snmp" in suite:
        if iface == "native-executable":
            return SNMP_CLI
        if iface in ("python-api", "python-native-binding"):
            if "mixed-typed" in cap:
                return SNMP_PYTHON_TYPED
            if "mixed-values" in cap:
                return SNMP_PYTHON_VALUES
            return SNMP_PYTHON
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
