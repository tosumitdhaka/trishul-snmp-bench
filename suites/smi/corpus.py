"""SHA-256-locked SMI corpus manifest hashing, chunking, and semantic coverage evaluation."""
import hashlib
import json
from pathlib import Path

from suites.smi.accounting import (
    classify_module_outcome,
    compute_oid_completeness,
    detect_case_collisions,
)

DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024

LIBRENMS_KNOWN_OVERSIZE = ("AX-SMC-MIB", "METASWITCH-MIB")
LIBRENMS_KNOWN_COLLISIONS = ("Juniper-LICENSE-MIB", "Juniper-SUBSCRIBER-MIB")

CORPUS_PROFILES = {
    "rfc-core": {
        "description": "Core IETF RFC SMIv2 modules baseline",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": True,
        "strict_mode": False,
        "check_case_collisions": False,
    },
    "enterprise-mixed": {
        "description": "Mixed enterprise vendor SMIv1/SMIv2 modules",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": True,
        "strict_mode": False,
        "check_case_collisions": True,
    },
    "adversarial-strict-vs-permissive": {
        "description": "Malformed fixtures contrasting strict vs permissive parsing (Issue #26)",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": False,
        "strict_mode": True,
        "check_case_collisions": False,
    },
    "case-collision": {
        "description": "Case-insensitive module/filename collision suite (Issue #25)",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": True,
        "strict_mode": False,
        "check_case_collisions": True,
    },
    "zero-oid-regression": {
        "description": "Zero-OID emission regression suite (Issue #29)",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": True,
        "strict_mode": False,
        "check_case_collisions": False,
    },
    "librenms-pilot": {
        "description": "Negative-control pilot subset verifying partial 0-OID and type-only handling",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": True,
        "strict_mode": False,
        "check_case_collisions": True,
        "chunk_size": 50,
    },
    "librenms-full": {
        "description": "Pinned 4,820-target LibreNMS MIB corpus coverage and semantic completeness",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "require_oids": True,
        "strict_mode": False,
        "check_case_collisions": True,
        "expected_targets": 4820,
        "chunk_size": 500,
        "known_oversize": list(LIBRENMS_KNOWN_OVERSIZE),
        "known_collisions": list(LIBRENMS_KNOWN_COLLISIONS),
    },
}


def chunk_corpus_targets(targets: list[str], chunk_size: int = 500) -> list[list[str]]:
    """Split sorted corpus target module names into deterministic chunks for isolated parallel runs."""
    if not isinstance(targets, list) or not all(isinstance(t, str) and t.strip() for t in targets):
        raise ValueError("targets must be a list of non-empty strings")
    if type(chunk_size) is not int or chunk_size < 1:
        raise ValueError("chunk_size must be a positive integer")
    ordered = sorted(dict.fromkeys(targets))
    return [ordered[i : i + chunk_size] for i in range(0, len(ordered), chunk_size)]


def hash_corpus_dir(root: Path, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> dict:
    """Walk corpus files deterministically and exclude files larger than max_file_bytes."""
    if type(max_file_bytes) is not int or max_file_bytes <= 0:
        raise ValueError("max_file_bytes must be a positive integer")
    base = Path(root)
    if not base.is_dir():
        raise ValueError(f"corpus root is not a directory: {base}")

    candidates = sorted(
        (p for p in base.rglob("*") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.relative_to(base).as_posix(),
    )
    files = []
    excluded_oversized = []
    manifest_rows = []
    for path in candidates:
        relpath = path.relative_to(base).as_posix()
        size = path.stat().st_size
        if size > max_file_bytes:
            excluded_oversized.append({"path": relpath, "bytes": size})
            continue
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        entry = {"path": relpath, "sha256": digest, "bytes": size}
        files.append(entry)
        manifest_rows.append([relpath, digest, size])

    encoded = json.dumps(manifest_rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "files": files,
        "excluded_oversized": excluded_oversized,
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def evaluate_corpus_coverage(
    expected_targets: list[str],
    module_records: dict[str, dict],
    *,
    excluded_oversized: list[str] | None = None,
    case_collision_holds: list[str] | None = None,
) -> dict:
    """Evaluate per-MIB corpus compilation and semantic completeness independently of timing.

    Tallies every expected MIB into canonical buckets (accepted, cached, partial, rejected,
    missing, identity-unverified, type-only-na, excluded-oversized, excluded-collision).
    Zero-OID emitted modules (e.g. 0/98, 0/370) count as ``partial``, never usable coverage.
    """
    if not isinstance(expected_targets, list) or not expected_targets:
        raise ValueError("expected_targets must be a non-empty list of module names")
    if not isinstance(module_records, dict):
        raise ValueError("module_records must be a dict mapping module name to record")  # noqa: TRY004

    oversized_set = set(excluded_oversized or [])
    collision_set = set(case_collision_holds or [])

    counts = {
        "accepted": 0,
        "cached": 0,
        "partial": 0,
        "rejected": 0,
        "missing": 0,
        "identity_unverified": 0,
        "type_only_na": 0,
        "excluded_oversized": 0,
        "excluded_collision": 0,
    }
    key_map = {
        "accepted": "accepted",
        "cached": "cached",
        "partial": "partial",
        "rejected": "rejected",
        "missing": "missing",
        "identity-unverified": "identity_unverified",
        "type-only-na": "type_only_na",
        "excluded-oversized": "excluded_oversized",
        "excluded-collision": "excluded_collision",
    }

    per_module: dict[str, dict] = {}
    partial_modules: list[str] = []
    zero_oid_modules: list[str] = []
    semantic_issues: list[str] = []
    total_symbols = 0
    total_resolved_oids = 0

    for target in sorted(dict.fromkeys(expected_targets)):
        if target in oversized_set:
            classified = {"status": "excluded-oversized", "oid_completeness": None}
            rec = module_records.get(target, {})
        elif target in collision_set:
            classified = {"status": "excluded-collision", "oid_completeness": None}
            rec = module_records.get(target, {})
        elif target not in module_records:
            classified = {"status": "missing", "oid_completeness": None}
            rec = {}
        else:
            rec = module_records[target]
            classified = classify_module_outcome(rec)

        status = classified["status"]
        counts[key_map[status]] += 1
        oid_stats = classified["oid_completeness"]
        if oid_stats is not None:
            total_symbols += oid_stats["total_symbols"]
            total_resolved_oids += oid_stats["resolved_oids"]
            if oid_stats["zero_oid_failure"]:
                zero_oid_modules.append(target)

        if status == "partial":
            partial_modules.append(target)

        # Optional semantic completeness checks
        for flag, label in (
            ("dependencies_resolved", "unresolved dependencies"),
            ("index_augments_ok", "INDEX/AUGMENTS mismatch"),
            ("notification_refs_ok", "notification reference mismatch"),
        ):
            if rec.get(flag) is False:
                semantic_issues.append(f"{target}: {label}")
        if rec.get("ambiguous_ownership"):
            semantic_issues.append(f"{target}: ambiguous symbol ownership")

        per_module[target] = {
            "status": status,
            "oid_completeness": oid_stats,
        }

    total_expected = len(per_module)
    usable_accepted = counts["accepted"] + counts["cached"]
    excluded_na = counts["type_only_na"] + counts["excluded_oversized"] + counts["excluded_collision"]
    evaluable_targets = total_expected - excluded_na
    usable_coverage_ratio = (
        round(usable_accepted / evaluable_targets, 6) if evaluable_targets > 0 else 0.0
    )
    oid_resolution_ratio = (
        round(total_resolved_oids / total_symbols, 6) if total_symbols > 0 else 0.0
    )

    return {
        "total_expected": total_expected,
        "evaluable_targets": evaluable_targets,
        "usable_accepted": usable_accepted,
        "usable_coverage_ratio": usable_coverage_ratio,
        "counts": counts,
        "partial_modules": sorted(partial_modules),
        "zero_oid_modules": sorted(zero_oid_modules),
        "total_symbols": total_symbols,
        "total_resolved_oids": total_resolved_oids,
        "oid_resolution_ratio": oid_resolution_ratio,
        "semantic_issues": semantic_issues,
        "per_module": per_module,
    }


def evaluate_corpus_result(profile_id: str, observed: dict) -> dict:
    """Evaluate corpus observations against OID, case-collision, strictness, and coverage checks."""
    if profile_id not in CORPUS_PROFILES:
        raise ValueError(f"unknown corpus profile: {profile_id!r}")
    if not isinstance(observed, dict):
        raise ValueError("observed must be a dict")  # noqa: TRY004
    diagnostics = observed.get("diagnostics", [])
    if not isinstance(diagnostics, list):
        raise ValueError("diagnostics must be a list")  # noqa: TRY004

    profile = CORPUS_PROFILES[profile_id]
    issues = []

    allow_type_only = bool(observed.get("type_only", False))
    symbols = observed.get("symbols", {})
    oid_stats = compute_oid_completeness(symbols, allow_type_only=allow_type_only)
    if profile["require_oids"] and oid_stats["zero_oid_failure"]:
        if oid_stats["empty_symbols"]:
            issues.append("zero-symbol corpus output: 0 symbols extracted on OID-requiring profile")
        else:
            issues.append(
                f"Issue #29 zero-OID regression: {oid_stats['resolved_oids']}/{oid_stats['total_symbols']} OIDs resolved"
            )

    modules = observed.get("modules", [])
    collisions = detect_case_collisions(modules)
    if profile["check_case_collisions"] and collisions:
        issues.append(f"Issue #25 case collision detected: {collisions}")

    if profile["strict_mode"]:
        mode = observed.get("mode", "strict")
        if mode != "strict":
            issues.append("Issue #26 strict-mode check requires mode='strict'")
        else:
            failed = observed.get("status") in {"error", "failed"}
            has_error_diag = any(
                isinstance(d, dict) and d.get("severity") in {"error", "fatal"}
                for d in diagnostics
            )
            if not (failed or has_error_diag):
                issues.append("Issue #26 strict-mode check failed: malformed fixture accepted cleanly")

    coverage = None
    if "expected_targets" in observed and "module_records" in observed:
        coverage = evaluate_corpus_coverage(
            observed["expected_targets"],
            observed["module_records"],
            excluded_oversized=observed.get("excluded_oversized"),
            case_collision_holds=observed.get("case_collision_holds"),
        )
        if profile["require_oids"] and coverage["zero_oid_modules"]:
            issues.append(
                f"partial zero-OID modules cannot count as usable coverage: {coverage['zero_oid_modules']}"
            )
        if coverage["counts"]["identity_unverified"] > 0:
            issues.append(
                f"{coverage['counts']['identity_unverified']} module(s) failed identity verification"
            )
        if coverage["semantic_issues"]:
            issues.extend(coverage["semantic_issues"])

    result = {
        "profile_id": profile_id,
        "passed": len(issues) == 0,
        "oid_completeness": oid_stats,
        "case_collisions": collisions,
        "issues": issues,
    }
    if coverage is not None:
        result["coverage"] = coverage
    return result
