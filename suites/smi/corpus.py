"""SHA-256-locked SMI corpus manifest hashing and regression evaluation."""
import hashlib
import json
from pathlib import Path

from suites.smi.accounting import compute_oid_completeness, detect_case_collisions

DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024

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
}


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


def evaluate_corpus_result(profile_id: str, observed: dict) -> dict:
    """Evaluate corpus observations against OID, case-collision, and strictness checks."""
    if profile_id not in CORPUS_PROFILES:
        raise ValueError(f"unknown corpus profile: {profile_id!r}")
    if not isinstance(observed, dict):
        raise ValueError("observed must be a dict")  # noqa: TRY004
    diagnostics = observed.get("diagnostics", [])
    if not isinstance(diagnostics, list):
        raise ValueError("diagnostics must be a list")  # noqa: TRY004

    profile = CORPUS_PROFILES[profile_id]
    issues = []

    symbols = observed.get("symbols", {})
    oid_stats = compute_oid_completeness(symbols)
    if profile["require_oids"] and oid_stats["zero_oid_failure"]:
        issues.append(
            f"Issue #29 zero-OID regression: {oid_stats['resolved_oids']}/{oid_stats['total_symbols']} OIDs resolved"
        )

    modules = observed.get("modules", [])
    collisions = detect_case_collisions(modules)
    if profile["require_oids"]:
        if not modules or not symbols:
            issues.append("missing corpus/module evidence; empty is not verified type-only")
        elif not oid_stats["all_resolved"]:
            issues.append("incomplete numeric OID syntax coverage")
        elif not all(meta.get("anchor_verified") is True for meta in symbols.values()):
            issues.append("absolute OID source-anchor evidence missing")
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

    return {
        "profile_id": profile_id,
        "passed": len(issues) == 0,
        "oid_completeness": oid_stats,
        "case_collisions": collisions,
        "issues": issues,
    }
