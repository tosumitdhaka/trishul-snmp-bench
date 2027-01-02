"""Pure-stdlib execution scheduling, integer quantile summaries, and cohort comparisons."""
import math

VALID_ORDERS = ("balanced-serial", "serial")
VALID_TIMING_SCOPES = ("startup-inclusive", "steady-state")
_COHORT_ENTRY_KEYS = (
    "arm_id",
    "cohort",
    "timing_scope",
    "median_ns",
    "p95_ns",
    "p99_ns",
    "median_ops_per_sec",
)


def _require_int(value, name, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an int >= {minimum}")
    return value


def _require_nonempty_str(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _nearest_rank(sorted_values, percentile):
    """Return deterministic nearest-rank value without floating-point arithmetic."""
    n = len(sorted_values)
    rank = (percentile * n + 99) // 100
    index = min(max(rank - 1, 0), n - 1)
    return sorted_values[index]


def build_schedule(
    arm_ids: list[str],
    warmup_runs: int = 1,
    measured_repeats: int = 3,
    order: str = "balanced-serial",
    drift_control_id: str | None = None,
) -> list[dict]:
    """Build a deterministic warmup/measured/drift-control execution schedule."""
    if not isinstance(arm_ids, list) or not arm_ids:
        raise ValueError("arm_ids must be a non-empty list")
    validated_arms = [_require_nonempty_str(arm, "arm_id") for arm in arm_ids]
    if len(set(validated_arms)) != len(validated_arms):
        raise ValueError("arm_ids must be unique")

    _require_int(warmup_runs, "warmup_runs", minimum=0)
    _require_int(measured_repeats, "measured_repeats", minimum=1)
    if not isinstance(order, str) or order not in VALID_ORDERS:
        raise ValueError(f"order must be one of {VALID_ORDERS}")

    if drift_control_id is not None:
        _require_nonempty_str(drift_control_id, "drift_control_id")
        if drift_control_id not in validated_arms:
            raise ValueError("drift_control_id must be present in arm_ids")

    schedule = []
    index = 0

    for repeat in range(warmup_runs):
        for arm_id in validated_arms:
            schedule.append(
                {
                    "index": index,
                    "arm_id": arm_id,
                    "phase": "warmup",
                    "repeat": repeat,
                }
            )
            index += 1

    reversed_arms = list(reversed(validated_arms))
    for repeat in range(measured_repeats):
        block = reversed_arms if (order == "balanced-serial" and repeat % 2 == 1) else validated_arms
        for arm_id in block:
            schedule.append(
                {
                    "index": index,
                    "arm_id": arm_id,
                    "phase": "measured",
                    "repeat": repeat,
                }
            )
            index += 1

    if drift_control_id is not None:
        schedule.append(
            {
                "index": index,
                "arm_id": drift_control_id,
                "phase": "drift-control",
                "repeat": 0,
            }
        )

    return schedule


def summarize_ns(samples_ns: list[int], ops_per_sample: int = 1) -> dict:
    """Summarize positive nanosecond latency samples using integer nearest-rank quantiles."""
    if not isinstance(samples_ns, list) or not samples_ns:
        raise ValueError("samples_ns must be a non-empty list of positive ints")
    _require_int(ops_per_sample, "ops_per_sample", minimum=1)
    for sample in samples_ns:
        _require_int(sample, "sample_ns", minimum=1)

    ordered = sorted(samples_ns)
    min_ns = ordered[0]
    p50_ns = _nearest_rank(ordered, 50)
    p95_ns = _nearest_rank(ordered, 95)
    p99_ns = _nearest_rank(ordered, 99)
    max_ns = ordered[-1]

    if not (min_ns <= p50_ns <= p95_ns <= p99_ns <= max_ns):
        raise ValueError("quantile monotonicity invariant violated")

    median_ops_per_sec = round((ops_per_sample * 1_000_000_000) / p50_ns, 6)
    if not math.isfinite(median_ops_per_sec):
        raise ValueError("median_ops_per_sec must be finite")

    result = {
        "count": len(ordered),
        "min_ns": min_ns,
        "p50_ns": p50_ns,
        "p95_ns": p95_ns,
        "p99_ns": p99_ns,
        "max_ns": max_ns,
        "median_ops_per_sec": median_ops_per_sec,
    }
    if ops_per_sample != 1:
        result["ops_per_sample"] = ops_per_sample
        result["median_batches_per_sec"] = round(1_000_000_000 / p50_ns, 6)
    return result


def _validate_cohort_entry(entry: object) -> tuple[tuple[str, str], dict]:
    if not isinstance(entry, dict):
        raise ValueError("each cohort entry must be a dict")  # noqa: TRY004
    missing = [k for k in _COHORT_ENTRY_KEYS if k not in entry]
    if missing:
        raise ValueError(f"missing required cohort entry keys: {missing}")

    arm_id = _require_nonempty_str(entry["arm_id"], "arm_id")
    cohort = _require_nonempty_str(entry["cohort"], "cohort")
    timing_scope = _require_nonempty_str(entry["timing_scope"], "timing_scope")
    if timing_scope not in VALID_TIMING_SCOPES:
        raise ValueError(f"timing_scope must be one of {VALID_TIMING_SCOPES}")

    median_ns = _require_int(entry["median_ns"], "median_ns", minimum=1)
    p95_ns = _require_int(entry["p95_ns"], "p95_ns", minimum=1)
    p99_ns = _require_int(entry["p99_ns"], "p99_ns", minimum=1)
    if not (median_ns <= p95_ns <= p99_ns):
        raise ValueError("median_ns <= p95_ns <= p99_ns invariant violated")
    ops = entry["median_ops_per_sec"]
    if type(ops) not in (int, float) or not math.isfinite(ops) or ops <= 0:
        raise ValueError("median_ops_per_sec must be a finite positive number")

    entry_row = {
        "arm_id": arm_id,
        "median_ns": median_ns,
        "p95_ns": p95_ns,
        "p99_ns": p99_ns,
        "median_ops_per_sec": ops,
    }
    if "count" in entry:
        entry_row["count"] = _require_int(entry["count"], "count", minimum=1)
    if "min_ns" in entry:
        min_ns = _require_int(entry["min_ns"], "min_ns", minimum=0)
        if min_ns > median_ns:
            raise ValueError("min_ns <= median_ns invariant violated")
        entry_row["min_ns"] = min_ns
    if "max_ns" in entry:
        max_ns = _require_int(entry["max_ns"], "max_ns", minimum=0)
        if max_ns < p99_ns:
            raise ValueError("p99_ns <= max_ns invariant violated")
        entry_row["max_ns"] = max_ns
    for extra in ("ops_per_sample", "median_batches_per_sec", "median_varbinds_per_sec",
                  "peak_rss_bytes", "per_op_ns", "small_sample_tails_suppressed"):
        if extra in entry and entry[extra] is not None:
            entry_row[extra] = entry[extra]
    return (cohort, timing_scope), entry_row


def _ranges_overlap(fast_row: dict, other_row: dict) -> bool:
    if "min_ns" not in fast_row or "max_ns" not in fast_row:
        return False
    if "min_ns" not in other_row or "max_ns" not in other_row:
        return False
    return fast_row["max_ns"] >= other_row["min_ns"] and other_row["max_ns"] >= fast_row["min_ns"]


def _rank_cohort_bucket(
    cohort: str,
    timing_scope: str,
    rows: list[dict],
    *,
    mode: str | None = None,
    enforce_eligibility: bool = False,
    missing_required: list[str] | None = None,
) -> dict:
    ordered = sorted(rows, key=lambda r: (r["median_ns"], r["arm_id"]))
    fastest = ordered[0]
    fastest_ns = fastest["median_ns"]
    missing_req = list(missing_required or [])

    if not enforce_eligibility:
        ranked = [
            {**row, "relative_to_fastest": round(row["median_ns"] / fastest_ns, 4)}
            for row in ordered
        ]
        return {
            "cohort": cohort,
            "timing_scope": timing_scope,
            "fastest_arm_id": fastest["arm_id"],
            "fastest_median_ns": fastest_ns,
            "ranking_eligible": True,
            "verdict": "PASS" if len(ordered) >= 2 else "DESCRIPTIVE",
            "arms": ranked,
        }

    min_count = min((r.get("count", 1) for r in ordered), default=0)
    reasons: list[str] = []
    if missing_req:
        verdict = "HOLD"
        ranking_eligible = False
        reasons.append(f"missing required arms: {missing_req}")
    elif mode == "functional":
        verdict = "DESCRIPTIVE"
        ranking_eligible = False
        reasons.append("functional mode is not eligible for performance ranking")
    elif len(ordered) < 2:
        verdict = "DESCRIPTIVE"
        ranking_eligible = False
        reasons.append("single surviving arm cannot be ranked")
    elif min_count < 2:
        verdict = "DESCRIPTIVE"
        ranking_eligible = False
        reasons.append("single-sample run is descriptive only (requires >= 2 repeats)")
    else:
        ranking_eligible = True
        if all(_ranges_overlap(fastest, other) for other in ordered[1:]):
            verdict = "INCONCLUSIVE"
            reasons.append("observed sample ranges overlap across compared arms")
        else:
            verdict = "PASS"

    ranked = [
        {
            **row,
            "relative_to_fastest": round(row["median_ns"] / fastest_ns, 4) if ranking_eligible else None,
        }
        for row in ordered
    ]
    return {
        "cohort": cohort,
        "timing_scope": timing_scope,
        "fastest_arm_id": fastest["arm_id"] if ranking_eligible else None,
        "fastest_median_ns": fastest_ns if ranking_eligible else None,
        "ranking_eligible": ranking_eligible,
        "verdict": verdict,
        "verdict_reasons": reasons,
        "arms": ranked,
    }


def compare_by_cohort(
    entries: list[dict],
    *,
    mode: str | None = None,
    enforce_eligibility: bool = False,
    missing_required_by_cohort: dict[str, list[str]] | None = None,
) -> dict[str, dict]:
    """Group and rank entries strictly within matching (cohort, timing_scope) buckets."""
    if not isinstance(entries, list):
        raise ValueError("entries must be a list")  # noqa: TRY004

    grouped: dict[tuple[str, str], list[dict]] = {}
    seen_arms: dict[tuple[str, str], set[str]] = {}

    for entry in entries:
        key, entry_row = _validate_cohort_entry(entry)
        cohort, timing_scope = key
        arm_id = entry_row["arm_id"]
        seen = seen_arms.setdefault(key, set())
        if arm_id in seen:
            raise ValueError(f"duplicate arm_id {arm_id!r} in cohort {cohort!r} ({timing_scope!r})")
        seen.add(arm_id)
        grouped.setdefault(key, []).append(entry_row)

    missing_map = missing_required_by_cohort or {}
    return {
        f"{cohort}::{timing_scope}": _rank_cohort_bucket(
            cohort,
            timing_scope,
            grouped[(cohort, timing_scope)],
            mode=mode,
            enforce_eligibility=enforce_eligibility,
            missing_required=missing_map.get(cohort, []),
        )
        for cohort, timing_scope in sorted(grouped)
    }
