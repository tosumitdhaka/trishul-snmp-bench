#!/usr/bin/env python3
"""Render GitHub-Flavored Markdown cohort summaries from `bench.py compare` JSON."""
import json
import math
import sys
from pathlib import Path


def _reject_nonfinite(token: str) -> None:
    raise ValueError(f"non-finite JSON constant not allowed: {token}")


def _escape_cell(value: object) -> str:
    text = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("`", "\\`")
    return text.replace("|", "\\|")


def _escape_inline(value: object) -> str:
    text = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("`", "\\`")


def _require_positive_number(value: object, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{field} must be a finite positive number")
    return float(value)


def _format_ms(ns: object, field: str) -> str:
    return f"{_require_positive_number(ns, field) / 1_000_000:.3f}"


def _extract_sample_count(arm: dict) -> int | None:
    count = arm.get("count")
    if count is None:
        return None
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        raise ValueError("count must be a positive integer")
    return count


def _collect_warnings(compare_data: dict, cohorts: dict) -> list[str]:
    reasons: list[str] = []
    controls = compare_data.get("controls")
    if isinstance(controls, dict) and controls.get("mode") == "functional":
        reasons.append("controls.mode=functional")
    if compare_data.get("timing_scope") == "startup-inclusive" or any(
        isinstance(b, dict) and b.get("timing_scope") == "startup-inclusive"
        for b in cohorts.values()
    ):
        reasons.append("timing_scope=startup-inclusive")
    return reasons


def _render_cohort_table(bucket_key: str, bucket: object) -> list[str]:
    if not isinstance(bucket, dict):
        raise ValueError(f"cohort bucket {bucket_key!r} must be an object")  # noqa: TRY004
    cohort_name = bucket.get("cohort", bucket_key)
    timing_scope = bucket.get("timing_scope")
    heading = (
        f"### {_escape_inline(cohort_name)} ({_escape_inline(timing_scope)})"
        if timing_scope
        else f"### {_escape_inline(cohort_name)}"
    )
    arms = bucket.get("arms")
    if not isinstance(arms, list):
        raise ValueError(f"cohort bucket {bucket_key!r} missing 'arms' list")  # noqa: TRY004

    lines = [
        "",
        heading,
        "",
        "| Rank | Arm | n | Median (ms) | p95 (ms) | p99 (ms) | Min–Max (ms) | Ops/s | Relative |",
        "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    leader_ns = None
    if arms:
        if not isinstance(arms[0], dict):
            raise ValueError(f"arm entry in {bucket_key!r} must be an object")
        leader_ns = _require_positive_number(
            bucket.get("fastest_median_ns", arms[0].get("median_ns")),
            "fastest_median_ns",
        )
    if arms and isinstance(arms[0], dict) and arms[0].get("sample_unit"):
        ops_count = arms[0]["ops_per_sample"]
        if arms[0]["sample_unit"] == "operation-batch":
            lines[-2:-2] = [f"_Each sample is a batch of {ops_count} operations. Times are batch latency; Ops/s counts operations._", ""]
        else:
            lines[-2:-2] = ["_Each sample is one whole invocation; Ops/s counts invocations, not individual work items._", ""]
    suppressed_tails = False
    for idx, arm in enumerate(arms, start=1):
        if not isinstance(arm, dict):
            raise ValueError(f"arm entry in {bucket_key!r} must be an object")  # noqa: TRY004
        arm_id = _escape_cell(arm.get("arm_id", ""))
        count = _extract_sample_count(arm)
        count_cell = str(count) if count is not None else "—"
        med_ns = _require_positive_number(arm.get("median_ns"), "median_ns")
        med_ms = f"{med_ns / 1_000_000:.3f}"
        if count is not None and count < 20:
            p95_ms = "—"
            p99_ms = "—"
            suppressed_tails = True
        else:
            p95_ms = _format_ms(arm.get("p95_ns"), "p95_ns")
            p99_ms = _format_ms(arm.get("p99_ns"), "p99_ns")
        min_ns = arm.get("min_ns")
        max_ns = arm.get("max_ns")
        min_max_cell = (
            f"{_format_ms(min_ns, 'min_ns')}–{_format_ms(max_ns, 'max_ns')}"
            if min_ns is not None and max_ns is not None
            else "—"
        )
        ops = _require_positive_number(arm.get("median_ops_per_sec"), "median_ops_per_sec")
        raw_rel = arm.get("relative_to_fastest")
        rel = med_ns / leader_ns if raw_rel is None else _require_positive_number(raw_rel, "relative_to_fastest")
        lines.append(
            f"| {idx} | {arm_id} | {count_cell} | {med_ms} | {p95_ms} | {p99_ms} | {min_max_cell} | {ops:.2f} | {rel:.2f}x |"
        )
    if suppressed_tails:
        lines.extend(["", "_p95/p99 suppressed for arms with n < 20._"])
    return lines


def _render_excluded_section(excluded: list) -> list[str]:
    lines = ["", "### Excluded Slots", ""]
    for item in excluded:
        if not isinstance(item, dict):
            raise ValueError("each excluded entry must be an object")  # noqa: TRY004
        arm_id = _escape_inline(item.get("arm_id", "unknown"))
        status = _escape_inline(item.get("status", "excluded"))
        reason = _escape_inline(item.get("reason", ""))
        detail = f"{status}: {reason}" if reason else status
        lines.append(f"- `{arm_id}` — {detail}")
    return lines


def render_markdown(compare_data: dict) -> str:
    """Render a strict per-cohort GitHub-Flavored Markdown summary."""
    if not isinstance(compare_data, dict):
        raise ValueError("compare payload must be a JSON object")  # noqa: TRY004
    cohorts = compare_data.get("cohorts")
    if not isinstance(cohorts, dict):
        raise ValueError("compare payload missing 'cohorts' object")  # noqa: TRY004
    excluded = compare_data.get("excluded", [])
    if not isinstance(excluded, list):
        raise ValueError("'excluded' must be a list")  # noqa: TRY004

    lines = ["## Trishul Benchmark Cohort Summary"]
    qualification = compare_data.get("qualification")
    if qualification is not None:
        if qualification not in {"HOLD", "DESCRIPTIVE", "PASS"}:
            raise ValueError("unknown comparison qualification")
        lines.extend(["", f"**Comparison: {qualification}.**"])
        if qualification != "PASS":
            lines.append("This receipt is not performance-qualified.")
        for reason in compare_data.get("qualification_reasons", []):
            lines.append(f"- {_escape_inline(reason)}")
    warning_reasons = _collect_warnings(compare_data, cohorts)
    if warning_reasons:
        reasons_text = ", ".join(warning_reasons)
        lines.extend([
            "",
            f"> **Warning:** Non-strict benchmark scope detected ({reasons_text}) — treat these figures as directional only.",
        ])

    if not cohorts:
        lines.extend(["", "_No eligible benchmark cohorts recorded._"])
    else:
        for bucket_key in sorted(cohorts):
            lines.extend(_render_cohort_table(bucket_key, cohorts[bucket_key]))

    if excluded:
        lines.extend(_render_excluded_section(excluded))
    unranked = compare_data.get("unranked", [])
    if unranked:
        lines.extend(["", "### Unranked observations", "",
                      "| Arm | Cohort | Sample unit | Ops/sample | Median sample (ms) | Rate (/s) |",
                      "| --- | --- | --- | ---: | ---: | ---: |"])
        for arm in unranked:
            med = _format_ms(arm["median_ns"], "median_ns")
            rate = _require_positive_number(arm["median_ops_per_sec"], "median_ops_per_sec")
            unit = _escape_cell(arm["sample_unit"])
            count_ops = arm["ops_per_sample"]
            lines.append(f"| {_escape_cell(arm['arm_id'])} | {_escape_cell(arm['cohort'])} | {unit} | {count_ops} | {med} | {rate:.2f} |")
    functional = compare_data.get("functional_results", [])
    if functional:
        lines.extend(["", "### Functional / coverage observations (untimed)", ""])
        for arm in functional:
            state = arm["proof"].get("qualification", "verified observation")
            lines.append(f"- `{_escape_inline(arm['arm_id'])}`: {_escape_inline(state)}")
        lines.append("See the replayed receipt and comparison JSON for the full semantic results.")

    return "\n".join(lines) + "\n"


def _load_json(source: str) -> dict:
    raw = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8")
    return json.loads(raw, parse_constant=_reject_nonfinite)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: render_summary.py <compare.json|->", file=sys.stderr)
        return 2
    try:
        data = _load_json(args[0])
        sys.stdout.write(render_markdown(data))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"render_summary: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
