#!/usr/bin/env python3
"""Render GitHub-Flavored Markdown cohort summaries from `bench.py compare` JSON."""
import json
import math
from pathlib import Path
import sys


def _reject_nonfinite(token: str) -> None:
    raise ValueError(f"non-finite JSON constant not allowed: {token}")


def _escape_cell(value: object) -> str:
    text = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    return text.replace("|", "\\|")


def _escape_inline(value: object) -> str:
    return str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")


def _require_positive_number(value: object, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{field} must be a finite positive number")
    return float(value)


def _format_ms(ns: object, field: str) -> str:
    return f"{_require_positive_number(ns, field) / 1_000_000:.3f}"


def render_markdown(compare_data: dict) -> str:
    """Render a strict per-cohort GitHub-Flavored Markdown summary."""
    if not isinstance(compare_data, dict):
        raise ValueError("compare payload must be a JSON object")
    cohorts = compare_data.get("cohorts")
    if not isinstance(cohorts, dict):
        raise ValueError("compare payload missing 'cohorts' object")
    excluded = compare_data.get("excluded", [])
    if not isinstance(excluded, list):
        raise ValueError("'excluded' must be a list")

    lines = ["## Trishul Benchmark Cohort Summary"]
    if not cohorts:
        lines.append("")
        lines.append("_No eligible benchmark cohorts recorded._")
    else:
        for bucket_key in sorted(cohorts):
            bucket = cohorts[bucket_key]
            if not isinstance(bucket, dict):
                raise ValueError(f"cohort bucket {bucket_key!r} must be an object")
            cohort_name = bucket.get("cohort", bucket_key)
            timing_scope = bucket.get("timing_scope")
            heading = (
                f"### {_escape_inline(cohort_name)} ({_escape_inline(timing_scope)})"
                if timing_scope
                else f"### {_escape_inline(cohort_name)}"
            )
            arms = bucket.get("arms")
            if not isinstance(arms, list):
                raise ValueError(f"cohort bucket {bucket_key!r} missing 'arms' list")

            lines.extend(["", heading, ""])
            lines.append("| Rank | Arm | Median (ms) | p95 (ms) | p99 (ms) | Ops/s | Relative |")
            lines.append("| ---: | --- | ---: | ---: | ---: | ---: | ---: |")

            leader_ns = None
            if arms:
                leader_ns = _require_positive_number(
                    bucket.get("fastest_median_ns", arms[0].get("median_ns")),
                    "fastest_median_ns",
                )
            for idx, arm in enumerate(arms, start=1):
                if not isinstance(arm, dict):
                    raise ValueError(f"arm entry in {bucket_key!r} must be an object")
                arm_id = _escape_cell(arm.get("arm_id", ""))
                med_ns = _require_positive_number(arm.get("median_ns"), "median_ns")
                med_ms = f"{med_ns / 1_000_000:.3f}"
                p95_ms = _format_ms(arm.get("p95_ns"), "p95_ns")
                p99_ms = _format_ms(arm.get("p99_ns"), "p99_ns")
                ops = _require_positive_number(arm.get("median_ops_per_sec"), "median_ops_per_sec")
                raw_rel = arm.get("relative_to_fastest")
                if raw_rel is None:
                    rel = med_ns / leader_ns
                else:
                    rel = _require_positive_number(raw_rel, "relative_to_fastest")
                lines.append(
                    f"| {idx} | {arm_id} | {med_ms} | {p95_ms} | {p99_ms} | {ops:.2f} | {rel:.2f}x |"
                )

    if excluded:
        lines.extend(["", "### Excluded Slots", ""])
        for item in excluded:
            if not isinstance(item, dict):
                raise ValueError("each excluded entry must be an object")
            arm_id = _escape_inline(item.get("arm_id", "unknown"))
            status = _escape_inline(item.get("status", "excluded"))
            reason = _escape_inline(item.get("reason", ""))
            detail = f"{status}: {reason}" if reason else status
            lines.append(f"- `{arm_id}` — {detail}")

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
