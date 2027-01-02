#!/usr/bin/env python3
"""Render GitHub-Flavored Markdown 3-section benchmark summaries from `bench.py compare` JSON."""
import json
import math
import sys
from pathlib import Path

VERDICT_BADGES = {
    "PASS": "PASS",
    "HOLD": "HOLD (gate failed)",
    "INCONCLUSIVE": "INCONCLUSIVE",
    "DESCRIPTIVE": "DESCRIPTIVE (directional only)",
    "SKIP": "SKIP",
}

STATUS_LABELS = {
    "na_unsupported": "N/A (product unsupported)",
    "unwired": "UNWIRED",
    "blocked": "BLOCKED",
}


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


def _render_verdict_banner(compare_data: dict) -> list[str]:
    verdict = compare_data.get("verdict")
    if not isinstance(verdict, str) or not verdict.strip():
        return []
    label = VERDICT_BADGES.get(verdict, _escape_inline(verdict))
    lines = ["", f"> **Verdict:** `{label}`"]
    hold_reasons = compare_data.get("hold_reasons")
    if isinstance(hold_reasons, list) and hold_reasons:
        joined = "; ".join(_escape_inline(r) for r in hold_reasons)
        lines.append(f"> **Gate Notes:** {joined}")
    missing_req = compare_data.get("missing_required_arms")
    if isinstance(missing_req, list) and missing_req:
        joined = ", ".join(f"`{_escape_inline(a)}`" for a in missing_req)
        lines.append(f"> **Missing Required Arms:** {joined}")
    return lines


def _render_coverage_section(coverage: object) -> list[str]:
    if not isinstance(coverage, dict) or not coverage:
        return []
    lines = [
        "",
        "### Section A: Correctness & Corpus Coverage",
        "",
        "| Arm | Accepted | Cached | Partial (0-OID) | Rejected | Missing | Type-Only (N/A) | Usable Coverage |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for arm_id in sorted(coverage):
        row = coverage[arm_id]
        if not isinstance(row, dict):
            continue
        counts = row.get("counts", row)
        ratio = row.get("usable_coverage_ratio")
        pct = f"{float(ratio) * 100:.2f}%" if isinstance(ratio, (int, float)) and math.isfinite(ratio) else "—"
        lines.append(
            f"| {_escape_cell(arm_id)} "
            f"| {int(counts.get('accepted', 0))} "
            f"| {int(counts.get('cached', 0))} "
            f"| {int(counts.get('partial', 0))} "
            f"| {int(counts.get('rejected', 0))} "
            f"| {int(counts.get('missing', 0))} "
            f"| {int(counts.get('type_only_na', 0))} "
            f"| {pct} |"
        )
    return lines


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

    has_rss = any(
        isinstance(a, dict) and (a.get("peak_rss_mb") is not None or a.get("peak_rss_kb") is not None)
        for a in arms
    )
    units = sorted({
        str(a.get("throughput_unit"))
        for a in arms
        if isinstance(a, dict) and a.get("throughput_unit")
    })
    throughput_header = _escape_cell(units[0]) if len(units) == 1 else "Ops/s"

    if has_rss:
        header = (
            f"| Rank | Arm | n | Median (ms) | p95 (ms) | p99 (ms) | Min–Max (ms) | "
            f"{throughput_header} | Peak RSS (MB) | Relative |"
        )
        sep = "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    else:
        header = f"| Rank | Arm | n | Median (ms) | p95 (ms) | p99 (ms) | Min–Max (ms) | {throughput_header} | Relative |"
        sep = "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"

    lines = ["", heading, "", header, sep]
    ranking_eligible = bucket.get("ranking_eligible", True)
    leader_ns = None
    if arms and ranking_eligible:
        if not isinstance(arms[0], dict):
            raise ValueError(f"arm entry in {bucket_key!r} must be an object")
        leader_ns = _require_positive_number(
            bucket.get("fastest_median_ns", arms[0].get("median_ns")),
            "fastest_median_ns",
        )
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
        if ranking_eligible and leader_ns is not None:
            raw_rel = arm.get("relative_to_fastest")
            rel = med_ns / leader_ns if raw_rel is None else _require_positive_number(raw_rel, "relative_to_fastest")
            rank_cell = str(idx)
            rel_cell = f"{rel:.2f}x"
        else:
            rank_cell = "—"
            rel_cell = "unranked"
        if has_rss:
            rss_mb = arm.get("peak_rss_mb")
            if rss_mb is None and arm.get("peak_rss_kb") is not None:
                rss_mb = float(arm["peak_rss_kb"]) / 1024.0
            rss_cell = f"{float(rss_mb):.1f}" if isinstance(rss_mb, (int, float)) and math.isfinite(rss_mb) else "—"
            lines.append(
                f"| {rank_cell} | {arm_id} | {count_cell} | {med_ms} | {p95_ms} | {p99_ms} | "
                f"{min_max_cell} | {ops:.2f} | {rss_cell} | {rel_cell} |"
            )
        else:
            lines.append(
                f"| {rank_cell} | {arm_id} | {count_cell} | {med_ms} | {p95_ms} | {p99_ms} | "
                f"{min_max_cell} | {ops:.2f} | {rel_cell} |"
            )
    if suppressed_tails:
        lines.extend(["", "_p95/p99 suppressed for arms with n < 20._"])
    return lines


def _render_interop_section(interop: object) -> list[str]:
    if not isinstance(interop, dict) or not interop:
        return []
    lines = [
        "",
        "### Section C: Downstream Consumer Interop",
        "",
        "| Arm | Modules Loaded | Sidecars Ignored | Queries Verified | Bidirectional OIDs |",
        "| --- | ---: | --- | ---: | --- |",
    ]
    for arm_id in sorted(interop):
        row = interop[arm_id]
        if not isinstance(row, dict):
            continue
        sidecars = ", ".join(row.get("sidecars_present", [])) or "none"
        bidir = "PASS" if row.get("bidirectional_ok") else "HOLD"
        lines.append(
            f"| {_escape_cell(arm_id)} "
            f"| {int(row.get('modules_loaded', 0))} "
            f"| {_escape_cell(sidecars)} "
            f"| {int(row.get('queries_verified', 0))} "
            f"| {bidir} |"
        )
    return lines


def _render_excluded_section(excluded: list) -> list[str]:
    lines = ["", "### Excluded Slots", ""]
    for item in excluded:
        if not isinstance(item, dict):
            raise ValueError("each excluded entry must be an object")  # noqa: TRY004
        arm_id = _escape_inline(item.get("arm_id", "unknown"))
        raw_status = str(item.get("status", "excluded"))
        status = _escape_inline(STATUS_LABELS.get(raw_status.lower(), raw_status))
        reason = _escape_inline(item.get("reason", ""))
        detail = f"{status}: {reason}" if reason else status
        lines.append(f"- `{arm_id}` — {detail}")
    return lines


def _render_replay_footer(compare_data: dict) -> list[str]:
    pack = compare_data.get("evidence_pack")
    receipt_sha = compare_data.get("receipt_sha256")
    if not pack and not receipt_sha:
        return []
    lines = ["", "### Offline Replay Verification", ""]
    if receipt_sha:
        lines.append(f"- Receipt SHA-256: `{_escape_inline(receipt_sha)}`")
    if pack:
        lines.append(f"- Evidence archive: `{_escape_inline(pack)}`")
    lines.append("- Replay command: `python3 -B bench.py replay manifest.json receipt.json`")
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
    lines.extend(_render_verdict_banner(compare_data))

    warning_reasons = _collect_warnings(compare_data, cohorts)
    if warning_reasons:
        reasons_text = ", ".join(warning_reasons)
        lines.extend([
            "",
            f"> **Warning:** Non-strict benchmark scope detected ({reasons_text}) — treat these figures as directional only.",
        ])

    lines.extend(_render_coverage_section(compare_data.get("coverage")))

    if not cohorts:
        lines.extend(["", "_No eligible benchmark cohorts recorded._"])
    else:
        for bucket_key in sorted(cohorts):
            lines.extend(_render_cohort_table(bucket_key, cohorts[bucket_key]))

    lines.extend(_render_interop_section(compare_data.get("interop")))

    if excluded:
        lines.extend(_render_excluded_section(excluded))

    lines.extend(_render_replay_footer(compare_data))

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
