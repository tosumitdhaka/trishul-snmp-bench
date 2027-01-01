"""Frozen standalone follow-up contract. Never used to re-label the original schedule."""

from design import manifest as original


def manifest():
    out = original()
    out.update(
        profile="responder-capacity-followup",
        blocks=[
            {"order": ["P", "T"], "concurrency_order": [1, 8, 32]},
            {"order": ["T", "P"], "concurrency_order": [32, 8, 1]},
        ],
        original_archive_sha256="8b83fad116653b665a7c929ae11fca5ea0520b4a7c7480ea96408b4948ca6bc3",
        schedule=[[], ["PT", "TP"]],
        placement={"client_cpu": 1, "responder_cpu": 0, "controller_cpu": 2},
        purpose=(
            "Independent follow-up after strict original failure. "
            "No replacement, pooling, repair or retry."
        ),
    )
    out["cases"] = [c for c in out["cases"] if c["id"].startswith("preloaded-65536-")]
    return out
