"""Observed outstanding PUBLIC call windows from validated capacity raw, not packets in flight."""

import argparse
import json
import sys
from pathlib import Path


def peak(lanes):
    edges = [
        (t, delta)
        for lane in lanes
        for start, dt, _ in lane["samples"]
        for t, delta in ((start, 1), (start + dt, -1))
    ]
    active = top = 0
    for _, delta in sorted(edges):
        active += delta
        top = max(top, active)
    if active:
        raise ValueError("unbalanced intervals")
    return top


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("verified_stage", type=Path)
    p.add_argument("raw", type=Path)
    p.add_argument(
        "--source-profile",
        choices=("strict", "historical-quarantine", "followup"),
        default="strict",
    )
    a = p.parse_args()
    sys.path.insert(0, str(a.verified_stage.resolve()))
    import replay
    from archive import replay_stream
    from compact import file_hash

    identity = file_hash(a.raw)
    if a.source_profile == "historical-quarantine":
        import quarantine

        if identity != quarantine.ARCHIVE_SHA:
            raise ValueError("not the frozen failed full archive")
        try:
            replay_stream(a.raw, replay.replay)
        except ValueError as ex:
            if str(ex) != "nonmonotone per-process HWM/CPU/peak":
                raise
        else:
            raise ValueError("expected preserved strict rejection")
        checked = replay_stream(a.raw, quarantine.audit)
    elif a.source_profile == "followup":
        import followup_replay

        checked = replay_stream(a.raw, followup_replay.replay)
    else:
        checked = replay_stream(a.raw, replay.replay)

    def visit(head, trials):
        out = []
        for trial in trials:
            for c in trial["cases"]:
                actual = peak(c["sample"]["lanes"])
                configured = c["concurrency"]
                if not 1 <= actual <= configured:
                    raise ValueError("impossible overlap")
                out.append(
                    {
                        "configured_lanes": configured,
                        "observed_public_peak": actual,
                        **{k: trial[k] for k in ("place", "block", "arm", "source", "size")},
                    }
                )
        return out

    rows = replay_stream(a.raw, visit)
    if len(rows) != len(checked):
        raise ValueError("missing cell")
    for row, base in zip(rows, checked, strict=True):
        row["comparison_status"] = base.get("comparison_status", "strictly replayed")
    print(
        json.dumps(
            {
                "source_profile": a.source_profile,
                "archive_sha256": identity,
                "cells": rows,
                "metric": "observed outstanding public calls (not wire traffic)",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
