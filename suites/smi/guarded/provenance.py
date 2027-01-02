"""Bind the trusted premeasurement stage to the current workflow's live replay.

No candidate code is executed here. Host-owned captures precede measurement.
Historical numerical replay is intentionally separate and cannot supply this
current-workflow commitment.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from compose import check_cases
from controller_identity import CALLER, FILE, REPO


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read(path, limit=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        s = os.fstat(source.fileno())
        need(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= limit, "invalid_provenance_file")
        raw = source.read(limit + 1)
        need(len(raw) == s.st_size, "changed_provenance_file")
        return raw


def parse(raw):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "duplicate_provenance_key")
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    canonical(value)
    return value


def digest64(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def commit40(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def context(env):
    """Use real runner context, never a candidate-produced environment dump."""
    release = platform.freedesktop_os_release()
    need(
        env.get("GITHUB_REPOSITORY") == CALLER
        and env.get("GITHUB_REF") == "refs/heads/main"
        and env.get("GITHUB_WORKFLOW_REF") == f"{CALLER}/.github/workflows/benchmark.yml@refs/heads/main"
        and env.get("BENCH_CONTROLLER_REPO") == REPO
        and env.get("BENCH_CONTROLLER_REF", "").startswith(f"{REPO}/{FILE}@")
        and all(commit40(env.get(k)) for k in ("BENCH_CONTROLLER_SHA", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA"))
        and "BENCH_REF_TOKEN" not in env
        and env.get("GITHUB_RUN_ATTEMPT") == "1"
        and re.fullmatch(r"[1-9][0-9]{0,24}", env.get("GITHUB_RUN_ID", ""))
        and env.get("BENCH_RUNNER_ENVIRONMENT") == "github-hosted"
        and env.get("RUNNER_OS") == "Linux" and env.get("RUNNER_ARCH") == "X64"
        and env.get("ImageOS") == "ubuntu24" and bool(env.get("ImageVersion"))
        and bool(env.get("GITHUB_JOB"))
        and release.get("ID") == "ubuntu" and release.get("VERSION_ID") == "24.04"
        and sys.version_info[:3] == (3, 12, 16),
        "unverified_current_workflow_context",
    )
    return {
        "harness_sha": env["BENCH_CONTROLLER_SHA"], "caller_sha": env["GITHUB_SHA"],
        "controller_workflow_ref": env["BENCH_CONTROLLER_REF"], "controller_repository": env["BENCH_CONTROLLER_REPO"],
        "workflow_ref": env["GITHUB_WORKFLOW_REF"], "workflow_sha": env["GITHUB_WORKFLOW_SHA"], "job": env["GITHUB_JOB"],
        "run_id": env["GITHUB_RUN_ID"], "run_attempt": env["GITHUB_RUN_ATTEMPT"], "runner_environment": "github-hosted",
        "runner_arch": env["RUNNER_ARCH"], "runner_os": env["ImageOS"], "runner_image": env["ImageVersion"],
        "kernel": platform.release(), "ubuntu_release": "24.04", "toolchain": sys.version,
    }


def expected_provenance(report, profile, *, env, runtime_context=context):
    need(profile in {"full", "smoke"}, "invalid_guarded_profile")
    stage = parse(read(report / "stage-provenance.json"))
    refs = parse(read(report / "refs.json"))
    lock = read(HERE / "inputs.lock.json")
    lock_hash = sha(lock)
    actual_context = runtime_context(env)
    need(
        set(refs) == {"schema", "repo", "candidate", "baseline"}
        and type(refs["schema"]) is int and refs["schema"] == 1 and refs["repo"] == CALLER
        and all(commit40(refs[arm]["sha"]) for arm in ("candidate", "baseline"))
        and refs["candidate"]["sha"] != refs["baseline"]["sha"],
        "invalid_resolved_refs",
    )
    for arm in ("candidate", "baseline"):
        tag = refs[arm].get("tag")
        need(tag is None or (isinstance(tag, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", tag)), "invalid_resolved_tag")
    need(
        type(stage["format"]) is int and stage["format"] == 1 and stage["refs"] == refs
        and stage["comparison_kind"] in {"distinct_runtime_inputs", "manual_same_runtime_control"}
        and set(stage["trees"]) == {"A", "B"} and all(commit40(v) for v in stage["trees"].values())
        and stage["profile"] == parse(lock)["profile"] and stage["inputs_lock_sha256"] == lock_hash
        and all(stage.get(k) == v for k, v in actual_context.items())
        and set(stage) == {"format", "refs", "comparison_kind", "trees", "profile", "inputs_lock_sha256", *actual_context},
        "trusted_source_stage_mismatch",
    )
    # The measured product wheel and sdist are independently hashed from
    # actual files by the trusted unprivileged exporter immediately after
    # each successful build, before the next stage can run.
    with open(sys.executable, "rb") as executable:
        python_hash = hashlib.file_digest(executable, "sha256").hexdigest()
    captures = {arm: parse(read(report / ("build-" + arm + ".json"))) for arm in ("A", "B")}
    builds = {}
    for arm, captured in captures.items():
        b, h = captured["build"], captured["verified_artifacts"]
        chosen = refs["baseline" if arm == "A" else "candidate"]
        need(
            set(captured) == {"build", "verified_artifacts"}
            and set(b) == {"version", "wheel_sha256", "sdist_sha256", "runtime_files",
                           "python_sha256", "common_dependency_lock", "source_sha"}
            and set(h) == {"wheel_sha256", "sdist_sha256", "wheel_bytes", "sdist_bytes"}
            and b["source_sha"] == chosen["sha"] and b["python_sha256"] == python_hash
            and b["common_dependency_lock"] == lock_hash
            and type(b["runtime_files"]) is int and 0 < b["runtime_files"] < 2000
            and isinstance(b["version"], str) and re.fullmatch(r"[A-Za-z0-9.!+-]{1,64}", b["version"])
            and (chosen.get("tag") is None or chosen["tag"].removeprefix("v") == b["version"])
            and all(digest64(h[k + "_sha256"]) and b[k + "_sha256"] == h[k + "_sha256"]
                    and type(h[k + "_bytes"]) is int and 0 < h[k + "_bytes"] <= 256 << 20
                    for k in ("wheel", "sdist")),
            "trusted_build_artifact_mismatch",
        )
        builds[arm] = b
    correctness = read(report / "correctness-before.json", 2 << 20)
    proof = parse(correctness)
    need(set(proof) == {"A", "B"} and proof["A"] == proof["B"], "premeasurement_correctness_mismatch")
    return {
        **stage,
        "artifact_sha256": {arm: captures[arm]["verified_artifacts"]["wheel_sha256"] for arm in ("A", "B")},
        "fixture_sha256": lock_hash,
        "toolchain": {"python": actual_context["toolchain"], "python_binary_sha256": python_hash, "common_wheel_lock": lock_hash},
        "build": builds,
        "correctness_sha256": sha(correctness),
        "correctness_cases": check_cases(profile),
        "baseline_source_mode": "source-built wheel from pinned sdist; not published wheel",
    }


def prepare(report, raw_manifest, profile, *, env, runtime_context=context):
    """Called before timing. Only the trusted host owns this output."""
    manifest = parse(raw_manifest)
    wanted = expected_provenance(report, profile, env=env, runtime_context=runtime_context)
    need(manifest.get("provenance") == wanted and manifest.get("cohort") == profile, "prepared_manifest_provenance_drift")
    return {"schema": 1, "profile": profile, "manifest_sha256": sha(raw_manifest),
            "provenance_sha256": sha(canonical(wanted).encode())}


def verify_live(report, summary, profile, *, env, runtime_context=context):
    wanted = expected_provenance(report, profile, env=env, runtime_context=runtime_context)
    commitment = parse(read(report / "expected.json"))
    need(
        set(commitment) == {"schema", "profile", "manifest_sha256", "provenance_sha256"}
        and commitment["schema"] == 1 and commitment["profile"] == profile == summary.get("profile")
        and digest64(commitment["manifest_sha256"]) and commitment["manifest_sha256"] == summary.get("manifest_sha256")
        and commitment["provenance_sha256"] == sha(canonical(wanted).encode())
        and summary.get("provenance") == wanted
        and summary.get("comparison_kind") == wanted["comparison_kind"]
        and sha(read(report / "correctness.json", 2 << 20)) == wanted["correctness_sha256"],
        "recorded_summary_provenance_mismatch",
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--profile", choices=("full", "smoke"), required=True)
    a = p.parse_args()
    try:
        commitment = prepare(a.report, read(a.manifest), a.profile, env=os.environ)
        with (a.report / "expected.json").open("x", encoding="utf-8") as out:
            out.write(canonical(commitment) + "\n")
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        raise SystemExit("HOLD: trusted premeasurement provenance not bound") from None


if __name__ == "__main__":
    main()
