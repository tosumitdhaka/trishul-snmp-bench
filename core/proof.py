"""Strict record replay against a separately supplied local plan and trusted suite."""
import hashlib
import json

from .controls import (
    DEFAULT_MEASURE_OPS,
    policy_mode,
    validate_controls,
    validate_steady_state_timing,
)

OK = {"functional_ok", "controlled_ok"}
EXCLUDED = {"unsupported", "unavailable", "blocked", "mismatch", "error"}
SLOT = {"id", "arm", "identity", "status", "reason", "raw", "fixture", "proof", "metrics", "controls"}
SLOT_V2_OPTIONAL = {"timing_distribution", "aux_proofs", "samples_ns", "timing"}
SCOPE = "fixture-setup+participant-process+fixture-teardown"
TIMES = {"wall_ns", "controller_cpu_ns", "waited_children_cpu_ns",
         "controller_lifetime_peak_rss_bytes", "waited_child_lifetime_max_peak_rss_bytes"}
QUANTILES = ("min_ns", "p50_ns", "p95_ns", "p99_ns", "max_ns")


def digest(data):
    """Canonical UTF-8 JSON SHA256. Reject non-JSON values, NaNs and infinities."""
    def check(value):
        if type(value) is dict:
            for k, v in value.items():
                if not isinstance(k, str):
                    raise ValueError("non-string JSON key")  # noqa: TRY004
                check(v)
        elif type(value) is list:
            for v in value:
                check(v)
        elif value is not None and type(value) not in {str, int, float, bool}:
            raise ValueError("non-JSON value")
    check(data)
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True, allow_nan=False,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _sha(value):
    return (type(value) is str and len(value) == 64 and
            all(c in "0123456789abcdef" for c in value))


def receipt(plan_sha256, slots):
    if not _sha(plan_sha256) or not isinstance(slots, list) or not slots:
        raise ValueError("invalid plan digest or empty receipt")
    record = {"schema": 1, "plan_sha256": plan_sha256, "slots": slots}
    return {**record, "record_sha256": digest(record)}


def receipt_v2(plan_sha256, slots, schedule=None):
    """Create a schema-2 receipt with optional schedule and per-slot distributions/aux proofs."""
    if not _sha(plan_sha256) or not isinstance(slots, list) or not slots:
        raise ValueError("invalid plan digest or empty receipt")
    record = {"schema": 2, "plan_sha256": plan_sha256, "slots": slots}
    if schedule is not None:
        if not isinstance(schedule, list) or not all(isinstance(s, dict) for s in schedule):
            raise ValueError("invalid schedule")
        record["schedule"] = schedule
    return {**record, "record_sha256": digest(record)}


def receipt_v3(plan_sha256, slots, schedule, schedule_spec, observations):
    """Commit to every scheduled observation, including non-measured phases."""
    record = receipt_v2(plan_sha256, slots, schedule)
    record.pop("record_sha256")
    record.update(schema=3, schedule_spec=schedule_spec, observations=observations)
    return {**record, "record_sha256": digest(record)}


def aggregate_observations(observations, arm_ids, policy):
    """Fold all raw phase records; a failed warmup or drift is never dropped."""
    from .schedule import summarize_ns
    scope = policy.get("timing_scope", "startup-inclusive")
    slots = []
    for arm_id in arm_ids:
        runs = [o for o in observations if o["step"]["arm_id"] == arm_id]
        failed = next((o["slot"] for o in runs if o["slot"]["status"] not in OK), None)
        if failed is not None:
            slots.append(failed)
            continue
        measured = [o["slot"] for o in runs if o["step"]["phase"] == "measured"]
        if not measured:
            raise ValueError("missing measured observation")
        samples = [r["timing"]["elapsed_ns"] if scope == "steady-state" else r["metrics"]["wall_ns"]
                   for r in measured]
        ops = policy.get("measure_ops", DEFAULT_MEASURE_OPS) if scope == "steady-state" else 1
        slots.append({**measured[-1], "samples_ns": samples,
                      "timing_distribution": summarize_ns(samples, ops_per_sample=ops)})
    return slots


def _metrics(row, mode):
    if type(row) is not dict or set(row) != {"scope", "phase_wall_ns", *TIMES} or row["scope"] != SCOPE:
        raise ValueError("invalid telemetry fields or timing scope")
    for key in TIMES:
        n = row[key]
        if n is None and mode == "functional" and key not in {"wall_ns", "controller_cpu_ns"}:
            continue
        if type(n) is not int or n < 0 or (key == "wall_ns" and n == 0):
            raise ValueError("invalid " + key)
    phases = row["phase_wall_ns"]
    if phases is None and mode == "controlled":
        raise ValueError("controlled success missing phase times")
    if phases is not None and (not isinstance(phases, dict)
            or set(phases) != {"fixture_setup", "whole_participant_invocation", "finish_and_teardown"}
            or any(type(n) is not int or n < 0 for n in phases.values())
            or sum(phases.values()) != row["wall_ns"]):
        raise ValueError("invalid phase times")


def _validate_timing_distribution(dist, anchor_ns=None, expected_count=None):
    if type(dist) is not dict:
        raise ValueError("timing_distribution must be an object")
    count = dist.get("count")
    if type(count) is not int or count <= 0:
        raise ValueError("invalid timing_distribution count")
    if expected_count is not None and count != expected_count:
        raise ValueError("timing_distribution count does not match schedule")
    vals = []
    for k in QUANTILES:
        v = dist.get(k)
        if type(v) is not int or v <= 0:
            raise ValueError(f"invalid timing_distribution {k}")
        vals.append(v)
    if vals != sorted(vals):
        raise ValueError("timing_distribution quantiles are not monotonic")
    if anchor_ns is not None and not (dist["min_ns"] <= anchor_ns <= dist["max_ns"]):
        raise ValueError("metrics.wall_ns outside timing_distribution range")
    if "median_ops_per_sec" in dist and dist["median_ops_per_sec"] is not None:
        ops = dist["median_ops_per_sec"]
        if isinstance(ops, bool) or not isinstance(ops, (int, float)) or ops <= 0:
            raise ValueError("invalid timing_distribution median_ops_per_sec")


def _validate_samples_ns(samples, anchor_ns, expected_count=None, dist=None):
    from .schedule import summarize_ns
    if not isinstance(samples, list) or not samples:
        raise ValueError("samples_ns must be a non-empty list")
    if any(type(s) is not int or s <= 0 for s in samples):
        raise ValueError("invalid samples_ns entry")
    if expected_count is not None and len(samples) != expected_count:
        raise ValueError("samples_ns count does not match schedule")
    if anchor_ns not in samples:
        raise ValueError("metrics.wall_ns not present in samples_ns")
    recomputed = summarize_ns(samples)
    if dist is not None and dist != recomputed:
        raise ValueError("timing_distribution does not match samples_ns")
    return recomputed


def _validate_aux_proofs(aux_proofs, artifact_dir=None):
    if not isinstance(aux_proofs, list):
        raise ValueError("aux_proofs must be a list")  # noqa: TRY004
    if aux_proofs and artifact_dir is None:
        raise ValueError("aux_proofs requires artifact_dir for verification")
    verify_artifact = None
    if artifact_dir is not None:
        from .artifacts import verify_artifact as _verify
        verify_artifact = _verify
    for rec in aux_proofs:
        if type(rec) is not dict or set(rec) != {"name", "bytes", "sha256"}:
            raise ValueError("invalid aux_proofs record")
        if not isinstance(rec["name"], str) or not rec["name"]:
            raise ValueError("invalid aux_proofs name")
        if type(rec["bytes"]) is not int or rec["bytes"] < 0:
            raise ValueError("invalid aux_proofs bytes")
        if not _sha(rec["sha256"]):
            raise ValueError("invalid aux_proofs sha256")
        if verify_artifact is not None and not verify_artifact(artifact_dir, rec):
            raise ValueError("aux_proofs artifact verification failed")


def _validate_record_header(record, plan_sha256):
    if type(record) is not dict or type(record.get("schema")) is not int or record["schema"] not in (1, 2, 3):
        raise ValueError("unexpected record schema")
    schema = record["schema"]
    base_keys = {"schema", "slots", "plan_sha256", "record_sha256"}
    allowed_keys = base_keys | ({"schedule"} if schema == 2 else set())
    if schema == 3:
        base_keys = base_keys | {"schedule", "schedule_spec", "observations"}
        allowed_keys = base_keys
    if not (base_keys <= set(record) <= allowed_keys):
        raise ValueError("unexpected record schema")
    measured_counts = None
    if schema == 2 and "schedule" in record:
        sched = record["schedule"]
        if not isinstance(sched, list) or not all(isinstance(s, dict) for s in sched):
            raise ValueError("invalid schedule")
        measured_counts = {}
        for s in sched:
            if s.get("phase") == "measured" and isinstance(s.get("arm_id"), str):
                measured_counts[s["arm_id"]] = measured_counts.get(s["arm_id"], 0) + 1
    if not _sha(plan_sha256) or record["plan_sha256"] != plan_sha256:
        raise ValueError("record does not match current plan")
    if digest({k: v for k, v in record.items() if k != "record_sha256"}) != record["record_sha256"]:
        raise ValueError("record checksum mismatch")
    return schema, measured_counts


def _validate_slot_identity(target, row, schema, seen_ids):
    if not isinstance(target, dict) or type(target.get("eligible")) is not bool:
        raise ValueError("missing declared capability eligibility in plan")
    if type(row) is not dict:
        raise ValueError("invalid slot fields")
    if schema == 1:
        if set(row) != SLOT:
            raise ValueError("invalid slot fields")
    elif not (SLOT <= set(row) <= SLOT | SLOT_V2_OPTIONAL):
        raise ValueError("invalid slot fields")
    if (not isinstance(row["id"], str) or not row["id"] or row["id"] in seen_ids
            or not isinstance(row["arm"], str) or not row["arm"] or not isinstance(row["identity"], dict)
            or {k: row[k] for k in ("id", "arm")} != {k: target[k] for k in ("id", "arm")}
            or digest(row["identity"]) != digest(target["identity"])):
        raise ValueError("unexpected slot order, membership or identity lock")
    seen_ids.add(row["id"])


def _validate_v2_slot_extras(row, policy, measured_counts, artifact_dir):
    expected_count = measured_counts.get(row["id"]) if measured_counts is not None else None
    timing_scope = policy.get("timing_scope", "startup-inclusive")
    anchor_ns = row["metrics"]["wall_ns"]
    if timing_scope == "steady-state":
        if "timing" not in row:
            raise ValueError("steady-state success slot missing required timing")
        validate_steady_state_timing(row["timing"], policy.get("measure_ops", DEFAULT_MEASURE_OPS))
        anchor_ns = row["timing"]["elapsed_ns"]
    elif "timing" in row:
        validate_steady_state_timing(row["timing"], row["timing"].get("ops", 0))
    if "timing_distribution" in row:
        _validate_timing_distribution(
            row["timing_distribution"],
            anchor_ns=anchor_ns,
            expected_count=expected_count,
        )
    if "samples_ns" in row:
        _validate_samples_ns(
            row["samples_ns"],
            anchor_ns=anchor_ns,
            expected_count=expected_count,
            dist=row.get("timing_distribution"),
        )
    if "aux_proofs" in row:
        _validate_aux_proofs(row["aux_proofs"], artifact_dir=artifact_dir)


def _replay_slots(rows, expected, verify, policy, schema, measured_counts, artifact_dir):
    mode = policy_mode(policy)
    if (type(rows) is not list or not rows or len(rows) != len(expected)
            or not isinstance(expected, (tuple, list))):
        raise ValueError("incomplete or unexpected slot count")
    seen_ids = set()
    good = 0
    for target, row in zip(expected, rows):
        _validate_slot_identity(target, row, schema, seen_ids)
        datafields = ("raw", "fixture", "proof", "metrics", "controls")
        if any(type(row[k]) is not dict for k in datafields) or not isinstance(row["reason"], str):
            raise ValueError("invalid slot evidence")
        status = row["status"]
        if not isinstance(status, str):
            raise ValueError("invalid status")  # noqa: TRY004
        if not target["eligible"] and status != "unsupported":
            raise ValueError("profile absent from locked adapter descriptor")
        if status in EXCLUDED:
            if not row["reason"].strip() or any(row[k] for k in datafields):
                raise ValueError("exclusion must explain absence, not carry passing evidence")
            if schema >= 2 and any(row.get(k) for k in SLOT_V2_OPTIONAL):
                raise ValueError("exclusion must not carry passing distribution or proofs")
            continue
        if status not in OK or status != mode + "_ok" or row["reason"]:
            raise ValueError("invalid claimed result for requested controls")
        if not row["proof"]:
            raise ValueError("missing normalized work proof")
        validate_controls(row["controls"], policy)
        _metrics(row["metrics"], mode)
        if schema == 1 and policy.get("timing_scope") == "steady-state":
            raise ValueError("steady-state policy requires schema 2 receipt")
        if schema >= 2:
            _validate_v2_slot_extras(row, policy, measured_counts, artifact_dir)
        if digest(verify(row)) != digest(row["proof"]):
            raise ValueError("independent suite projection differs from recorded proof")
        good += 1
    return {"valid": True, "slots": len(rows), "successful": good, "excluded": len(rows) - good}


def _verify_schedule_v3(record, expected, verify, policy, artifact_dir):
    from .schedule import build_schedule
    arm_ids = [target["id"] for target in expected]
    spec = record["schedule_spec"]
    if type(spec) is not dict or set(spec) != {
        "warmup_runs", "measured_repeats", "order", "drift_control_id",
    }:
        raise ValueError("invalid schedule specification")
    schedule = build_schedule(arm_ids, **spec)
    if digest(record["schedule"]) != digest(schedule):
        raise ValueError("record schedule does not match specification")
    observations = record["observations"]
    if not isinstance(observations, list) or len(observations) != len(schedule):
        raise ValueError("missing raw schedule observations")
    targets = {target["id"]: target for target in expected}
    for step, observation in zip(schedule, observations):
        if (type(observation) is not dict or set(observation) != {"step", "slot"}
                or digest(observation["step"]) != digest(step)):
            raise ValueError("invalid raw observation order or membership")
        row = observation["slot"]
        if not isinstance(row, dict) or "samples_ns" in row or "timing_distribution" in row:
            raise ValueError("raw observation must not contain aggregates")
        _replay_slots([row], [targets[step["arm_id"]]], verify, policy, 2, None, artifact_dir)
    # Exact deterministic recomputation verifies quantiles/rates, all phase failures
    # and the immutable association between raw rows and aggregate slot identity.
    slots = aggregate_observations(observations, arm_ids, policy)
    if digest(slots) != digest(record["slots"]):
        raise ValueError("aggregate slots differ from replayed observations")
    good = sum(row["status"] in OK for row in slots)
    return {"valid": True, "slots": len(slots), "successful": good, "excluded": len(slots) - good}


def replay(record, plan_sha256, expected, verify, policy, artifact_dir=None):
    """Recompute successful projections; replay is evidence integrity, not qualification."""
    schema, measured_counts = _validate_record_header(record, plan_sha256)
    if schema == 3:
        return _verify_schedule_v3(record, expected, verify, policy, artifact_dir)
    # Schema 1/2 preserve their original metric semantics. In particular, old
    # schema-2 steady-state distributions used one batch per second as "ops/s".
    return _replay_slots(record["slots"], expected, verify, policy, schema, measured_counts, artifact_dir)
