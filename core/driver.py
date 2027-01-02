"""Execute plans serially or on a balanced schedule; compare receipts per cohort."""
import hashlib
import importlib.util
import tempfile
from contextlib import nullcontext
from pathlib import Path

from .common import LIMIT, digest, encode, need, protocol, read
from .controls import (
    DEFAULT_MEASURE_OPS,
    DEFAULT_WARMUP_OPS,
    ControlError,
    validate_steady_state_timing,
)
from .identity import inspect, keys, resolved
from .manifest import load


class Exclusion(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def hooks():
    if importlib.util.find_spec("core.controls") and importlib.util.find_spec("core.proof"):
        from . import controls, proof
        return controls, proof
    return None, None


def suite_module(desc):
    spec = importlib.util.spec_from_file_location("_harness_suite", desc["entry"])
    need(spec is not None and spec.loader is not None, "failed to load suite module spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _profile_for_policy(profile, policy):
    if policy.get("timing_scope") != "steady-state":
        return profile
    params = dict(profile.get("params", {}))
    params["timing_scope"] = "steady-state"
    params["warmup_ops"] = policy.get("warmup_ops", DEFAULT_WARMUP_OPS)
    params["measure_ops"] = policy.get("measure_ops", DEFAULT_MEASURE_OPS)
    return {**profile, "params": params}


def _make_verifier(profile, suite, policy=None):
    effective = _profile_for_policy(profile, policy) if policy is not None else profile
    def _verify(row):
        return suite.verify(effective, row["fixture"], row["raw"])
    return _verify


def _build_run_context(context, policy):
    scope = policy.get("timing_scope", "startup-inclusive")
    enriched = dict(context)
    enriched["timing_scope"] = scope
    if scope == "steady-state":
        enriched["warmup_ops"] = policy.get("warmup_ops", DEFAULT_WARMUP_OPS)
        enriched["measure_ops"] = policy.get("measure_ops", DEFAULT_MEASURE_OPS)
    return enriched


def _ops_per_sample(profile, policy, row):
    scope = policy.get("timing_scope", "startup-inclusive")
    if scope == "steady-state" and isinstance(row.get("timing"), dict):
        ops = row["timing"].get("ops")
        if type(ops) is int and ops >= 1:
            return ops
    proof_obj = row.get("proof") or {}
    reqs = proof_obj.get("requests")
    if type(reqs) is int and reqs >= 1:
        return reqs
    cnt = (profile.get("params") or {}).get("count")
    if type(cnt) is int and cnt >= 1:
        return cnt
    return 1


def _varbinds_per_sample(row):
    proof_obj = row.get("proof") or {}
    bpp = proof_obj.get("bindings_per_pdu")
    reqs = proof_obj.get("requests", 1)
    if type(bpp) is int and bpp >= 1 and type(reqs) is int and reqs >= 1:
        return bpp * reqs
    return None


def response(argv, op, profile, context, subject, origin, *, timing_scope="startup-inclusive",
             measure_ops=DEFAULT_MEASURE_OPS):
    r = protocol(argv, {"protocol": 1, "op": op, "profile": profile, "context": context})
    keys(r, ["protocol", "status", "identity", "observed", "reason"], ["timing"])
    need(type(r["protocol"]) is int and r["protocol"] == 1 and
         isinstance(r["reason"], str) and isinstance(r["observed"], dict), "invalid participant reply")
    if r["status"] in {"unsupported", "unavailable", "error"}:
        raise Exclusion(r["status"], "adapter reported " + r["status"] + " during " + op)
    need(r["status"] == "ok" and not r["reason"], "invalid success reply")
    actual = r["identity"]
    keys(actual, [*subject.keys(), "origin"])
    if (any(actual[k] != subject[k] for k in subject) or
            not isinstance(actual["origin"], str) or Path(actual["origin"]).resolve() != Path(origin)):
        raise Exclusion("mismatch", "participant identity differs from independent installation check")
    timing = None
    if op == "run" and timing_scope == "steady-state":
        need("timing" in r, "steady-state run response missing required timing object")
        timing = validate_steady_state_timing(r["timing"], measure_ops)
    elif "timing" in r and r["timing"] is not None:
        timing = r["timing"]
    return (r["observed"], timing) if op == "run" and timing_scope == "steady-state" else r["observed"]


def execute(a, adapter, ident, base, suite, profile, policy, controls):
    empty = {k: {} for k in ("raw", "proof", "fixture", "metrics", "controls")}
    slot = {"id": a["id"], "arm": a["id"], "identity": ident}
    scope = policy.get("timing_scope", "startup-inclusive")
    measure_ops = policy.get("measure_ops", DEFAULT_MEASURE_OPS)
    try:
        if profile["id"] not in adapter["capabilities"]:
            raise Exclusion("unsupported", "profile absent from this adapter descriptor")
        if not controls and policy["mode"] != "functional":
            raise Exclusion("blocked", "controlled execution requires evidence module")
        with tempfile.TemporaryDirectory() as tmp:
            wd = Path(tmp)
            ctx = lambda: controls.slot(policy) if controls else nullcontext()

            def wrap(argv, role):
                if controls and (policy["mode"] == "controlled" or role == "run"):
                    return controls.wrap(argv, policy, wd / role)
                return argv

            with ctx():
                lock, origin = inspect(a["identity"], base, lambda argv: wrap(argv, "inspection"))
                argv = [str(resolved(base, lock["runtime"])), *adapter["argv"][1:]]
                if "packages" in lock:
                    subj = {k: lock["packages"][0][k] for k in ("distribution", "version", "module")}
                else:
                    subj = {k: lock["executable"][k] for k in ("name", "version")}
                if adapter["interface"] == "python-native-binding":
                    origin_path = Path(origin)
                    has_ext = origin_path.suffix in (".so", ".pyd", ".dylib") or (
                        origin_path.name == "__init__.py"
                        and any(
                            p.is_file() and p.suffix in (".so", ".pyd", ".dylib")
                            for p in origin_path.parent.iterdir()
                        )
                    )
                    need(has_ext, "native module lock required")
                response(wrap(argv, "probe"), "probe", profile, {}, subj, origin)
            effective_profile = _profile_for_policy(profile, policy)
            with ctx() as obs:
                with suite.prepare(effective_profile, wd) as session:
                    if obs and hasattr(obs, "mark"):
                        obs.mark("fixture_ready")
                    run_ctx = _build_run_context(session.context, policy)
                    res = response(
                        wrap(argv, "run"), "run", profile, run_ctx, subj, origin,
                        timing_scope=scope, measure_ops=measure_ops,
                    )
                    if scope == "steady-state":
                        raw, timing = res
                    else:
                        raw, timing = res, None
                    if obs and hasattr(obs, "mark"):
                        obs.mark("participant_returned")
                    fixture = session.finish()
                metrics = obs.metrics() if obs else {}
                observed = obs.observations([wd / "run"]) if obs else {}
            normalized = suite.verify(effective_profile, fixture, raw)
            need(isinstance(normalized, dict) and normalized, "missing independent suite proof")
            result_slot = dict(slot, status=policy["mode"] + "_ok", reason="", raw=raw, fixture=fixture,
                               proof=normalized, metrics=metrics, controls=observed)
            if timing is not None:
                result_slot["timing"] = timing
            return result_slot
    except Exclusion as ex:
        return dict(slot, **empty, status=ex.status, reason=str(ex))
    except ControlError:
        return dict(slot, **empty, status="blocked", reason="control not verified")
    except FileNotFoundError:
        return dict(slot, **empty, status="unavailable", reason="required local material missing")
    except (ValueError, OSError, KeyError, RuntimeError, TypeError):
        return dict(slot, **empty, status="mismatch",
                    reason="material, result or fixture verification failed")


def compare(pairs, artifact_dir=None):
    """Strictly replay each (manifest, receipt) pair and compare arms strictly within cohort."""
    need(isinstance(pairs, (list, tuple)) and pairs, "no manifest/receipt pairs provided")
    from .schedule import compare_by_cohort, summarize_ns
    entries, excluded = [], []
    baseline_key = None
    policy_mode = None
    missing_required: list[str] = []
    missing_required_by_cohort: dict[str, list[str]] = {}
    hold_reasons: list[str] = []
    drift_controls: list[dict] = []
    host_telemetry_list: list[dict] = []

    for manifest_path, receipt_path in pairs:
        data, _base, profile, d, policy, _arms = load(manifest_path)
        policy_mode = policy["mode"]
        pair_key = (
            d["id"],
            profile["id"],
            data["oracle_sha256"],
            policy["mode"],
            digest(profile.get("params", {})),
            digest(data.get("inputs", [])),
            policy.get("cpu"),
            policy.get("measure_ops") if policy.get("timing_scope") == "steady-state" else None,
        )
        if baseline_key is None:
            baseline_key = pair_key
        else:
            need(pair_key == baseline_key,
                 "cannot compare pairs with mismatched suite, profile, params, inputs, oracle_sha256, or controls")
        plan_hash = digest(data)
        suite = suite_module(d)
        _, proof = hooks()
        need(proof, "compare requires evidence module")
        rec = read(receipt_path)
        proof.replay(rec, plan_hash, data["slots"],
                     _make_verifier(profile, suite, policy), policy, artifact_dir=artifact_dir)
        if isinstance(rec.get("drift_control"), dict):
            dc = rec["drift_control"]
            drift_controls.append(dc)
            if dc.get("passed") is False:
                hold_reasons.append(f"drift control failed for arm {dc.get('arm_id')!r}")
        if isinstance(rec.get("host_telemetry"), dict):
            ht = rec["host_telemetry"]
            host_telemetry_list.append(ht)
            if ht.get("quiet") is False:
                hold_reasons.append("host noise guard failed (steal or CPU PSI exceeded threshold)")

        timing_scope = policy.get("timing_scope", "startup-inclusive")
        slot_meta = {s["id"]: s for s in data["slots"]}
        required_ids = set(data.get("required_arms", [])) | {
            s["id"] for s in data["slots"] if s.get("required")
        }
        for row in rec["slots"]:
            cohort = slot_meta[row["id"]]["cohort"]
            if row["status"] in proof.OK:
                ops_n = _ops_per_sample(profile, policy, row)
                if row.get("timing_distribution"):
                    dist = row["timing_distribution"]
                    ops_n = dist.get("ops_per_sample", ops_n)
                elif timing_scope == "steady-state":
                    need("timing" in row and "elapsed_ns" in row["timing"],
                         "steady-state compare slot missing required timing.elapsed_ns")
                    dist = summarize_ns([row["timing"]["elapsed_ns"]], ops_per_sample=ops_n)
                else:
                    dist = summarize_ns([row["metrics"]["wall_ns"]], ops_per_sample=ops_n)
                p50_ns = dist["p50_ns"]
                median_ops = round((ops_n * 1_000_000_000) / p50_ns, 6)
                median_batches = round(1_000_000_000 / p50_ns, 6)
                vb_n = _varbinds_per_sample(row)
                median_vb = round((vb_n * 1_000_000_000) / p50_ns, 6) if vb_n else None
                rss = (row.get("metrics") or {}).get("waited_child_lifetime_max_peak_rss_bytes")
                entries.append({
                    "arm_id": row["id"],
                    "cohort": cohort,
                    "timing_scope": timing_scope,
                    "count": dist["count"],
                    "min_ns": dist["min_ns"],
                    "median_ns": p50_ns,
                    "p95_ns": dist["p95_ns"],
                    "p99_ns": dist["p99_ns"],
                    "max_ns": dist["max_ns"],
                    "ops_per_sample": ops_n,
                    "per_op_ns": round(p50_ns / ops_n, 2),
                    "median_ops_per_sec": median_ops,
                    "median_batches_per_sec": median_batches,
                    "median_varbinds_per_sec": median_vb,
                    "peak_rss_bytes": rss,
                    "small_sample_tails_suppressed": dist["count"] < 20,
                })
            else:
                excluded.append({
                    "arm_id": row["id"],
                    "cohort": cohort,
                    "status": row["status"],
                    "reason": row["reason"],
                })
                if row["id"] in required_ids:
                    missing_required.append(row["id"])
                    missing_required_by_cohort.setdefault(cohort, []).append(row["id"])

    if not entries:
        hold_reasons.append("no eligible passing arms available for comparison")
    if missing_required:
        hold_reasons.append(f"required arms missing/excluded: {sorted(set(missing_required))}")

    cohorts = compare_by_cohort(
        entries,
        mode=policy_mode,
        enforce_eligibility=True,
        missing_required_by_cohort=missing_required_by_cohort,
    )
    cohort_verdicts = [c["verdict"] for c in cohorts.values()]
    if hold_reasons or "HOLD" in cohort_verdicts:
        overall_verdict = "HOLD"
    elif not cohort_verdicts or all(v == "DESCRIPTIVE" for v in cohort_verdicts):
        overall_verdict = "DESCRIPTIVE"
    elif "PASS" in cohort_verdicts:
        overall_verdict = "PASS"
    else:
        overall_verdict = "INCONCLUSIVE"

    result = {
        "valid": overall_verdict != "HOLD",
        "verdict": overall_verdict,
        "verdict_reasons": hold_reasons,
        "required_arms_missing": sorted(set(missing_required)),
        "cohorts": cohorts,
        "excluded": excluded,
    }
    if drift_controls:
        result["drift_controls"] = drift_controls
    if host_telemetry_list:
        result["host_telemetry"] = host_telemetry_list
    return result


def dispatch(args):
    artifact_dir = getattr(args, "artifact_dir", None)
    if args.cmd == "compare":
        pairs = [(args.file, args.receipt), *[(m, r) for m, r in (args.pair or [])]]
        return compare(pairs, artifact_dir=artifact_dir)
    data, base, profile, d, policy, arms = load(args.file)
    plan_hash = digest(data)
    suite = suite_module(d)
    controls, proof = hooks()
    if args.cmd == "replay":
        need(proof, "strict replay requires evidence module")
        return proof.replay(read(args.receipt), plan_hash, data["slots"],
                            _make_verifier(profile, suite, policy), policy, artifact_dir=artifact_dir)
    need(not args.out.exists(), "receipt destination already exists")
    warmup = getattr(args, "warmup", 0)
    repeats = getattr(args, "repeats", 1)
    order = getattr(args, "order", "balanced-serial")
    drift_control = getattr(args, "drift_control", None)
    need(type(warmup) is int and warmup >= 0, "invalid warmup count")
    need(type(repeats) is int and repeats >= 1, "invalid repeat count")
    need(order in ("balanced-serial", "serial"), "invalid schedule order")

    if repeats == 1 and warmup == 0 and drift_control is None:
        slots = [execute(a, adapter, ident, base, suite, profile, policy, controls)
                 for a, adapter, ident in arms]
        if proof:
            if policy.get("timing_scope") == "steady-state" or any("timing" in r for r in slots):
                result = proof.receipt_v2(plan_hash, slots)
            else:
                result = proof.receipt(plan_hash, slots)
        else:
            result = {"schema": "functional-preview", "plan_sha256": plan_hash, "slots": slots}
    else:
        need(proof, "scheduled repeats require evidence module")
        from .schedule import build_schedule, summarize_ns
        arm_map = {a["id"]: (a, adapter, ident) for a, adapter, ident in arms}
        arm_ids = [a["id"] for a, _, _ in arms]
        sched = build_schedule(
            arm_ids,
            warmup_runs=warmup,
            measured_repeats=repeats,
            order=order,
            drift_control_id=drift_control,
        )
        from .quiet import collect_host_telemetry, read_cpu_steal_ticks
        before_steal = read_cpu_steal_ticks()
        scope = policy.get("timing_scope", "startup-inclusive")
        samples = {arm_id: [] for arm_id in arm_ids}
        latest = {}
        first_failure = {}
        drift_rec = None
        for step in sched:
            arm_id = step["arm_id"]
            a, adapter, ident = arm_map[arm_id]
            row = execute(a, adapter, ident, base, suite, profile, policy, controls)
            phase = step.get("phase")
            if phase == "drift-control":
                elapsed = None
                if row["status"].endswith("_ok"):
                    elapsed = row["timing"]["elapsed_ns"] if (scope == "steady-state" and "timing" in row) else row["metrics"].get("wall_ns")
                drift_rec = {"arm_id": arm_id, "status": row["status"], "elapsed_ns": elapsed}
                continue
            if phase != "measured":
                continue
            if row["status"].endswith("_ok"):
                if scope == "steady-state" and "timing" in row:
                    samples[arm_id].append(row["timing"]["elapsed_ns"])
                    latest[arm_id] = row
                elif "wall_ns" in row["metrics"]:
                    samples[arm_id].append(row["metrics"]["wall_ns"])
                    latest[arm_id] = row
                else:
                    first_failure.setdefault(arm_id, row)
            else:
                first_failure.setdefault(arm_id, row)
        slots = []
        for arm_id in arm_ids:
            if arm_id in first_failure:
                slots.append(first_failure[arm_id])
            else:
                row = latest[arm_id]
                ops_n = _ops_per_sample(profile, policy, row)
                row["samples_ns"] = list(samples[arm_id])
                row["timing_distribution"] = summarize_ns(samples[arm_id], ops_per_sample=ops_n)
                slots.append(row)
        if drift_rec is not None:
            base_samples = samples.get(drift_rec["arm_id"], [])
            if drift_rec["elapsed_ns"] and base_samples:
                base_med = summarize_ns(base_samples)["p50_ns"]
                ratio = round(drift_rec["elapsed_ns"] / base_med, 4)
                drift_rec["baseline_median_ns"] = base_med
                drift_rec["ratio"] = ratio
                drift_rec["passed"] = 0.80 <= ratio <= 1.25
            else:
                drift_rec["passed"] = False
        host_tel = collect_host_telemetry(before_steal, read_cpu_steal_ticks())
        result = proof.receipt_v2(
            plan_hash, slots, schedule=sched, drift_control=drift_rec, host_telemetry=host_tel
        )

    payload = encode(result) + b"\n"
    need(len(payload) <= LIMIT, "receipt exceeds supported replay limit")
    with args.out.open("xb") as output:
        output.write(payload)
    required_ids = set(data.get("required_arms", [])) | {
        s["id"] for s in data["slots"] if s.get("required")
    }
    req_failed = sorted(r["id"] for r in slots if r["id"] in required_ids and not r["status"].endswith("_ok"))
    out_summary = {"slots": len(slots), "status": [[r["id"], r["status"]] for r in slots],
                   "receipt_sha256": hashlib.sha256(payload).hexdigest()}
    if req_failed:
        out_summary["required_arms_failed"] = req_failed
    return out_summary
