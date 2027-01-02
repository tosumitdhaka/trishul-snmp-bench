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


def _effective_control_policy(policy):
    """Canonicalize defaults so that equal controls describe equal work."""
    from .controls import GIB
    if policy["mode"] != "controlled":
        return policy
    return {
        "mode": "controlled", "cpu": policy["cpu"],
        "cpu_set": sorted(policy.get("cpu_set", [policy["cpu"]])),
        "memory_limit_bytes": policy.get("memory_limit_bytes", GIB),
        "timing_scope": policy.get("timing_scope", "startup-inclusive"),
        "warmup_ops": policy.get("warmup_ops", DEFAULT_WARMUP_OPS),
        "measure_ops": policy.get("measure_ops", DEFAULT_MEASURE_OPS),
    }


def _check_untimed_record(suite, profile, policy, record):
    untimed = profile["id"] in getattr(suite, "UNTIMED_PROFILES", ())
    if untimed:
        need(policy["mode"] == "functional" and record.get("schema") == 1,
             "untimed coverage requires a single functional receipt")
    return untimed


def compare(pairs, artifact_dir=None):
    """Replay exact locked evidence; unguarded timing is descriptive, never a release pass."""
    need(isinstance(pairs, (list, tuple)) and pairs, "no manifest/receipt pairs provided")
    from .schedule import compare_by_cohort, summarize_ns
    entries, excluded, functional, provenance = [], [], [], []
    baseline_key = None
    seen_arms, group_work, group_runs, hold_groups, functional_groups = set(), {}, {}, set(), set()
    reasons = []
    for manifest_path, receipt_path in pairs:
        data, _base, profile, d, policy, _arms = load(manifest_path)
        control_policy = _effective_control_policy(policy)
        pair_key = (
            d["id"], profile["id"], data["oracle_sha256"],
            digest(data["suite"]), digest(data["controller"]),
            digest(profile.get("params", {})), digest(data.get("inputs", [])),
            digest(control_policy),
        )
        if baseline_key is None:
            baseline_key = pair_key
        else:
            need(pair_key == baseline_key,
                 "cannot compare pairs with mismatched suite, controller, profile, params, inputs, oracle_sha256, or controls")
        plan_hash = digest(data)
        suite = suite_module(d)
        _, proof = hooks()
        need(proof, "compare requires evidence module")
        rec = read(receipt_path)
        declared_untimed = _check_untimed_record(suite, profile, policy, rec)
        proof.replay(rec, plan_hash, data["slots"],
                     _make_verifier(profile, suite, policy), policy, artifact_dir=artifact_dir)
        timing_scope = policy.get("timing_scope", "startup-inclusive")
        slot_meta = {s["id"]: s for s in data["slots"]}
        run_id = rec["record_sha256"]
        provenance.append({"plan_sha256": plan_hash, "receipt_sha256": run_id,
                           "schema": rec["schema"], "controls": control_policy,
                           "rate_basis": "recomputed_from_legacy_samples" if rec["schema"] == 2 else "observed_samples",
                           "schedule_spec": rec.get("schedule_spec"),
                           "arms": data["slots"]})
        for row in rec["slots"]:
            meta = slot_meta[row["id"]]
            cohort = meta["cohort"]
            key = (cohort, timing_scope)
            required = meta.get("required", meta["eligible"])
            need((key, row["id"]) not in seen_arms, "duplicate arm in comparison cohort")
            seen_arms.add((key, row["id"]))
            if row["status"] not in proof.OK:
                excluded.append({"arm_id": row["id"], "cohort": cohort, "required": required,
                                 "status": row["status"], "reason": row["reason"]})
                if required:
                    reasons.append("required_arm_excluded:" + row["id"])
                    hold_groups.add(key)
                continue
            observations = rec.get("observations")
            rows = [o["slot"] for o in observations if o["step"]["arm_id"] == row["id"]] if observations else [row]
            if any(r["proof"].get("qualification") == "HOLD" for r in rows):
                reasons.append("suite_proof_hold:" + row["id"])
                hold_groups.add(key)
            functional_only = [declared_untimed or r["proof"].get("comparison") in {"functional-only", "coverage-only"}
                               for r in rows]
            if any(functional_only) and not all(functional_only):
                reasons.append("suite_metric_scope_changed:" + row["id"])
                hold_groups.add(key)
            if any(functional_only):
                functional_groups.add(key)
                functional.append({"arm_id": row["id"], "cohort": cohort,
                                   "required": required, "proof": row["proof"]})
                continue
            # All raw normalized projections must agree to rank within a cohort.
            # A suite proof from a different receipt cannot attest same-host work.
            group_work.setdefault(key, set()).update(digest(r["proof"]) for r in rows)
            group_runs.setdefault(key, set()).add(run_id)
            ops = row["timing"]["ops"] if timing_scope == "steady-state" else 1
            anchor = row["timing"]["elapsed_ns"] if timing_scope == "steady-state" else row["metrics"]["wall_ns"]
            # Never copy the historic schema-2 mislabeled throughput field.
            # Recompute using preserved raw batch samples and locked operation count.
            samples = row.get("samples_ns", [anchor])
            dist = summarize_ns(samples, ops_per_sample=ops)
            entries.append({
                "arm_id": row["id"], "cohort": cohort, "timing_scope": timing_scope,
                "count": dist["count"], "min_ns": dist["min_ns"], "median_ns": dist["p50_ns"],
                "p95_ns": dist["p95_ns"], "p99_ns": dist["p99_ns"], "max_ns": dist["max_ns"],
                "median_ops_per_sec": dist["median_ops_per_sec"], "ops_per_sample": ops,
                "sample_unit": "operation-batch" if timing_scope == "steady-state" else "process-invocation",
            })
    for key, witnesses in group_work.items():
        if key in functional_groups:
            reasons.append("mixed_metric_scope:" + key[0])
            hold_groups.add(key)
        if len(witnesses) != 1:
            reasons.append("unequal_work:" + key[0])
            hold_groups.add(key)
        if len(group_runs[key]) != 1:
            reasons.append("unpaired_runs:" + key[0])
            hold_groups.add(key)
    if not entries and not functional:
        reasons.append("no_successful_arms")
    # Hold groups preserve per-arm summaries but have no relative ranking.
    grouped = compare_by_cohort([e for e in entries if (e["cohort"], e["timing_scope"]) not in hold_groups])
    unranked = [e for e in entries if (e["cohort"], e["timing_scope"]) in hold_groups]
    return {
        "valid": True, "receipt_valid": True, "qualified": False,
        "qualification": "HOLD" if reasons else "DESCRIPTIVE",
        "qualification_reasons": sorted(set(reasons)) if reasons else ["release_host_and_pair_gates_not_attested"],
        "cohorts": grouped, "unranked": unranked, "excluded": excluded,
        "functional_results": functional, "provenance": provenance,
    }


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
        record = read(args.receipt)
        _check_untimed_record(suite, profile, policy, record)
        return proof.replay(record, plan_hash, data["slots"],
                            _make_verifier(profile, suite, policy), policy, artifact_dir=artifact_dir)
    need(not args.out.exists(), "receipt destination already exists")
    warmup = getattr(args, "warmup", 0)
    repeats = getattr(args, "repeats", 1)
    order = getattr(args, "order", "balanced-serial")
    drift_control = getattr(args, "drift_control", None)
    need(type(warmup) is int and warmup >= 0, "invalid warmup count")
    need(type(repeats) is int and repeats >= 1, "invalid repeat count")
    need(order in ("balanced-serial", "serial"), "invalid schedule order")
    if profile["id"] in getattr(suite, "UNTIMED_PROFILES", ()):
        need(policy["mode"] == "functional" and repeats == 1 and warmup == 0 and drift_control is None,
             "untimed coverage profiles require one functional observation, with no repeats or drift")

    if (repeats == 1 and warmup == 0 and drift_control is None
            and policy.get("timing_scope", "startup-inclusive") != "steady-state"):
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
        from .schedule import build_schedule
        arm_map = {a["id"]: (a, adapter, ident) for a, adapter, ident in arms}
        arm_ids = [a["id"] for a, _, _ in arms]
        spec = {"warmup_runs": warmup, "measured_repeats": repeats, "order": order,
                "drift_control_id": drift_control}
        sched = build_schedule(arm_ids, **spec)
        observations = []
        observed_size = 0
        for step in sched:
            a, adapter, ident = arm_map[step["arm_id"]]
            row = execute(a, adapter, ident, base, suite, profile, policy, controls)
            observation = {"step": step, "slot": row}
            observed_size += len(encode(observation))
            need(observed_size <= LIMIT, "raw observations exceed supported receipt limit")
            observations.append(observation)
        slots = proof.aggregate_observations(observations, arm_ids, policy)
        result = proof.receipt_v3(plan_hash, slots, sched, spec, observations)

    payload = encode(result) + b"\n"
    need(len(payload) <= LIMIT, "receipt exceeds supported replay limit")
    with args.out.open("xb") as output:
        output.write(payload)
    return {"slots": len(slots), "status": [[r["id"], r["status"]] for r in slots],
            "receipt_sha256": hashlib.sha256(payload).hexdigest()}
