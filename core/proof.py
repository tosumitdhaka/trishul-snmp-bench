"""Strict record replay against a separately supplied local plan and trusted suite."""
import hashlib
import json
from .controls import policy_mode, validate_controls

OK = {"functional_ok", "controlled_ok"}
EXCLUDED = {"unsupported", "unavailable", "blocked", "mismatch", "error"}
SLOT = {"id", "arm", "identity", "status", "reason", "raw", "fixture", "proof", "metrics", "controls"}
SCOPE = "fixture-setup+participant-process+fixture-teardown"
TIMES = {"wall_ns", "controller_cpu_ns", "waited_children_cpu_ns",
         "controller_lifetime_peak_rss_bytes", "waited_child_lifetime_max_peak_rss_bytes"}


def digest(data):
    """Canonical UTF-8 JSON SHA256. Reject non-JSON values, NaNs and infinities."""
    def check(value):
        if type(value) is dict:
            for k, v in value.items():
                if not isinstance(k, str):
                    raise ValueError("non-string JSON key")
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


def replay(record, plan_sha256, expected, verify, policy):
    """Recompute each successful projection. Never import or run code from a receipt."""
    mode = policy_mode(policy)
    if (type(record) is not dict or set(record) != {"schema", "slots", "plan_sha256", "record_sha256"}
            or type(record["schema"]) is not int or record["schema"] != 1):
        raise ValueError("unexpected record schema")
    if not _sha(plan_sha256) or record["plan_sha256"] != plan_sha256:
        raise ValueError("record does not match current plan")
    if digest({k: v for k, v in record.items() if k != "record_sha256"}) != record["record_sha256"]:
        raise ValueError("record checksum mismatch")
    rows = record["slots"]
    if (type(rows) is not list or not rows or len(rows) != len(expected)
            or not isinstance(expected, (tuple, list))):
        raise ValueError("incomplete or unexpected slot count")
    seen_ids = set()
    good = 0
    for target, row in zip(expected, rows):
        if not isinstance(target, dict) or type(target.get("eligible")) is not bool:
            raise ValueError("missing declared capability eligibility in plan")
        if type(row) is not dict or set(row) != SLOT:
            raise ValueError("invalid slot fields")
        if (not isinstance(row["id"], str) or not row["id"] or row["id"] in seen_ids
                or not isinstance(row["arm"], str) or not row["arm"] or not isinstance(row["identity"], dict)
                or {k: row[k] for k in ("id", "arm")} != {k: target[k] for k in ("id", "arm")}
                or digest(row["identity"]) != digest(target["identity"])):
            raise ValueError("unexpected slot order, membership or identity lock")
        seen_ids.add(row["id"])
        datafields = ("raw", "fixture", "proof", "metrics", "controls")
        if any(type(row[k]) is not dict for k in datafields) or not isinstance(row["reason"], str):
            raise ValueError("invalid slot evidence")
        status = row["status"]
        if not isinstance(status, str):
            raise ValueError("invalid status")
        if not target["eligible"] and status != "unsupported":
            raise ValueError("profile absent from locked adapter descriptor")
        if status in EXCLUDED:
            if not row["reason"].strip() or any(row[k] for k in datafields):
                raise ValueError("exclusion must explain absence, not carry passing evidence")
            continue
        if status not in OK or status != mode + "_ok" or row["reason"]:
            raise ValueError("invalid claimed result for requested controls")
        if not row["proof"]:
            raise ValueError("missing normalized work proof")
        validate_controls(row["controls"], policy)
        _metrics(row["metrics"], mode)
        if digest(verify(row)) != digest(row["proof"]):
            raise ValueError("independent suite projection differs from recorded proof")
        good += 1
    return {"valid": True, "slots": len(rows), "successful": good, "excluded": len(rows) - good}
