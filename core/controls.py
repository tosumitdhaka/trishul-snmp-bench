"""Per-process controls. No cgroup, percentile, or core-exclusivity attestation."""
import json
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path

try:
    import resource
except ImportError:  # Functional checks remain usable elsewhere.
    resource = None

class ControlError(ValueError):
    """Raised when control policy validation or enforcement fails."""


GIB = 1 << 30
TIMING_SCOPES = ("startup-inclusive", "steady-state")
DEFAULT_WARMUP_OPS = 10
DEFAULT_MEASURE_OPS = 100
_CONTROLLED_OPTIONAL_KEYS = frozenset({
    "memory_limit_bytes",
    "cpu_set",
    "timing_scope",
    "warmup_ops",
    "measure_ops",
})


def _nonnegative(value):
    return type(value) is int and value >= 0


def _positive(value):
    return type(value) is int and value > 0


def _normalize_cpu_set(policy):
    if "cpu_set" not in policy:
        return [policy["cpu"]]
    cpu_set = policy["cpu_set"]
    if (not isinstance(cpu_set, list) or not cpu_set
            or not all(_nonnegative(c) for c in cpu_set)
            or len(set(cpu_set)) != len(cpu_set)):
        raise ControlError("cpu_set must be a non-empty list of unique nonnegative ints")
    if policy["cpu"] not in cpu_set:
        raise ControlError("cpu must be included in cpu_set")
    return sorted(cpu_set)


def _memory_limit(policy):
    if "memory_limit_bytes" not in policy:
        return GIB
    limit = policy["memory_limit_bytes"]
    if not _positive(limit):
        raise ControlError("memory_limit_bytes must be a positive int")
    return limit


def _timing_scope(policy):
    if "timing_scope" not in policy:
        return "startup-inclusive"
    scope = policy["timing_scope"]
    if not isinstance(scope, str) or scope not in TIMING_SCOPES:
        raise ControlError(f"timing_scope must be one of {TIMING_SCOPES}")
    return scope


def validate_steady_state_timing(timing: object, measure_ops: int) -> dict:
    """Validate Protocol-1 steady-state timing payload per v0.2.0 §6.3 invariants."""
    if not _positive(measure_ops):
        raise ControlError("measure_ops must be a positive int")
    if not isinstance(timing, dict):
        raise ControlError("steady-state timing must be an object")
    if timing.get("scope") != "steady-state":
        raise ControlError("timing.scope must be 'steady-state'")
    ops = timing.get("ops")
    if not _positive(ops) or ops != measure_ops:
        raise ControlError("timing.ops must equal measure_ops")
    elapsed_ns = timing.get("elapsed_ns")
    if not _positive(elapsed_ns):
        raise ControlError("timing.elapsed_ns must be a positive int")
    if "per_op_ns" in timing:
        per_op = timing["per_op_ns"]
        if not isinstance(per_op, list) or len(per_op) != ops:
            raise ControlError("timing.per_op_ns must be a list of length timing.ops")
        if any(not _positive(v) for v in per_op):
            raise ControlError("timing.per_op_ns entries must be positive ints")
        if elapsed_ns < sum(per_op):
            raise ControlError("timing.elapsed_ns must be >= sum(timing.per_op_ns)")
    return timing


def _steady_state_ops(policy):
    if "warmup_ops" in policy and not _nonnegative(policy["warmup_ops"]):
        raise ControlError("warmup_ops must be a nonnegative int")
    if "measure_ops" in policy and not _positive(policy["measure_ops"]):
        raise ControlError("measure_ops must be a positive int")


def policy_mode(policy):
    if not isinstance(policy, dict):
        raise ControlError("control policy must be an object")
    mode = policy.get("mode")
    if mode == "functional" and set(policy) == {"mode"}:
        return mode
    if mode == "controlled":
        keys = set(policy)
        required = {"mode", "cpu"}
        if (required <= keys <= (required | _CONTROLLED_OPTIONAL_KEYS)
                and _nonnegative(policy["cpu"])):
            _normalize_cpu_set(policy)
            _memory_limit(policy)
            _timing_scope(policy)
            _steady_state_ops(policy)
            return mode
    raise ControlError("expected functional or controlled with one nonnegative CPU id")


def _reading():
    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None
    limits = None
    if resource is not None and hasattr(resource, "RLIMIT_AS"):
        limits = [None if v == resource.RLIM_INFINITY else v
                  for v in resource.getrlimit(resource.RLIMIT_AS)]
    return {"pid": os.getpid(), "affinity": affinity, "as_limit_bytes": limits}


def _pin(policy, *, participant=False):
    cpu_set = _normalize_cpu_set(policy)
    memory_limit = _memory_limit(policy)
    if (not hasattr(os, "sched_setaffinity") or resource is None
            or not hasattr(resource, "RLIMIT_AS")):
        raise ControlError("affinity/RLIMIT_AS unsupported")
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    allowed = os.sched_getaffinity(0)
    if not all(cpu in allowed for cpu in cpu_set):
        raise ControlError("requested CPU is not currently allowed")
    if any(n != resource.RLIM_INFINITY and n < memory_limit for n in (soft, hard)):
        raise ControlError("pre-existing address-space limit tighter than requested limit")
    os.sched_setaffinity(0, set(cpu_set))
    resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit if participant else hard))


def _cpu_children():
    if resource is None:
        return None
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((r.ru_utime + r.ru_stime) * 1e9)


def _hwm(who):
    if resource is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        return None
    n = resource.getrusage(getattr(resource, who)).ru_maxrss
    return n if sys.platform == "darwin" else n * 1024


class _Slot:
    def __init__(self, policy):
        self.policy = dict(policy)
        self.before = _reading()
        self.wall = time.perf_counter_ns()
        self.cpu = time.process_time_ns()
        self.kids = _cpu_children()
        self.phases = []

    def mark(self, boundary):
        next_name = ("fixture_ready", "participant_returned")
        if len(self.phases) >= 2 or boundary != next_name[len(self.phases)]:
            raise ControlError("unexpected phase boundary")
        self.phases.append(time.perf_counter_ns())

    def metrics(self):
        kids = _cpu_children()
        end = time.perf_counter_ns()
        phases = None
        if len(self.phases) == 2:
            start, stop = self.phases
            phases = {"fixture_setup": start - self.wall, "whole_participant_invocation": stop - start,
                      "finish_and_teardown": end - stop}
        return {
            "scope": "fixture-setup+participant-process+fixture-teardown",
            "wall_ns": end - self.wall, "phase_wall_ns": phases,
            "controller_cpu_ns": time.process_time_ns() - self.cpu,
            "waited_children_cpu_ns": None if kids is None else kids - self.kids,
            "controller_lifetime_peak_rss_bytes": _hwm("RUSAGE_SELF"),
            "waited_child_lifetime_max_peak_rss_bytes": _hwm("RUSAGE_CHILDREN"),
        }

    def observations(self, paths):
        if len(paths) != 1:
            raise ControlError("expected one participant role observation")
        with Path(paths[0]).open(encoding="utf-8") as source:
            payload = source.read(65537)
        if len(payload) > 65536:
            raise ControlError("oversize control observation")
        result = {"fixture_host_start": self.before, "fixture_host_end": _reading(),
                  "participant_pre_exec": json.loads(payload), "process_tree_cap": "not-verified"}
        validate_controls(result, self.policy)
        return result


@contextmanager
def slot(policy):
    mode = policy_mode(policy)
    if mode == "functional":
        yield _Slot(policy)
        return
    if not hasattr(os, "sched_setaffinity") or resource is None or not hasattr(resource, "RLIMIT_AS"):
        raise ControlError("controlled mode unavailable on this host")
    cpus = os.sched_getaffinity(0)
    limits = resource.getrlimit(resource.RLIMIT_AS)
    try:
        try:
            _pin(policy)
            yield _Slot(policy)
        finally:
            resource.setrlimit(resource.RLIMIT_AS, limits)
    finally:
        os.sched_setaffinity(0, cpus)


def wrap(argv, policy, observation_path):
    """Wrap just the target launch. Use with subprocess shell=False and private output."""
    policy_mode(policy)
    if not argv or not all(isinstance(v, str) and v for v in argv):
        raise ControlError("expected application argv")
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve()), json.dumps(policy),
            str(Path(observation_path).absolute()), *argv]


def validate_controls(obs, policy):
    mode = policy_mode(policy)
    expected_cpus = _normalize_cpu_set(policy) if mode == "controlled" else None
    expected_mem = _memory_limit(policy) if mode == "controlled" else None
    roles = ("fixture_host_start", "fixture_host_end", "participant_pre_exec")
    if not isinstance(obs, dict) or set(obs) != {*roles, "process_tree_cap"} or obs["process_tree_cap"] != "not-verified":
        raise ControlError("invalid control evidence or unsupported aggregate claim")
    for role in roles:
        row = obs[role]
        if not isinstance(row, dict) or set(row) != {"pid", "affinity", "as_limit_bytes"}:
            raise ControlError("missing role observation")
        pid, cpus, limits = row["pid"], row["affinity"], row["as_limit_bytes"]
        if not _nonnegative(pid) or not pid:
            raise ControlError("invalid role pid")
        if cpus is not None and (not isinstance(cpus, list) or not cpus
                                  or not all(_nonnegative(c) for c in cpus)
                                  or cpus != sorted(set(cpus))):
            raise ControlError("invalid observed affinity")
        if limits is not None and (not isinstance(limits, list) or len(limits) != 2
                                  or not all(n is None or _nonnegative(n) for n in limits)
                                  or (limits[1] is not None and (limits[0] is None or limits[0] > limits[1]))):
            raise ControlError("invalid observed RLIMIT_AS")
        if mode == "controlled" and (cpus != expected_cpus or not limits or limits[0] != expected_mem
                                     or (role == roles[2] and limits[1] != expected_mem)):
            raise ControlError("per-process controls not observed")
    if obs[roles[0]]["pid"] != obs[roles[1]]["pid"] or obs[roles[0]]["pid"] == obs[roles[2]]["pid"]:
        raise ControlError("invalid fixture/participant process roles")


if __name__ == "__main__":
    # Pin hard address-space limit inside the disposable process, not in the caller.
    policy = json.loads(sys.argv[1])
    if policy_mode(policy) == "controlled":
        _pin(policy, participant=True)
    with open(sys.argv[2], "x", encoding="utf-8") as f:
        json.dump(_reading(), f)
    os.execv(sys.argv[3], sys.argv[3:])
